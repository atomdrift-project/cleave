//! Differential analysis — supply-chain attack detection.
//!
//! `diff_paths` compares two analysis trees (file-vs-file, dir-vs-dir) across
//! six scopes — traits, metrics, KV, symbols, strings, and binary sections —
//! and returns an [`AnalysisReport`] whose [`AnalysisReport::diff`] field
//! carries a [`DiffReportV1`] with per-scope and per-file change sets plus a
//! pooled rate-of-change summary.
//!
//! # Pipeline
//!
//! 1. Each side is walked into a flat `DiffUnit` list using the cached
//!    [`crate::analyze_file`] pipeline; archive members are flattened to
//!    units with `archive!!member` paths.
//! 2. Units are paired by relative path (rename detection deferred).
//! 3. `scopes` computes per-pair `ScopeDiff`s; results are pooled per scope
//!    and folded into the report summary.
//!
//! Performance comes from the SQLite-backed analysis cache: re-running a diff
//! after an analyze is essentially free per file.

mod release;
mod rules;
mod scopes;
mod stored;

pub mod format;

use anyhow::{Context, Result, anyhow};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::Value;
use std::path::{Path, PathBuf};

use crate::AnalysisOptions;
use crate::types::binary::{Export, Import, Section, StringInfo};
use crate::types::file_analysis::FileAnalysis;
use crate::types::traits_findings::Finding;
use crate::types::{
    AnalysisReport, Criticality, DiffReportV1, DiffSummary, FileDiffEntry, FileStatus, Scope,
    ScopeDiff, ScopeDiffs, ScopeRocs, SymbolChange, SymbolKind, TargetInfo,
};

/// Default limit for the size of each scope's `added` / `removed` / `changed`
/// list. Counts and ROCs are unaffected. `0` removes the cap.
pub const DEFAULT_LIMIT_CHANGES: usize = 100;

/// Selection of diff scopes to compute. All scopes are enabled by default.
#[derive(Debug, Clone, Copy)]
pub struct ScopeMask {
    /// Trait (Finding ID) diff.
    pub traits: bool,
    /// Flattened metric paths.
    pub metrics: bool,
    /// Flattened KV-tree paths.
    pub kv: bool,
    /// Imported and exported symbols.
    pub symbols: bool,
    /// String literals.
    pub strings: bool,
    /// Binary sections (ELF / Mach-O / PE).
    pub sections: bool,
}

impl ScopeMask {
    /// All six scopes enabled.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            traits: true,
            metrics: true,
            kv: true,
            symbols: true,
            strings: true,
            sections: true,
        }
    }

    /// Scopes reliably preserved in Hopper's stored version 8 results.
    ///
    /// Stored results retain full traits, identity, and model-projected facts,
    /// omitting KV trees, string tables, sections, and non-model metrics/symbols.
    /// Enabling only `traits` avoids spurious additions when comparing a stored
    /// baseline against a freshly analyzed artifact; diff rules still read
    /// `delta.old.*` / `delta.growth.*` for metrics present on both sides.
    #[must_use]
    pub const fn stored_report() -> Self {
        Self {
            traits: true,
            metrics: false,
            kv: false,
            symbols: false,
            strings: false,
            sections: false,
        }
    }

    /// True if the mask requests this scope. Pairs with [`Scope::ALL`]
    /// for "for each scope in the mask, do X" loops.
    #[must_use]
    pub fn contains(self, scope: Scope) -> bool {
        match scope {
            Scope::Traits => self.traits,
            Scope::Metrics => self.metrics,
            Scope::Kv => self.kv,
            Scope::Symbols => self.symbols,
            Scope::Strings => self.strings,
            Scope::Sections => self.sections,
        }
    }

    fn set(&mut self, scope: Scope, on: bool) {
        match scope {
            Scope::Traits => self.traits = on,
            Scope::Metrics => self.metrics = on,
            Scope::Kv => self.kv = on,
            Scope::Symbols => self.symbols = on,
            Scope::Strings => self.strings = on,
            Scope::Sections => self.sections = on,
        }
    }

    /// Parse a comma-separated scope list (`traits,value` etc.). Accepts the
    /// alias `all` for [`Self::all`]. Empty string maps to `all`.
    pub fn parse(spec: &str) -> Result<Self> {
        let spec = spec.trim();
        if spec.is_empty() || spec.eq_ignore_ascii_case("all") {
            return Ok(Self::all());
        }
        let mut mask = Self {
            traits: false,
            metrics: false,
            kv: false,
            symbols: false,
            strings: false,
            sections: false,
        };
        for tok in spec.split(',') {
            let token = tok.trim();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("all") {
                return Ok(Self::all());
            }
            let lower = token.to_ascii_lowercase();
            match lower.parse::<Scope>() {
                Ok(scope) => mask.set(scope, true),
                Err(()) => {
                    return Err(anyhow!(
                        "unknown scope '{token}'; expected one of: traits, metrics, value, symbols, strings, sections, all"
                    ));
                }
            }
        }
        Ok(mask)
    }
}

impl Default for ScopeMask {
    fn default() -> Self {
        Self::all()
    }
}

/// All inputs to a per-pair diff for a single logical file. Bundles the
/// fields each scope needs so scope functions take a single argument.
///
/// File size is not stored here separately — the analyze pipeline writes
/// it to `metrics.file.size`, so it flows through with the rest of the
/// metrics scope.
#[derive(Debug)]
pub(crate) struct DiffUnit {
    pub(crate) path: String,
    pub(crate) file_type: String,
    /// Content hash of this side. Two units with the same non-empty `sha` are
    /// byte-identical, so their scopes cannot differ — [`diff_pair`] uses this
    /// to skip the (dominant) per-member set-diffs for unchanged members.
    pub(crate) sha: String,
    pub(crate) findings: Vec<Finding>,
    /// Flat numeric metric map (dotted-path keys). Sole surface
    /// after typed `*Metrics` projections retired.
    pub(crate) filefacts_metrics: Option<std::collections::BTreeMap<String, f64>>,
    /// kv tree pre-flattened with diff-friendly path encoding
    /// (membership / identity-keyed for arrays). Built once at unit
    /// construction so `diff_kv` can hash directly without re-walking
    /// the JSON. See [`scopes::flatten_kv_for_diff`].
    pub(crate) kv_flat: Vec<(String, Value)>,
    symbols: Vec<SymbolChange>,
    complete: bool,
    pub(crate) strings: Vec<StringInfo>,
    pub(crate) sections: Vec<Section>,
    /// Normalized identity claims for this side, when present. Compared
    /// whole to produce the file's identity headline/diff.
    pub(crate) identity: Option<filefacts::Identity>,
    /// Manifest-local references as pairs of relative target path and declaring field.
    local_declarations: Vec<(String, String)>,
}

impl DiffUnit {
    fn empty(path: String) -> Self {
        Self {
            path,
            file_type: String::new(),
            sha: String::new(),
            findings: Vec::new(),
            filefacts_metrics: None,
            kv_flat: Vec::new(),
            symbols: Vec::new(),
            complete: true,
            strings: Vec::new(),
            sections: Vec::new(),
            identity: None,
            local_declarations: Vec::new(),
        }
    }
}

/// Compare two paths and return an [`AnalysisReport`] (v3 envelope) whose
/// `diff` field carries the differential analysis.
///
/// Both inputs may be files or directories; archives are decomposed into
/// their members. Relative paths under the input root are used for pairing.
///
/// `scope_mask` selects which of the six scopes to compute; excluded scopes
/// are absent from the report. `limit_changes` caps the per-scope item lists
/// for output legibility — the underlying counts and ROCs are unaffected.
/// # Errors
///
/// Returns an error if either path does not exist or analysis fails for a
/// reason the cache cannot mask (I/O, malformed input).
pub fn diff_paths(
    old: &Path,
    new: &Path,
    options: &AnalysisOptions,
    scope_mask: ScopeMask,
    limit_changes: usize,
) -> Result<AnalysisReport> {
    let mapper = crate::shared_resources::capability_mapper()?;
    let analyze: Analyze<'_> = &|path| crate::analyze_file(path, options);
    diff_report(old, new, analyze, scope_mask, limit_changes, &mapper)
}

/// [`diff_paths`] by the rules of a pre-loaded [`CapabilityMapper`], for a
/// caller that holds its own.
///
/// [`CapabilityMapper`]: crate::CapabilityMapper
///
/// # Errors
///
/// As [`diff_paths`].
pub fn diff_paths_with_mapper(
    old: &Path,
    new: &Path,
    options: &AnalysisOptions,
    scope_mask: ScopeMask,
    limit_changes: usize,
    mapper: &std::sync::Arc<crate::CapabilityMapper>,
) -> Result<AnalysisReport> {
    let analyze: Analyze<'_> = &|path| crate::analyze_file_with_mapper(path, options, mapper);
    diff_report(old, new, analyze, scope_mask, limit_changes, mapper)
}

fn diff_report(
    old: &Path,
    new: &Path,
    analyze: Analyze<'_>,
    scope_mask: ScopeMask,
    limit_changes: usize,
    mapper: &crate::CapabilityMapper,
) -> Result<AnalysisReport> {
    let compared = compare(old, new, analyze, scope_mask, limit_changes)?;
    Ok(finish_diff(old, new, compared, mapper))
}

/// The fields needed to compare a scanned file or archive.
#[derive(Debug)]
pub struct DiffInput(Vec<DiffUnit>);

impl DiffInput {
    /// Project a raw analysis report before classification consumes it.
    #[must_use]
    pub fn from_report(report: &AnalysisReport) -> Self {
        Self(units_from_report(report, ROOT))
    }

    /// Reconstruct diff inputs from a decompressed Hopper version 8 NDJSON
    /// result body.
    ///
    /// # Errors
    /// When the body is not valid UTF-8, uses a schema other than version 8,
    /// or is malformed or truncated.
    pub fn from_v8_result(ndjson: &[u8]) -> Result<Self> {
        stored::units_from_v8_result(ndjson).map(Self)
    }

    /// Digest of the scanned artifact at the root of this report.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.0[0].sha
    }
}

/// Compare two pre-built [`DiffInput`]s without scanning either side again.
///
/// Works for both fresh [`DiffInput::from_report`] inputs and stored version 8
/// results decoded via [`DiffInput::from_v8_result`].
///
/// # Errors
/// When the shared rules cannot be loaded.
pub fn diff_inputs(
    old: (&Path, DiffInput),
    new: (&Path, DiffInput),
    scope_mask: ScopeMask,
    limit_changes: usize,
) -> Result<AnalysisReport> {
    let mapper = crate::shared_resources::capability_mapper()?;
    Ok(diff_inputs_with_mapper(
        old,
        new,
        scope_mask,
        limit_changes,
        &mapper,
    ))
}

fn diff_inputs_with_mapper(
    old: (&Path, DiffInput),
    new: (&Path, DiffInput),
    scope_mask: ScopeMask,
    limit_changes: usize,
    mapper: &crate::CapabilityMapper,
) -> AnalysisReport {
    let (old_path, old_input) = old;
    let (new_path, new_input) = new;
    let compared = compare_units(
        old_path,
        new_path,
        old_input.0,
        new_input.0,
        scope_mask,
        limit_changes,
        false,
    );
    finish_diff(old_path, new_path, compared, mapper)
}

/// Compare two files or archives without scanning either again.
/// Keep per-file changes and aggregate weights for the rules and patch.
/// The aggregate record omits a second copy of every changed item.
///
/// # Errors
/// When the shared rules cannot be loaded.
pub fn diff_reports(
    old: (&Path, &AnalysisReport),
    new: (&Path, DiffInput),
    scope_mask: ScopeMask,
    limit_changes: usize,
) -> Result<AnalysisReport> {
    diff_inputs(
        (old.0, DiffInput::from_report(old.1)),
        new,
        scope_mask,
        limit_changes,
    )
}

fn finish_diff(
    old: &Path,
    new: &Path,
    compared: Compared,
    mapper: &crate::CapabilityMapper,
) -> AnalysisReport {
    let Compared {
        pairs,
        mut entries,
        summary,
        scopes,
        release,
    } = compared;
    rules::evaluate(
        mapper.rules.diff_rules(),
        &pairs,
        &mut entries,
        &summary,
        release,
    );
    for (pair, entry) in pairs.iter().zip(&mut entries) {
        if let Some(traits) = &mut entry.scopes.traits {
            scopes::attach_trait_spans(pair, traits);
        }
    }
    let delta = delta_facts(&pairs, &entries);
    drop(pairs);

    let visible_files: Vec<FileDiffEntry> = entries
        .into_iter()
        // Normally unchanged files are pure noise. Preserve the narrow case
        // where both sides carry a hostile behavioral formula: persistent
        // attack infrastructure is important differential context (for
        // example, an unchanged loader beside a refreshed payload carrier).
        .filter(visible_diff_file)
        .collect();

    let old_root = old.display().to_string();
    let new_root = new.display().to_string();
    let mut report = build_envelope(
        &old_root,
        &new_root,
        DiffReportV1 {
            old_root: old_root.clone(),
            new_root: new_root.clone(),
            release,
            summary,
            scopes,
            files: visible_files,
        },
    );
    if !delta.is_empty() {
        report.values_tree = Some(Box::new(serde_json::json!({"delta": delta})));
    }
    report
}

// An unresolved flow query does not mean any file or trait was skipped.
fn inventory_complete(gaps: &crate::types::AnalysisGaps) -> bool {
    use crate::types::AnalysisGap::*;
    gaps.is_empty()
        || gaps.iter().all(|gap| {
            matches!(
                gap,
                FlowUnavailable
                    | FlowSchemaUnsupported
                    | FlowGraphLimited
                    | FlowCallUnavailable
                    | FlowFieldUnavailable
                    | FlowQueryIncomplete
                    | ReportRetentionLimited
            )
        })
}

fn delta_facts(pairs: &[UnitPair], entries: &[FileDiffEntry]) -> serde_json::Map<String, Value> {
    let mut delta = serde_json::Map::new();
    record_behavior_families(pairs, entries, &mut delta);
    let entries = changed_entrypoints(pairs, entries);
    if !entries.is_empty() {
        delta.insert("entrypoints".into(), entries.into());
    }
    delta
}

// Pairing already normalized versioned archive roots. Keep the declaring
// manifest alongside each changed entrypoint to prevent cross-package joins.
fn changed_entrypoints(pairs: &[UnitPair], entries: &[FileDiffEntry]) -> Vec<Value> {
    use crate::types::reference_graph::{resolve_local_target, resolve_node_script_target};
    // pair_units sorts the paths. Reuse that index even for large archives.
    let find = |path: &str| {
        let i = pairs.binary_search_by(|p| p.path.as_str().cmp(path)).ok()?;
        pairs[i].new.as_ref()?;
        u32::try_from(i).ok()
    };
    let mut result = Vec::new();
    for manifest in pairs.iter().filter_map(|pair| pair.new.as_ref()) {
        let npm = manifest.file_type == "package.json";
        if !npm
            && (manifest.local_declarations.is_empty()
                || !filefacts::FileType::from_label(&manifest.file_type)
                    .is_some_and(|kind| kind.is_structured_data()))
        {
            continue;
        }
        let mut record = |target: &str, source: &str| {
            let id = if source.starts_with("package.json:scripts.") {
                resolve_node_script_target(&manifest.path, target, find)
            } else {
                resolve_local_target(&manifest.path, target, find)
            };
            if let Some(entry) = id.and_then(|i| entries.get(i as usize))
                && matches!(entry.status, FileStatus::Added | FileStatus::Changed)
            {
                result.push(
                    serde_json::json!({"manifest":manifest.path,"path":entry.path,"source":source}),
                );
            }
        };
        for (target, source) in &manifest.local_declarations {
            record(target, source);
        }
        if npm
            && !manifest.local_declarations.iter().any(|(_, s)| {
                matches!(
                    s.as_str(),
                    "package.json:main" | "package.json:module" | "package.json:exports"
                )
            })
        {
            record("./index.js", "package.json:default");
        }
    }
    result
}

// Check additions against the full baseline, including identical members
// omitted from the visible diff. Count each directory once across all files.
fn record_behavior_families(
    pairs: &[UnitPair],
    entries: &[FileDiffEntry],
    delta: &mut serde_json::Map<String, Value>,
) {
    let mut added: FxHashSet<&str> = entries
        .iter()
        .filter_map(|entry| entry.scopes.traits.as_ref())
        .flat_map(|traits| {
            traits.added.iter().chain(
                traits
                    .changed
                    .iter()
                    .filter(|c| c.old.crit < Criticality::Notable)
                    .map(|c| &c.new),
            )
        })
        .filter_map(|gain| behavior_family(&gain.id, gain.crit))
        .collect();
    if added.is_empty() {
        return;
    }

    // Only complete artifacts have a meaningful denominator. Directory
    // comparisons can omit untouched files altogether.
    let whole = pairs
        .iter()
        .any(|p| p.path == ROOT && p.old.is_some() && p.new.is_some())
        && pairs
            .iter()
            .all(|p| p.old.iter().chain(&p.new).all(|unit| unit.complete))
        && !entries
            .iter()
            .any(|e| e.scopes.traits.as_ref().is_some_and(|s| s.truncated));
    let mut before = FxHashSet::default();
    for family in families(pairs.iter().filter_map(|p| p.old.as_ref())) {
        added.remove(family);
        if added.is_empty() {
            return;
        }
        if whole {
            before.insert(family);
        }
    }
    if whole {
        let after: FxHashSet<_> = families(pairs.iter().filter_map(|p| p.new.as_ref())).collect();
        delta.insert("behavior_families_before".into(), before.len().into());
        delta.insert("behavior_families_after".into(), after.len().into());
    }
    let mut added: Vec<_> = added.into_iter().collect();
    added.sort_unstable();
    delta.insert("behavior_families_added".into(), serde_json::json!(added));
}

fn families<'a>(units: impl Iterator<Item = &'a DiffUnit>) -> impl Iterator<Item = &'a str> {
    units
        .flat_map(|unit| &unit.findings)
        .filter_map(|f| behavior_family(&f.id, f.crit))
}

fn behavior_family(id: &str, criticality: Criticality) -> Option<&str> {
    if criticality < Criticality::Notable {
        return None;
    }
    let path = id.split_once("::").map_or(id, |(path, _)| path);
    let (kind, _) = path.split_once('/')?;
    if !matches!(kind, "micro-behaviors" | "objectives") {
        return None;
    }
    // Four directories can distinguish HTTP uploads from HTTP downloads
    // without treating a language or another implementation as a new family.
    Some(
        path.match_indices('/')
            .nth(3)
            .and_then(|(end, _)| path.get(..end))
            .unwrap_or(path),
    )
}

/// Why each of the rules `ids` about a difference does or does not fire
/// between two paths: what `cleave test-rules --rules IDS OLD NEW` prints. An
/// id may name a directory of rules.
///
/// # Errors
///
/// As [`diff_paths`], and when no such rule has one of `ids`.
pub fn explain_rules(
    old: &Path,
    new: &Path,
    options: &AnalysisOptions,
    ids: &[String],
) -> Result<String> {
    let mapper = crate::shared_resources::capability_mapper()?;
    let compared = compare(
        old,
        new,
        &|path| crate::analyze_file(path, options),
        ScopeMask::all(),
        0,
    )?;
    rules::explain(mapper.rules.diff_rules(), &compared, ids)
}

/// How a side's files are analyzed.
type Analyze<'a> = &'a (dyn Fn(&Path) -> Result<AnalysisReport> + Sync);

/// Two paths compared: every pair of files, and what differs, in one order.
struct Compared {
    pairs: Vec<UnitPair>,
    entries: Vec<FileDiffEntry>,
    summary: DiffSummary,
    scopes: ScopeDiffs,
    release: crate::types::Release,
}

fn compare(
    old: &Path,
    new: &Path,
    analyze: Analyze<'_>,
    scope_mask: ScopeMask,
    limit_changes: usize,
) -> Result<Compared> {
    if !old.exists() {
        return Err(anyhow!("old path does not exist: {}", old.display()));
    }
    if !new.exists() {
        return Err(anyhow!("new path does not exist: {}", new.display()));
    }

    // Single-file vs single-file: pair the two roots regardless of filename.
    // Real supply-chain diffs ship as version-stamped filenames (xz 5.4.5
    // vs 5.6.0, openssl 3.0.13.tar.gz vs 3.0.14.tar.gz), so pairing by name
    // would flag everything as add+remove and bury the actual change.
    // Using a canonical root key collapses both sides onto the same logical
    // file. Directories still pair by relative path.
    let canonical_root = old.is_file() && new.is_file();
    // Archive diffs are deliberately collected old-first. Their member cache
    // is keyed by SHA-256, so finishing the baseline populates all unchanged
    // members before the new archive starts. Besides avoiding duplicate work
    // for the common "mostly identical package" case, this avoids making
    // archive-member single-flight followers block the same Rayon pool as the
    // owner's nested trait work. Non-archive files keep the parallel path.
    let archive_pair = canonical_root
        && crate::analyzers::detect_file_type(old).is_ok_and(|kind| kind.is_archive())
        && crate::analyzers::detect_file_type(new).is_ok_and(|kind| kind.is_archive());
    let (old_units, new_units) = if archive_pair {
        (
            collect_units(old, analyze, canonical_root)?,
            collect_units(new, analyze, canonical_root)?,
        )
    } else {
        let (old_units, new_units) = rayon::join(
            || collect_units(old, analyze, canonical_root),
            || collect_units(new, analyze, canonical_root),
        );
        (old_units?, new_units?)
    };

    Ok(compare_units(
        old,
        new,
        old_units,
        new_units,
        scope_mask,
        limit_changes,
        true,
    ))
}

fn compare_units(
    old: &Path,
    new: &Path,
    mut old_units: Vec<DiffUnit>,
    mut new_units: Vec<DiffUnit>,
    scope_mask: ScopeMask,
    limit_changes: usize,
    aggregate_items: bool,
) -> Compared {
    // Release archives conventionally wrap every member in a versioned root
    // directory (`openx-2.8.9/…` → `openx-2.8.10/…`). Pair those roots before
    // computing scopes. Repairing remove/add pairs after the diff is too late:
    // their scope inventories have already been truncated for presentation,
    // so the reconstructed comparison depends on which first N symbols happen
    // to survive. At this point we still have complete units and their hashes,
    // so byte-identical members take the normal zero-work fast path.
    normalize_versioned_archive_roots(&mut old_units, &mut new_units);

    let pairs = pair_units(old_units, new_units);

    let file_diffs: Vec<FileDiffEntry> = pairs
        .par_iter()
        .map(|pair| diff_pair(pair, scope_mask, limit_changes))
        .collect();

    let mut summary = DiffSummary::default();
    for entry in &file_diffs {
        match entry.status {
            FileStatus::Added => summary.files_added += 1,
            FileStatus::Removed => summary.files_removed += 1,
            FileStatus::Changed => summary.files_changed += 1,
            FileStatus::Unchanged => summary.files_unchanged += 1,
        }
    }

    let scopes = aggregate_scopes(&file_diffs, scope_mask, limit_changes, aggregate_items);
    for scope in Scope::ALL {
        summary.scope_roc.set(scope, scopes.view(scope).roc);
    }
    summary.overall_roc = mean_nonempty_rocs(&summary.scope_roc, &scopes);

    let release = declared_release(&pairs, old, new);
    Compared {
        pairs,
        entries: file_diffs,
        summary,
        scopes,
        release,
    }
}

/// How large a change the two sides say this is: by the version each one's
/// own manifest claims, or else the one in its file name.
fn declared_release(pairs: &[UnitPair], old: &Path, new: &Path) -> crate::types::Release {
    fn claimed(unit: Option<&DiffUnit>) -> Option<&str> {
        let version = unit?.identity.as_ref()?.version.as_ref()?;
        Some(version.value.as_str())
    }
    let root = pairs
        .iter()
        .find(|pair| pair.path == ROOT)
        .map(|pair| (claimed(pair.old.as_ref()), claimed(pair.new.as_ref())));
    if let Some((Some(old), Some(new))) = root {
        return release::between(Some(old), Some(new));
    }
    let (old, new) = (file_name_string(old), file_name_string(new));
    release::between(version_token(&old), version_token(&new))
}

/// The path both sides of a file-against-file diff share.
const ROOT: &str = "<root>";

/// Give the members of each archive both sides have the same path when only a
/// version in a directory's name tells them apart.
fn normalize_versioned_archive_roots(old: &mut [DiffUnit], new: &mut [DiffUnit]) {
    use std::collections::BTreeMap;

    fn by_archive(units: &[DiffUnit]) -> BTreeMap<&str, Vec<&str>> {
        let mut archives = BTreeMap::<&str, Vec<&str>>::new();
        for (archive, member) in units.iter().filter_map(|u| u.path.split_once("!!")) {
            archives.entry(archive).or_default().push(member);
        }
        archives
    }

    let new_archives = by_archive(new);
    let aliases: BTreeMap<String, BTreeMap<String, String>> = by_archive(old)
        .into_iter()
        .filter_map(|(archive, members)| {
            let aliases = archive_root_aliases(&members, new_archives.get(archive)?);
            (!aliases.is_empty()).then(|| (archive.to_owned(), aliases))
        })
        .collect();
    if aliases.is_empty() {
        return;
    }
    for unit in old.iter_mut().chain(new.iter_mut()) {
        let renamed = unit.path.split_once("!!").and_then(|(archive, member)| {
            let member = alias_member(member, aliases.get(archive)?)?;
            Some(format!("{archive}!!{member}"))
        });
        if let Some(renamed) = renamed {
            unit.path = renamed;
        }
    }
}

/// The directories of two releases of one archive that are the same directory
/// under a name that changed, each with the name both are to go by.
///
/// When everything on each side is in one directory, that is one whatever it
/// is called: `pkg-1.0`, `example.com/pkg@v1.0.0`, or `pkg-<commit>`.
/// Otherwise only a top-level name that differs by a version is, and only when
/// it occurs once on each side, so an archive intentionally carrying both
/// `sdk-1.0/` and `sdk-2.0/` is never collapsed onto itself.
#[must_use]
pub fn archive_root_aliases(
    old: &[&str],
    new: &[&str],
) -> std::collections::BTreeMap<String, String> {
    use std::collections::{BTreeMap, BTreeSet};

    if let Some((old, new, stable)) = renamed_wrapper(old, new) {
        return [(old, stable.clone()), (new, stable)].into();
    }
    fn roots<'a>(members: &[&'a str]) -> BTreeSet<&'a str> {
        members
            .iter()
            .filter_map(|member| Some(member.split_once('/')?.0))
            .collect()
    }
    fn by_stable_name<'a>(roots: &BTreeSet<&'a str>) -> BTreeMap<String, Vec<&'a str>> {
        let mut named = BTreeMap::<String, Vec<&str>>::new();
        for root in roots {
            if let Some(stable) = stable_versioned_name(root) {
                named.entry(stable).or_default().push(root);
            }
        }
        named
    }
    let (old, new) = (roots(old), roots(new));
    let new_names = by_stable_name(&new);
    let mut aliases = BTreeMap::new();
    for (stable, old_names) in by_stable_name(&old) {
        let ([a], Some([b])) = (
            old_names.as_slice(),
            new_names.get(&stable).map(Vec::as_slice),
        ) else {
            continue;
        };
        // Do not map onto a literal root already present on either side.
        // `pkg/` and `pkg-1.0/` can intentionally coexist in one archive.
        if a != b && !old.contains(stable.as_str()) && !new.contains(stable.as_str()) {
            aliases.insert((*a).to_owned(), stable.clone());
            aliases.insert((*b).to_owned(), stable);
        }
    }
    aliases
}

/// `member` under the shared name of the directory it is in, if it has one.
#[must_use]
pub fn alias_member(
    member: &str,
    aliases: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    aliases.iter().find_map(|(dir, stable)| {
        let rest = member.strip_prefix(dir.as_str())?;
        rest.starts_with('/').then(|| format!("{stable}{rest}"))
    })
}

/// The directory all of `old` is in and the one all of `new` is in, down to
/// the first level where their names differ, and a name for both. `None` when
/// they do not differ, or a side is not in one directory.
fn renamed_wrapper(old: &[&str], new: &[&str]) -> Option<(String, String, String)> {
    fn wrapper<'a>(members: &[&'a str]) -> Option<Vec<&'a str>> {
        let dirs = |member: &'a str| {
            // What is found inside a member is not in a directory of its own.
            let member = member.split("!!").next().unwrap_or(member);
            let mut parts: Vec<&str> = member.split('/').collect();
            parts.pop();
            parts
        };
        let mut members = members.iter();
        let mut shared = dirs(members.next()?);
        for member in members {
            let theirs = dirs(member);
            let same = shared.iter().zip(&theirs).take_while(|(a, b)| a == b);
            shared.truncate(same.count());
        }
        Some(shared)
    }
    let (old, new) = (wrapper(old)?, wrapper(new)?);
    let at = old.iter().zip(&new).position(|(a, b)| a != b)?;
    let (a, b) = (old[at], new[at]);
    let stable = match (stable_versioned_name(a), stable_versioned_name(b)) {
        (Some(a), Some(b)) if a == b => a,
        _ => {
            let shared = a.chars().zip(b.chars()).take_while(|(x, y)| x == y);
            let shared: String = shared.map(|(x, _)| x).collect();
            let end = shared.rfind(['-', '_', '.', '@']).unwrap_or(0);
            match &shared[..end] {
                "" => b.to_owned(),
                name => name.to_owned(),
            }
        }
    };
    let under = |name: &str| [&old[..at], &[name]].concat().join("/");
    Some((under(a), under(b), under(&stable)))
}

/// Remove the most complete `major.minor[.patch…]` token from a name.
/// Mirrors a diff consumer's conservative filename-version detector: maximal runs of
/// digits and dots are candidates, and at least two numeric components are
/// required. The remaining non-version text is the package identity.
fn stable_versioned_name(name: &str) -> Option<String> {
    let token = version_token(name)?;
    let start = name.find(token)?;
    let rest = &name[start + token.len()..];
    // `pkg-1.4.0.dev34` and `pkg-1.4.1` are one package: a pre- or
    // post-release qualifier ending the name belongs to the version.
    let rest = if is_release_qualifier(rest) { "" } else { rest };
    let mut stable = String::with_capacity(name.len().saturating_sub(token.len()));
    stable.push_str(&name[..start]);
    stable.push_str(rest);
    while stable.contains("--") {
        stable = stable.replace("--", "-");
    }
    while stable.contains("..") {
        stable = stable.replace("..", ".");
    }
    // A Go module zip spells it `pkg@v1.2.3`.
    let stable = stable.strip_suffix("@v").unwrap_or(&stable);
    let stable = stable.trim_matches(['-', '.', '_', ' ']);
    (!stable.is_empty()).then(|| stable.to_string())
}

/// The most complete `major.minor[.patch…]` token in a name.
fn version_token(name: &str) -> Option<&str> {
    let mut best: Option<&str> = None;
    let mut best_parts = 0usize;
    for run in name.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let token = run.trim_matches('.');
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() < 2
            || !parts
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        if parts.len() > best_parts {
            best = Some(token);
            best_parts = parts.len();
        }
    }
    best
}

/// A PEP 440 or semver release qualifier: `.dev34`, `rc1`, `a2`, `.post1`,
/// `-beta.1`. Single-letter `a`/`b` need a number, so a trailing word such
/// as `-b` stays part of the name.
fn is_release_qualifier(rest: &str) -> bool {
    let rest = rest
        .trim_start_matches(['.', '-', '_'])
        .to_ascii_lowercase();
    let label = rest.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let number = &rest[label.len()..];
    let has_number = number.bytes().any(|b| b.is_ascii_digit());
    let label = label.trim_end_matches(['-', '_']);
    match label {
        "dev" | "post" | "rc" | "pre" | "alpha" | "beta" | "preview" => true,
        "a" | "b" => has_number,
        _ => false,
    }
}

/// Walk an input path and return one [`DiffUnit`] per analyzable file
/// (including archive members), with paths normalized relative to `root`.
///
/// `canonical_root` collapses the root file's name to a fixed `<root>` key
/// so two single-file inputs with different filenames still pair. Directory
/// inputs always use the side-relative path.
fn collect_units(root: &Path, analyze: Analyze<'_>, canonical_root: bool) -> Result<Vec<DiffUnit>> {
    if root.is_file() {
        let root_rel = if canonical_root {
            ROOT.to_string()
        } else {
            file_name_string(root)
        };
        let report =
            analyze(root).with_context(|| format!("failed to analyze {}", root.display()))?;
        Ok(units_from_report(&report, &root_rel))
    } else if root.is_dir() {
        let files = walk_files(root)?;
        let mut units = files
            .par_iter()
            .map(|(path, rel)| -> Result<Vec<DiffUnit>> {
                let report = analyze(path)
                    .with_context(|| format!("failed to analyze {}", path.display()))?;
                Ok(units_from_report(&report, rel))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(units.drain(..).flatten().collect())
    } else {
        Err(anyhow!(
            "path is neither a file nor a directory: {}",
            root.display()
        ))
    }
}

/// Recognized analyzable files under `root`, paired with their relative path.
fn walk_files(root: &Path) -> Result<Vec<(PathBuf, String)>> {
    use walkdir::WalkDir;
    let mut out = Vec::new();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        // Skip the object store itself — thousands of entries, no analyzable
        // content. Match the name exactly: a `starts_with(".git")` prefix also
        // swallowed `.github`, hiding every workflow file from the diff, along
        // with `.gitignore` and `.gitattributes`. Nothing else hidden is
        // excluded; a dot in front of a name is not a reason to stop looking
        // at it, and `.github/workflows` is where a supply-chain change to CI
        // lands.
        .filter_entry(|e| !(e.file_type().is_dir() && e.file_name() == ".git"))
    {
        let entry = entry.context("failed to read directory entry")?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path().to_path_buf();
        let rel = path
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| file_name_string(&path));
        out.push((path, rel));
    }
    Ok(out)
}

/// Build per-file [`DiffUnit`]s from one analyze report. Returns one unit for
/// the root (carrying top-level findings/metrics/kv/etc.) plus one per
/// archive member found in `report.files`.
fn units_from_report(report: &AnalysisReport, root_rel: &str) -> Vec<DiffUnit> {
    use crate::types::file_analysis::ARCHIVE_DELIMITER;

    let mut out = Vec::with_capacity(1 + report.files.len());
    out.push(DiffUnit {
        path: root_rel.to_string(),
        file_type: report.target.file_type.clone(),
        sha: report.target.sha256.clone(),
        findings: report.findings.clone(),
        filefacts_metrics: report.filefacts_metrics.clone(),
        kv_flat: report
            .values_tree
            .as_deref()
            .map(scopes::flatten_kv_for_diff)
            .unwrap_or_default(),
        symbols: symbols(&report.imports, &report.exports, None),
        complete: inventory_complete(&report.analysis_gaps),
        strings: report.strings.clone(),
        sections: report.sections.clone(),
        identity: report.identity.clone(),
        local_declarations: local_declarations(report.filefacts.as_ref(), None),
    });
    for fa in &report.files {
        let mut unit = unit_from_member(fa, root_rel, ARCHIVE_DELIMITER);
        // What was decoded out of the root is named after the path it was
        // read from, which differs between the sides and is this machine's
        // own business.
        if let Some(layer) = fa
            .path
            .strip_prefix(report.target.path.as_str())
            .filter(|layer| layer.starts_with("##") && !report.target.path.is_empty())
        {
            unit.path = format!("{root_rel}{layer}");
        }
        out.push(unit);
    }
    out
}

// Compact members release their typed vectors after projecting them. Keep
// only the fields used by diff, including on a replay from the compact wire.
fn symbols(
    imports: &[Import],
    exports: &[Export],
    compact: Option<&crate::types::compact::CompactFacts>,
) -> Vec<SymbolChange> {
    let import = |symbol: &str, library: Option<&str>| SymbolChange {
        symbol: symbol.to_owned(),
        kind: SymbolKind::Import,
        library: library.filter(|lib| !lib.is_empty()).map(str::to_owned),
    };
    let export = |symbol: &str| SymbolChange {
        symbol: symbol.to_owned(),
        kind: SymbolKind::Export,
        library: None,
    };
    if let Some(facts) = compact {
        return facts
            .imports
            .iter()
            .map(|i| import(&i.name, Some(&i.library)))
            .chain(facts.exports.iter().map(|e| export(&e.name)))
            .collect();
    }
    imports
        .iter()
        .map(|i| import(&i.symbol, i.library.as_deref()))
        .chain(exports.iter().map(|e| export(&e.symbol)))
        .collect()
}

fn unit_from_member(fa: &FileAnalysis, root_rel: &str, delim: &str) -> DiffUnit {
    // Pre-finalize FileAnalysis paths inside `report.files` may be either the
    // bare member name (`inner.so`) or already nested (`a.zip!!b.so`).
    // Either way, prepending `{root_rel}!!` produces a consistent path that
    // pairs cleanly across the two diff sides.
    let path = if fa.path.starts_with(root_rel) {
        fa.path.clone()
    } else {
        format!("{root_rel}{delim}{}", fa.path)
    };
    DiffUnit {
        path,
        file_type: fa.file_type.clone(),
        sha: fa.sha256.clone(),
        findings: fa.findings.clone(),
        filefacts_metrics: fa.filefacts_metrics.clone(),
        // Members contribute their own kv paths (a `.class` inside a `.jar`
        // still surfaces its `class.*` keys) from the already-flattened
        // `FileAnalysis.kv` — the per-file nested values tree is no longer
        // retained.
        kv_flat: scopes::kv_flat_from_map(&fa.kv),
        symbols: symbols(&fa.imports, &fa.exports, fa.precompact_facts.as_ref()),
        complete: inventory_complete(&fa.analysis_gaps),
        strings: fa.strings.clone(),
        sections: fa.sections.clone(),
        identity: fa.identity.clone(),
        local_declarations: local_declarations(
            fa.filefacts.as_ref(),
            fa.precompact_refs.as_deref(),
        ),
    }
}

fn local_declarations(
    facts: Option<&crate::types::filefacts_view::FilefactsView>,
    compact: Option<&[crate::types::compact::CompactRef]>,
) -> Vec<(String, String)> {
    use crate::types::reference_graph::local_declaration_source;

    let declaration = |path: &str, source: &str| {
        let source = local_declaration_source(source)?;
        (!path.starts_with('/') && !path.contains([':', '\\', '!']))
            .then(|| (path.to_owned(), source.to_owned()))
    };
    if let Some(facts) = facts {
        return facts
            .references
            .iter()
            .filter_map(|reference| {
                let filefacts::RefLocator::Path(path) = &reference.locator else {
                    return None;
                };
                declaration(path, &reference.source)
            })
            .collect();
    }
    compact
        .into_iter()
        .flatten()
        .filter_map(|reference| {
            if reference.kind != "local" {
                return None;
            }
            declaration(&reference.locator, reference.source.as_deref()?)
        })
        .collect()
}

fn file_name_string(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

/// Pairing result: every path that appears on either side, with the unit from
/// each side. `None` on a side means "absent there".
struct UnitPair {
    path: String,
    old: Option<DiffUnit>,
    new: Option<DiffUnit>,
}

/// Pair units from each side by their normalized path. Order is stable
/// (sorted by path) so the resulting `files[]` array is deterministic.
fn pair_units(old: Vec<DiffUnit>, new: Vec<DiffUnit>) -> Vec<UnitPair> {
    let mut by_path: FxHashMap<String, (Option<DiffUnit>, Option<DiffUnit>)> = FxHashMap::default();
    for u in old {
        let path = u.path.clone();
        by_path.entry(path).or_default().0 = Some(u);
    }
    for u in new {
        let path = u.path.clone();
        by_path.entry(path).or_default().1 = Some(u);
    }
    let mut pairs: Vec<UnitPair> = by_path
        .into_iter()
        .map(|(path, (old, new))| UnitPair { path, old, new })
        .collect();
    pairs.sort_by(|a, b| a.path.cmp(&b.path));
    pairs
}

/// Diff one paired unit. Adds, removes, and changes are fully populated when
/// a side is missing — the missing side contributes an empty unit, so every
/// item on the other side becomes an "added" or "removed" entry.
fn diff_pair(pair: &UnitPair, mask: ScopeMask, limit: usize) -> FileDiffEntry {
    let UnitPair { path, old, new } = pair;
    let file_type = new
        .as_ref()
        .map(|unit| unit.file_type.as_str())
        .filter(|kind| !kind.is_empty())
        .or_else(|| {
            old.as_ref()
                .map(|unit| unit.file_type.as_str())
                .filter(|kind| !kind.is_empty())
        })
        .map(str::to_string);
    // pair_units guarantees at least one side is present.
    let initial_status = match (old.is_some(), new.is_some()) {
        (true, false) => FileStatus::Removed,
        (false, true) => FileStatus::Added,
        _ => FileStatus::Changed, // refined below for (true, true); (false, false) cannot occur
    };
    // Byte-identical on both sides (same non-empty content hash) ⇒ no scope can
    // differ. Skip the six set-diffs — the dominant cost when a package ships
    // hundreds of unchanged members beside a few changed ones. Findings still
    // flow through below (they are cheap and already in hand), so the
    // unchanged-hostile visibility case is unaffected.
    let identical = old
        .as_ref()
        .zip(new.as_ref())
        .is_some_and(|(o, n)| !o.sha.is_empty() && o.sha == n.sha);
    let absent = DiffUnit::empty(path.clone());
    let old = old.as_ref().unwrap_or(&absent);
    let new = new.as_ref().unwrap_or(&absent);

    let scopes = if identical {
        ScopeDiffs::default()
    } else {
        ScopeDiffs {
            traits: mask.traits.then(|| scopes::diff_traits(old, new, limit)),
            metrics: mask.metrics.then(|| scopes::diff_metrics(old, new, limit)),
            kv: mask.kv.then(|| scopes::diff_kv(old, new, limit)),
            symbols: mask.symbols.then(|| scopes::diff_symbols(old, new, limit)),
            strings: mask.strings.then(|| scopes::diff_strings(old, new, limit)),
            sections: mask
                .sections
                .then(|| scopes::diff_sections(old, new, limit)),
        }
    };

    // Identity is compared whole. A drift here (signer, trust tier,
    // publisher, build user, …) is the highest-signal change a file can
    // carry, so it forces `Changed` on its own — even if no scope moved.
    let identity = identity_diff(old, new);
    let identity_changed = identity.as_ref().is_some_and(|d| d.changed);

    let resolved = match initial_status {
        FileStatus::Added | FileStatus::Removed => initial_status,
        _ if identity_changed
            || Scope::ALL
                .iter()
                .any(|scope| scopes.view(*scope).has_changes) =>
        {
            FileStatus::Changed
        }
        _ => FileStatus::Unchanged,
    };

    // Snapshot each side's formula. Computing here keeps the formula in the
    // same canonical form as the analyze CLI/JSON output (see
    // `output::filter_findings_for_formula`) and the renderer doesn't need
    // access to the raw findings.
    let unchanged_hostile = matches!(resolved, FileStatus::Unchanged)
        && old
            .findings
            .iter()
            .chain(&new.findings)
            .any(|finding| finding.crit == crate::types::Criticality::Hostile);
    let new_formula = match resolved {
        FileStatus::Added | FileStatus::Changed => side_formula(&new.findings),
        FileStatus::Unchanged if unchanged_hostile => side_formula(&new.findings),
        // Removed and ordinary unchanged files carry no new-side formula.
        _ => None,
    };
    let old_formula = match resolved {
        FileStatus::Removed | FileStatus::Changed => side_formula(&old.findings),
        FileStatus::Unchanged if unchanged_hostile => side_formula(&old.findings),
        _ => None,
    };

    FileDiffEntry {
        path: path.clone(),
        file_type,
        status: resolved,
        identity,
        scopes,
        old_formula,
        new_formula,
        findings: Vec::new(),
    }
}

/// Build the identity headline for a diffed pair. Returns `None` only
/// when neither side carried an identity. When one side has it and the
/// other doesn't (added/removed signing, a manifest gained/lost), that
/// is itself a change.
fn identity_diff(old: &DiffUnit, new: &DiffUnit) -> Option<crate::types::IdentityDiff> {
    if old.identity.is_none() && new.identity.is_none() {
        return None;
    }
    let changed = old.identity != new.identity;
    Some(crate::types::IdentityDiff {
        old: old.identity.clone(),
        new: new.identity.clone(),
        changed,
    })
}

fn side_formula(findings: &[Finding]) -> Option<String> {
    crate::formula::of(findings)
}

fn visible_diff_file(file: &FileDiffEntry) -> bool {
    file.status != FileStatus::Unchanged
        || (file.old_formula.is_some() && file.new_formula.is_some())
}

/// Pool per-file diffs into program-level `ScopeDiff`s. Counts and items are
/// summed; the resulting ROC is honest across mixed-size files.
///
/// The aggregated lists are re-truncated to `limit` so output size stays
/// bounded even when many files each contribute a few changes.
fn aggregate_scopes(
    files: &[FileDiffEntry],
    mask: ScopeMask,
    limit: usize,
    items: bool,
) -> ScopeDiffs {
    fn pool<T: Clone>(
        files: &[FileDiffEntry],
        items: bool,
        get: impl Fn(&ScopeDiffs) -> Option<&ScopeDiff<T>>,
    ) -> Option<ScopeDiff<T>> {
        let mut out = ScopeDiff::<T>::default();
        let mut any = false;
        for f in files {
            if let Some(s) = get(&f.scopes) {
                any = true;
                if items {
                    out.added.extend(s.added.iter().cloned());
                    out.removed.extend(s.removed.iter().cloned());
                    out.changed.extend(s.changed.iter().cloned());
                }
                out.old_count += s.old_count;
                out.new_count += s.new_count;
                // Weights pool linearly across files; ROC is recomputed below
                // from the program-level totals (honest pooling, not an
                // average of per-file ROCs).
                out.old_weight += s.old_weight;
                out.new_weight += s.new_weight;
                out.change_weight += s.change_weight;
                out.truncated |= s.truncated;
            }
        }
        if !any {
            return None;
        }
        out.recompute_roc();
        Some(out)
    }

    let mut scopes = ScopeDiffs {
        traits: mask
            .traits
            .then(|| pool(files, items, |s| s.traits.as_ref()))
            .flatten(),
        metrics: mask
            .metrics
            .then(|| pool(files, items, |s| s.metrics.as_ref()))
            .flatten(),
        kv: mask
            .kv
            .then(|| pool(files, items, |s| s.kv.as_ref()))
            .flatten(),
        symbols: mask
            .symbols
            .then(|| pool(files, items, |s| s.symbols.as_ref()))
            .flatten(),
        strings: mask
            .strings
            .then(|| pool(files, items, |s| s.strings.as_ref()))
            .flatten(),
        sections: mask
            .sections
            .then(|| pool(files, items, |s| s.sections.as_ref()))
            .flatten(),
    };

    if let Some(diff) = scopes.traits.as_mut() {
        scopes::truncate_traits(diff, limit);
    }
    if let Some(diff) = scopes.metrics.as_mut() {
        scopes::truncate(diff, limit);
    }
    if let Some(diff) = scopes.kv.as_mut() {
        scopes::truncate(diff, limit);
    }
    if let Some(diff) = scopes.symbols.as_mut() {
        scopes::truncate(diff, limit);
    }
    if let Some(diff) = scopes.strings.as_mut() {
        scopes::truncate(diff, limit);
    }
    if let Some(diff) = scopes.sections.as_mut() {
        scopes::truncate(diff, limit);
    }
    scopes
}

/// Mean of per-scope ROCs over scopes that have data on at least one side.
/// Empty-on-both scopes are excluded from the denominator so they do not
/// drag the overall ROC toward zero.
fn mean_nonempty_rocs(rocs: &ScopeRocs, scopes: &ScopeDiffs) -> f32 {
    let (sum, n) = Scope::ALL
        .iter()
        .filter(|&&scope| {
            let view = scopes.view(scope);
            view.present && !view.is_empty
        })
        .map(|&scope| rocs.get(scope))
        .fold((0.0_f32, 0_u32), |(s, n), r| (s + r, n + 1));
    if n == 0 { 0.0 } else { sum / n as f32 }
}

/// Build the v3-envelope `AnalysisReport` carrying the diff. The envelope is
/// minimal: the diff command does not emit per-file analyses (use
/// `cleave analyze` for those), so `files` is empty and the envelope exists
/// only to host `diff` and a small `summary` for tooling that reads both
/// `analyze` and `diff` output through the same parser.
fn build_envelope(old_path: &str, new_path: &str, diff: DiffReportV1) -> AnalysisReport {
    let mut report = AnalysisReport::new(TargetInfo {
        path: format!("{old_path} → {new_path}"),
        file_type: "diff".to_string(),
        size_bytes: 0,
        sha256: String::new(),
        architectures: None,
    });
    report.version = "3".to_string();
    report.target = TargetInfo::default(); // hidden via skip_serializing_if
    report.analysis_timestamp = None;
    report.diff = Some(diff);
    report
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
