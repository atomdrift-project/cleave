//! Archive content analysis functions.
//!
//! This module contains the core analysis logic for different archive types:
//! - JAR/WAR/APK archives (Java bytecode optimized)
//! - Generic archives (all other formats)
//! - Individual extracted file analysis
//! - File type routing to appropriate analyzers
//!
//! # JAR Analysis Optimization
//!
//! JAR archives often contain thousands of .class files. Decompiling all of them
//! is prohibitively expensive, so we use a three-phase approach:
//! 1. YARA scan ALL classes in parallel (fast, just pattern matching)
//! 2. Full analysis on interesting classes (main class, YARA hits, samples)
//! 3. Analyze non-class files (scripts, configs, manifests)
//!
//! This balances thoroughness with performance.
//!
//! # Parallelism
//!
//! Archive member analysis runs on the global rayon thread pool, so the
//! per-thread YARA scanner caches are not duplicated across pools. Multiple
//! concurrent archives compete for the same rayon threads, so individual
//! member analyses must be bounded to avoid stalling the entire pool.

#[path = "pyarmor_members.rs"]
mod pyarmor_members;
#[path = "rc4_members.rs"]
mod rc4_members;

use super::ArchiveAnalyzer;
use super::guards::{
    CancellableReader, ExtractionGuard, HostileArchiveReason, LimitedReader, MAX_FILE_SIZE,
    MAX_PATH_COMPONENT_LEN, sanitize_entry_path, symlink_escapes,
};
use super::utils::{calculate_sha256, find_main_class};
use crate::analyzers::{AnalysisInput, FileType, FileTypeExt};
use crate::composite_rules::traits::nest_host;
use crate::types::{
    ARCHIVE_DELIMITER, AnalysisReport, ArchiveEntry, ENCODING_DELIMITER, FileAnalysis, Finding,
    TargetInfo, YaraMatch, encode_archive_path,
};
use crate::yara_engine::YaraScan;
use anyhow::{Context, Result};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::debug;

pub(super) mod dispatch;
use dispatch::{
    FLIGHT_WAIT_MIN_BYTES, MEMBER_ANALYSIS_DEPTH, NextBatch, disk_member_priority,
    for_each_priority_member, member_priority, par_filter_fold_members,
    par_filter_fold_owned_members, par_filter_map_members, roll_batches, source_leaf_min_bytes,
    source_leaf_threads, source_working_set, with_nested_archive_stack,
};
#[cfg(test)]
use dispatch::{MemberDispatch, MemberPriority, for_each_heavy_member};

mod member;

mod formats;

mod tempdir;

// Archive analysis now runs on the global rayon pool instead of a separate pool.
// This halves the number of YARA scanner cache instances (each ~50-100MB per wasmtime VM)
// since scanners are thread-local and a separate pool doubled the thread count.
// The global pool's work-stealing scheduler naturally balances archive and non-archive work.

/// Archive member identity is POSIX (`usr/bin/hello`) on every host. Walking
/// an extracted tree through `Path` would otherwise emit `usr\bin\hello` on
/// Windows and break path assertions plus any rule that matches on `/`.
fn posix_relative_path(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Cheap constant-pool salience score used to choose the bounded set of JAR
/// classes that receive full analysis. Archive order is attacker-controlled;
/// taking the first twenty non-library classes lets a payload hide behind
/// inert padding classes even though the payload contains conspicuous APIs.
fn jar_class_triage_score(data: &[u8]) -> usize {
    const MARKERS: &[&[u8]] = &[
        b"java/lang/ProcessBuilder",
        b"java/lang/Runtime",
        b"java/net/http/HttpClient",
        b"java/net/HttpURLConnection",
        b"okhttp3/MultipartBody",
        b"javax/net/ssl/X509TrustManager",
        b"com/sun/jna/",
        b"java/awt/Robot",
        b"java/awt/datatransfer/Clipboard",
        b"java/util/zip/ZipOutputStream",
        b"java/io/FileOutputStream",
        b"java/nio/file/Files",
        b"javax/crypto/Cipher",
        b"java/lang/invoke/ConstantCallSite",
        // Memory-only staging and credential handoff must compete with
        // ordinary file/process APIs in the bounded archive class sample.
        b"java/util/jar/JarInputStream",
        b"java/lang/reflect/Method",
        b"getAccessToken",
        b"javax/net/ssl/SSLSocket",
        b"javax/net/ssl/SNIHostName",
        b"/dns-query?name=",
        b"Content-Length:",
    ];

    static MATCHER: std::sync::OnceLock<Option<aho_corasick::AhoCorasick>> =
        std::sync::OnceLock::new();
    let Some(matcher) = MATCHER
        .get_or_init(|| aho_corasick::AhoCorasick::new(MARKERS).ok())
        .as_ref()
    else {
        return 0;
    };

    let mut seen = [false; MARKERS.len()];
    let mut score = 0usize;
    for hit in matcher.find_iter(data) {
        let pattern = hit.pattern().as_usize();
        if !seen[pattern] {
            seen[pattern] = true;
            score += 1;
        }
        if score == MARKERS.len() {
            break;
        }
    }
    score
}

/// Keep selected JVM nests intact. A small anonymous implementation (for
/// example, an empty X509TrustManager) can carry the decisive evidence while
/// scoring below the class sample cutoff. Use the same host identity as
/// nest-scoped composites, and do not spend additional seed slots on siblings.
fn jar_nest_companion_indices<'a>(
    paths: &[String],
    selected: impl Iterator<Item = &'a str>,
) -> Vec<usize> {
    let selected: HashSet<&str> = selected.collect();
    let hosts: HashSet<&str> = selected.iter().map(|path| nest_host(path)).collect();
    let mut companions: Vec<usize> = paths
        .iter()
        .enumerate()
        .filter(|(_, path)| !selected.contains(path.as_str()) && hosts.contains(nest_host(path)))
        .map(|(index, _)| index)
        .collect();
    companions.sort_unstable_by(|left, right| paths[*left].cmp(&paths[*right]));
    companions
}

/// Informational inline YARA must not turn the bounded class sample into a
/// full walk. Alert definitions only make a class eligible for full analysis;
/// they are evaluated again there with scope, exclusions and normal evidence.
fn jar_inline_trait_ids(
    definitions: &[crate::composite_rules::TraitDefinition],
) -> (HashSet<&str>, HashSet<&str>) {
    use crate::composite_rules::Condition;
    use crate::types::Criticality;

    let mut alerts = HashSet::new();
    let mut reviews = HashSet::new();
    for definition in definitions {
        if !matches!(definition.r#if, Condition::Yara { .. }) {
            continue;
        }
        match definition.crit {
            Criticality::Hostile | Criticality::Suspicious => alerts.insert(definition.id.as_str()),
            Criticality::Notable => reviews.insert(definition.id.as_str()),
            _ => continue,
        };
    }
    (alerts, reviews)
}

fn jar_has_inline_trait(scan: &YaraScan, ids: &HashSet<&str>) -> bool {
    scan.inline_traits.keys().any(|namespace| {
        namespace
            .strip_prefix("inline.")
            .is_some_and(|id| ids.contains(id))
    })
}

fn jar_should_retain_class(scan: &YaraScan, alert_ids: &HashSet<&str>) -> bool {
    !scan.matches.is_empty() || jar_has_inline_trait(scan, alert_ids)
}

/// The cheap prepass decides retention; full analysis evaluates the traits.
struct JarClassTriage {
    index: usize,
    score: usize,
    retain: bool,
    matches: Vec<YaraMatch>,
}

/// Keep the best `limit` entries in linear time, then order only that bounded
/// prefix for deterministic analysis/output order.
fn keep_top_ranked<T>(
    items: &mut Vec<T>,
    limit: usize,
    mut compare: impl FnMut(&T, &T) -> std::cmp::Ordering,
) {
    if items.len() > limit {
        items.select_nth_unstable_by(limit, &mut compare);
        items.truncate(limit);
    }
    items.sort_unstable_by(compare);
}

/// Read one in-memory archive member into `out`, keeping whatever decoded when
/// the member's stream fails partway.
///
/// Returns the byte count read, or `None` when the member produced nothing at
/// all — the caller skips those, since there is no content to analyze. A
/// genuinely empty member returns `Some(0)` and is kept.
///
/// Corrupt and truncated members are the norm in a malware corpus, and the
/// in-memory container paths hold every member in RAM rather than on disk, so
/// there is nothing for `analyze_archive_with_data`'s partial-extraction
/// fallback to recover if one bad member aborts the walk.
fn read_member_tolerant<R: Read>(
    reader: &mut R,
    relative_path: &str,
    guard: &ExtractionGuard,
    out: &mut Vec<u8>,
) -> Option<u64> {
    let mut buf = [0u8; 65536];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Some(out.len() as u64),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                guard.add_extraction_note(format!(
                    "{relative_path}: member stream failed after {} bytes ({e})",
                    out.len()
                ));
                return (!out.is_empty()).then_some(out.len() as u64);
            }
        }
    }
}

/// Result of analyzing a single archive member, collected lock-free during par_iter
/// and aggregated single-threaded afterwards.
struct MemberAnalysisResult {
    go_source: Option<String>,
    entry_path: String,
    entry_metadata: ArchiveEntry,
    report: Option<FoldedReport>,
}

/// A member's report reduced to what the archive keeps of it.
///
/// Built by the worker that analyzed the member, so the conversion, the slim
/// rebuild and the release of the analysis graph run in parallel, and a
/// result waiting its turn in the ordered fold is already slim. The fold
/// itself only merges.
struct FoldedReport {
    /// The member's YARA matches, first of each rule, at most as many as the
    /// aggregate keeps.
    yara_matches: Vec<YaraMatch>,
    /// The member's findings with their evidence located under the member:
    /// candidates for the archive's per-id rollup.
    rollup: Vec<Finding>,
    file: FileAnalysis,
    nested: Vec<FileAnalysis>,
    archive_contents: Vec<ArchiveEntry>,
}

/// Most distinct YARA rules an archive reports across its members.
const MAX_ARCHIVE_YARA_RULES: usize = 1_000;

impl MemberAnalysisResult {
    fn new(
        go_source: Option<String>,
        entry_path: String,
        archive_location: &str,
        entry_metadata: ArchiveEntry,
        report: Option<AnalysisReport>,
        engine: &crate::Engine,
    ) -> Self {
        let report =
            report.map(|report| FoldedReport::new(report, &entry_path, archive_location, engine));
        Self {
            go_source,
            entry_path,
            entry_metadata,
            report,
        }
    }
}

impl FoldedReport {
    fn new(
        report: AnalysisReport,
        entry_path: &str,
        archive_location: &str,
        engine: &crate::Engine,
    ) -> Self {
        let _aggregate = crate::mem_profile::phase(crate::mem_profile::Phase::Aggregate);
        // Read from the report *before* conversion: `into_file_analysis` does
        // not carry `yara_matches` onto the FileAnalysis, so reading it
        // post-conversion would silently see none.
        let mut yara_matches: Vec<YaraMatch> = Vec::new();
        for yara_match in &report.yara_matches {
            if yara_matches.len() >= MAX_ARCHIVE_YARA_RULES {
                break;
            }
            if !yara_matches.iter().any(|m| m.rule == yara_match.rule) {
                yara_matches.push(yara_match.clone());
            }
        }

        let (mut file, nested_files, archive_contents) = report.into_file_analysis(0, engine);
        file.path = entry_path.to_string();
        file.depth = 1;
        file.compute_summary();

        let rollup = file
            .findings
            .iter()
            .map(|finding| {
                let mut located = finding.clone();
                for evidence in &mut located.evidence {
                    match &evidence.location {
                        None => evidence.location = Some(archive_location.to_string()),
                        Some(loc) if !loc.starts_with("archive:") => {
                            evidence.location = Some(format!("{archive_location}:{loc}"));
                        }
                        _ => {}
                    }
                }
                located
            })
            .collect();

        // Member strings (URLs/IPs/base64) are deliberately NOT hoisted onto the
        // parent. Matching has already materialized every useful result as a
        // finding, so clear_unserialized_member_fields dropped the extracted
        // strings before this fold. Pulling them up made the parent's `type:
        // text` evaluation re-match member content with no way to attribute it
        // back, producing findings on the archive itself (e.g. a
        // `jsonkeeper.com` URL decoded from a member) with member-relative
        // offsets meaningless in the archive's byte space. Only traits roll up
        // to the parent — carrying their member `from`.
        // Compact-retained members are REBUILT into fresh allocations
        // (`rebuild_slim_member`) and the original analysis graph dropped
        // whole — in-place field releases were measured a no-op for peak RSS
        // because a member's eval-time allocations interleave on shared
        // allocator pages. Runs AFTER the rollup above (the rollup
        // candidates clone member evidence and keep the full form).
        // Wrapper nodes — members that contain the nested files below — stay
        // full: finalize's aggregate attribution rewrites `archive:`-located
        // evidence on wrappers after the fold, and slimming them froze
        // pre-rewrite spans (measured: 223 findings lost spans on the
        // 54k-member manifest). Wrappers are rare, so keeping them costs
        // little.
        if engine.compact_members() && nested_files.is_empty() {
            file = rebuild_slim_member(file, engine);
        }
        let archive_contents = archive_contents
            .into_iter()
            .map(|mut entry| {
                entry.path = rebase_nested_archive_entry_path(entry_path, &entry.path);
                entry
            })
            .collect();
        let mut nested: Vec<FileAnalysis> = Vec::with_capacity(nested_files.len());
        for mut nested_file in nested_files {
            nested_file.path = rebase_nested_file_path(entry_path, &nested_file.path);
            nested_file.depth += 1;
            nested.push(nested_file);
        }
        if engine.compact_members() {
            // A record stays full when finalize still re-reads its evidence:
            // - wrappers (another path extends this one at a `!` or `##`
            //   boundary): aggregate attribution rewrites their evidence, and
            //   inheritance stamps the findings they receive by it.
            // - decoded-layer records themselves (`##` in the path): their
            //   findings, evidence included, are what inheritance copies into
            //   the parent file.
            let wrappers = wrapper_paths(&nested);
            let exempt: Vec<bool> = nested
                .iter()
                .map(|file| {
                    file.path
                        .contains(crate::types::file_analysis::ENCODING_DELIMITER)
                        || wrappers.contains(file.path.as_str())
                })
                .collect();
            drop(wrappers);
            // A record is rebuilt from itself alone, so a bundle's are
            // rebuilt side by side: its 8,300, one after another, were
            // 80 ms between its last member and its report.
            let rebuild = |(file, exempt): (&mut FileAnalysis, bool)| {
                if !exempt {
                    *file = rebuild_slim_member(std::mem::take(file), engine);
                }
            };
            if nested.len() >= 256 && crate::rayon_nest::inner_work_parallel() {
                use rayon::prelude::*;
                nested.par_iter_mut().zip(exempt).for_each(rebuild);
            } else {
                nested.iter_mut().zip(exempt).for_each(rebuild);
            }
        }
        Self {
            yara_matches,
            rollup,
            file,
            nested,
            archive_contents,
        }
    }
}

/// The paths among `files` that another of them extends at a `!` or `##`
/// boundary: the wrappers of nested members and decoded layers.
///
/// Every boundary of every path names its wrapper, so each path is read
/// once. Asked of each record against every other, a bundle's 8,300 records
/// were 70 million comparisons, 0.1 s on one thread, and a 54,000-member
/// archive's would be forty times that.
fn wrapper_paths(files: &[FileAnalysis]) -> rustc_hash::FxHashSet<&str> {
    let mut wrappers = rustc_hash::FxHashSet::default();
    for file in files {
        let path = file.path.as_str();
        let bytes = path.as_bytes();
        for (at, &byte) in bytes.iter().enumerate() {
            let boundary = byte == b'!' || (byte == b'#' && bytes.get(at + 1) == Some(&b'#'));
            // Both marks are ASCII, so `at` is a character boundary.
            if boundary && let Some(wrapper) = path.get(..at) {
                wrappers.insert(wrapper);
            }
        }
    }
    wrappers
}

struct MemoryArchiveMember {
    relative_path: String,
    data: super::member_data::MemberData,
    file_type: FileType,
    sha256: String,
    container_kind: Option<String>,
    /// How the archive's reader identified `data` under `relative_path`,
    /// when it did: the member's analysis opens it with this and does not
    /// identify it a second time.
    fileid: Option<filefacts::FileId>,
}

fn archive_entry_metadata(
    entry_path: String,
    file_type: &FileType,
    sha256: String,
    data: &[u8],
    container_kind: Option<String>,
) -> ArchiveEntry {
    ArchiveEntry {
        path: entry_path,
        file_type: file_type.report_file_type(),
        sha256,
        size_bytes: data.len() as u64,
        container_kind,
        ..ArchiveEntry::default()
    }
}

fn pyinstaller_entry_kind(kind: unpack::pyinstaller::EntryKind) -> &'static str {
    match kind {
        unpack::pyinstaller::EntryKind::PySource => "py-source",
        unpack::pyinstaller::EntryKind::PyModule => "py-module",
        unpack::pyinstaller::EntryKind::PyzMember => "pyz-member",
        unpack::pyinstaller::EntryKind::Splash => "splash",
        unpack::pyinstaller::EntryKind::Binary => "binary",
    }
}

/// Streaming accumulator for per-member analysis results.
///
/// Rebuild a folded member's retained record into fresh allocations, dropping
/// the analysis-time graph whole (see the fold-site comment for why in-place
/// field releases do not reduce peak RSS). The retained slice is everything
/// the finalize passes and compact emission still read:
/// - findings: slim clones — id/desc/mbc/attack are shared `Istr`s (refcount
///   clones), `trait_refs` kept (end-strip referenced union + per-file
///   summary scoring), evidence replaced by precomputed emission spans
///   (derived through the same dedup pipeline finalize would apply);
///   evidence appended later (inheritance, aggregate attribution) unions in
///   via `finding_spans`.
/// - context windows (composite-source lines + emission), precompacted facts, folded kv,
///   filefacts references (link_flagged_references), identity/scalars.
fn rebuild_slim_member(mut file: FileAnalysis, engine: &crate::Engine) -> FileAnalysis {
    let container_refs = engine.rules().container_ref_index();
    for finding in &mut file.findings {
        // A finding some loaded rule references stays full: container-scope
        // composite evaluation runs AFTER the fold over the folded member
        // findings, and offset conditions (`near_bytes`) and value conditions
        // read this evidence. Slimming one was measured to silently kill a
        // container proximity composite (gist-api deaddrop on a tar.gz),
        // whose death then cascaded through the end-strip's `referenced` set
        // and deleted the component findings from every member. The oracle is
        // the TraitRefIndex restricted to container-scope-capable rules — the
        // full index exempted most member findings and gave back the entire
        // memory win (member components exist largely to feed composites).
        if container_refs.possibly_referenced(&finding.id) {
            continue;
        }
        if finding.precomputed_spans.is_none() {
            // Materialize emission spans through the finalize-time evidence
            // pipeline (tuple-dedup + cap) before dropping the evidence.
            if finding.evidence.len() > 1 {
                let ev = std::mem::take(&mut finding.evidence);
                finding.evidence = crate::types::traits_findings::deduplicate_evidence(ev);
                finding
                    .evidence
                    .truncate(crate::types::traits_findings::MAX_EVIDENCE_PER_TRAIT);
            }
            finding.precomputed_spans = Some(crate::types::traits_findings::finding_spans(finding));
        }
        finding.evidence = Vec::new();
    }
    // One deep clone of the now-slim graph into fresh allocations, then drop
    // the original: its pages — shared with the analysis-time evidence and
    // strings freed above — empty out and purge.
    let slim = file.clone();
    drop(file);
    slim
}

/// The Go members an archive's package context is read from, in member
/// order, within that context's input budget.
#[derive(Default)]
struct GoSources {
    /// Each member's path in the archive and its source.
    sources: Vec<(String, String)>,
    bytes: usize,
    /// A member's source is not among them.
    incomplete: bool,
}

impl GoSources {
    /// A Go member's source as the context reads it: none of one over
    /// 2 MiB, which leaves the context incomplete.
    fn source_of(member: &MemoryArchiveMember) -> Option<String> {
        (member.file_type == FileType::Go).then(|| {
            if member.data.len() <= 2 * 1024 * 1024 {
                String::from_utf8_lossy(&member.data).into_owned()
            } else {
                String::new()
            }
        })
    }

    fn push(&mut self, entry_path: String, source: String) {
        if source.is_empty() {
            self.incomplete = true;
        }
        if self.bytes + source.len() <= 8 * 1024 * 1024 && self.sources.len() < 512 {
            self.bytes += source.len();
            self.sources.push((entry_path, source));
        } else {
            self.incomplete = true;
        }
    }

    fn absorb(&mut self, other: Self) {
        self.incomplete |= other.incomplete;
        for (path, source) in other.sources {
            self.push(path, source);
        }
    }

    fn context(&self) -> filefacts::package_context::GoSourceContext {
        super::source_context::go_context(&self.sources, self.incomplete)
    }
}

/// Folds each member's result into deduplicated aggregate state and drops the
/// (large) member `AnalysisReport` immediately. This lets an archive's members
/// be analyzed in bounded byte-windows without ever holding every member's
/// report resident at once — the dominant per-archive memory term on
/// member-heavy archives (e.g. a 4 MB wheel with thousands of members).
#[derive(Default)]
struct MemberAccumulator {
    go: GoSources,
    /// The package context of `go`, where it was read beside the members.
    go_context: Option<filefacts::package_context::GoSourceContext>,
    /// Distinct finding ids seen across all members. Reported as both the trait
    /// and capability tally (the two are identical — every finding id counts as
    /// one of each), kept once rather than in two parallel sets.
    distinct_finding_ids: HashSet<String>,
    collected_traits: HashMap<String, Finding>,
    collected_yara: Vec<YaraMatch>,
    collected_archive_entries: Vec<ArchiveEntry>,
    collected_files: Vec<FileAnalysis>,
    files_analyzed: usize,
}

impl MemberAccumulator {
    /// Fold one member's result into the aggregate, consuming it.
    /// Member order is preserved because callers fold windows sequentially and
    /// each window's `par_iter` collect is index-ordered.
    fn fold(&mut self, result: MemberAnalysisResult) {
        if let Some(source) = result.go_source {
            self.go.push(result.entry_path, source);
        }
        let _aggregate = crate::mem_profile::phase(crate::mem_profile::Phase::Aggregate);
        self.collected_archive_entries.push(result.entry_metadata);
        let Some(report) = result.report else {
            return;
        };
        self.files_analyzed += 1;

        for yara_match in report.yara_matches {
            if self.collected_yara.len() >= MAX_ARCHIVE_YARA_RULES {
                break;
            }
            if !self
                .collected_yara
                .iter()
                .any(|m| m.rule == yara_match.rule)
            {
                self.collected_yara.push(yara_match);
            }
        }

        for finding in report.rollup {
            let id = finding.id.clone().to_string();
            self.distinct_finding_ids.insert(id.clone());
            match self.collected_traits.entry(id) {
                Entry::Occupied(mut entry) => {
                    let existing = entry.get_mut();
                    if (finding.crit, finding.conf.total_cmp(&existing.conf))
                        > (existing.crit, std::cmp::Ordering::Equal)
                    {
                        *existing = finding;
                    }
                }
                Entry::Vacant(entry) => {
                    entry.insert(finding);
                }
            }
        }

        self.collected_files.push(report.file);
        self.collected_archive_entries
            .extend(report.archive_contents);
        self.collected_files.extend(report.nested);
    }

    /// Merge another accumulator's state after this one's — the pipelined
    /// window driver appends any inline-folded remainder (consumer-death
    /// fallback, or a fully inline run) to the consumer's aggregate, with the
    /// same per-id max-crit/conf and YARA dedup rules as [`Self::fold`].
    fn absorb(&mut self, other: MemberAccumulator) {
        self.go.absorb(other.go);
        self.distinct_finding_ids.extend(other.distinct_finding_ids);
        for ym in other.collected_yara {
            if self.collected_yara.len() >= 1_000 {
                break;
            }
            if !self.collected_yara.iter().any(|m| m.rule == ym.rule) {
                self.collected_yara.push(ym);
            }
        }
        for (id, f) in other.collected_traits {
            match self.collected_traits.entry(id) {
                Entry::Occupied(mut entry) => {
                    let existing = entry.get_mut();
                    if (f.crit, f.conf.total_cmp(&existing.conf))
                        > (existing.crit, std::cmp::Ordering::Equal)
                    {
                        *existing = f;
                    }
                }
                Entry::Vacant(entry) => {
                    entry.insert(f);
                }
            }
        }
        self.collected_archive_entries
            .extend(other.collected_archive_entries);
        self.collected_files.extend(other.collected_files);
        self.files_analyzed += other.files_analyzed;
    }

    /// Sort the collected member files by descending peak severity, then cap the
    /// count. Generic archives surface their most severe members first under a
    /// hard ceiling; formats that keep insertion order simply don't call this.
    fn sort_files_by_severity(&mut self, limit: usize) {
        // `cached_key` computes each file's peak once rather than on every
        // comparison; `Reverse` gives descending order while staying stable.
        self.collected_files.sort_by_cached_key(|f| {
            std::cmp::Reverse(f.findings.iter().map(|f| f.crit).max().unwrap_or_default())
        });
        self.collected_files.truncate(limit);
    }

    /// Drain the deduplicated aggregate into the parent report, returning the
    /// tallies each archive type folds into its own summary line. Writes no
    /// metadata — callers append their format-specific summary and tools after.
    fn merge_into(self, report: &mut AnalysisReport) -> MemberCounts {
        let go_context = self.go_context.unwrap_or_else(|| self.go.context());
        super::source_context::attach_go(report, &go_context);
        let distinct = self.distinct_finding_ids.len();
        let counts = MemberCounts {
            files_analyzed: self.files_analyzed,
            trait_count: distinct,
            capability_count: distinct,
        };
        // Dedup against what the container already holds via sets, not a linear
        // rescan per item (archives can carry thousands of distinct findings).
        let mut seen_ids: HashSet<crate::types::Istr> =
            report.findings.iter().map(|f| f.id.clone()).collect();
        for (_, t) in self.collected_traits {
            if seen_ids.insert(t.id.clone().to_string().into()) {
                report.findings.push(t);
            }
        }
        let mut seen_rules: HashSet<String> =
            report.yara_matches.iter().map(|m| m.rule.clone()).collect();
        for ym in self.collected_yara {
            if seen_rules.insert(ym.rule.clone()) {
                report.yara_matches.push(ym);
            }
        }
        report
            .archive_contents
            .extend(self.collected_archive_entries);
        report.files.extend(self.collected_files);
        counts
    }

    /// Merge the deduplicated aggregate into the parent report and write the
    /// generic archive-level metadata. Called once per archive after all members
    /// fold (the windowed ZIP/ASAR path); JAR and generic archives build their
    /// own summary lines from [`MemberAccumulator::merge_into`] instead.
    fn finalize(
        self,
        report: &mut AnalysisReport,
        start: std::time::Instant,
        archive_label: &'static str,
        tools_used: Vec<String>,
        total_files: usize,
    ) {
        let MemberCounts {
            files_analyzed,
            trait_count,
            capability_count,
        } = self.merge_into(report);
        report.metadata.errors.push(format!(
            "{archive_label}: {total_files} members, {files_analyzed} analyzed, \
             {trait_count} traits and {capability_count} capabilities detected"
        ));
        report.metadata.analysis_duration_ms = start.elapsed().as_millis() as u64;
        report.metadata.tools_used = tools_used;
    }
}

/// Rebase a child's file-analysis path beneath the member path known by its
/// parent.
///
/// Nested analyzers only know their local root (`setup.exe!!payload.dll`), while
/// the enclosing archive knows the complete path (`bundle.zip!!setup.exe`).
/// Replacing that local root retains every deeper segment without losing the
/// outer provenance chain.
fn rebase_nested_file_path(parent: &str, child: &str) -> String {
    // ArchiveEntry paths use the legacy single-`!` separator, whereas the flat
    // FileAnalysis tree uses `!!`. Reports folded from nested analyzers can
    // therefore arrive in either spelling; canonicalize both before rebasing.
    let parent = parent
        .split('!')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join(ARCHIVE_DELIMITER);
    let child = child
        .split('!')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join(ARCHIVE_DELIMITER);
    let complete_prefix = format!("{parent}{ARCHIVE_DELIMITER}");
    if child.starts_with(&complete_prefix) {
        return child;
    }

    // A member analyzer may return decoded layers with a local path such as
    // `setup.exe##base64@0x7b`. That path names the already selected member;
    // append the decoder suffix to the archive-qualified parent instead of
    // treating it as a nested archive member (`setup.exe!!setup.exe##...`).
    let parent_member = parent.rsplit(ARCHIVE_DELIMITER).next().unwrap_or(&parent);
    if let Some((child_source, decoder_suffix)) = child.split_once(ENCODING_DELIMITER)
        && (parent_member == child_source
            || parent_member.ends_with(&format!("/{child_source}"))
            || parent_member.ends_with(&format!("\\{child_source}")))
    {
        return format!("{parent}{ENCODING_DELIMITER}{decoder_suffix}");
    }

    let local_child = child
        .split_once(ARCHIVE_DELIMITER)
        .map_or(child.as_str(), |(_, nested)| nested);
    encode_archive_path(&parent, local_child)
}

/// Rebase archive inventory metadata, whose nested-path separator is a single
/// `!`. Embedded PE analyzers expose `!!` paths, so normalize those at the
/// archive boundary as well.
fn rebase_nested_archive_entry_path(parent: &str, child: &str) -> String {
    let parent = parent
        .split('!')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join("!");
    let child = child
        .split('!')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join("!");
    let complete_prefix = format!("{parent}!");
    if child.starts_with(&complete_prefix) {
        return child;
    }

    let local_child = child
        .split_once('!')
        .map_or(child.as_str(), |(_, nested)| nested);
    format!("{parent}!{local_child}")
}

/// Per-archive tallies returned by [`MemberAccumulator::merge_into`] — each
/// archive format folds these into its own summary line.
struct MemberCounts {
    files_analyzed: usize,
    trait_count: usize,
    capability_count: usize,
}

/// Resident-byte budget for one member window. Caps how much decompressed
/// member data co-resides; tunable via `CLEAVE_MEMBER_WINDOW_MB`.
///
/// Window sizing is a memory/straggler tradeoff: every window ends by waiting
/// on its slowest member, so the idle cost of that straggler is paid once per
/// window. Small windows spend a large fraction of wall waiting — on a
/// 16k-member TypeScript corpus (8 cores) the old 256-member/32 MB
/// windows held the whole scan to 4.3 of 8 cores, and raising the caps to
/// 2048/256 MB cut wall 40% (777 s -> 464 s) with identical output and +3%
/// RSS. The count cap is the binding one for small-member archives (2048 of
/// those members ≈ 31 MB); the byte budget only doubles so worker fleets with
/// dozens of concurrent archive scans don't gain 8x transients.
fn member_window_bytes() -> usize {
    static BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        if let Some(mb) = crate::env::parse::<usize>("CLEAVE_MEMBER_WINDOW_MB").filter(|mb| *mb > 0)
        {
            return mb.saturating_mul(1024 * 1024);
        }
        // Scale with the host: the window is the decompressed member bytes
        // co-resident during one parallel batch, and a fixed 64 MB serialises
        // an archive's whales. A 95 MB ELF fills a window alone and the
        // 10 MB bundle beside it waits for the next one — measured as the
        // 52 s critical path of a 55 s corpus scan on a 31 GB host, where
        // both could have run side by side. 1/64 of RAM, clamped to the old
        // floor and a 512 MB ceiling, keeps small hosts exactly where they
        // were.
        const FLOOR_MB: usize = 64;
        const CEIL_MB: usize = 512;
        let from_ram = crate::memory_tracker::total_memory()
            .map(|total| (total / 64) as usize / (1024 * 1024))
            .unwrap_or(FLOOR_MB);
        from_ram
            .clamp(FLOOR_MB, CEIL_MB)
            .saturating_mul(1024 * 1024)
    })
}

/// Minimum batch size at which a *nested* archive's members fan out across the
/// rayon pool; smaller batches run serially on the analysis's own task. The
/// member window caps batches at [`member_window_count`] (256), so member-heavy
/// nested archives hit this threshold window after window while small wheels
/// and condas never do.
const NESTED_PARALLEL_MIN_MEMBERS: usize = 64;

/// Non-class members sampled from a Java archive, where the remainder are
/// incidental resources. Raised from 100 once it was measured truncating real
/// archives: a hundred is fewer entries than an ordinary JAR's resource tree,
/// so the sample was cutting into content rather than trimming a long tail.
const JAR_RESOURCE_SAMPLE: usize = 1_000;

/// Rank a member by how much its absence would change a verdict, lowest first.
/// Used to order members before a cap truncates them, so the files a verdict
/// actually rests on survive a sample taken for size reasons. `path` is the
/// member's path inside the archive.
///
/// The archive's own manifests, entrypoints and code come first, then the
/// manifests of dependencies it vendors (`node_modules/…`, whose install hooks
/// still matter), then its other files, then vendored code and files, and
/// media last. Ranking every `package.json` first let a source tree with a
/// vendored `node_modules` spend the whole sample on dependency manifests,
/// and an Android bot's own `src/main/java` was never read.
fn member_signal_rank(path: &std::path::Path) -> u8 {
    const VENDOR_DIRS: [&str; 6] = [
        "node_modules",
        "bower_components",
        "jspm_packages",
        "site-packages",
        "dist-packages",
        "vendor",
    ];
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let vendored = path.parent().is_some_and(|dir| {
        dir.components().any(|c| {
            c.as_os_str()
                .to_str()
                .is_some_and(|c| VENDOR_DIRS.iter().any(|v| c.eq_ignore_ascii_case(v)))
        })
    });
    match (vendored, MemberKind::of(&name)) {
        (_, MemberKind::Media) => 7,
        (false, MemberKind::Manifest) => 0,
        (false, MemberKind::Entrypoint) => 1,
        (false, MemberKind::Code) => 2,
        (true, MemberKind::Manifest) => 3,
        (false, MemberKind::Other) => 4,
        (true, MemberKind::Entrypoint | MemberKind::Code) => 5,
        (true, MemberKind::Other) => 6,
    }
}

/// What a member is, by its name, for [`member_signal_rank`].
enum MemberKind {
    Manifest,
    Entrypoint,
    Code,
    Other,
    Media,
}

impl MemberKind {
    /// The kind of a member whose lowercase file name is `name`.
    fn of(name: &str) -> Self {
        // Package manifests: they carry install hooks, dependencies and
        // entrypoint declarations, and every ecosystem keeps exactly one at a
        // known name.
        const MANIFESTS: [&str; 12] = [
            "package.json",
            "manifest.mf",
            "androidmanifest.xml",
            "setup.py",
            "pyproject.toml",
            "cargo.toml",
            "composer.json",
            "build.gradle",
            "pom.xml",
            "bower.json",
            "gemspec",
            "extension.vsixmanifest",
        ];
        // Source, scripts, bytecode, native code and nested containers.
        const CODE: [&str; 52] = [
            "java", "kt", "kts", "smali", "scala", "groovy", "gradle", "js", "mjs", "cjs", "jsx",
            "ts", "tsx", "vue", "py", "pyw", "sh", "bash", "zsh", "bat", "cmd", "ps1", "psm1",
            "vbs", "vbe", "wsf", "hta", "php", "rb", "pl", "pm", "lua", "go", "rs", "c", "cc",
            "cpp", "cs", "swift", "m", "html", "htm", "jsp", "aspx", "dex", "so", "dll", "exe",
            "dylib", "jar", "apk", "aar",
        ];
        // Images, fonts, audio/video, source maps and compiled Android
        // resources (`*.png.flat`): bulk that rules rarely judge.
        const MEDIA: [&str; 21] = [
            "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "tif", "tiff", "ttf", "otf", "woff",
            "woff2", "eot", "mp3", "mp4", "wav", "ogg", "webm", "map", "flat",
        ];
        if MANIFESTS.contains(&name) {
            return Self::Manifest;
        }
        // Conventional entrypoints -- the file a manifest's `main` or install
        // hook most often names, and so the usual home of an install-time
        // payload.
        if matches!(
            name,
            "index.js" | "main.js" | "install.js" | "setup.js" | "preinstall.js" | "postinstall.js"
        ) {
            return Self::Entrypoint;
        }
        match name.rsplit_once('.').map(|(_, ext)| ext) {
            Some(ext) if CODE.contains(&ext) => Self::Code,
            Some(ext) if MEDIA.contains(&ext) => Self::Media,
            _ => Self::Other,
        }
    }
}

/// Maximum members held in one window. Caps the per-window report transient
/// (each window's `par_iter` collects this many full reports before folding)
/// independent of member size; tunable via `CLEAVE_MEMBER_WINDOW_COUNT`.
fn member_window_count() -> usize {
    const DEFAULT: usize = 2048;
    crate::env::parse::<usize>("CLEAVE_MEMBER_WINDOW_COUNT")
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT)
}

/// What the windows of one archive have in flight on the pool, and the folds
/// of the windows that ended.
#[derive(Default)]
struct RollingWindows {
    state: parking_lot::Mutex<RollingState>,
    changed: parking_lot::Condvar,
}

#[derive(Default)]
struct RollingState {
    /// Members handed to the pool and not yet analyzed, and their bytes.
    members: usize,
    bytes: usize,
    /// Windows handed to the pool and not yet folded.
    windows: usize,
    /// Each fold with its place in the archive: a window's number, then
    /// whether it ran on the pool. See [`MemberWindow::acc`].
    folded: Vec<((usize, bool), MemberAccumulator)>,
}

impl RollingState {
    /// Whether a window of `bytes` may begin beside what is in flight: no
    /// more than `low` members are, and the bytes of both fit in `budget`.
    /// A window alone always may, whatever it holds.
    fn has_room(&self, bytes: usize, low: usize, budget: usize) -> bool {
        self.members <= low && (self.members == 0 || self.bytes + bytes <= budget)
    }
}

impl RollingWindows {
    /// Wait until `ready`, running this thread's own pool jobs meanwhile: a
    /// window nobody has stolen is analyzed here, as it was before windows
    /// rolled. A pool worker must not sleep on work that only a pool worker
    /// can do: with an archive in flight on every worker, each would wait on
    /// the others for good.
    ///
    /// A window is first left for an idle worker to take. Taken here, it
    /// holds the producer until its slowest member ends, with the archive
    /// unread meanwhile: a nested bundle's reader that took its own first
    /// window stood 1.1 s behind one script of it, the pool idle and 6,000
    /// members still to read.
    fn wait(&self, ready: impl Fn(&RollingState) -> bool) {
        const TICK: std::time::Duration = std::time::Duration::from_millis(2);
        // Longer than an idle worker takes to wake and steal, under load too.
        let patience = std::time::Instant::now() + 5 * TICK;
        loop {
            {
                let mut state = self.state.lock();
                if ready(&state) {
                    return;
                }
                if std::time::Instant::now() < patience {
                    self.changed.wait_for(&mut state, TICK);
                    continue;
                }
            }
            if rayon::yield_local() != Some(rayon::Yield::Executed) {
                let mut state = self.state.lock();
                if ready(&state) {
                    return;
                }
                self.changed.wait_for(&mut state, TICK);
            }
        }
    }
}

/// One window on the pool. Whatever of it is still counted in flight when
/// it ends, by a panic too, is released, so the producer never waits on it.
struct RolledWindow {
    rolling: std::sync::Arc<RollingWindows>,
    members: std::sync::atomic::AtomicUsize,
    bytes: std::sync::atomic::AtomicUsize,
}

impl RolledWindow {
    /// One member of `bytes` has been analyzed.
    fn finished(&self, bytes: usize) {
        use std::sync::atomic::Ordering;
        self.members.fetch_sub(1, Ordering::Relaxed);
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        let mut state = self.rolling.state.lock();
        state.members = state.members.saturating_sub(1);
        state.bytes = state.bytes.saturating_sub(bytes);
        drop(state);
        self.rolling.changed.notify_all();
    }
}

impl Drop for RolledWindow {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        let mut state = self.rolling.state.lock();
        state.members = state
            .members
            .saturating_sub(self.members.load(Ordering::Relaxed));
        state.bytes = state
            .bytes
            .saturating_sub(self.bytes.load(Ordering::Relaxed));
        state.windows = state.windows.saturating_sub(1);
        drop(state);
        self.rolling.changed.notify_all();
    }
}

/// Byte-windowed member analysis driver.
///
/// Members are pushed in; when the resident window exceeds the byte budget or
/// the member-count cap, the window is analyzed in parallel, folded into the
/// accumulator, and dropped. This bounds both resident decompressed bytes and
/// the per-window report transient, replacing the old all-members-resident
/// depth-0 path (which held every member's data and report at once) and the
/// fully-serial depth>=1 path with one memory-bounded, parallel path.
///
/// With a scope (see [`MemberWindow::new_in`]) the windows roll: a full
/// window is handed to the pool, and the producer goes back to reading the
/// archive once the pool is down to the last members of the windows before
/// it. A window analyzed to its end before the next is read ends by waiting
/// on its slowest member with the pool idle, and the archive is not read
/// meanwhile: a 41,000-file source tarball kept 5 of 16 cores busy over its
/// 72 s, 24 s of them behind one file. What is in flight and what is being
/// read stay within the byte budget between them.
struct MemberWindow<'a, 's, 'scope> {
    analyzer: &'a ArchiveAnalyzer,
    /// The fold of the windows analyzed here since the last one handed to
    /// the pool, which begins at window `acc_from`. An archive of one window,
    /// or one that never fans out, folds every member into it in turn.
    acc: MemberAccumulator,
    acc_from: usize,
    window: Vec<MemoryArchiveMember>,
    window_bytes: usize,
    budget_bytes: usize,
    max_count: usize,
    total: usize,
    /// Windows flushed so far.
    flushed: usize,
    slow_log_label: &'static str,
    scope: Option<&'s rayon::Scope<'scope>>,
    rolling: std::sync::Arc<RollingWindows>,
    /// The Go members as they were read: what the package context is read
    /// from, whichever windows analyzed them.
    go: GoSources,
}

impl<'a: 'scope, 's, 'scope> MemberWindow<'a, 's, 'scope> {
    fn new(analyzer: &'a ArchiveAnalyzer, slow_log_label: &'static str) -> Self {
        Self {
            analyzer,
            acc: MemberAccumulator::default(),
            acc_from: 0,
            window: Vec::new(),
            window_bytes: 0,
            budget_bytes: member_window_bytes(),
            max_count: member_window_count(),
            total: 0,
            flushed: 0,
            slow_log_label,
            scope: None,
            rolling: std::sync::Arc::default(),
            go: GoSources::default(),
        }
    }

    /// Like [`MemberWindow::new`], but its windows roll on `scope`. The
    /// caller's producer loop runs inside `rayon::in_place_scope(|s| ...)`,
    /// which waits for the windows of a producer that leaves early.
    fn new_in(
        scope: &'s rayon::Scope<'scope>,
        analyzer: &'a ArchiveAnalyzer,
        slow_log_label: &'static str,
    ) -> Self {
        let mut this = Self::new(analyzer, slow_log_label);
        this.scope = Some(scope);
        // Half for the windows in flight and half for the one being read.
        this.budget_bytes /= 2;
        this
    }

    /// Add a member, handing the window over once it is full, or once the
    /// pool has room for what it holds.
    fn push(&mut self, member: MemoryArchiveMember) {
        self.total += 1;
        self.window_bytes += member.data.len();
        if let Some(source) = GoSources::source_of(&member) {
            let entry_path = self.analyzer.format_entry_path(&member.relative_path);
            self.go.push(entry_path, source);
        }
        self.window.push(member);
        if self.window_bytes >= self.budget_bytes
            || self.window.len() >= self.max_count
            || self.pool_has_room()
        {
            self.flush(false);
        }
    }

    /// Whether the members held here would begin on the pool now, without
    /// the wait a full window makes for the ones before it.
    ///
    /// A window that only left when full kept a 751-member APK's pool idle
    /// until its last member was read, 0.5 s of a 6.4 s scan, with the
    /// 1.7 s decode of a bundle among its first hundred members not begun.
    /// Fewer members than the pool has idle threads, or than a nested
    /// archive fans out for, are worth no window of their own.
    fn pool_has_room(&self) -> bool {
        let low = (rayon::current_num_threads() / 2).max(1);
        let count = self.window.len();
        self.scope.is_some()
            && count >= low.max(NESTED_PARALLEL_MIN_MEMBERS)
            && self.analyzer.members_run_parallel(count)
            && !crate::mem_pressure::under_pressure()
            && self
                .rolling
                .state
                .lock()
                .has_room(self.window_bytes, low, self.budget_bytes)
    }

    /// Hand what is held here to the pool before the producer turns to
    /// something long that reads no further member, so the pool is not
    /// idle beside it. Members that would not fan out stay for the next
    /// flush, which analyzes them here.
    fn release(&mut self) {
        if self.scope.is_some() && self.analyzer.members_run_parallel(self.window.len()) {
            self.flush(false);
        }
    }

    /// Analyze the current window in parallel, fold results, drop the
    /// buffers: on the pool when the windows roll and the analysis may fan
    /// out, here otherwise, as the `last` window is — nothing is left to
    /// read beside it.
    fn flush(&mut self, last: bool) {
        if self.window.is_empty() {
            return;
        }
        let analyzer = self.analyzer;
        let label = self.slow_log_label;
        let batch = std::mem::take(&mut self.window);
        let bytes = std::mem::take(&mut self.window_bytes);
        let number = self.flushed;
        self.flushed += 1;
        let parallel = analyzer.members_run_parallel(batch.len());
        let scope = self
            .scope
            .filter(|_| parallel && !last && !crate::mem_pressure::under_pressure());
        let Some(scope) = scope else {
            let acc = &mut self.acc;
            par_filter_fold_owned_members(
                batch,
                parallel,
                analyzer.current_depth,
                member_priority,
                |member| member.data.len(),
                |member| analyzer.analyze_member(member, label),
                |result| acc.fold(result),
            );
            return;
        };
        // Begin beside the last members of the windows before: fewer than
        // the pool has threads, so some of them are already idle.
        let low = (rayon::current_num_threads() / 2).max(1);
        let budget = self.budget_bytes;
        self.rolling
            .wait(|state| state.has_room(bytes, low, budget));
        let window = RolledWindow {
            rolling: std::sync::Arc::clone(&self.rolling),
            members: std::sync::atomic::AtomicUsize::new(batch.len()),
            bytes: std::sync::atomic::AtomicUsize::new(bytes),
        };
        let mut state = self.rolling.state.lock();
        state.members += batch.len();
        state.bytes += bytes;
        state.windows += 1;
        // What was folded here comes before this window.
        let before = std::mem::take(&mut self.acc);
        state.folded.push(((self.acc_from, false), before));
        drop(state);
        self.acc_from = number + 1;
        scope.spawn(move |_| {
            let mut acc = MemberAccumulator::default();
            par_filter_fold_owned_members(
                batch,
                true,
                analyzer.current_depth,
                member_priority,
                |member| member.data.len(),
                |member| {
                    let result = analyzer.analyze_member(member, label);
                    window.finished(member.data.len());
                    result
                },
                |result| acc.fold(result),
            );
            window
                .rolling
                .state
                .lock()
                .folded
                .push(((number, true), acc));
        });
    }

    /// Flush any remainder and merge the aggregate into the parent report.
    fn finalize(
        mut self,
        report: &mut AnalysisReport,
        start: std::time::Instant,
        archive_label: &'static str,
        tools_used: Vec<String>,
    ) {
        let go = std::mem::take(&mut self.go);
        // The package context reads the Go sources and nothing a member's
        // analysis finds, and every one of them is in hand: read after the
        // members, a bundle's 357 Go files were 0.4 s between its last
        // member and its report.
        // Run `go.context()` beside the final flush on the *current* Rayon pool
        // via `rayon::join` when on a dedicated per-request pool, avoiding both
        // a serial tail after `rolling.wait` and a standalone OS thread whose
        // `par_iter` would spill onto the global pool and oversubscribe sibling
        // server lanes.
        let go_context = if !go.sources.is_empty() && crate::rayon_nest::inner_work_parallel() {
            if crate::rayon_nest::on_dedicated_pool() {
                let ((), ctx) = rayon::join(
                    || {
                        self.flush(true);
                    },
                    || go.context(),
                );
                self.rolling.wait(|state| state.windows == 0);
                Some(ctx)
            } else {
                std::thread::scope(|threads| {
                    let beside = std::thread::Builder::new()
                        .name("go-context".into())
                        .spawn_scoped(threads, || go.context())
                        .ok();
                    self.flush(true);
                    self.rolling.wait(|state| state.windows == 0);
                    beside.map(|context| {
                        context
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                })
            }
        } else {
            self.flush(true);
            self.rolling.wait(|state| state.windows == 0);
            None
        };
        let mut folded = std::mem::take(&mut self.rolling.state.lock().folded);
        folded.push(((self.acc_from, false), self.acc));
        // In archive order: what was folded here before a window on the
        // pool, then that window.
        folded.sort_unstable_by_key(|&(place, _)| place);
        let mut folded = folded.into_iter().map(|(_, acc)| acc);
        let mut acc = folded.next().unwrap_or_default();
        for window in folded {
            acc.absorb(window);
        }
        acc.go = go;
        acc.go_context = go_context;
        acc.finalize(report, start, archive_label, tools_used, self.total);
    }
}

fn find_main_class_in_members(members: &[MemoryArchiveMember]) -> Option<String> {
    let manifest = members
        .iter()
        .find(|m| m.relative_path.eq_ignore_ascii_case("META-INF/MANIFEST.MF"))?;
    super::utils::main_class_from_manifest(&manifest.data)
}

fn is_interesting_jar_non_class(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    !lower.contains("meta-inf/") || lower.ends_with("manifest.mf") || lower.ends_with(".xml")
}

/// Keep nested archives in the JAR resource candidate set even when they live
/// below `META-INF/`. That directory is normally full of low-value Java
/// metadata, but a nested JAR is a real analysis container: dropping it here
/// prevents `analyze_extracted_member` from recursing into it and loses every
/// trait from its classes/resources. Both paths pass the member's detected
/// type — never one guessed from its name — so a nested archive is recognized
/// by what it is, whatever it is called.
fn is_nested_archive_member(file_type: &FileType) -> bool {
    file_type.is_archive()
}

/// Anything that can run is analyzed wherever it sits: webjars serve scripts
/// from `META-INF/resources/`, and native libraries ship under
/// `META-INF/native/`.
fn is_interesting_jar_resource(path: &std::path::Path, file_type: &FileType) -> bool {
    is_nested_archive_member(file_type)
        || file_type.is_source_code()
        || file_type.is_executable_code()
        || is_interesting_jar_non_class(&path.to_string_lossy())
}

/// Total number of successful archive member analyses (cumulative, for logging)
static SUCCESSFUL_ANALYSES: AtomicU64 = AtomicU64::new(0);

/// Total number of failed archive member analyses
static FAILED_ANALYSES: AtomicU64 = AtomicU64::new(0);

/// Warn when a single archive member analysis exceeds this threshold.
const SLOW_ARCHIVE_MEMBER_ANALYSIS_MS: u128 = 30_000;

/// Emit a progress log every N members or every T seconds, whichever comes
/// first. The atomic ensures only one thread emits per window, so the log is
/// safe to call from a `par_iter` body. Returns `true` if a log should fire.
fn should_log_progress(
    done: usize,
    total: usize,
    elapsed_ms: u64,
    last_log_ms: &AtomicU64,
) -> bool {
    const EVERY_N_MEMBERS: usize = 10;
    const EVERY_T_MS: u64 = 10_000;
    if done == total || done.is_multiple_of(EVERY_N_MEMBERS) {
        last_log_ms.store(elapsed_ms, Ordering::Relaxed);
        return true;
    }
    let last = last_log_ms.load(Ordering::Relaxed);
    elapsed_ms.saturating_sub(last) >= EVERY_T_MS
        && last_log_ms
            .compare_exchange(last, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

struct ThreadLocalCacheClearGuard;

impl Drop for ThreadLocalCacheClearGuard {
    fn drop(&mut self) {
        crate::composite_rules::evaluators::clear_thread_local_caches();
    }
}

/// Log archive analysis statistics.
pub(crate) fn log_archive_analysis_stats() {
    let successful = SUCCESSFUL_ANALYSES.load(Ordering::Relaxed);
    let failed = FAILED_ANALYSES.load(Ordering::Relaxed);
    tracing::info!(
        successful_analyses = successful,
        failed_analyses = failed,
        "Archive analysis statistics"
    );
}

impl ArchiveAnalyzer {
    /// Analyze the managed members of a native .NET single-file host through
    /// the normal bounded member pipeline. Packaging alone is not suspicious.
    pub(crate) fn analyze_dotnet_bundle(
        &self,
        data: &[u8],
        values: &filefacts::Values,
        report: &mut AnalysisReport,
    ) -> bool {
        // A single-file bundle's members are parts of its PE host.
        self.archive_type.get_or_init(|| FileType::Pe);
        let guard = ExtractionGuard::with_budget(self.cancelled.clone(), self.budget.clone());
        let bundle = match super::dotnet_bundle::from_values(values) {
            Ok(Some(bundle)) => bundle,
            Ok(None) => return false,
            Err(error) => {
                guard.add_extraction_note(format!(".NET bundle manifest: {error:#}"));
                super::drain_extraction_notes(report, &guard);
                return false;
            }
        };
        for note in &bundle.notes {
            guard.add_extraction_note(note.clone());
        }
        if self.current_depth >= self.max_depth {
            // The PE holding this bundle is cached by content; at a shallower
            // depth its bundle members are analyzed.
            report
                .analysis_gaps
                .record(crate::types::AnalysisGap::NestingLimit);
            guard.add_extraction_note(".NET bundle: maximum archive depth reached".to_string());
            super::drain_extraction_notes(report, &guard);
            return true;
        }
        let start = std::time::Instant::now();
        let saved_tools = report.metadata.tools_used.clone();
        let mut window = MemberWindow::new(self, "memory .NET bundle");
        let fake_root = Path::new("/__cleave_bundle__");
        let mut total = 0u64;
        for entry in &bundle.entries {
            if self.is_cancelled() {
                guard.add_extraction_note(".NET bundle analysis cancelled".to_string());
                break;
            }
            if !guard.check_file_count() {
                break;
            }
            let Some(safe_path) = sanitize_entry_path(&entry.path, fake_root) else {
                guard.add_hostile_reason(HostileArchiveReason::PathTraversal(entry.path.clone()));
                continue;
            };
            // Analyze every occurrence, even identical or case-variant paths;
            // otherwise an inert first entry can conceal a later payload.
            let relative_path = posix_relative_path(&guard.claim_output_path(safe_path), fake_root);
            let limit = self.max_memory_file_size.min(MAX_FILE_SIZE);
            if entry.size > limit {
                guard.add_extraction_note(format!(
                    "{relative_path}: bundle member exceeds memory limit ({limit} bytes)"
                ));
                continue;
            }
            if entry.size > super::dotnet_bundle::MAX_BUNDLE_BYTES.saturating_sub(total) {
                guard.add_extraction_note(
                    ".NET bundle stopped at 512 MiB expanded byte cap".to_string(),
                );
                break;
            }
            // Charge declared output before decoding, including failures.
            total += entry.size;
            let file_data = match super::dotnet_bundle::read_member(data, &bundle, entry, limit) {
                Ok(bytes) => bytes,
                Err(error) => {
                    guard.add_extraction_note(format!("{relative_path}: {error:#}"));
                    continue;
                }
            };
            if !guard.check_bytes(file_data.len() as u64, &relative_path) {
                break;
            }
            let file_type =
                crate::analyzers::detect_file_type_from_data(Path::new(&relative_path), &file_data);
            let sha256 = calculate_sha256(&file_data);
            guard.record_member_metadata(super::guards::ExtractedMemberMetadata {
                archive_path: relative_path.clone(),
                entry_type: Some("regular".to_string()),
            });
            window.push(MemoryArchiveMember {
                relative_path,
                data: file_data.into(),
                file_type,
                sha256,
                container_kind: None,
                fileid: None,
            });
        }
        window.finalize(report, start, ".NET single-file bundle", saved_tools);
        if !report
            .metadata
            .tools_used
            .iter()
            .any(|tool| tool == "dotnet_bundle")
        {
            report.metadata.tools_used.push("dotnet_bundle".to_string());
        }
        super::merge_archive_member_metadata(report, guard.take_member_metadata());
        super::drain_extraction_notes(report, &guard);
        super::push_archive_hostile_findings(
            report,
            guard.take_reasons(),
            Path::new("bundle.exe"),
            "dotnet_bundle",
            false,
        );
        true
    }

    fn archive_member_analysis_skip_reason(
        &self,
        file_type: &FileType,
        path: &str,
    ) -> Option<&'static str> {
        if filefacts::package_context::has_named_reference_metadata(Path::new(path)) {
            return None;
        }
        if self
            .analysis_options
            .as_ref()
            .is_some_and(|opts| opts.all_files)
        {
            return None;
        }

        // Allow file types that carry identity-signal facts (Markdown
        // exposes `markdown.first_heading` / `markdown.github_repos[]`,
        // PkgInfo carries `Name:` / `Version:` headers). These are
        // technically `!is_program()` but the cross-file value
        // matchers depend on their values being reachable from
        // archive-scope evaluation.
        //
        // HTML is here for a stronger reason: `is_program()` excludes only
        // `Unknown | Html | Markdown | Odf`, and HTML is the one of those that
        // carries executable code. A `<script>` block is a JavaScript program
        // whether it arrives as `payload.js` or inlined in `index.html`, and
        // cleave ships a full HTML analyzer plus the `documents` trait group to
        // read it. Skipping HTML members meant an archive whose ENTIRE payload
        // is a web page analyzed as though it were empty: the npm-as-free-CDN
        // campaigns publish a package whose only file is `index.html` — a fake
        // Cloudflare "Just a moment" Turnstile page with an obfuscated
        // completion handler — and cleave reported only the `package.json`,
        // reaching none of the phishing traits that fire when the same file is
        // scanned directly. The same blind spot covers browser-extension
        // popups, `.crx`/`.xpi` UI pages, and HTML droppers stapled into a zip.
        if matches!(
            file_type,
            FileType::Markdown | FileType::PkgInfo | FileType::Html
        ) {
            return None;
        }

        if !file_type.is_analyzed() {
            return Some("non-program archive member and all_files is false");
        }

        None
    }

    /// Member YARA policy: the same as a standalone file's, see
    /// [`crate::engine::yara_skip_reason`].
    fn archive_member_yara_skip_reason(
        relative_path: &str,
        file_type: &FileType,
        size_bytes: usize,
    ) -> Option<&'static str> {
        crate::engine::yara_skip_reason(relative_path, *file_type, size_bytes)
    }

    fn archive_member_yara_filetypes(file_type: &FileType) -> Vec<&'static str> {
        file_type.yara_filetypes()
    }

    fn nested_archive_analyzer(&self, relative_path: &str) -> ArchiveAnalyzer {
        let nested_prefix = match &self.archive_path_prefix {
            Some(prefix) => format!("{}!{}", prefix, relative_path),
            None => relative_path.to_string(),
        };

        let mut nested = ArchiveAnalyzer::new()
            .with_depth(self.current_depth + 1)
            .with_archive_prefix(nested_prefix);
        nested.budget = self.budget.clone();

        nested = nested.with_engine(self.engine.clone());
        if let Some(ref engine) = self.yara_engine {
            nested = nested.with_yara_arc(engine.clone());
        }
        if !self.zip_passwords.is_empty() {
            nested = nested.with_zip_passwords_arc(self.zip_passwords.clone());
        }
        if let Some(ref flag) = self.cancelled {
            nested = nested.with_cancellation(flag.clone());
        }
        if let Some(ref opts) = self.analysis_options {
            nested = nested.with_analysis_options(opts.clone());
        }

        nested
    }

    /// Whether this archive's members should be analyzed in parallel.
    ///
    /// The top archive (`depth == 0`) fans its members across the rayon pool, so
    /// an idle scan worker steals member work via work-stealing — parallel when
    /// slots are free, effectively serial when they're not — which drains the
    /// long tail of a directory scan when only one big archive remains. Memory
    /// is not a reason to serialize here: a single top-level analysis has RAM to
    /// spare, and an embedding host bounds the memory of *concurrent* top-level analyses
    /// with its admission controller, not by streaming one member at a time.
    ///
    /// Nested archives (`depth >= 1`) fan out only
    /// for member-heavy batches: the most member-dense packages are
    /// containers in containers (src.rpm → tar, deb → data.tar), and a serial
    /// walk leaves one thread holding an indivisible chunk while the rest
    /// idle. Small nested archives (wheels, condas) stay serial, where fan-out
    /// costs more in scheduling and per-thread scanner caches than it saves.
    /// Work-stealing joins on the shared pool cannot deadlock, the `stacker`
    /// red zone absorbs stolen-frame stack growth, and the member window
    /// bounds in-flight bytes.
    pub(super) fn members_run_parallel(&self, member_count: usize) -> bool {
        // When sibling top-level files are already occupying independent
        // blocking workers, keep each archive's member walk on that worker.
        // Letting every one of 24 top-level archives enqueue an ordered member
        // fan-out into the same Rayon pool recreates the same head-of-line
        // starvation that the trait/AC/YARA guard prevents: producers from
        // later archives occupy the pool while each archive waits for an early
        // member before it can drain. A single top-level analysis still gets
        // the full pool, including its large nested containers.
        if !crate::rayon_nest::inner_work_parallel() {
            return false;
        }
        if self.current_depth == 0 {
            return true;
        }
        member_count >= NESTED_PARALLEL_MIN_MEMBERS
    }

    /// Whether a member whose single-flight is busy may wait for the owner.
    ///
    /// Only when this thread holds nothing another thread's rayon join is
    /// waiting for: the member must be a top-level one executed directly by
    /// the archive's own lane thread, with no member analysis already on
    /// this thread's stack. A job that was stolen — a member, or a trait
    /// chunk that led here through a nested payload — sits on top of some
    /// owner's join; parking there while that owner waits for it is the
    /// wait cycle a process dump showed as a multi-minute stall (owners
    /// asleep in `wait_until_cold`, their halves under a waiting frame).
    fn member_may_wait(&self) -> bool {
        self.current_depth == 0
            && !crate::rayon_nest::on_isolated_leaf_pool()
            && MEMBER_ANALYSIS_DEPTH.with(std::cell::Cell::get) == 0
            && rayon::current_thread_index()
                .is_some_and(|t| t == self.lane_thread.load(std::sync::atomic::Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests;
