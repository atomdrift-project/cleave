//! Core CapabilityMapper implementation.
//!
//! This module provides the main `CapabilityMapper` struct which:
//! - Loads capability definitions from YAML files
//! - Maps symbols to capability IDs
//! - Evaluates trait definitions and composite rules against analysis reports
//! - Provides platform and file type detection
//!
//! ## Module Organization
//!
//! The mapper is organized into focused submodules:
//!
//! - **builder**: Constructor methods (empty, new, with_platforms)
//! - **loader_directory**: Loading capabilities from directory of YAML files
//! - **loader_yaml**: Loading capabilities from single YAML file
//! - **lookup**: Query methods for finding traits and getting counts
//! - **evaluate_traits**: Atomic trait evaluation against analysis reports
//! - **evaluate_composites**: Composite rule evaluation
//! - **evaluate_merged**: Unified evaluation API combining traits + composites
//! - **imports**: Import finding generation and ecosystem detection
//! - **filters**: Low-value rule filtering
//! - **helpers**: Utility functions (file type detection, validation helpers)
//! - **prefilter**: String and symbol prefilter builders for trait evaluation

use std::sync::{Arc, OnceLock};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod absent_needle_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod byte_sweeps_tests;
#[cfg(test)]
mod compiled_text_tests;
mod content_signature;
#[cfg(test)]
mod proximity_offset_tests;
#[cfg(test)]
mod rule_shape_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod text_index_tests;
#[cfg(test)]
mod tiny_text_tests;

use crate::capabilities::indexes::{
    HexMatchIndex, LiteralMatchIndex, RawContentRegexIndex, StringMatchIndex, SymbolMatchIndex,
    TraitIndex,
};
#[cfg(test)]
use crate::composite_rules::TraitDefinition;
use crate::composite_rules::{FileType as RuleFileType, Platform};
use rayon::prelude::*;

/// The four match indexes, built together as a pure function of the mapper's
/// `trait_definitions` and `platforms`. Held behind a [`OnceLock`] so they are
/// built lazily on the first analysis that needs to match traits — see
/// [`CapabilityMapper::match_indexes`]. Building them recompiles thousands of
/// trait regexes (the dominant cold-start cost), so a scan that only evaluates
/// package composites or reads rule counts — e.g. a warm `pkg:`/`url` scan whose
/// analyses all hit the report cache — never pays for them.
#[derive(Debug)]
pub(super) struct MatchIndexes {
    /// Each trait's content signature, derived on first use (see
    /// [`CapabilityMapper::signature`]).
    signatures: Vec<OnceLock<content_signature::Requirement>>,
    pub(super) trait_index: TraitIndex,
    ast_kind_plans:
        parking_lot::RwLock<rustc_hash::FxHashMap<RuleFileType, Arc<evaluate_traits::AstKindPlan>>>,
    pub(super) path_inputs_by_type: parking_lot::RwLock<
        rustc_hash::FxHashMap<RuleFileType, Arc<[crate::composite_rules::PathInput]>>,
    >,
    /// `parent.type` values that at least one rule matches by value (not just
    /// `exists`). `None` means a rule uses a non-exact predicate on
    /// `parent.type`, so every parent type must stay distinct.
    pub(super) distinguished_parent_types: OnceLock<Option<rustc_hash::FxHashSet<Box<str>>>>,
    /// Every trait's string and symbol classification (exact, substr, regex,
    /// symbol), for the users that judge the whole rule set (`eval_flags`,
    /// `doomed_skip`). Built without automata: matching goes through
    /// [`CapabilityMapper::text_indexes`].
    pub(super) kinds: TextIndexes,
    pub(super) raw_content_regex_index: RawContentRegexIndex,
}

/// The string, symbol, literal, and hex match indexes, over every trait or over
/// one file type's (see [`CapabilityMapper::text_indexes`]).
#[derive(Debug)]
pub(super) struct TextIndexes {
    pub(super) string_match_index: StringMatchIndex,
    pub(super) symbol_match_index: SymbolMatchIndex,
    pub(super) literal_match_index: LiteralMatchIndex,
    pub(super) hex_match_index: HexMatchIndex,
}

impl TextIndexes {
    /// All four indexes over the on-platform traits `keep` accepts.
    fn build(
        traits: &store::RuleStore,
        platforms: &[Platform],
        keep: &(dyn Fn(usize) -> bool + Sync),
    ) -> Self {
        let started = std::time::Instant::now();
        let (string_match_index, (symbol_match_index, (literal_match_index, hex_match_index))) =
            rayon::join(
                || StringMatchIndex::build_filtered(traits, platforms, keep),
                || {
                    rayon::join(
                        || SymbolMatchIndex::build_filtered(traits, platforms, keep),
                        || {
                            rayon::join(
                                || LiteralMatchIndex::build_filtered(traits, platforms, keep),
                                || HexMatchIndex::build_filtered(traits, platforms, keep),
                            )
                        },
                    )
                },
            );
        tracing::debug!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "string, symbol, literal, and hex indexes built"
        );
        Self {
            string_match_index,
            symbol_match_index,
            literal_match_index,
            hex_match_index,
        }
    }
}

/// Where a mapper keeps its [`TextIndexes`]: one per file type for the first
/// [`MAX_TYPE_TEXT_INDEXES`] types a process meets, and one over every trait
/// for the types after them.
#[derive(Debug, Default)]
pub(super) struct TextIndexSlots {
    all: OnceLock<Arc<TextIndexes>>,
    /// A type's slot is claimed under the lock and filled outside it.
    by_type:
        parking_lot::RwLock<rustc_hash::FxHashMap<RuleFileType, Arc<OnceLock<Arc<TextIndexes>>>>>,
    /// The types [`CapabilityMapper::warm_text_indexes`] has been asked for.
    warmed: parking_lot::Mutex<rustc_hash::FxHashSet<RuleFileType>>,
}

/// Most file types a mapper indexes one by one; a type met after them reads
/// the index over every trait. A type's index holds about a fifth of every
/// trait's patterns (rules average ~5 types each), so it costs a fifth as much
/// to build and is cheaper to read. A package holds five to eight types
/// (code, manifests, text, scripts, the archive itself): at four, its fifth
/// type built the index over every trait, 0.2 CPU-seconds of a 9.8 s scan,
/// for one nested archive's handful of strings. A scan meeting more types
/// than this builds that index once and stops adding to what it holds.
const MAX_TYPE_TEXT_INDEXES: usize = 8;

impl MatchIndexes {
    /// Build all four indexes for `traits` filtered to `platforms`. `[Platform::All]`
    /// filters nothing, so this reproduces the previous eager construction exactly.
    ///
    /// The four are independent and built concurrently: one after another
    /// they were ~0.2 s of every one-file run.
    fn build(traits: &store::RuleStore, platforms: &[Platform]) -> Self {
        fn timed<T>(build: impl FnOnce() -> T) -> (T, u64) {
            let started = std::time::Instant::now();
            let built = build();
            (built, started.elapsed().as_millis() as u64)
        }
        let started = std::time::Instant::now();
        let (((raw_content_regex_index, raw_regex_ms), (trait_index, trait_ms)), (kinds, kinds_ms)) =
            rayon::join(
                || {
                    rayon::join(
                        || timed(|| RawContentRegexIndex::build_filtered(traits, platforms)),
                        || timed(|| TraitIndex::build_filtered(traits, platforms)),
                    )
                },
                || timed(|| TextIndexes::build(traits, platforms, &|_| false)),
            );
        tracing::debug!(
            raw_regex_ms,
            trait_ms,
            kinds_ms,
            total_ms = started.elapsed().as_millis() as u64,
            "match indexes built"
        );
        // Index builds are the only computers of pattern derivations; flush any
        // new ones so the next process starts warm.
        super::derivation_memo::persist();
        Self {
            signatures: (0..traits.trait_count()).map(|_| OnceLock::new()).collect(),
            ast_kind_plans: Default::default(),
            path_inputs_by_type: Default::default(),
            distinguished_parent_types: OnceLock::new(),
            trait_index,
            kinds,
            raw_content_regex_index,
        }
    }
}

/// Where an `unless:`-bearing definition lives, by position — a compact
/// stand-in for its condition list that avoids a self-referential borrow in
/// [`UnlessIndex`]. Positions stay valid for the mapper's lifetime: the
/// definition lists are never mutated after construction (clones copy them
/// wholesale, and `with_platforms` only filters at index-build time).
#[derive(Clone, Copy, Debug)]
pub(super) enum UnlessSource {
    Trait(usize),
    Composite(usize),
}

/// Lookup tables for retroactive `unless:` suppression, a pure function of
/// the definition lists (platforms don't apply here — the old linear build
/// ignored them too). See `evaluate_merged.rs` for how findings resolve
/// through these. `by_id` maps a qualified definition ID to its
/// `unless:`-bearing definition, an override of an engine-emitted finding
/// included. Replaces per-finding scans over every definition that dominated
/// large-archive scans.
#[derive(Debug, Default)]
pub(super) struct UnlessIndex {
    pub(super) by_id: rustc_hash::FxHashMap<String, UnlessSource>,
    /// Qualified IDs of `unless:`-bearing rules whose `downgrade:` opts into
    /// `Parent` or `FileOrParent` scope. Populated once per mapper; replaces a
    /// full scan over every loaded rule on every archive container pass.
    pub(super) parent_scoped_unless: std::sync::OnceLock<rustc_hash::FxHashSet<String>>,
}

impl UnlessIndex {
    /// Its canonical table form: `(id, is composite, index)` sorted by id.
    pub(super) fn to_table(&self) -> Vec<(String, bool, usize)> {
        let mut entries: Vec<(String, bool, usize)> = self
            .by_id
            .iter()
            .map(|(id, source)| match *source {
                UnlessSource::Trait(idx) => (id.clone(), false, idx),
                UnlessSource::Composite(idx) => (id.clone(), true, idx),
            })
            .collect();
        entries.sort_unstable();
        entries
    }

    pub(super) fn from_table(table: Vec<(String, bool, usize)>) -> Self {
        let by_id = table
            .into_iter()
            .map(|(id, composite, idx)| {
                let source = if composite {
                    UnlessSource::Composite(idx)
                } else {
                    UnlessSource::Trait(idx)
                };
                (id, source)
            })
            .collect();
        Self {
            by_id,
            parent_scoped_unless: std::sync::OnceLock::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

/// Static atomic-trait worklist for one `(file_type, dependent_only)` pair,
/// plus a reverse `trait_idx -> position` map on dependent passes so fixed-point
/// rescans intersect nominated indices in `O(|nominated|)` while preserving order,
/// and dense L1-resident gate bitsets so per-file filtering evaluates 64 traits
/// per bitwise word instead of branching per trait.
#[derive(Debug, Default)]
pub(super) struct TraitWorklist {
    pub(super) indices: Vec<usize>,
    pub(super) positions: rustc_hash::FxHashMap<u32, u32>,
    pub(super) all_bits: crate::capabilities::indexes::TraitBitSet,
    pub(super) exact_gated: crate::capabilities::indexes::TraitBitSet,
    pub(super) substr_gated: crate::capabilities::indexes::TraitBitSet,
    pub(super) regex_gated: crate::capabilities::indexes::TraitBitSet,
    pub(super) symbol_gated: crate::capabilities::indexes::TraitBitSet,
    pub(super) literal_gated: crate::capabilities::indexes::TraitBitSet,
    pub(super) hex_gated: crate::capabilities::indexes::TraitBitSet,
    pub(super) raw_only_gated: crate::capabilities::indexes::TraitBitSet,
    pub(super) raw_or_text_gated: crate::capabilities::indexes::TraitBitSet,
    pub(super) non_ascii_raw_only: crate::capabilities::indexes::TraitBitSet,
    pub(super) non_ascii_raw_or_text: crate::capabilities::indexes::TraitBitSet,
}

impl std::ops::Deref for TraitWorklist {
    type Target = [usize];

    fn deref(&self) -> &[usize] {
        &self.indices
    }
}

/// Reverse lookup from newly-added finding IDs (exact, directory prefix, or
/// short leaf name — mirroring `finding_could_affect_ref`) to the dependent
/// atomic trait indices that reference them.
#[derive(Debug, Default)]
pub(super) struct DependentTraitRefIndex {
    exact: rustc_hash::FxHashMap<String, Vec<u32>>,
    short: rustc_hash::FxHashMap<String, Vec<u32>>,
    dir: rustc_hash::FxHashMap<String, Vec<u32>>,
}

impl DependentTraitRefIndex {
    fn build(rules: &store::RuleStore) -> Self {
        let mut index = Self::default();
        for (idx, t) in rules.loaded_traits() {
            #[allow(clippy::cast_possible_truncation)]
            let idx_u32 = idx as u32;
            for raw_ref in t.trait_ref_ids() {
                let r = raw_ref.trim_end_matches('/');
                index.exact.entry(r.to_owned()).or_default().push(idx_u32);
                if !r.contains("::") {
                    if !r.contains('/') {
                        index.short.entry(r.to_owned()).or_default().push(idx_u32);
                    } else {
                        index.dir.entry(r.to_owned()).or_default().push(idx_u32);
                    }
                }
            }
        }
        for map in [&mut index.exact, &mut index.short, &mut index.dir] {
            for list in map.values_mut() {
                list.sort_unstable();
                list.dedup();
            }
        }
        index
    }

    pub(super) fn nominated_by(
        &self,
        changed: &[crate::types::Istr],
    ) -> rustc_hash::FxHashSet<u32> {
        let mut out = rustc_hash::FxHashSet::default();
        for f_istr in changed {
            let f = f_istr.as_str();
            if let Some(hits) = self.exact.get(f) {
                out.extend(hits.iter().copied());
            }
            for pos in memchr::memchr2_iter(b'/', b':', f.as_bytes()) {
                let prefix = &f[..pos];
                if !prefix.is_empty()
                    && prefix.contains('/')
                    && !prefix.contains("::")
                    && let Some(hits) = self.dir.get(prefix)
                {
                    out.extend(hits.iter().copied());
                }
                let suffix = &f[pos + 1..];
                if !suffix.is_empty()
                    && !suffix.contains('/')
                    && !suffix.contains("::")
                    && let Some(hits) = self.short.get(suffix)
                {
                    out.extend(hits.iter().copied());
                }
            }
        }
        out
    }
}

/// Composite-rule indices that pass the static (platform, file-type) gates
/// for one file type, split by `has_negative_conditions`.
#[derive(Debug, Default)]
pub(super) struct CompositeTypeLists {
    pub(super) positive: Vec<u32>,
    pub(super) negative: Vec<u32>,
    pub(super) positive_bits: super::indexes::TraitBitSet,
    pub(super) negative_bits: super::indexes::TraitBitSet,
    // Container passes must keep file-local legs separate from pooled member legs.
    local: Vec<u32>,
    pooled_positive: Vec<u32>,
    pooled_negative: Vec<u32>,
}

/// Maps symbols (function names, library calls) to capability IDs
/// Also supports trait definitions and composite rules that combine traits
#[derive(Clone, Debug)]
pub struct CapabilityMapper {
    /// Every rule, by load-order index (see [`store`]).
    pub(crate) rules: store::RuleStore,
    /// The four trait match indexes, built lazily on the first analysis (see
    /// [`Self::match_indexes`]). `Arc` so a cloned mapper — the analyzers clone
    /// it per file — shares a single build rather than repeating it.
    pub(super) indexes: Arc<OnceLock<MatchIndexes>>,
    /// Retroactive `unless:` suppression tables, built lazily on first use
    /// and, like `indexes`, shared across per-file mapper clones.
    pub(super) unless_index: Arc<OnceLock<UnlessIndex>>,
    /// The string and symbol match indexes, built lazily per file type or
    /// over every trait (see [`Self::text_indexes`]), shared across clones.
    pub(super) text_indexes: Arc<TextIndexSlots>,
    /// Lowercased `<filename>::` sibling basenames referenced by any loaded
    /// rule's kv paths, computed once on first use. The member-retention
    /// gate reads this to decide which members must keep their flattened
    /// `kv` after folding (see `shared_resources`).
    pub(super) kv_sibling_basenames: Arc<OnceLock<std::collections::BTreeSet<String>>>,
    /// The texts the loaded rules seek under a key (`key:` on a trait's
    /// `type: encoded`), built on first use and shared across clones.
    pub(super) keyed_texts: Arc<OnceLock<crate::capabilities::keyed_text::KeyedTexts>>,
    /// Index of every trait id the loaded rules can reference (exact,
    /// short-suffix, or directory-prefix — mirroring `eval_trait`), computed
    /// once on first use. The member-fold early strip keeps any finding this
    /// index can reach.
    pub(super) trait_ref_index: Arc<OnceLock<TraitRefIndex>>,
    pub(super) path_inputs: Arc<OnceLock<Vec<crate::composite_rules::PathInput>>>,
    /// Like `trait_ref_index`, but restricted to rules that can evaluate at
    /// container (archive) scope — `for:` containing `all` or any
    /// archive-family type. Container-scope evaluation is the only rule pass
    /// that runs AFTER the member fold, over the folded member findings; a
    /// folded member finding this index can reach must keep its evidence
    /// (offsets feed `near_bytes`, values/counts feed conditions). Everything
    /// else is safe to slim at fold.
    pub(super) container_ref_index: Arc<OnceLock<TraitRefIndex>>,
    /// Skip `eval_raw` for a component/baseline whose every file-scope
    /// consumer composite is already unsatisfiable on this file.
    pub(super) doomed_skip: Arc<OnceLock<doomed_skip::DoomedSkipIndex>>,
    /// Composite-rule id → index into `composite_rules`, built once on first
    /// downgrade re-evaluation and shared across per-file mapper clones. The
    /// reeval paths run once per file (and once per archive member in the
    /// container phase), so rebuilding this map there dominated small-member
    /// corpora.
    pub(super) composite_id_index: Arc<OnceLock<rustc_hash::FxHashMap<String, usize>>>,
    /// Per-trait static evaluation flags (index-aligned bitmask; see
    /// `trait_eval_flags`): the per-(trait x member) closure previously
    /// re-derived these with deep `matches!` walks and five hash-set probes
    /// per trait per member.
    pub(super) trait_eval_flags: Arc<OnceLock<Vec<u16>>>,
    /// The atomic producers whose evidence can reach a proximity constraint
    /// (see [`Self::proximity_ref_index`]), built once or seeded from tables.
    pub(super) proximity_refs: Arc<OnceLock<TraitRefIndex>>,
    /// Queries used only as boolean tests can stop after their first match.
    /// Shared query text must satisfy the strongest consumer's requirements.
    pub(super) boolean_ast_queries: Arc<OnceLock<rustc_hash::FxHashSet<String>>>,
    /// Atomic-trait work lists per (file type, dependent) pass: applicable
    /// indices additionally filtered by `Condition::can_match_file_type` and
    /// `has_trait_dependency` — all static per (mapper, file type), but
    /// previously recomputed per member per pass, with `has_trait_dependency`
    /// walking each trait's unless/downgrade lists every time.
    pub(super) trait_worklists:
        Arc<parking_lot::RwLock<rustc_hash::FxHashMap<(RuleFileType, bool), Arc<TraitWorklist>>>>,
    /// Reverse index from finding IDs / prefixes / short names to dependent
    /// trait indices, built once for fixed-point rescans.
    pub(super) trait_ref_ids_memo: Arc<OnceLock<DependentTraitRefIndex>>,
    /// Composite-rule work lists per file type: indices of rules whose
    /// platform and file-type gates can pass, split positive/negative
    /// (`has_negative_conditions`). Those three gates are static per
    /// (mapper, file type); testing them per (rule x member) was a measured
    /// leaf on many-member archives. Memoized here and shared across the
    /// per-file mapper clones, like the other lazy indexes.
    pub(super) composite_worklists:
        Arc<parking_lot::RwLock<rustc_hash::FxHashMap<RuleFileType, Arc<CompositeTypeLists>>>>,
    /// Path/basename traits with resolved needles and an any-of atom gate for
    /// their regexes (see `evaluate_basename_traits_for_entries`), built once.
    pub(super) path_trait_index: Arc<OnceLock<evaluate_composites::PathTraitIndex>>,
    /// Required trait references that can nominate a composite for evaluation.
    composite_ref_gate: Arc<OnceLock<evaluate_composites::CompositeRefGate>>,
    /// Maps trait ID -> index in trait_definitions
    #[allow(dead_code)]
    pub(super) trait_id_map: TraitIdMap,
    /// Platform filter(s) for rule evaluation (default: [All])
    pub(super) platforms: Vec<Platform>,
    /// Warn threshold for slow rule evaluation in milliseconds (default: 4000)
    pub(super) slow_rule_ms: u64,
    /// Fingerprint of the traits this mapper was built from, mixed with the
    /// binary's identity — i.e. the analysis-cache revision under which every
    /// result this mapper produces must be stored.
    ///
    /// Pinned at load rather than read from the process-global traits scan at
    /// store time, because the two can disagree. `reload_capability_mapper`
    /// (the `/reload` endpoint, scan's periodic renewal task) drops the
    /// memoized fingerprint and installs a new mapper while analyses are still
    /// in flight; a report evaluated against the *old* rules would then be
    /// written under the *new* rules' fingerprint and served to later scans as
    /// though the update had been applied to it. Carrying the revision on the
    /// mapper makes "the rules used" and "the key stored under" the same fact.
    ///
    /// `0` means "no traits" — [`Self::empty`], including the
    /// `CLEAVE_SKIP_TRAITS` mapper — which is distinct from any loaded tree.
    pub(super) traits_revision: i64,
    /// During rule-performance validation, the AST queries timed one at a
    /// time; the shared batch answers every other, as in a scan. `None`
    /// times every query. Read only while validation measures (see
    /// `Self::measuring_only`).
    pub(super) measured_ast_queries: Option<Arc<rustc_hash::FxHashSet<String>>>,
}

/// Every trait id the loaded rule set can reference through a
/// `type: trait` condition, split by `eval_trait`'s three match modes:
/// exact ids, short names (matched against a finding id's final segment),
/// and directory prefixes (matched against a finding id's `/`-and-`::`
/// boundary prefixes). `possibly_referenced` answers "could any rule ever
/// match this finding id" in a handful of hash probes — a conservative
/// superset of what actually fires, which is exactly what the early strip
/// needs to be output-identical.
#[derive(Debug, Default)]
pub(crate) struct TraitRefIndex {
    exact: rustc_hash::FxHashSet<String>,
    short: rustc_hash::FxHashSet<String>,
    dirs: rustc_hash::FxHashSet<String>,
}

/// Drop `Exception` traits no other rule can reach. An exception exists purely
/// to be consumed from an `unless:`/`downgrade:` clause and is, per TAXONOMY,
/// "never emitted to JSON, the CLI, the web UI, or differential analysis" — so
/// one that nothing references can never affect output, and evaluating it
/// against every member of every archive is pure waste.
///
/// `Component` and `Baseline` are deliberately *not* droppable, though they
/// look like the bigger prize. TAXONOMY specifies both as user-visible —
/// baseline is "always present in JSON, the web UI, and differential
/// analysis", and the visibility caveat says the same of component — and they
/// do reach `report.findings`, which is the JSON/API surface; only terminal
/// rendering de-emphasizes them. Dropping them also makes a mis-tiered trait
/// silently undetectable, and tiers are not reliable enough to bet detection
/// on: sampling the traits this once removed turned up privilege operations
/// (`cap-set-proc`), code-signing chains, and PE hardening flags labeled
/// baseline, all of which TAXONOMY's `notable` row names explicitly.
///
/// Runs to a fixpoint: dropping an exception also drops the references *it*
/// made, which can strand further exceptions.
pub(crate) fn drop_unreferenced_support_rules(
    trait_definitions: &mut Vec<crate::composite_rules::TraitDefinition>,
    composite_rules: &[crate::composite_rules::CompositeTrait],
) {
    use crate::types::core::Criticality;
    let mut dropped_exception = 0usize;
    loop {
        let mut raw = std::collections::BTreeSet::new();
        for t in trait_definitions.iter() {
            t.r#if.collect_trait_refs(&mut raw);
            for c in t.unless.iter().flatten() {
                c.collect_trait_refs(&mut raw);
            }
            if let Some(d) = &t.downgrade {
                d.collect_trait_refs(&mut raw);
            }
        }
        for r in composite_rules {
            for c in r
                .all
                .iter()
                .flatten()
                .chain(r.any.iter().flatten())
                .chain(r.unless.iter().flatten())
            {
                c.collect_trait_refs(&mut raw);
            }
            if let Some(d) = &r.downgrade {
                d.collect_trait_refs(&mut raw);
            }
        }
        let idx = TraitRefIndex::build(raw);
        let before = trait_definitions.len();
        trait_definitions.retain(|t| {
            if t.crit != Criticality::Exception || idx.possibly_referenced(&t.id) {
                return true;
            }
            dropped_exception += 1;
            false
        });
        if trait_definitions.len() == before {
            break;
        }
    }
    if dropped_exception > 0 {
        tracing::info!(
            remaining = trait_definitions.len(),
            "dropped {dropped_exception} unreferenced exception rules",
        );
    }
}

impl TraitRefIndex {
    /// Its canonical table form: each set sorted.
    pub(super) fn to_table(&self) -> tables::RefTable {
        let sorted = |set: &rustc_hash::FxHashSet<String>| {
            let mut ids: Vec<String> = set.iter().cloned().collect();
            ids.sort_unstable();
            ids
        };
        tables::RefTable {
            exact: sorted(&self.exact),
            short: sorted(&self.short),
            dirs: sorted(&self.dirs),
        }
    }

    pub(super) fn from_table(table: tables::RefTable) -> Self {
        Self {
            exact: table.exact.into_iter().collect(),
            short: table.short.into_iter().collect(),
            dirs: table.dirs.into_iter().collect(),
        }
    }

    fn build(raw: std::collections::BTreeSet<String>) -> Self {
        let mut idx = Self::default();
        idx.extend(raw);
        idx
    }

    fn extend(&mut self, ids: impl IntoIterator<Item = String>) {
        for id in ids {
            if id.contains("::") {
                self.exact.insert(id);
            } else if id.contains('/') {
                // Directory refs also match exactly (legacy flat ids).
                self.dirs.insert(id.clone());
                self.exact.insert(id);
            } else {
                self.short.insert(id);
            }
        }
    }

    /// Whether any loaded rule's trait reference can match `id`.
    pub(crate) fn possibly_referenced(&self, id: &str) -> bool {
        if self.exact.contains(id) {
            return true;
        }
        // Short refs match the final segment (after the last `::`, else the
        // last `/`).
        let last = id
            .rsplit_once("::")
            .map_or(id, |(_, v)| v)
            .rsplit('/')
            .next()
            .unwrap_or(id);
        if self.short.contains(last) {
            return true;
        }
        // Directory refs match any boundary prefix: `a/b` reaches `a/b::x`
        // and `a/b/x`.
        if let Some((base, _)) = id.split_once("::")
            && self.dirs.contains(base)
        {
            return true;
        }
        let mut pos = 0;
        while let Some(off) = id[pos..].find('/') {
            let boundary = pos + off;
            if self.dirs.contains(&id[..boundary]) {
                return true;
            }
            pos = boundary + 1;
        }
        false
    }
}

impl CapabilityMapper {
    /// The content signature of trait `idx`, derived on first use: deriving
    /// one parses the trait's regex, and a run that analyzes one file reads
    /// only its type's traits, a fraction of the ~100k.
    fn signature(&self, idx: usize) -> &content_signature::Requirement {
        self.match_indexes().signatures[idx]
            .get_or_init(|| content_signature::Requirement::of(self.rules.trait_def(idx)))
    }

    /// The match indexes, built on first use from `trait_definitions`+`platforms`.
    ///
    /// Only the trait-matching (analysis) path calls this; composite evaluation
    /// and rule-count queries do not, so a scan whose analyses all hit the report
    /// cache never builds them.
    ///
    /// The build deliberately runs *before* the `OnceLock` is touched.
    /// [`MatchIndexes::build`] fans out across the global rayon pool, and every
    /// rayon worker that reaches trait matching calls this function — so holding
    /// the cell across the build parks the whole pool on it and starves the very
    /// workers the build is waiting for.
    ///
    /// Forcing the first build off the rayon pool is *not* sufficient on its own:
    /// an off-pool winner still needs a free worker to finish, and a pool already
    /// parked on this cell can never provide one. That is the production deadlock
    /// this shape prevents — a traits reload republishes an unwarmed mapper
    /// mid-scan, so the first build routinely lands mid-flight rather than at
    /// startup, with the pool already saturated.
    ///
    /// Cost: callers racing the first build each build their own copy and all but
    /// one discards it — redundant CPU in a narrow window, in exchange for a shape
    /// in which no thread ever waits on another thread's build. `warm_indexes`
    /// collapses that window for callers that know they are about to fan out.
    pub(super) fn match_indexes(&self) -> &MatchIndexes {
        // Fast path: already built.
        if let Some(built) = self.indexes.get() {
            return built;
        }
        let built = MatchIndexes::build(&self.rules, &self.platforms);
        // The closure only moves an already-built value, so a racing caller
        // blocks for a move rather than for a multi-second parallel build.
        self.indexes.get_or_init(|| built)
    }

    /// Index-aligned static per-trait evaluation flags. Bits mirror the
    /// predicates in `evaluate_traits_filtered_with_cache`'s per-trait
    /// closure exactly — keep the two in lockstep.
    pub(super) fn trait_eval_flags(&self) -> &[u16] {
        if let Some(flags) = self.trait_eval_flags.get() {
            return flags;
        }
        // Built before the cell is touched, as in `match_indexes`: it fans out.
        let flags = self.eval_flags(self.proximity_ref_index());
        self.trait_eval_flags.get_or_init(|| flags)
    }

    /// [`Self::trait_eval_flags`] given the proximity index, across the pool:
    /// one pass over ~100k traits.
    fn eval_flags(&self, proximity_refs: &TraitRefIndex) -> Vec<u16> {
        use crate::composite_rules::{Condition, RawQuery, TextQuery};
        let indexes = self.match_indexes();
        let computed: Vec<(usize, u16)> = self
            .rules
            .par_loaded_traits()
            .map(|(idx, t)| {
                let mut bits: u16 = 0;
                let needs_locations = proximity_refs.possibly_referenced(&t.id);
                if needs_locations {
                    bits |= flags::NEEDS_LOCATIONS;
                }
                let counts_plain = !needs_locations
                    && t.count_min.unwrap_or(1) == 1
                    && t.count_max.is_none()
                    && t.per_kb_min.is_none()
                    && t.per_kb_max.is_none();
                let no_location = |q: &TextQuery| {
                    q.section.is_none()
                        && q.offset.is_none()
                        && q.offset_range.is_none()
                        && q.section_offset.is_none()
                        && q.section_offset_range.is_none()
                };
                if t.downgrade.is_none()
                    && counts_plain
                    && matches!(&t.r#if, Condition::Text(q) if q.exact.is_some() && no_location(q))
                {
                    bits |= flags::SIMPLE_EXACT;
                }
                if t.downgrade.is_none()
                    && counts_plain
                    && matches!(&t.r#if, Condition::Text(q) if q.substr.is_some() && no_location(q))
                {
                    bits |= flags::SIMPLE_SUBSTR;
                }
                if indexes.kinds.string_match_index.is_exact_trait(idx) {
                    bits |= flags::IDX_EXACT;
                }
                if indexes.kinds.string_match_index.is_substr_trait(idx) {
                    bits |= flags::IDX_SUBSTR;
                }
                if indexes.kinds.string_match_index.is_regex_trait(idx) {
                    bits |= flags::IDX_REGEX;
                }
                if indexes.kinds.symbol_match_index.is_symbol_trait(idx) {
                    bits |= flags::IDX_SYMBOL;
                }
                if indexes.kinds.literal_match_index.is_indexed_trait(idx) {
                    bits |= flags::IDX_LITERAL;
                }
                if indexes.kinds.hex_match_index.is_indexed_trait(idx) {
                    bits |= flags::IDX_HEX;
                }
                match &t.r#if {
                    Condition::Raw(RawQuery { regex: Some(_), .. })
                    | Condition::Raw(RawQuery { word: Some(_), .. })
                    | Condition::Raw(RawQuery {
                        substr: Some(_), ..
                    })
                    | Condition::Raw(RawQuery { exact: Some(_), .. }) => {
                        bits |= flags::CONTENT_RAW;
                    }
                    Condition::Text(TextQuery { regex: Some(_), .. })
                    | Condition::Text(TextQuery { word: Some(_), .. })
                    | Condition::Text(TextQuery {
                        substr: Some(_), ..
                    })
                    | Condition::Text(TextQuery { exact: Some(_), .. }) => {
                        bits |= flags::CONTENT_TEXT;
                    }
                    _ => {}
                }
                if indexes.raw_content_regex_index.is_indexed_trait(idx) {
                    bits |= flags::RAW_INDEXED;
                }
                if t.count_min.is_some()
                    || t.count_max.is_some()
                    || t.per_kb_min.is_some()
                    || t.per_kb_max.is_some()
                {
                    bits |= flags::NEEDS_COUNT;
                }
                if t.requires_non_ascii() {
                    bits |= flags::REQUIRES_NON_ASCII;
                }
                if matches!(
                    &t.r#if,
                    Condition::Text(TextQuery {
                        encoding: Some(crate::composite_rules::condition::TextEncodingScope::None),
                        ..
                    })
                ) {
                    bits |= flags::TEXT_ENCODING_NONE;
                }
                (idx, bits)
            })
            .collect();
        // Index-aligned; a trait a subset store does not hold is never
        // evaluated, so its flags are never read.
        let mut flags = vec![0; self.rules.trait_count()];
        for (idx, bits) in computed {
            flags[idx] = bits;
        }
        flags
    }

    /// Build what the first analysis needs, concurrently: the match indexes,
    /// the doomed-skip, composite-id and `unless:` indexes, and the
    /// evaluation flags with the proximity index they derive from. Left lazy,
    /// each is built serially inside the first evaluation, ~0.3 s of a
    /// one-file run.
    ///
    /// A no-op once they exist, so a warm caller never queues behind a busy
    /// pool. Rayon work runs outside every `OnceLock` initializer: a worker
    /// that steals work while it initializes a cell could re-enter it.
    pub(crate) fn warm_for_analysis(&self) {
        if self.trait_eval_flags.get().is_some()
            && self.doomed_skip.get().is_some()
            && self.composite_id_index.get().is_some()
            && self.unless_index.get().is_some()
        {
            return;
        }
        self.warm(None);
    }

    /// [`Self::warm_for_analysis`] plus what an analysis of `file_type` needs
    /// first: its string, symbol and raw-content indexes and the composite
    /// reference gate, all built beside the rest. The rule loader runs this
    /// while the analysis reads and parses, so the analysis does not build
    /// them itself once the rules arrive.
    /// Whether this mapper holds one file type's rules only (see `store`).
    pub(crate) fn is_subset(&self) -> bool {
        self.rules.is_subset()
    }

    /// Whether a run on this one-type mapper reached past it, so that its
    /// results must be discarded and computed again with every rule.
    pub(crate) fn subset_incomplete(&self) -> bool {
        self.rules.is_subset() && self.rules.incomplete()
    }

    pub(crate) fn warm_for_file(&self, file_type: RuleFileType) {
        self.warm(Some(file_type));
    }

    fn warm(&self, file_type: Option<RuleFileType>) {
        if let Some(file_type) = file_type {
            self.rules.note_file_type(file_type);
        }
        let started = std::time::Instant::now();
        let ((), proximity) = rayon::join(
            || {
                rayon::join(
                    || {
                        let indexes = self.match_indexes();
                        if let Some(file_type) = file_type {
                            rayon::join(
                                || indexes.raw_content_regex_index.warm_type(&file_type),
                                || {
                                    for dependent_only in [false, true] {
                                        self.trait_worklist(file_type, dependent_only)
                                            .par_iter()
                                            .for_each(|&idx| {
                                                self.signature(idx);
                                            });
                                    }
                                },
                            );
                        }
                    },
                    || {
                        rayon::join(
                            || {
                                self.doomed_skip_index();
                            },
                            || {
                                if let Some(file_type) = file_type {
                                    rayon::join(
                                        || {
                                            self.text_indexes(file_type);
                                        },
                                        || {
                                            self.composite_ref_gate.get_or_init(|| {
                                                evaluate_composites::CompositeRefGate::build(
                                                    self.rules.all_composites(),
                                                )
                                            });
                                        },
                                    );
                                }
                            },
                        );
                    },
                );
            },
            || {
                let ((), proximity) = rayon::join(
                    || {
                        self.composite_id_index();
                        self.unless_index();
                    },
                    || {
                        self.trait_eval_flags
                            .get()
                            .is_none()
                            .then(|| self.proximity_ref_index())
                    },
                );
                proximity
            },
        );
        if let Some(proximity) = proximity {
            let flags = self.eval_flags(proximity);
            self.trait_eval_flags.get_or_init(|| flags);
        }
        tracing::debug!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "analysis indexes warmed"
        );
    }

    /// Find atomic producers whose evidence can reach a proximity constraint.
    /// Follow positive references through aliases and intermediate composites;
    /// directory refs are conservative, and cycles terminate at the fixed point.
    ///
    /// Each rule's references are collected once, and only rules that make
    /// references are probed: a pass adds the references of every rule the
    /// index newly reaches, until a pass reaches none. Rebuilding the index from
    /// all ~53k references and re-collecting every reached rule's references on
    /// each of ~10 passes cost ~0.45 s, serially, in every process that
    /// evaluated a trait.
    pub(super) fn proximity_ref_index(&self) -> &TraitRefIndex {
        if let Some(built) = self.proximity_refs.get() {
            return built;
        }
        // Built before the cell is touched, as in `match_indexes`: it fans out.
        let built = self.build_proximity_ref_index();
        self.proximity_refs.get_or_init(|| built)
    }

    /// Builds [`Self::proximity_ref_index`].
    fn build_proximity_ref_index(&self) -> TraitRefIndex {
        use std::collections::BTreeSet;
        let t0 = std::time::Instant::now();
        // Each rule's references, read across the pool: `near:` composites'
        // seed the index, every other rule's wait to be reached.
        let composites: Vec<(bool, &str, BTreeSet<String>)> = self
            .rules
            .all_composites()
            .par_iter()
            .map(|rule| {
                let mut refs = BTreeSet::new();
                for condition in rule.all.iter().flatten().chain(rule.any.iter().flatten()) {
                    condition.collect_trait_refs(&mut refs);
                }
                let near = rule.near_bytes.is_some() || rule.near_lines.is_some();
                (near, rule.id.as_str(), refs)
            })
            .filter(|(_, _, refs)| !refs.is_empty())
            .collect();
        let atoms: Vec<(&str, BTreeSet<String>)> = self
            .rules
            .all_traits()
            .par_iter()
            .filter_map(|atom| {
                let mut refs = BTreeSet::new();
                atom.r#if.collect_trait_refs(&mut refs);
                (!refs.is_empty()).then_some((atom.id.as_str(), refs))
            })
            .collect();
        let mut seeds = BTreeSet::new();
        let mut unreached = Vec::with_capacity(composites.len() + atoms.len());
        for (near, id, refs) in composites {
            if near {
                seeds.extend(refs);
            } else {
                unreached.push((id, refs));
            }
        }
        unreached.extend(atoms);

        let mut index = TraitRefIndex::build(seeds);
        let mut passes = 0;
        loop {
            passes += 1;
            // Probed across the pool, then joined in order: a pass reaches
            // the same rules either way, and the index only grows.
            let reached: Vec<bool> = unreached
                .par_iter()
                .map(|(id, _)| index.possibly_referenced(id))
                .collect();
            let before = unreached.len();
            let mut reached = reached.into_iter();
            unreached.retain_mut(|(_, refs)| {
                if reached.next() != Some(true) {
                    return true;
                }
                index.extend(std::mem::take(refs));
                false
            });
            if unreached.len() == before {
                tracing::debug!(
                    passes,
                    unreached = before,
                    elapsed_ms = t0.elapsed().as_millis() as u64,
                    "proximity ref index built"
                );
                return index;
            }
        }
    }

    /// Atomic-trait work list for `(file_type, dependent_only)`: applicable
    /// indices whose `if:` can match the file type and whose dependency class
    /// matches the pass. Mirrors the filter at the top of
    /// `evaluate_traits_filtered_with_cache`, which must stay in lockstep.
    pub(super) fn trait_worklist(
        &self,
        file_type: RuleFileType,
        dependent_only: bool,
    ) -> Arc<TraitWorklist> {
        self.rules.note_file_type(file_type);
        let key = (file_type, dependent_only);
        if let Some(hit) = self.trait_worklists.read().get(&key) {
            return Arc::clone(hit);
        }
        let applicable: Vec<usize> = self
            .match_indexes()
            .trait_index
            .applicable(&file_type)
            .into_indices_static()
            .collect();
        let indices: Vec<usize> = applicable
            .into_iter()
            .filter(|&idx| {
                let t = self.rules.trait_def(idx);
                t.r#if.can_match_file_type(&file_type)
                    && t.has_trait_dependency() == dependent_only
                    // Platform gate folded here too: the evaluation context's
                    // platforms are always this mapper's `self.platforms`, so
                    // the per-evaluation `platforms_intersect` check in
                    // `TraitDefinition::evaluate` is static per trait.
                    && crate::composite_rules::platforms_intersect(
                        &t.platforms,
                        &self.platforms,
                    )
            })
            .collect();
        let positions = if dependent_only {
            indices
                .iter()
                .enumerate()
                .map(|(pos, &idx)| {
                    #[allow(clippy::cast_possible_truncation)]
                    (idx as u32, pos as u32)
                })
                .collect()
        } else {
            rustc_hash::FxHashMap::default()
        };
        let num_traits = self.rules.trait_count();
        let eval_flags = self.trait_eval_flags();
        let mut all_bits = crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut exact_gated = crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut substr_gated = crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut regex_gated = crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut symbol_gated = crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut literal_gated =
            crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut hex_gated = crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut raw_only_gated =
            crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut raw_or_text_gated =
            crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut non_ascii_raw_only =
            crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        let mut non_ascii_raw_or_text =
            crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        for &idx in &indices {
            all_bits.insert(idx);
            let tf = eval_flags[idx];
            if tf & flags::IDX_EXACT != 0 {
                exact_gated.insert(idx);
            }
            if tf & flags::IDX_SUBSTR != 0 {
                substr_gated.insert(idx);
            }
            if tf & flags::IDX_REGEX != 0 {
                regex_gated.insert(idx);
            }
            if tf & flags::IDX_SYMBOL != 0 {
                symbol_gated.insert(idx);
            }
            if tf & flags::IDX_LITERAL != 0 {
                literal_gated.insert(idx);
            }
            if tf & flags::IDX_HEX != 0 {
                hex_gated.insert(idx);
            }
            let raw_content = tf & flags::CONTENT_RAW != 0;
            let raw_or_text = raw_content || (tf & flags::CONTENT_TEXT != 0);
            if tf & flags::RAW_INDEXED != 0 {
                if raw_content {
                    raw_only_gated.insert(idx);
                }
                if raw_or_text {
                    raw_or_text_gated.insert(idx);
                }
            }
            if tf & flags::REQUIRES_NON_ASCII != 0 {
                if raw_content {
                    non_ascii_raw_only.insert(idx);
                }
                if raw_or_text {
                    non_ascii_raw_or_text.insert(idx);
                }
            }
        }
        let arc = Arc::new(TraitWorklist {
            indices,
            positions,
            all_bits,
            exact_gated,
            substr_gated,
            regex_gated,
            symbol_gated,
            literal_gated,
            hex_gated,
            raw_only_gated,
            raw_or_text_gated,
            non_ascii_raw_only,
            non_ascii_raw_or_text,
        });
        self.trait_worklists.write().insert(key, Arc::clone(&arc));
        arc
    }

    /// Reverse lookup from newly-added findings to dependent trait definitions, built once.
    pub(super) fn dependent_trait_ref_index(&self) -> &DependentTraitRefIndex {
        self.trait_ref_ids_memo
            .get_or_init(|| DependentTraitRefIndex::build(&self.rules))
    }

    /// Composite-rule work lists for `file_type`. Folds the gates that are
    /// static per (mapper, file type) — platform intersection, the `for:`
    /// file-type check (including the archive-family / cross-archive-scope
    /// carve-outs), and the positive/negative partition — so per-member
    /// evaluation only walks rules that can actually apply. Arch and size
    /// gates stay dynamic in `CompositeTrait::evaluate`. Must mirror the
    /// gates at the top of `CompositeTrait::evaluate` exactly.
    pub(super) fn composite_worklists(&self, file_type: RuleFileType) -> Arc<CompositeTypeLists> {
        self.rules.note_file_type(file_type);
        if let Some(hit) = self.composite_worklists.read().get(&file_type) {
            return Arc::clone(hit);
        }
        let count = self.rules.composite_count();
        let mut lists = CompositeTypeLists {
            positive_bits: super::indexes::TraitBitSet::with_capacity(count),
            negative_bits: super::indexes::TraitBitSet::with_capacity(count),
            ..CompositeTypeLists::default()
        };
        for (i, rule) in self.rules.loaded_composites() {
            if !crate::composite_rules::platforms_intersect(&rule.platforms, &self.platforms) {
                continue;
            }
            // Mirrors `CompositeTrait::evaluate_with_gates`: `for:` names the
            // node the rule runs on (or the generic container that node is
            // built on). A cross-archive `scope:` says which evidence may be
            // pooled once the rule runs; it is not a licence to run on archive
            // types the rule never declared -- see the note there.
            if !RuleFileType::rule_applies_to(&rule.r#for, file_type) {
                continue;
            }
            #[allow(clippy::cast_possible_truncation)]
            let idx = i as u32;
            let negative = rule.has_negative_conditions();
            if negative {
                lists.negative.push(idx);
                lists.negative_bits.insert(i);
            } else {
                lists.positive.push(idx);
                lists.positive_bits.insert(i);
            }
            if matches!(
                rule.effective_scope(),
                crate::composite_rules::Scope::File | crate::composite_rules::Scope::Leaf
            ) {
                lists.local.push(idx);
            } else if negative {
                lists.pooled_negative.push(idx);
            } else {
                lists.pooled_positive.push(idx);
            }
        }
        let arc = Arc::new(lists);
        self.composite_worklists
            .write()
            .insert(file_type, Arc::clone(&arc));
        arc
    }

    pub(super) fn doomed_skip_index(&self) -> &doomed_skip::DoomedSkipIndex {
        if let Some(built) = self.doomed_skip.get() {
            return built;
        }
        // Built before the cell is touched, as in `match_indexes`: it fans out.
        let built = doomed_skip::DoomedSkipIndex::build(
            self.rules.all_traits(),
            self.rules.all_composites(),
            &self.trait_id_map,
        );
        self.doomed_skip.get_or_init(|| built)
    }

    /// Composite-rule id → index into `composite_rules`, built once on first
    /// use (see the field doc).
    pub(super) fn composite_id_index(&self) -> &rustc_hash::FxHashMap<String, usize> {
        self.composite_id_index.get_or_init(|| {
            self.rules
                .all_composites()
                .iter()
                .enumerate()
                .map(|(i, r)| (r.id.clone(), i))
                .collect()
        })
    }

    /// The texts the loaded rules seek under a key: every trait whose `if:`
    /// is `type: encoded` with `key:`.
    pub(crate) fn keyed_texts(&self) -> &crate::capabilities::keyed_text::KeyedTexts {
        use crate::composite_rules::{Condition, EncodedQuery};
        self.keyed_texts.get_or_init(|| {
            // The traits held: a subset of the rules seeks what it can match.
            let sought = self.rules.loaded_traits().filter_map(|(_, rule)| {
                let Condition::Encoded(EncodedQuery {
                    key: Some(key),
                    exact,
                    substr,
                    word,
                    ..
                }) = &rule.r#if
                else {
                    return None;
                };
                let text = exact.as_ref().or(substr.as_ref()).or(word.as_ref())?;
                Some((*key, text.as_str(), rule.r#for.as_slice()))
            });
            crate::capabilities::keyed_text::KeyedTexts::new(sought)
        })
    }

    /// The lowercased sibling basenames the loaded rule set can read via
    /// `<filename>::` kv paths — the only member basenames whose flattened
    /// `kv` is consulted after the member folds into its container.
    pub(crate) fn kv_sibling_basenames(&self) -> &std::collections::BTreeSet<String> {
        self.kv_sibling_basenames.get_or_init(|| {
            let mut out = std::collections::BTreeSet::new();
            for t in self.rules.all_traits() {
                t.r#if.collect_kv_sibling_basenames(&mut out);
                for c in t.unless.iter().flatten() {
                    c.collect_kv_sibling_basenames(&mut out);
                }
                if let Some(d) = &t.downgrade {
                    d.collect_kv_sibling_basenames(&mut out);
                }
            }
            for r in self.rules.all_composites() {
                for c in r
                    .all
                    .iter()
                    .flatten()
                    .chain(r.any.iter().flatten())
                    .chain(r.unless.iter().flatten())
                {
                    c.collect_kv_sibling_basenames(&mut out);
                }
                if let Some(d) = &r.downgrade {
                    d.collect_kv_sibling_basenames(&mut out);
                }
            }
            if !out.is_empty() {
                tracing::debug!(basenames = ?out, "kv sibling basenames referenced by loaded rules");
            }
            out
        })
    }

    /// The referenced-trait index for the member-fold early strip. See
    /// [`TraitRefIndex`].
    pub(crate) fn trait_ref_index(&self) -> &TraitRefIndex {
        self.trait_ref_index.get_or_init(|| {
            let mut raw = std::collections::BTreeSet::new();
            for t in self.rules.all_traits() {
                t.r#if.collect_trait_refs(&mut raw);
                for c in t.unless.iter().flatten() {
                    c.collect_trait_refs(&mut raw);
                }
                if let Some(d) = &t.downgrade {
                    d.collect_trait_refs(&mut raw);
                }
            }
            for r in self.rules.all_composites() {
                for c in r
                    .all
                    .iter()
                    .flatten()
                    .chain(r.any.iter().flatten())
                    .chain(r.unless.iter().flatten())
                {
                    c.collect_trait_refs(&mut raw);
                }
                if let Some(d) = &r.downgrade {
                    d.collect_trait_refs(&mut raw);
                }
            }
            TraitRefIndex::build(raw)
        })
    }

    /// Every direct path input of the rule set, including composite
    /// suppressors and downgrades. A negative match can change a verdict too.
    fn path_inputs(&self) -> &[crate::composite_rules::PathInput] {
        self.path_inputs.get_or_init(|| {
            let mut out = Vec::new();
            for t in self.rules.all_traits() {
                t.r#if.collect_path_inputs(&mut out);
                for c in t.unless.iter().flatten() {
                    c.collect_path_inputs(&mut out);
                }
                if let Some(d) = &t.downgrade {
                    for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                        c.collect_path_inputs(&mut out);
                    }
                }
            }
            for r in self.rules.all_composites() {
                for c in r
                    .all
                    .iter()
                    .flatten()
                    .chain(r.any.iter().flatten())
                    .chain(r.unless.iter().flatten())
                {
                    c.collect_path_inputs(&mut out);
                }
                if let Some(d) = &r.downgrade {
                    for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                        c.collect_path_inputs(&mut out);
                    }
                }
            }
            out
        })
    }

    /// Whether an analysis evaluated under path `a` is valid under path `b`:
    /// every direct path input of every rule reads the same value under
    /// both, so identical bytes yield identical findings. Lets byte-identical
    /// archive members share one analysis across archives whose only path
    /// difference is an unpacking prefix the rules never look at.
    pub(crate) fn paths_equivalent(&self, a: &str, b: &str) -> bool {
        a == b || self.path_inputs().iter().all(|i| i.same_under(a, b))
    }

    /// Diagnostics: the first path inputs that read differently under `a`
    /// and `b` (empty when the paths are equivalent).
    pub(crate) fn paths_inequivalent_inputs(&self, a: &str, b: &str) -> Vec<String> {
        self.path_inputs()
            .iter()
            .filter(|i| !i.same_under(a, b))
            .take(5)
            .map(|i| format!("{i:?}"))
            .collect()
    }

    pub(crate) fn container_ref_index(&self) -> &TraitRefIndex {
        self.container_ref_index.get_or_init(|| {
            use crate::composite_rules::FileType;
            let container_capable = |r#for: &[FileType]| {
                r#for.contains(&FileType::All) || r#for.iter().any(FileType::is_archive)
            };
            let mut raw = std::collections::BTreeSet::new();
            for t in self.rules.all_traits() {
                if !container_capable(&t.r#for) {
                    continue;
                }
                t.r#if.collect_trait_refs(&mut raw);
                for c in t.unless.iter().flatten() {
                    c.collect_trait_refs(&mut raw);
                }
                if let Some(d) = &t.downgrade {
                    d.collect_trait_refs(&mut raw);
                }
            }
            for r in self.rules.all_composites() {
                if !container_capable(&r.r#for) {
                    continue;
                }
                for c in r
                    .all
                    .iter()
                    .flatten()
                    .chain(r.any.iter().flatten())
                    .chain(r.unless.iter().flatten())
                {
                    c.collect_trait_refs(&mut raw);
                }
                if let Some(d) = &r.downgrade {
                    d.collect_trait_refs(&mut raw);
                }
            }
            TraitRefIndex::build(raw)
        })
    }

    /// [`Self::warm_indexes`] for a scan of a few named files: build what
    /// every analysis needs, and leave the rest to its first use.
    ///
    /// A fan-out builds one string and symbol index over every trait and each
    /// trait's content signature, so its workers do not race to build them. A
    /// scan of one file meets one or two types, and builds just theirs. The
    /// trait-reference index and path inputs serve archive member folds and
    /// cache sharing, and are likewise built by whichever first needs them.
    pub fn warm_indexes_for_few_files(&self) {
        self.warm_for_analysis();
    }

    /// The qualified id (`family::leaf`) of every trait and composite held,
    /// traits first, in load order.
    ///
    /// For consumers that name rules by id and must notice when the taxonomy
    /// moves them: the installed rules may be a packed bundle with no
    /// directory tree to inspect, so the loaded rules are the only authority.
    pub fn rule_ids(&self) -> impl Iterator<Item = &str> + '_ {
        let traits = self.rules.loaded_traits().map(|(_, rule)| rule.id.as_str());
        let composites = self
            .rules
            .loaded_composites()
            .map(|(_, rule)| rule.id.as_str());
        traits.chain(composites)
    }

    /// Force the lazy match indexes to build now, on the calling thread.
    ///
    /// Callers about to fan a scan out across the rayon pool warm them here so the
    /// pool does not perform redundant concurrent builds. Correctness no longer
    /// depends on this — see `Self::match_indexes`. Idempotent and cheap once built.
    ///
    /// The raw-content regex sets stay lazy, each built by the first analysis
    /// of its file type. There are 139 of them and a scan meets a handful:
    /// building them all held 360 MB a folder scan never read, and took
    /// longer than the few builds its workers raced.
    pub fn warm_indexes(&self) {
        self.warm_fan_out(false);
    }

    /// [`Self::warm_indexes`], and every file type's raw-content regex set
    /// beside it: for a caller that will meet them all, as `validate`'s
    /// fixtures do, where each set left lazy is raced by every worker.
    pub fn warm_every_file_type(&self) {
        self.warm_fan_out(true);
    }

    /// Pre-warm per-file-type raw-content regex sets, trait/composite worklists,
    /// and AST kind plans for the common package-ecosystem file types. Intended
    /// for long-running interactive servers at startup so the first burst of
    /// requests never stalls on cold Aho-Corasick builds while avoiding the RAM
    /// cost of warming all 150+ niche formats.
    pub fn warm_server_file_types(&self) {
        const COMMON: &[RuleFileType] = &[
            RuleFileType::Go,
            RuleFileType::Rust,
            RuleFileType::JavaScript,
            RuleFileType::TypeScript,
            RuleFileType::Python,
            RuleFileType::Shell,
            RuleFileType::Json,
            RuleFileType::Yaml,
            RuleFileType::Markdown,
            RuleFileType::Text,
            RuleFileType::Html,
            RuleFileType::Xml,
            RuleFileType::Svg,
            RuleFileType::C,
            RuleFileType::Cpp,
            RuleFileType::Java,
            RuleFileType::Perl,
            RuleFileType::Ruby,
            RuleFileType::Php,
            RuleFileType::Data,
            RuleFileType::Makefile,
            RuleFileType::Dockerfile,
            RuleFileType::PackageJson,
            RuleFileType::PackageLockJson,
            RuleFileType::CargoToml,
            RuleFileType::CargoLock,
            RuleFileType::GoMod,
            RuleFileType::GoSum,
            RuleFileType::PyProjectToml,
            RuleFileType::RequirementsTxt,
            RuleFileType::PkgInfo,
            RuleFileType::GithubActions,
            RuleFileType::Zip,
            RuleFileType::Tar,
            RuleFileType::Gz,
            RuleFileType::GoModule,
            RuleFileType::Crate,
            RuleFileType::Npm,
            RuleFileType::Whl,
            RuleFileType::PythonSdist,
        ];
        // Build per-type text/symbol/literal/hex indexes for the 8 core
        // package-ecosystem file types BEFORE `all_text_indexes()` so
        // `text_indexes(ft)` serves each core language its own compact,
        // language-scoped automata instead of falling back to the all-corpus
        // (PE/ELF/Mach-O/Java/PHP/PowerShell) indexes.
        const CORE_TEXT_INDEX_TYPES: &[RuleFileType] = &[
            RuleFileType::Go,
            RuleFileType::Rust,
            RuleFileType::JavaScript,
            RuleFileType::TypeScript,
            RuleFileType::Python,
            RuleFileType::Shell,
            RuleFileType::Json,
            RuleFileType::Yaml,
        ];
        rayon::join(
            || {
                rayon::join(
                    || {
                        CORE_TEXT_INDEX_TYPES.par_iter().for_each(|&ft| {
                            let _ = self.text_indexes(ft);
                        });
                        let _ = self.all_text_indexes();
                    },
                    || {
                        let _ = crate::build_once::get_or_build(&self.path_trait_index, || {
                            evaluate_composites::PathTraitIndex::build(&self.rules)
                        });
                    },
                );
            },
            || {
                let indexes = self.match_indexes();
                COMMON.par_iter().for_each(|&ft| {
                    indexes.raw_content_regex_index.warm_type(&ft);
                    let _ = self.trait_worklist(ft, false);
                    let _ = self.trait_worklist(ft, true);
                    let _ = self.composite_worklists(ft);
                    let _ = self.ast_kind_cache_plan(ft);
                });
                // Pre-compile tree-sitter AST queries for the core package
                // source languages and ungated `raw`/`text` regexes that run
                // on every matching file so the first request burst never pays
                // cold query/Thompson-NFA compilation.
                const AST_LANGS: &[(RuleFileType, &str)] = &[
                    (RuleFileType::Go, "go"),
                    (RuleFileType::Rust, "rust"),
                    (RuleFileType::JavaScript, "javascript"),
                    (RuleFileType::TypeScript, "typescript"),
                    (RuleFileType::Python, "python"),
                ];
                const REGEX_TYPES: &[RuleFileType] = &[
                    RuleFileType::All,
                    RuleFileType::Go,
                    RuleFileType::Rust,
                    RuleFileType::JavaScript,
                    RuleFileType::TypeScript,
                    RuleFileType::Python,
                    RuleFileType::Json,
                    RuleFileType::Yaml,
                ];
                rayon::join(
                    || {
                        AST_LANGS.par_iter().for_each(|&(ft, lang_name)| {
                            let queries: Vec<&str> = indexes
                                .trait_index
                                .applicable(&ft)
                                .into_indices_static()
                                .filter_map(|idx| {
                                    let t = self.rules.trait_def(idx);
                                    if !crate::composite_rules::platforms_intersect(
                                        &t.platforms,
                                        &self.platforms,
                                    ) {
                                        return None;
                                    }
                                    match &t.r#if {
                                        crate::composite_rules::Condition::TreeSitter(q) => {
                                            q.query.as_deref()
                                        }
                                        _ => None,
                                    }
                                })
                                .collect();
                            crate::composite_rules::evaluators::warm_ast_queries(
                                ft, lang_name, &queries,
                            );
                        });
                    },
                    || {
                        let mut raw_patterns: Vec<(&str, bool)> = Vec::new();
                        let mut str_patterns: Vec<(&str, bool)> = Vec::new();
                        for (_, t) in self.rules.loaded_traits() {
                            if !crate::composite_rules::platforms_intersect(
                                &t.platforms,
                                &self.platforms,
                            ) || !t.r#for.iter().any(|ft| REGEX_TYPES.contains(ft))
                            {
                                continue;
                            }
                            match &t.r#if {
                                crate::composite_rules::Condition::Raw(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        raw_patterns.push((r, q.case_insensitive));
                                    }
                                }
                                crate::composite_rules::Condition::Text(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        raw_patterns.push((r, q.case_insensitive));
                                    }
                                }
                                crate::composite_rules::Condition::Symbol(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        str_patterns.push((r, false));
                                    }
                                }
                                crate::composite_rules::Condition::Comment(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        str_patterns.push((r, q.case_insensitive));
                                    }
                                }
                                crate::composite_rules::Condition::Literal(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        str_patterns.push((r, q.case_insensitive));
                                    }
                                }
                                crate::composite_rules::Condition::Encoded(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        str_patterns.push((r, q.case_insensitive));
                                    }
                                }
                                crate::composite_rules::Condition::Path(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        str_patterns.push((r, q.case_insensitive));
                                    }
                                }
                                crate::composite_rules::Condition::Kv(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        str_patterns.push((r, q.case_insensitive));
                                    }
                                }
                                crate::composite_rules::Condition::TreeSitter(q) => {
                                    if let Some(r) = q.regex.as_deref() {
                                        str_patterns.push((r, q.case_insensitive));
                                    }
                                }
                                _ => {}
                            }
                        }
                        // Warm byte-mode raw/text engines first so shared engines
                        // are already populated when `warm_str_regexes` wraps them.
                        crate::composite_rules::evaluators::warm_raw_regexes(&raw_patterns);
                        crate::composite_rules::condition::warm_str_regexes(&str_patterns);
                    },
                );
            },
        );
    }

    fn warm_fan_out(&self, every_file_type: bool) {
        rayon::join(
            // One string and symbol index over every trait: a fan-out meets
            // many file types, and per-type indexes would repeat shared
            // patterns. It reads the rules alone and most of it is built on
            // one thread, so it runs beside everything else here: after the
            // match indexes, their ~80 ms were added to every scan's start.
            || {
                let _ = self.all_text_indexes();
            },
            || {
                // Built before what follows, all of which reads them: two
                // first readers at once would each build a copy.
                let indexes = self.match_indexes();
                rayon::join(
                    || {
                        rayon::join(
                            || {
                                if every_file_type {
                                    indexes.raw_content_regex_index.warm();
                                }
                            },
                            || {
                                self.rules.par_loaded_traits().for_each(|(idx, _)| {
                                    self.signature(idx);
                                });
                            },
                        );
                    },
                    // The doomed-skip index and evaluation flags are also
                    // lazily built on the first analysis; left out of the
                    // warm-up they land inside the first job while that job
                    // holds the worker's cleave gate and everything else
                    // queues.
                    || self.warm_for_analysis(),
                );
            },
        );
        // The trait-reference index (end-strip / member-fold `retain`) is
        // also lazy; cold it costs ~70 ms inside the first archive's member
        // fold, which holds the fold lock while every other member waits.
        let _ = self.trait_ref_index();
        let _ = self.dependent_trait_ref_index();
        // Warm the direct path inputs used to validate cache sharing.
        let _ = self.path_inputs();
    }
}

#[cfg(test)]
mod path_ref_tests {

    #[test]
    #[allow(clippy::expect_used)]
    fn composite_suppressors_and_downgrades_are_path_inputs() {
        use super::CapabilityMapper;
        use crate::composite_rules::CompositeTrait;
        for condition in [
            "unless:\n  - type: path\n    substr: /vendor/\n",
            "downgrade:\n  any:\n    - type: path\n      substr: /vendor/\n",
            "downgrade:\n  all:\n    - type: path\n      substr: /vendor/\n",
        ] {
            let mut mapper = CapabilityMapper::empty();
            let yaml = format!("id: context\ndesc: Context\nconf: 1.0\n{condition}");
            let rule: CompositeTrait = crate::yaml::from_str(&yaml).expect("test composite");
            mapper.rules.push_composite(rule);
            assert!(
                !mapper.paths_equivalent("pkg/lib.rs", "pkg/vendor/lib.rs"),
                "{condition}"
            );
            assert!(
                !mapper.paths_equivalent("pkg/vendor/lib.rs", "pkg/lib.rs"),
                "{condition}"
            );
            assert!(
                mapper.paths_equivalent("one/lib.rs", "two/lib.rs"),
                "{condition}"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod flow_prefilter_tests;

/// Trait id to its index in `trait_definitions`. FxHash: built from ~100k
/// ids on every load, where SipHash cost ~8 ms; the ids are rule names, not
/// sample input.
pub(crate) type TraitIdMap = rustc_hash::FxHashMap<String, usize>;

// Extracted modules
pub(crate) mod builder;
// Rule-file scopes and rule shapes serve only `cleave validate`.
#[cfg(feature = "lint")]
pub(crate) mod change_scope;
#[cfg(feature = "lint")]
pub(crate) mod rule_shape;
pub use builder::LoadOptions;
pub(crate) mod doomed_skip;
mod embedded_scope;
pub(crate) mod evaluate_composites;
pub(crate) mod evaluate_merged;
pub(crate) mod evaluate_traits;
pub(crate) use evaluate_merged::AnalysisBorrow;
pub(crate) mod filters;
pub(crate) mod helpers;
pub(crate) mod imports;
#[cfg(feature = "lint")]
mod load_validators;
pub(crate) mod loader_directory;
pub(crate) mod loader_yaml;
pub(crate) mod lookup;
mod prefilter;
pub(crate) use prefilter::RegexCandidateStrings;
use prefilter::{
    build_all_symbols, build_string_prefilter, build_symbol_offset_map,
    fill_symbol_evidence_locations, prefilters_side_by_side,
};
pub(crate) mod store;
pub(crate) mod tables;
mod text_indexes;

pub(super) use helpers::flags;
