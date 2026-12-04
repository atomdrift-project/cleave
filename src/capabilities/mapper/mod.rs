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
//! - **builder**: Constructor methods (empty, new, with_platforms)

use std::sync::{Arc, OnceLock};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod absent_needle_tests;
#[cfg(test)]
mod compiled_text_tests;
mod content_signature;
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

/// Where a mapper keeps its [`TextIndexes`]: one over every trait, or one
/// per file type until a process has met [`MAX_TYPE_TEXT_INDEXES`] types.
#[derive(Debug, Default)]
pub(super) struct TextIndexSlots {
    all: OnceLock<Arc<TextIndexes>>,
    by_type: parking_lot::RwLock<rustc_hash::FxHashMap<RuleFileType, Arc<TextIndexes>>>,
}

/// Most file types a mapper indexes one by one before it builds the index
/// over every trait instead. A one-file run meets one or two types and saves
/// most of the build; a scan meeting many would hold the patterns rules share
/// across types once per type (rules average ~5 types each).
const MAX_TYPE_TEXT_INDEXES: usize = 4;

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

/// Composite-rule indices that pass the static (platform, file-type) gates
/// for one file type, split by `has_negative_conditions`.
#[derive(Debug, Default)]
pub(super) struct CompositeTypeLists {
    pub(super) positive: Vec<u32>,
    pub(super) negative: Vec<u32>,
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
        Arc<parking_lot::RwLock<rustc_hash::FxHashMap<(RuleFileType, bool), Arc<Vec<usize>>>>>,
    /// `trait_ref_ids()` per trait definition (index-aligned), computed once:
    /// the per-call version allocates a Vec per (trait x member x rescan).
    pub(super) trait_ref_ids_memo: Arc<OnceLock<Vec<Vec<String>>>>,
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
    /// The string and symbol indexes for evaluating `file_type`: over every
    /// trait once a fan-out built that ([`Self::warm_indexes`]) or the process
    /// has indexed [`MAX_TYPE_TEXT_INDEXES`] types, else over just the traits
    /// that can apply to `file_type`. Either gives every applicable trait the
    /// same matches and evidence: searches are overlapping and caps are per
    /// trait, so no pattern shadows another.
    pub(super) fn text_indexes(&self, file_type: RuleFileType) -> Arc<TextIndexes> {
        self.rules.note_file_type(file_type);
        if let Some(all) = self.text_indexes.all.get() {
            return Arc::clone(all);
        }
        {
            let by_type = self.text_indexes.by_type.read();
            if let Some(hit) = by_type.get(&file_type) {
                return Arc::clone(hit);
            }
            if by_type.len() >= MAX_TYPE_TEXT_INDEXES {
                drop(by_type);
                return self.all_text_indexes();
            }
        }
        // Built before any lock is taken, as in `match_indexes`: it fans out.
        let built = Arc::new(TextIndexes::build(&self.rules, &self.platforms, &|idx| {
            crate::composite_rules::FileType::rule_applies_to(
                &self.rules.trait_def(idx).r#for,
                file_type,
            )
        }));
        Arc::clone(
            self.text_indexes
                .by_type
                .write()
                .entry(file_type)
                .or_insert(built),
        )
    }

    /// The string and symbol indexes over every trait.
    pub(super) fn all_text_indexes(&self) -> Arc<TextIndexes> {
        if let Some(all) = self.text_indexes.all.get() {
            return Arc::clone(all);
        }
        let built = Arc::new(TextIndexes::build(&self.rules, &self.platforms, &|_| true));
        let all = Arc::clone(self.text_indexes.all.get_or_init(|| built));
        // Nothing reads the per-type ones from here on.
        self.text_indexes.by_type.write().clear();
        all
    }

    /// The content signature of trait `idx`, derived on first use: deriving
    /// one parses the trait's regex, and a run that analyzes one file reads
    /// only its type's traits, a fraction of the ~100k.
    fn signature(&self, idx: usize) -> &content_signature::Requirement {
        self.match_indexes().signatures[idx]
            .get_or_init(|| content_signature::Requirement::of(self.rules.trait_def(idx)))
    }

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
                    | Condition::Raw(RawQuery { word: Some(_), .. }) => {
                        bits |= flags::CONTENT_RAW;
                    }
                    Condition::Text(TextQuery { regex: Some(_), .. })
                    | Condition::Text(TextQuery { word: Some(_), .. })
                    | Condition::Text(TextQuery {
                        substr: Some(_), ..
                    }) => {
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
    ) -> Arc<Vec<usize>> {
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
        let list: Vec<usize> = applicable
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
        let arc = Arc::new(list);
        self.trait_worklists.write().insert(key, Arc::clone(&arc));
        arc
    }

    /// Index-aligned `trait_ref_ids()` for every trait definition, built once.
    pub(super) fn trait_ref_ids_for(&self, idx: usize) -> &[String] {
        let memo = self.trait_ref_ids_memo.get_or_init(|| {
            let mut memo = vec![Vec::new(); self.rules.trait_count()];
            for (idx, t) in self.rules.loaded_traits() {
                memo[idx] = t.trait_ref_ids().into_iter().map(str::to_string).collect();
            }
            memo
        });
        memo.get(idx).map_or(&[], Vec::as_slice)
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
        let mut lists = CompositeTypeLists::default();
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
            } else {
                lists.positive.push(idx);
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
    /// A fan-out warms every file type's raw-content regex set (139 of them,
    /// ~0.5 s of CPU) so its workers do not race to build the same ones. A
    /// scan of one file meets one or two types, and builds just those. The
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
    pub fn warm_indexes(&self) {
        // The raw-content regex sets are built per file type on first use,
        // which a one-shot scan wants; a caller about to fan out wants each
        // built once, now, rather than raced by every worker that meets it.
        let indexes = self.match_indexes();
        rayon::join(
            || indexes.raw_content_regex_index.warm(),
            || {
                self.rules.par_loaded_traits().for_each(|(idx, _)| {
                    self.signature(idx);
                });
            },
        );
        // One string and symbol index over every trait: a fan-out meets many
        // file types, and per-type indexes would repeat shared patterns.
        let _ = self.all_text_indexes();
        // The doomed-skip index and evaluation flags are also lazily built on
        // the first analysis; left out of the warm-up they land inside the
        // first job while that job holds the worker's cleave gate and
        // everything else queues.
        self.warm_for_analysis();
        // The trait-reference index (end-strip / member-fold `retain`) is
        // also lazy; cold it costs ~70 ms inside the first archive's member
        // fold, which holds the fold lock while every other member waits.
        let _ = self.trait_ref_index();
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

/// Build the synthetic `StringInfo` entries for the string-match haystack —
/// import and export symbol names surfaced as strings so `type: text`/`string`
/// traits can match them. The caller chains these (cheap, bounded by symbol
/// count) after `report.strings`, which is borrowed by reference rather than
/// deep-copied into the haystack.
pub(super) fn build_string_pseudo_entries(
    report: &crate::types::AnalysisReport,
) -> Vec<crate::types::StringInfo> {
    let mut all_strings = Vec::with_capacity(report.imports.len() + report.exports.len());
    for imp in &report.imports {
        let offset = imp.offset.as_ref().and_then(|s| {
            let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
            u64::from_str_radix(s, 16).ok()
        });
        all_strings.push(crate::types::StringInfo {
            value: imp.symbol.clone().into(),
            offset,
            encoding: "symbol".to_string(),
            string_type: Some(crate::types::StringType::Import),
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    for exp in &report.exports {
        let offset = exp.offset.as_ref().and_then(|s| {
            let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
            u64::from_str_radix(s, 16).ok()
        });
        all_strings.push(crate::types::StringInfo {
            value: exp.symbol.clone().into(),
            offset,
            encoding: "symbol".to_string(),
            string_type: Some(crate::types::StringType::Export),
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    all_strings
}

/// String-index skip sets for one file.
///
/// On source (`uses_raw_text_search`), `source_text_prefiltered` is set only
/// when the raw file was scanned as one haystack. Exact/substr/regex-prefix
/// skips are then sound because `eval_text` searches those same bytes.
/// Cached evidence stays empty on that path — do not take the PE fast path
/// that would emit extracted-string evidence in place of `eval_raw`.
pub(super) struct StringPrefilter {
    pub matched: rustc_hash::FxHashSet<usize>,
    pub evidence: rustc_hash::FxHashMap<usize, Vec<crate::types::Evidence>>,
    pub regex_candidates: rustc_hash::FxHashSet<usize>,
    /// Per regex trait, the `report.strings` indices holding its prefix
    /// literal (see `StringMatchIndex::find_regex_candidate_strings`).
    /// Empty on the raw-source path.
    pub regex_candidate_strings: RegexCandidateStrings,
    pub source_text_prefiltered: bool,
}

/// Candidate string lists for literal-bearing regex `type: text` traits,
/// valid for a `report.strings` of exactly `native_len` entries.
#[derive(Default)]
pub(crate) struct RegexCandidateStrings {
    pub lists: rustc_hash::FxHashMap<usize, Vec<u32>>,
    pub native_len: usize,
}

pub(super) fn build_string_prefilter(
    index: &StringMatchIndex,
    file_type: &RuleFileType,
    binary_data: &[u8],
    report: &crate::types::AnalysisReport,
) -> StringPrefilter {
    if file_type.uses_raw_text_search_in(report) {
        if let Some((mut matched, regex_candidates)) = index.find_matches_in_raw_source(binary_data)
        {
            let decoded: Vec<&crate::types::StringInfo> = report
                .strings
                .iter()
                .filter(|s| !s.encoding_chain.is_empty())
                .collect();
            if !decoded.is_empty() {
                let (decoded_matched, _) = index.find_matches_with_evidence(&decoded);
                matched.extend(decoded_matched);
            }
            return StringPrefilter {
                matched,
                evidence: rustc_hash::FxHashMap::default(),
                regex_candidates,
                regex_candidate_strings: RegexCandidateStrings::default(),
                source_text_prefiltered: true,
            };
        }
        return StringPrefilter {
            matched: rustc_hash::FxHashSet::default(),
            evidence: rustc_hash::FxHashMap::default(),
            regex_candidates: rustc_hash::FxHashSet::default(),
            regex_candidate_strings: RegexCandidateStrings::default(),
            source_text_prefiltered: false,
        };
    }

    if report.strings.is_empty() && report.imports.is_empty() && report.exports.is_empty() {
        return StringPrefilter {
            matched: rustc_hash::FxHashSet::default(),
            evidence: rustc_hash::FxHashMap::default(),
            regex_candidates: rustc_hash::FxHashSet::default(),
            regex_candidate_strings: RegexCandidateStrings::default(),
            source_text_prefiltered: false,
        };
    }

    let _mp = crate::mem_profile::phase(crate::mem_profile::Phase::Prefilter);
    let t_prefilter = std::time::Instant::now();
    let pseudo_strings = build_string_pseudo_entries(report);
    let all_strings: Vec<&crate::types::StringInfo> =
        report.strings.iter().chain(pseudo_strings.iter()).collect();
    let (matched, evidence) = if index.has_patterns() {
        index.find_matches_with_evidence(&all_strings)
    } else {
        (
            rustc_hash::FxHashSet::default(),
            rustc_hash::FxHashMap::default(),
        )
    };
    let t_lists = std::time::Instant::now();
    let (regex_candidates, lists) =
        index.find_regex_candidate_strings(&all_strings, report.strings.len());
    let total_ms = t_prefilter.elapsed().as_millis();
    if total_ms >= 100 {
        tracing::info!(
            strings = all_strings.len(),
            bytes = all_strings.iter().map(|s| s.value.len()).sum::<usize>(),
            lists = lists.len(),
            list_entries = lists.values().map(Vec::len).sum::<usize>(),
            lists_ms = t_lists.elapsed().as_millis() as u64,
            total_ms = total_ms as u64,
            "slow string prefilter"
        );
    }
    StringPrefilter {
        matched,
        evidence,
        regex_candidates,
        regex_candidate_strings: RegexCandidateStrings {
            lists,
            native_len: report.strings.len(),
        },
        source_text_prefiltered: false,
    }
}

/// Build the symbol-prefilter haystack the `SymbolMatchIndex` runs over to
/// decide which `type: symbol` traits are candidates for evaluation.
///
/// Includes import/export symbol names (binary symbol tables) *and* every
/// source-AST projection filefacts extracted — call targets, member-access
/// chains, bind targets, and identifiers (`Symbol::name()` yields the
/// matchable name for each kind). Without the filefacts names a
/// `kind: member`/`bind`/`identifier` trait could never become a candidate
/// (its literal would never appear in the haystack) and would be silently
/// skipped — the prefilter must see the same facts the evaluators do.
pub(super) fn build_all_symbols(report: &crate::types::AnalysisReport) -> Vec<&str> {
    let filefacts_len = report.filefacts.as_ref().map_or(0, |v| v.symbols.len());
    let mut all = Vec::with_capacity(
        report.imports.len() + report.exports.len() + report.functions.len() + filefacts_len,
    );
    all.extend(report.imports.iter().map(|i| i.symbol.as_str()));
    all.extend(report.exports.iter().map(|e| e.symbol.as_str()));
    // Binary function names come from the typed `report.functions` (the view
    // only mirrors source-AST kinds); source-AST names come from the view.
    all.extend(report.functions.iter().map(|f| f.name.as_str()));
    if let Some(view) = report.filefacts.as_ref() {
        all.extend(view.symbols.iter().filter_map(|s| s.name()));
        // Provenance predicates also match canonical targets (for example
        // net/http.Post behind a Go import alias). The candidate index must
        // include them or it can discard a rule before its evaluator runs.
        if let Some(flow) = &view.flow {
            all.extend(
                flow.values
                    .iter()
                    .filter_map(|value| value.target.as_deref()),
            );
        }
    }
    all
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod flow_prefilter_tests {
    #[test]
    fn includes_canonical_targets_without_changing_raw_symbols() {
        use crate::types::{AnalysisReport, FilefactsView, TargetInfo};
        let source = b"package p\nimport client \"net/http\"\nfunc run(){client.Post(\"url\",\"text/plain\",nil)}";
        let parsed = filefacts::OpenOptions::new()
            .path(std::path::Path::new("a.go"))
            .open(source);
        let mut report = AnalysisReport::new(TargetInfo {
            path: "a.go".into(),
            file_type: "go".into(),
            size_bytes: source.len() as u64,
            sha256: String::new(),
            architectures: None,
        });
        report.filefacts = Some(FilefactsView {
            flow: parsed.flow().cloned(),
            symbols: parsed.symbols().into_iter().cloned().collect(),
            ..Default::default()
        });
        let names = super::build_all_symbols(&report);
        assert!(names.contains(&"net/http.Post"));
        assert!(names.contains(&"client.Post"));
    }
}

/// Map a symbol name to its file-offset (hex string such as `"0x1234"`),
/// drawn from the report's imports and exports. The symbol-match index works
/// on names alone, so its evidence is anchored back to the symbol's real
/// location via this map (an import's offset is its `.dynstr` name offset; an
/// export's is its `st_value`). Used by `fill_symbol_evidence_locations`.
pub(super) fn build_symbol_offset_map(
    report: &crate::types::AnalysisReport,
) -> rustc_hash::FxHashMap<&str, String> {
    let mut map: rustc_hash::FxHashMap<&str, String> = rustc_hash::FxHashMap::default();
    for i in &report.imports {
        if let Some(off) = i.offset.as_ref() {
            map.entry(i.symbol.as_str()).or_insert_with(|| off.clone());
        }
    }
    for e in &report.exports {
        if let Some(off) = e.offset.as_ref() {
            map.entry(e.symbol.as_str()).or_insert_with(|| off.clone());
        }
    }
    // Function offsets come from the typed `report.functions` — the view no
    // longer mirrors `Function` symbols (see `FilefactsView::retained_symbols`).
    for f in &report.functions {
        if let Some(off) = f.offset.as_ref() {
            map.entry(f.name.as_str()).or_insert_with(|| off.clone());
        }
    }
    if let Some(view) = report.filefacts.as_ref() {
        for symbol in &view.symbols {
            let Some(name) = symbol.name() else {
                continue;
            };
            let offset = match symbol {
                filefacts::Symbol::Import { offset, .. }
                | filefacts::Symbol::Export { offset, .. }
                | filefacts::Symbol::Function { offset, .. }
                | filefacts::Symbol::Call { offset, .. }
                | filefacts::Symbol::Member { offset, .. }
                | filefacts::Symbol::Identifier { offset, .. } => *offset,
                filefacts::Symbol::Bind { offset, .. } => Some(*offset),
                _ => None,
            };
            if let Some(offset) = offset {
                map.entry(name).or_insert_with(|| format!("{:#x}", offset));
            }
        }
    }
    map
}

/// Anchor symbol-index evidence at the matched symbol's file offset.
///
/// The symbol-match index emits evidence whose `value` is the symbol name but
/// with no `location` (it sees names, not offsets). Fill each such item from
/// `offsets`. Callers discard any item that remains unanchored so cached
/// symbol evidence never fabricates a file-start location.
pub(super) fn fill_symbol_evidence_locations(
    evidence: &mut [crate::types::Evidence],
    offsets: &rustc_hash::FxHashMap<&str, String>,
) {
    for ev in evidence.iter_mut() {
        if ev.location.is_none() {
            ev.location = offsets.get(ev.value.as_str()).cloned();
        }
    }
}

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
pub(crate) mod store;
pub(crate) mod tables;

/// Bit names for [`CapabilityMapper::trait_eval_flags`].
pub(super) mod flags {
    pub(super) const SIMPLE_EXACT: u16 = 1 << 0;
    pub(super) const SIMPLE_SUBSTR: u16 = 1 << 1;
    pub(super) const IDX_EXACT: u16 = 1 << 2;
    pub(super) const IDX_SUBSTR: u16 = 1 << 3;
    pub(super) const IDX_REGEX: u16 = 1 << 4;
    pub(super) const IDX_SYMBOL: u16 = 1 << 5;
    pub(super) const CONTENT_RAW: u16 = 1 << 6;
    pub(super) const CONTENT_TEXT: u16 = 1 << 7;
    pub(super) const RAW_INDEXED: u16 = 1 << 8;
    pub(super) const NEEDS_COUNT: u16 = 1 << 9;
    pub(super) const NEEDS_LOCATIONS: u16 = 1 << 10;
    pub(super) const IDX_LITERAL: u16 = 1 << 11;
    pub(super) const IDX_HEX: u16 = 1 << 12;
}

#[cfg(test)]
mod proximity_offset_tests {
    use super::*;
    use crate::composite_rules::{Condition, EvaluationContext, TextQuery};
    use crate::types::{AnalysisReport, TargetInfo};

    #[test]
    #[allow(clippy::expect_used)]
    fn raw_regex_proximity_uses_later_calls_in_mapper() {
        let mut mapper = CapabilityMapper::empty();
        for (id, pattern) in [
            ("test::run", r"task\.(run|execute)\(\)"),
            ("test::remote", r"remote\.install\(\)"),
        ] {
            mapper.rules.push_trait(TraitDefinition {
                id: id.into(),
                desc: id.into(),
                r#if: Condition::Text(TextQuery {
                    regex: Some(pattern.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        mapper
            .rules
            .push_composite(crate::composite_rules::CompositeTrait {
                id: "test::cluster".into(),
                all: Some(vec![
                    Condition::Trait {
                        id: "test::run".into(),
                    },
                    Condition::Trait {
                        id: "test::remote".into(),
                    },
                ]),
                near_bytes: Some(64),
                ..Default::default()
            });
        for (suffix, expected) in [
            ("remote.install(); task.run();", true),
            ("remote.install(); task.execute();", true),
            ("remote.install();", false),
        ] {
            let source = format!("{}{}{suffix}", "task.run();".repeat(40), " ".repeat(256));
            let mut report = AnalysisReport::new(TargetInfo {
                path: "bundle.js".into(),
                file_type: "javascript".into(),
                size_bytes: source.len() as u64,
                sha256: String::new(),
                architectures: None,
            });
            report.findings = mapper.evaluate_traits(&report, source.as_bytes());
            let ctx = EvaluationContext::new(
                &report,
                source.as_bytes(),
                RuleFileType::JavaScript,
                &[Platform::All],
                None,
                None,
            );
            let matched = mapper.rules.composite(0).evaluate(&ctx);
            assert_eq!(matched.is_some(), expected);
            if let Some(finding) = matched {
                for item in finding.evidence.iter().filter(|item| item.method == "raw") {
                    assert_eq!(item.count, item.offsets.len());
                    for offset in &item.offsets {
                        let offset =
                            usize::try_from(*offset).expect("test source offsets fit in usize");
                        assert_eq!(
                            &source.as_bytes()[offset..offset + item.value.len()],
                            item.value.as_bytes(),
                            "winning-window evidence must describe its actual match"
                        );
                    }
                }
            }
        }
    }

    /// Evaluates `rev ∧ b85` under `near_bytes`/`near_lines` over a Python
    /// `source`. With `whole_file_layer`, the report also carries a decoded
    /// layer holding the whole file at offset 0 — what `unicode-escape`
    /// extraction yields for a minified one-liner — so the text legs also
    /// match inside that layer.
    fn reverse_near_decode(
        source: &str,
        whole_file_layer: bool,
        near_bytes: Option<usize>,
        near_lines: Option<usize>,
    ) -> bool {
        let mut mapper = CapabilityMapper::empty();
        for (id, query) in [
            (
                "test::rev",
                TextQuery {
                    regex: Some(r"\[::\s*-\s*1\]".into()),
                    ..Default::default()
                },
            ),
            (
                "test::b85",
                TextQuery {
                    substr: Some("b85decode".into()),
                    ..Default::default()
                },
            ),
        ] {
            mapper.rules.push_trait(TraitDefinition {
                id: id.into(),
                desc: id.into(),
                r#if: Condition::Text(query),
                ..Default::default()
            });
        }
        mapper
            .rules
            .push_composite(crate::composite_rules::CompositeTrait {
                id: "test::rev-near-b85".into(),
                all: Some(vec![
                    Condition::Trait {
                        id: "test::rev".into(),
                    },
                    Condition::Trait {
                        id: "test::b85".into(),
                    },
                ]),
                near_bytes,
                near_lines,
                ..Default::default()
            });
        let mut report = AnalysisReport::new(TargetInfo {
            path: "x.py".into(),
            file_type: "python".into(),
            size_bytes: source.len() as u64,
            sha256: String::new(),
            architectures: None,
        });
        if whole_file_layer {
            report.strings.push(crate::types::StringInfo {
                value: source.into(),
                offset: Some(0),
                encoding: "utf8".into(),
                string_type: None,
                section: None,
                encoding_chain: vec!["unicode-escape".into()],
                fragments: None,
            });
        }
        report.findings = mapper.evaluate_traits(&report, source.as_bytes());
        let ctx = EvaluationContext::new(
            &report,
            source.as_bytes(),
            RuleFileType::Python,
            &[Platform::All],
            None,
            None,
        );
        mapper.rules.composite(0).evaluate(&ctx).is_some()
    }

    #[test]
    fn near_bytes_measures_real_distance_on_one_long_line() {
        let pad = "x".repeat(400);
        let far = format!("import base64;a=base64.b85decode(s);{pad}b=s[::-1];print(a,b)\n");
        let near = format!("import base64;{pad}a=base64.b85decode(s[::-1]);print(a)\n");
        for layer in [false, true] {
            assert!(
                !reverse_near_decode(&far, layer, Some(16), None),
                "far-apart legs on one line must not satisfy near_bytes (layer={layer})"
            );
            assert!(
                reverse_near_decode(&near, layer, Some(16), None),
                "adjacent legs on one line must satisfy near_bytes (layer={layer})"
            );
        }
    }

    #[test]
    fn near_lines_measures_real_distance_across_lines() {
        let far = format!(
            "import base64\na=base64.b85decode(s)\n{}b=s[::-1]\n",
            "y=1\n".repeat(50)
        );
        let near = format!("{}a=base64.b85decode(s)\nb=s[::-1]\n", "y=1\n".repeat(50));
        for layer in [false, true] {
            assert!(
                !reverse_near_decode(&far, layer, None, Some(3)),
                "legs 51 lines apart must not satisfy near_lines (layer={layer})"
            );
            assert!(
                reverse_near_decode(&near, layer, None, Some(3)),
                "legs on adjacent lines must satisfy near_lines (layer={layer})"
            );
            assert!(
                !reverse_near_decode(&far, layer, Some(16), None),
                "legs on distant lines must not satisfy near_bytes (layer={layer})"
            );
        }
    }

    /// A literal leg (`substr:`) whose first occurrence lies far outside the
    /// window must still pair with a later occurrence inside it: proximity
    /// reads every location, not just the first.
    #[test]
    fn near_lines_uses_later_occurrence_of_literal_leg() {
        let source = format!(
            "# uses b85decode below\n{}a=base64.b85decode(s[::-1])\n",
            "y=1\n".repeat(50)
        );
        assert!(
            reverse_near_decode(&source, false, None, Some(1)),
            "a later b85decode beside the reversal must satisfy near_lines"
        );
        assert!(
            reverse_near_decode(&source, false, Some(32), None),
            "a later b85decode beside the reversal must satisfy near_bytes"
        );
    }
}
