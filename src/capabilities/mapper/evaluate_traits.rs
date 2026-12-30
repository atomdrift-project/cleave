//! Atomic trait evaluation against analysis reports.
//!
//! This module handles the evaluation of atomic trait definitions, which are the building
//! blocks of the capability detection system. It includes optimizations like:
//! - Index-based filtering by file type
//! - Batched Aho-Corasick string matching with evidence caching
//! - Parallel evaluation of applicable traits
//! - Early termination for empty files

use crate::composite_rules::context::AstKindCache;

use crate::composite_rules::TreeSitterQuery;
use crate::composite_rules::ast_kinds::map_kind_to_node_types;
use crate::composite_rules::{Arch, Condition, EvaluationContext, SectionMap};
use crate::types::{AnalysisReport, Criticality, Evidence, Finding, FindingKind};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Default)]
pub(crate) struct AstKindPlan {
    pub(crate) required: FxHashSet<String>,
    pub(crate) call_types: FxHashSet<&'static str>,
}

/// Per-file 1/2/3-gram bitsets cached across independent and dependent trait
/// evaluation passes so a file is not rescanned for every pass.
pub(crate) struct FileSignatures {
    pub(super) raw: Option<super::content_signature::Signature>,
    pub(super) source: Option<super::content_signature::Signature>,
    pub(super) encoded: Option<super::content_signature::Signature>,
    pub(super) path: Option<super::content_signature::Signature>,
    pub(super) literals: Option<super::content_signature::Signature>,
}

/// Compact L1d-resident bitsets mirroring the Aho-Corasick match sets on
/// [`TraitEvalCache`], shared across independent and dependent passes so the
/// ~11k-trait pre-gate avoids repeated pointer-chasing `FxHashSet` probes.
pub(crate) struct CachedEvalBits {
    string_matched: crate::capabilities::indexes::TraitBitSet,
    regex_candidates: crate::capabilities::indexes::TraitBitSet,
    symbol_matched: crate::capabilities::indexes::TraitBitSet,
    literal_candidates: Option<crate::capabilities::indexes::TraitBitSet>,
    hex_matched: Option<crate::capabilities::indexes::TraitBitSet>,
    raw_regex_matches: Option<crate::capabilities::indexes::TraitBitSet>,
}

impl CachedEvalBits {
    fn from_set(
        num_traits: usize,
        set: &FxHashSet<usize>,
    ) -> crate::capabilities::indexes::TraitBitSet {
        let mut bs = crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
        for &idx in set {
            bs.insert(idx);
        }
        bs
    }

    fn build(num_traits: usize, cache: &TraitEvalCache<'_>) -> Self {
        Self {
            string_matched: Self::from_set(num_traits, cache.string_matched_traits),
            regex_candidates: Self::from_set(num_traits, cache.regex_candidates),
            symbol_matched: Self::from_set(num_traits, cache.symbol_matched_traits),
            literal_candidates: cache.literal_candidates.map(|map| {
                let mut bs = crate::capabilities::indexes::TraitBitSet::with_capacity(num_traits);
                for &idx in map.keys() {
                    bs.insert(idx);
                }
                bs
            }),
            hex_matched: cache
                .hex_matched_traits
                .map(|set| Self::from_set(num_traits, set)),
            raw_regex_matches: cache
                .raw_regex_matches
                .map(|set| Self::from_set(num_traits, set)),
        }
    }
}

/// What [`CapabilityMapper::sweep_bytes`] read from a file's bytes, and the
/// file type it read them for.
#[derive(Debug)]
pub(crate) struct ByteSweeps {
    file_type: crate::composite_rules::FileType,
    raw_regex_hits: crate::capabilities::indexes::RawGateHits,
    hex_matched_traits: Option<FxHashSet<usize>>,
    raw_signature: Option<super::content_signature::Signature>,
}

/// Pre-computed caches passed to trait evaluation to avoid redundant work.
pub(crate) struct TraitEvalCache<'a> {
    pub raw_regex_matches: Option<&'a FxHashSet<usize>>,
    pub raw_atom_offsets: Option<&'a FxHashMap<usize, Vec<u32>>>,
    /// Indexed traits whose atoms occur in the member's decoded string
    /// layers; see `RawGateHits::decoded_candidates`.
    pub decoded_candidates: Option<&'a FxHashSet<usize>>,
    /// Indexed traits whose raw-byte atoms were absent from `binary_data`
    /// and matched only in `decoded_candidates`; see `RawGateHits::decoded_only_traits`.
    pub decoded_only_traits: Option<&'a FxHashSet<usize>>,
    pub section_map: &'a SectionMap,
    pub string_matched_traits: &'a FxHashSet<usize>,
    pub symbol_matched_traits: &'a FxHashSet<usize>,
    pub cached_evidence: &'a FxHashMap<usize, Vec<Evidence>>,
    pub regex_candidates: &'a FxHashSet<usize>,
    /// Per regex trait, which `report.strings` hold its prefix literal.
    pub regex_candidate_strings: Option<&'a super::RegexCandidateStrings>,
    /// Per indexed `Condition::Literal` trait, which `report.strings` literal
    /// entries matched its needle/atoms.
    pub literal_candidates: Option<&'a FxHashMap<usize, Vec<u32>>>,
    /// Indexed `Condition::Hex` traits with at least one mandatory byte atom
    /// present in `binary_data`.
    pub hex_matched_traits: Option<&'a FxHashSet<usize>>,
    /// Lazily-built per-file gram signatures shared across Pass 1 and Pass 2+.
    pub file_signatures: &'a OnceLock<FileSignatures>,
    /// The raw-byte signature, when it was read ahead of the evaluation (see
    /// [`CapabilityMapper::sweep_bytes`]): a 25 MB archive's took 30 ms of
    /// its container evaluation on one thread.
    pub(super) raw_signature: Option<&'a super::content_signature::Signature>,
    /// Lazily-built dense bitsets mirroring the match sets above across passes.
    pub eval_bits: &'a OnceLock<CachedEvalBits>,
    /// What the conditions build once from the file's strings and bytes,
    /// shared across Pass 1 and Pass 2+: a 43 MB library's 120,000 strings
    /// took 15 ms to index for the first `exact:` asked of them, and the one
    /// dependent trait that asked again had the index built again.
    pub file_caches: &'a crate::composite_rules::context::FileEvalCaches,
    pub arch_ranges: Option<&'a [(Arch, std::ops::Range<usize>)]>,
    pub ast_node_text: Option<&'a crate::composite_rules::evaluators::NodeTextIndex<'a>>,
    pub ast_kind_cache: Option<&'a AstKindCache>,
    /// Raw-file string-index scan ran for this source member. Enables
    /// skip-if-absent for exact/substr/regex-prefix `type: text` without
    /// taking the extracted-string evidence fast path.
    pub source_text_prefiltered: bool,
    /// Batched `query:` results for this file. Missing → per-trait QueryCursor.
    pub ast_query_cache:
        Option<&'a FxHashMap<String, crate::composite_rules::context::ConditionResult>>,
    /// Pre-indexed named AST nodes by `kind_id` for per-query unanchored walks.
    pub ast_nodes_by_kind: Option<&'a crate::composite_rules::context::AstNodesByKind<'a>>,
    /// The file holds no byte >= 0x80, so a trait whose regex
    /// `requires_non_ascii` cannot match it. `false` when unknown (never skips).
    pub content_is_ascii: bool,
}

/// Which half of the trait set one filtered pass evaluates, plus any findings
/// that are not in the report yet but must be visible to `trait:` conditions.
///
/// The two travel together because they are the same question asked twice: the
/// dependent pass exists to react to what the independent pass just found, so
/// it needs those findings in scope. Carrying them here — rather than handing
/// evaluation a report clone with the findings spliced in — matters at
/// container scope, where cloning an archive report copies every member's
/// `FileAnalysis` and strings (gigabytes per call on a
/// 63k-member archive, and a top single-threaded finalize cost).
#[derive(Clone, Copy)]
pub(crate) struct TraitPass<'a> {
    /// `false` evaluates traits WITHOUT `trait:` dependencies, `true` those WITH.
    pub dependent_only: bool,
    /// Findings the report does not carry yet; `EvaluationContext` folds these
    /// into its finding-id index, so `trait:` conditions see them exactly as if
    /// they had been appended to `report.findings`.
    pub extra_findings: Option<&'a [Finding]>,
    /// Worklist narrowing for fixed-point iterations ≥ 2: the finding ids the
    /// PREVIOUS iteration added. When set, only traits with a `trait:` ref
    /// those ids could satisfy are re-evaluated — an unchanged input can't
    /// change an unmatched trait's result. `None` (the first pass) evaluates
    /// every dependent trait.
    pub changed_ids: Option<&'a [crate::types::Istr]>,
    /// Trait ids that already produced a finding. Paired with `changed_ids`:
    /// re-evaluating them is pure waste, because the fixed-point loops dedup
    /// by id and would discard whatever they return.
    pub settled_ids: Option<&'a rustc_hash::FxHashSet<crate::types::Istr>>,
    /// Where this pass records the `unless:`/`downgrade:` legs that withheld or
    /// demoted a notable-or-above trait. Threaded on the pass rather than as a
    /// parameter so every constructor below carries it to the one context the
    /// pass builds.
    pub suppressions: Option<&'a crate::types::SuppressionSink>,
}

impl<'a> TraitPass<'a> {
    /// Traits with no `trait:` dependency — nothing earlier to observe.
    pub(crate) fn independent() -> Self {
        Self {
            dependent_only: false,
            extra_findings: None,
            changed_ids: None,
            settled_ids: None,
            suppressions: None,
        }
    }

    /// Traits with a `trait:` dependency, observing `extra` on top of the report.
    pub(crate) fn dependent(extra: Option<&'a [Finding]>) -> Self {
        Self {
            dependent_only: true,
            extra_findings: extra,
            changed_ids: None,
            settled_ids: None,
            suppressions: None,
        }
    }

    /// A fixed-point re-iteration: like [`Self::dependent`], but narrowed to
    /// traits affected by `changed` and not already settled.
    pub(crate) fn dependent_rescan(
        extra: Option<&'a [Finding]>,
        changed: &'a [crate::types::Istr],
        settled: &'a rustc_hash::FxHashSet<crate::types::Istr>,
    ) -> Self {
        Self {
            dependent_only: true,
            extra_findings: extra,
            changed_ids: Some(changed),
            settled_ids: Some(settled),
            suppressions: None,
        }
    }

    /// Record this pass's suppressions into `sink`.
    #[must_use]
    pub(crate) fn recording(mut self, sink: Option<&'a crate::types::SuppressionSink>) -> Self {
        self.suppressions = sink;
        self
    }
}

/// Raw-content gate telemetry (logged by `log_raw_gate_stats` at end of scan):
/// how many trait evaluations had a gateable content regex, how many of those
/// were actually covered by the raw index, and how many were skipped.
pub(crate) static RAW_GATE_ELIGIBLE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub(crate) static RAW_GATE_INDEXED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub(crate) static RAW_GATE_SKIPPED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Gate telemetry is opt-in (`CLEAVE_PHASE_STATS=1`): the counters below sit
/// in the per-trait loop (13M+ increments on a large archive), and a shared
/// atomic RMW per evaluation is cache-line ping-pong across every worker.
fn gate_stats_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::env::flag("CLEAVE_PHASE_STATS"))
}

/// Traits evaluated serially per Rayon job before that job's mutable context
/// is dropped.
pub(super) const PARALLEL_TRAIT_CHUNK: usize = 64;
/// File bytes one Rayon job's traits may each read in full: the job holds
/// [`PARALLEL_TRAIT_CHUNK`] traits up to a 512 KiB file, and fewer above it.
pub(super) const SWEEP_BYTES_PER_JOB: usize = PARALLEL_TRAIT_CHUNK * 512 * 1024;
/// Source size from which AST queries without a batch result are evaluated
/// one trait per job ahead of the chunked loop. Below it a standalone query
/// is cheap and the per-job context clone would dominate.
const HEAVY_AST_TAIL_MIN_BYTES: usize = 512 * 1024;

/// Log the raw-content gate counters at `info`.
pub(crate) fn log_raw_gate_stats() {
    if !gate_stats_enabled() {
        return;
    }
    tracing::info!(
        eligible = RAW_GATE_ELIGIBLE.load(std::sync::atomic::Ordering::Relaxed),
        indexed = RAW_GATE_INDEXED.load(std::sync::atomic::Ordering::Relaxed),
        skipped = RAW_GATE_SKIPPED.load(std::sync::atomic::Ordering::Relaxed),
        "raw-content gate stats"
    );
}

/// Record one AST node into the kind cache if a `kind:`/`node:` trait needs it.
/// Shared by the source-analyzer fact walk and `build_ast_kind_cache` so a
/// second cursor pass is not required for bag-identical `kind: call` matches.
pub(crate) fn record_ast_kind_node(
    kind: &str,
    node: &tree_sitter::Node<'_>,
    source: &[u8],
    required_node_types: &FxHashSet<String>,
    call_node_types: &FxHashSet<&'static str>,
    cache: &mut AstKindCache,
) {
    if !required_node_types.contains(kind) {
        return;
    }
    // Only the first `EVIDENCE_CHARS` chars of the node's text are kept, so
    // validate and count a bounded prefix instead of the node's whole span:
    // on a deeply nested tree (a 5 MB single-expression JSFuck bundle) every
    // ancestor node spans megabytes, and `utf8_text` plus a full char count
    // per node was 48% of that file's main-thread time. `source` is the
    // UTF-8 view the AST was parsed from, so a prefix that is cut inside a
    // multi-byte char is the only way the bounded validation can fail.
    const EVIDENCE_CHARS: usize = 100;
    const PREFIX_BYTES: usize = EVIDENCE_CHARS * 4 + 4;
    let span = &source[node.start_byte()..node.end_byte()];
    let prefix = &span[..span.len().min(PREFIX_BYTES)];
    let text = match std::str::from_utf8(prefix) {
        Ok(text) => text,
        Err(err) if err.error_len().is_none() && prefix.len() < span.len() => {
            // Cut mid-char at the prefix boundary: keep the complete chars.
            std::str::from_utf8(&prefix[..err.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return,
    };
    let alt_value = if call_node_types.contains(kind) {
        crate::analyzers::symbol_extraction::extract_function_name(node, source)
    } else {
        None
    };
    let truncation = text.char_indices().nth(EVIDENCE_CHARS);
    let position = node.start_position();
    let record = crate::composite_rules::context::AstKindNode {
        prefix_bytes: truncation.map_or(text.len(), |(end, _)| end) as u16,
        truncated: truncation.is_some(),
        alt_value: alt_value.map(String::into_boxed_str),
        start: node.start_byte() as u32,
        row: position.row as u32,
        column: position.column as u32,
    };
    if let Some(nodes) = cache.get_mut(kind) {
        nodes.push(record);
    } else {
        cache.insert(kind.to_owned(), vec![record]);
    }
}

impl super::CapabilityMapper {
    /// Node kinds `kind:`/`node:` traits need for this file type, plus the
    /// call-expression kinds whose function name goes in `Evidence.alt_value`.
    /// Empty `required` means the kind-cache walk can be skipped.
    pub(crate) fn ast_kind_cache_plan(
        &self,
        file_type: crate::composite_rules::FileType,
    ) -> std::sync::Arc<AstKindPlan> {
        let indexes = self.match_indexes();
        if let Some(plan) = indexes.ast_kind_plans.read().get(&file_type) {
            return std::sync::Arc::clone(plan);
        }
        let applicable_indices = indexes
            .trait_index
            .applicable(&file_type)
            .into_indices_static();
        let mut required_node_types = FxHashSet::default();
        for idx in applicable_indices {
            if let Condition::TreeSitter(TreeSitterQuery { kind, node, .. }) =
                &self.rules.trait_def(idx).r#if
            {
                if let Some(k) = kind {
                    for &nt in map_kind_to_node_types(k, file_type) {
                        required_node_types.insert(nt.to_owned());
                    }
                } else if let Some(n) = node {
                    required_node_types.insert(n.clone());
                }
            }
        }
        let call_node_types = map_kind_to_node_types("call", file_type)
            .iter()
            .copied()
            .collect();
        let plan = std::sync::Arc::new(AstKindPlan {
            required: required_node_types,
            call_types: call_node_types,
        });
        std::sync::Arc::clone(
            indexes
                .ast_kind_plans
                .write()
                .entry(file_type)
                .or_insert(plan),
        )
    }

    /// Pre-walk the cached AST once, collecting every node whose kind some
    /// applicable `kind:`/`node:` trait needs into a `kind → evidence` map (Idea
    /// 9). Call-expression nodes also carry the extracted function name in
    /// `alt_value` so `kind: call, exact: <name>` rules match `name(args)`.
    ///
    /// Returns `None` when there's no tree, the bytes aren't UTF-8, or no
    /// applicable trait asks for an AST node — the same conditions under which
    /// the per-trait path falls back to walking the tree itself. Shared by
    /// `evaluate_traits_with_ast` and the merged evaluation path so the two can't
    /// drift (a drift here silently drops `kind: call` matches on one path).
    pub(crate) fn build_ast_kind_cache(
        &self,
        cached_ast: Option<&tree_sitter::Tree>,
        binary_data: &[u8],
        file_type: crate::composite_rules::FileType,
    ) -> Option<AstKindCache> {
        let tree = cached_ast?;
        let source = filefacts::source_text_for_ast(binary_data);
        let plan = self.ast_kind_cache_plan(file_type);
        if plan.required.is_empty() {
            return None;
        }

        let mut cache: AstKindCache = FxHashMap::default();
        let mut cursor = tree.walk();
        crate::analyzers::ast_walker::walk_tree_with_stats(&mut cursor, None, |node, _| {
            record_ast_kind_node(
                node.kind(),
                &node,
                source.as_bytes(),
                &plan.required,
                &plan.call_types,
                &mut cache,
            );
            true
        });
        Some(cache)
    }

    pub(in crate::capabilities) fn boolean_ast_queries<'a>(&'a self) -> &'a FxHashSet<String> {
        // Read before the cell is touched: a cold build fans out.
        let eval_flags = self.trait_eval_flags();
        self.boolean_ast_queries.get_or_init(|| {
            let mut requirements: FxHashMap<&str, bool> = FxHashMap::default();
            let mut add = |condition: &'a Condition, full: bool| {
                if let Some(query) = condition.ast_query_text() {
                    *requirements.entry(query).or_default() |= full;
                }
            };
            for (idx, t) in self.rules.loaded_traits() {
                let full = eval_flags[idx]
                    & (super::flags::NEEDS_COUNT | super::flags::NEEDS_LOCATIONS)
                    != 0;
                add(&t.r#if, full);
                for c in t.unless.iter().flatten() {
                    add(c, false);
                }
                if let Some(d) = &t.downgrade {
                    for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                        add(c, false);
                    }
                }
            }
            // Composite conditions may count or compare evidence locations.
            // Conservatively retain complete results for their direct queries.
            for (_, rule) in self.rules.loaded_composites() {
                for c in rule
                    .all
                    .iter()
                    .flatten()
                    .chain(rule.any.iter().flatten())
                    .chain(rule.unless.iter().flatten())
                {
                    add(c, true);
                }
                if let Some(d) = &rule.downgrade {
                    for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                        add(c, true);
                    }
                }
            }
            requirements
                .into_iter()
                .filter(|(_, full)| !full)
                .map(|(q, _)| q.to_owned())
                .collect()
        })
    }

    fn collect_ast_query_strings<'a>(&'a self, indices: &[usize]) -> Vec<&'a str> {
        // Guarded positive queries ride the batch too: one shared cursor
        // walk is cheaper than the standalone evaluations an `unless` hit
        // would spare. The batch only caches results, so `unless` still
        // suppresses exactly as it would without it.
        let mut seen = FxHashSet::default();
        let mut out = Vec::new();
        let mut push = |c: &'a Condition| {
            if let Some(q) = c.ast_query_text()
                && seen.insert(q)
            {
                out.push(q);
            }
        };
        for &idx in indices {
            let t = self.rules.trait_def(idx);
            push(&t.r#if);
            if let Some(unless) = &t.unless {
                for c in unless {
                    push(c);
                }
            }
            if let Some(d) = &t.downgrade {
                for c in d.any.iter().flatten().chain(d.all.iter().flatten()) {
                    push(c);
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// One trait evaluation step for `evaluate_traits_filtered_with_cache`'s
    /// loop: static-flag gates, then the actual `TraitDefinition::evaluate`.
    /// Split out so the loop can reuse one mutable context per worker (the
    /// closure form could not name the context lifetime).
    #[allow(clippy::too_many_arguments)]
    fn eval_one_trait<'a>(
        &self,
        trait_ctx: &mut EvaluationContext<'a>,
        idx: usize,
        cache: &TraitEvalCache<'_>,
        eval_flags: &[u16],
        dependent_only: bool,
        use_string_prefilters: bool,
        is_raw_text: bool,
        base_cached_evidence: Option<&'a rustc_hash::FxHashMap<usize, Vec<Evidence>>>,
    ) -> Option<Finding> {
        // Check cancellation before each trait — this is the innermost
        // loop that processes ~9000 traits per file, and is the main reason
        // analysis can't be interrupted once it enters trait evaluation.
        // The traits skipped from here on are missing, so the report says so
        // (and is never cached) rather than reading as complete.
        if trait_ctx.is_cancelled() {
            trait_ctx.record_cancelled();
            return None;
        }

        let trait_def = self.rules.trait_def(idx);
        let tf = eval_flags[idx];
        // A trait with a dependency (`unless:` naming another trait, say)
        // still has an `if:` of its own, and one whose indexed needle or
        // atoms no string holds cannot match whatever it depends on: the
        // skips below hold for it too. Left out of them, each such regex and
        // `word:` swept every string of every binary to find nothing. Only
        // the synthesized finding is not for it: its `unless:` has to run.
        //
        // Extracted-string skips stay off for raw-text source unless
        // `source_text_prefiltered`: `type: text` searches the file bytes,
        // and extracted literals miss span-syntax (`require('./prebuilt/…')`).
        // When the raw file was scanned as one haystack, skip-if-absent is
        // sound. The evidence fast path below is PE-only — it would replace
        // `eval_raw` evidence with extracted-string hits.
        if use_string_prefilters
            && !dependent_only
            && !is_raw_text
            && (tf & (super::flags::SIMPLE_EXACT | super::flags::SIMPLE_SUBSTR)) != 0
            && (tf & super::flags::TEXT_ENCODING_NONE) == 0
        {
            // Simple exact/substr string trait: cached evidence is the
            // whole answer (hit -> synthesized finding, miss -> None).
            if let Some(evidence) = cache.cached_evidence.get(&idx)
                && !evidence.is_empty()
            {
                return Some(Finding {
                    precomputed_spans: None,
                    src: None,
                    id: trait_def.shared_id(),
                    desc: trait_def.shared_desc(),
                    conf: trait_def.conf,
                    crit: trait_def.crit,
                    mbc: trait_def.mbc.as_deref().map(Into::into),
                    attack: trait_def.attack.as_deref().map(Into::into),
                    evidence: evidence.clone(),
                    match_count: 0,
                    kind: FindingKind::Capability,
                    trait_refs: vec![],
                    source_file: crate::composite_rules::traits::rule_source_file(
                        &trait_def.defined_in,
                    ),
                    downgraded: false,
                });
            }
            return None;
        }

        trait_ctx.current_trait_idx = Some(idx);
        trait_ctx.cached_evidence =
            if tf & (super::flags::NEEDS_COUNT | super::flags::NEEDS_LOCATIONS) != 0 {
                None
            } else {
                base_cached_evidence
            };

        // The work list applies both the platform and file-type gates
        // before an index reaches here.
        let _locations = crate::composite_rules::evaluators::MatchLocationsGuard::set(
            tf & super::flags::NEEDS_LOCATIONS != 0,
        );
        trait_def.evaluate_pregated(trait_ctx)
    }

    /// One QueryCursor walk for every applicable `query:` on this file.
    /// `None` leaves `eval_ast_query` on the per-trait path.
    pub(crate) fn build_ast_query_batch(
        &self,
        cached_ast: Option<&tree_sitter::Tree>,
        binary_data: &[u8],
        file_type: crate::composite_rules::FileType,
        cancellation: Option<&std::sync::atomic::AtomicBool>,
        node_text: Option<&crate::composite_rules::evaluators::NodeTextIndex<'_>>,
    ) -> Option<FxHashMap<String, crate::composite_rules::context::ConditionResult>> {
        // Rule-performance validation times queries one at a time: all of
        // them, or only those a scoped mapper names (see `measuring_only`).
        let measured = if crate::validation_performance::active() {
            Some(self.measured_ast_queries.as_deref()?)
        } else {
            None
        };
        let tree = cached_ast?;
        // Off unless asked for. The shared walk answers every query that
        // passes its literal gate, whether or not a trait goes on to ask for
        // it. Measured against one walk per query asked, it cost 5-20% more
        // of a scan's instructions (minified JavaScript most, Python least)
        // for the same findings.
        static BATCH_ENABLED: OnceLock<bool> = OnceLock::new();
        if !*BATCH_ENABLED.get_or_init(|| crate::env::bool_var("CLEAVE_AST_BATCH").unwrap_or(false))
        {
            return None;
        }
        // On small sources, preparing a private copy of the combined query
        // costs more than the short individual walks, whose compiled queries
        // are already shared. Reserve batching for larger files.
        const BATCH_MIN_BYTES: usize = 4 * 1024;
        if !file_type.supports_ast_queries() || binary_data.len() < BATCH_MIN_BYTES {
            return None;
        }
        let source = filefacts::source_text_for_ast(binary_data);
        let indices: Vec<_> = self
            .match_indexes()
            .trait_index
            .applicable(&file_type)
            .into_indices_static()
            .collect();
        let mut queries = self.collect_ast_query_strings(&indices);
        if let Some(measured) = measured {
            queries.retain(|q| !measured.contains(*q));
        }
        crate::composite_rules::evaluators::batch_ast_queries_with_index(
            tree,
            &source,
            file_type,
            &queries,
            Some(std::time::Instant::now() + std::time::Duration::from_secs(180)),
            cancellation,
            None,
            node_text,
            Some(self.boolean_ast_queries()),
        )
    }

    /// This mapper for rule-performance validation of an edit: only the AST
    /// queries of rules defined in `files` (scope keys, see
    /// [`super::change_scope::scope_key`]) are timed one at a time, and the
    /// shared batch answers every other query, as it does in a scan. A query
    /// text an edited rule shares with an unedited one is timed.
    #[cfg(feature = "lint")]
    #[must_use]
    pub(crate) fn measuring_only(&self, files: &std::collections::BTreeSet<String>) -> Self {
        let edited = |path: &std::path::Path| files.contains(&super::change_scope::scope_key(path));
        let traits: Vec<usize> = (0..self.rules.trait_count())
            .filter(|&i| edited(&self.rules.trait_def(i).defined_in))
            .collect();
        let mut measured: FxHashSet<String> = self
            .collect_ast_query_strings(&traits)
            .into_iter()
            .map(str::to_owned)
            .collect();
        for c in self
            .rules
            .all_composites()
            .iter()
            .filter(|c| edited(&c.defined_in))
        {
            let downgrade = c.downgrade.iter().flat_map(|d| d.any.iter().chain(&d.all));
            let conditions = [&c.all, &c.any, &c.unless]
                .into_iter()
                .flatten()
                .chain(downgrade)
                .flatten();
            measured.extend(
                conditions
                    .filter_map(Condition::ast_query_text)
                    .map(str::to_owned),
            );
        }
        tracing::info!(
            files = files.len(),
            queries = measured.len(),
            "rule-performance validation scoped to edited rules"
        );
        Self {
            measured_ast_queries: Some(std::sync::Arc::new(measured)),
            ..self.clone()
        }
    }

    /// Sweep `bytes` as [`Self::evaluate_traits_with_ast`] will for a file
    /// of `file_type`: the passes of its evaluation that read nothing but
    /// the bytes, for a caller that has them before it has the report.
    /// `None` for a file whose evaluation records where its raw atoms are:
    /// a small one, or one searched as raw text.
    #[must_use]
    pub(crate) fn sweep_bytes(&self, bytes: &[u8], file_type: &str) -> Option<ByteSweeps> {
        let file_type = self.detect_file_type(file_type);
        if bytes.len() <= super::evaluate_merged::RAW_GATE_MAX_BYTES
            || file_type.uses_raw_text_search()
        {
            return None;
        }
        let text = self.text_indexes(file_type);
        let raw_regex_hits = self
            .match_indexes()
            .raw_content_regex_index
            .find_matches_detailed(bytes, &file_type, false);
        let hex_matched_traits =
            (!text.hex_match_index.is_empty()).then(|| text.hex_match_index.find_matches(bytes));
        Some(ByteSweeps {
            file_type,
            raw_regex_hits,
            hex_matched_traits,
            raw_signature: super::content_signature::Signature::raw(bytes),
        })
    }

    /// Evaluate trait definitions against an analysis report with optional cached AST.
    /// `inline_yara` supplies pre-scanned results from the combined YARA engine, keyed by
    /// namespace (`"inline.{trait_id}"`), enabling fast lookup in `eval_yara_inline`.
    /// `sweeps` is what [`Self::sweep_bytes`] read from `binary_data` ahead of
    /// this call; it is used when it was swept as this evaluation would
    /// sweep, and the bytes are swept here otherwise.
    ///
    /// Platform filtering is controlled by the `platform` field set via `with_platform()`.
    #[must_use]
    pub(crate) fn evaluate_traits_with_ast(
        &self,
        report: &AnalysisReport,
        binary_data: &[u8],
        cached_ast: Option<&tree_sitter::Tree>,
        inline_yara: Option<&HashMap<String, Vec<Evidence>>>,
        sweeps: Option<ByteSweeps>,
    ) -> Vec<Finding> {
        // Determine file type from report (platform comes from self.platform)
        let file_type = self.evaluation_file_type(report, binary_data.len());

        // Build section map for location-constrained matching from the report's
        // already-populated sections. Standalone trait evaluation should not
        // parse file bytes just to rebuild data the analyzer already owns.
        let section_map = if file_type.has_sections() && !report.sections.is_empty() {
            SectionMap::from_report_sections(&report.sections, binary_data.len() as u64)
        } else {
            SectionMap::empty(binary_data.len() as u64)
        };

        // Idea 9: Batch AST node collection
        let ast_kind_cache = self.build_ast_kind_cache(cached_ast, binary_data, file_type);
        let ast_query_cache =
            self.build_ast_query_batch(cached_ast, binary_data, file_type, None, None);
        let ast_nodes_by_kind = if ast_query_cache.is_none() {
            cached_ast.map(|tree| {
                EvaluationContext::index_ast_nodes_by_kind(
                    tree,
                    binary_data
                        .len()
                        .min(crate::composite_rules::evaluators::AST_QUERY_BYTE_LIMIT),
                )
            })
        } else {
            None
        };

        // Pre-filter using batched Aho-Corasick string matching WITH evidence
        // caching. Source files scan the raw bytes; PE still uses extracted
        // strings plus import/export pseudo-entries.
        let text = self.text_indexes(file_type);
        let string_prefilter = super::build_string_prefilter(
            &text.string_match_index,
            &file_type,
            binary_data,
            report,
        );
        let string_matched_traits = string_prefilter.matched;
        let mut cached_evidence = string_prefilter.evidence;
        let regex_candidates = string_prefilter.regex_candidates;
        let regex_candidate_strings = string_prefilter.regex_candidate_strings;
        let source_text_prefiltered = string_prefilter.source_text_prefiltered;

        // Run symbol matching ONCE across exact, substr, and regex patterns.
        // Evidence flows into cached_evidence so eval_symbol's FAST PATH 0 can
        // skip the per-symbol iteration on repeat trait evaluation. The
        // haystack spans imports/exports plus filefacts call/member/bind/
        // identifier names (see `build_all_symbols`).
        let all_symbols = super::build_all_symbols(report);
        let (symbol_matched_traits, symbol_evidence) = text
            .symbol_match_index
            .find_matches_with_evidence(&all_symbols);
        let symbol_offsets = super::build_symbol_offset_map(report);
        for (trait_idx, mut ev) in symbol_evidence {
            super::fill_symbol_evidence_locations(&mut ev, &symbol_offsets);
            ev.retain(|item| item.location.is_some());
            if !ev.is_empty() {
                cached_evidence
                    .entry(trait_idx)
                    .or_default()
                    .append(&mut ev);
            }
        }

        // Pre-filter using batched regex matching for Content conditions
        let record_offsets = file_type.uses_raw_text_search_in(report)
            || binary_data.len() <= super::evaluate_merged::RAW_GATE_MAX_BYTES;
        let literal_candidates = text.literal_match_index.find_candidates(report);
        // The indexes over one type's traits and over every trait give a
        // trait of that type the same answer (see `text_indexes`), so which
        // of the two the sweep read does not matter.
        let swept = sweeps.filter(|ahead| !record_offsets && ahead.file_type == file_type);
        let (raw_regex_hits, hex_matched_traits, raw_signature) = match swept {
            Some(ahead) => (
                ahead.raw_regex_hits,
                ahead.hex_matched_traits,
                ahead.raw_signature,
            ),
            None => (
                self.match_indexes()
                    .raw_content_regex_index
                    .find_matches_detailed(binary_data, &file_type, record_offsets),
                (!text.hex_match_index.is_empty())
                    .then(|| text.hex_match_index.find_matches(binary_data)),
                None,
            ),
        };
        let file_signatures = OnceLock::new();
        let eval_bits = OnceLock::new();
        let file_caches = crate::composite_rules::context::FileEvalCaches::default();

        let cache = TraitEvalCache {
            raw_regex_matches: Some(&raw_regex_hits.traits),
            raw_atom_offsets: Some(&raw_regex_hits.atom_offsets),
            decoded_candidates: None,
            decoded_only_traits: None,
            section_map: &section_map,
            string_matched_traits: &string_matched_traits,
            symbol_matched_traits: &symbol_matched_traits,
            cached_evidence: &cached_evidence,
            regex_candidates: &regex_candidates,
            regex_candidate_strings: Some(&regex_candidate_strings),
            literal_candidates: Some(&literal_candidates),
            hex_matched_traits: hex_matched_traits.as_ref(),
            file_signatures: &file_signatures,
            raw_signature: raw_signature.as_ref(),
            eval_bits: &eval_bits,
            file_caches: &file_caches,
            arch_ranges: None,
            ast_kind_cache: ast_kind_cache.as_ref(),
            source_text_prefiltered,
            ast_query_cache: ast_query_cache.as_ref(),
            ast_nodes_by_kind: ast_nodes_by_kind.as_ref(),
            ast_node_text: None,
            // Decoded layers (`\uXXXX` escapes, base64, xor) can carry non-ASCII
            // text that the raw bytes do not: a `\u30xx`-escaped JS bundle is
            // pure ASCII yet its unicode-escape strings are Japanese, and the
            // script traits match there. Gate only when the decoded strings are
            // ASCII too (they are already extracted, so this is one pass over
            // them, not a decode).
            content_is_ascii: binary_data.is_ascii()
                && report.strings.iter().all(|s| s.value.as_ref().is_ascii()),
        };

        // Pass 1: Evaluate independent traits
        let mut findings = self.evaluate_traits_filtered_with_cache(
            report,
            binary_data,
            cached_ast,
            inline_yara,
            TraitPass::independent(),
            &cache,
            None,
        );

        // Pass 2: Evaluate dependent traits (iteratively until fixed point).
        // `findings` doubles as the extra-findings scope: it holds pass 1's
        // results plus everything later iterations add, which is exactly what
        // the previous report clone spliced into `report.findings`.
        const MAX_ITERATIONS: usize = 10;
        // Deduplicate only findings emitted by this evaluation. Input findings
        // supply context, but may belong to another subject: an archive carries
        // member findings with the same IDs as its own raw-byte detections.
        // Treating those IDs as settled discarded the fresh container match.
        let mut settled: rustc_hash::FxHashSet<crate::types::Istr> =
            findings.iter().map(|f| f.id.clone()).collect();
        let mut changed: Vec<crate::types::Istr> = Vec::new();
        for iteration in 0..MAX_ITERATIONS {
            let pass = if iteration == 0 {
                TraitPass::dependent(Some(&findings))
            } else {
                // Re-iterations only re-run traits the previous round's new
                // findings could affect; everything else is provably unchanged.
                TraitPass::dependent_rescan(Some(&findings), &changed, &settled)
            };
            let dep_findings = self.evaluate_traits_filtered_with_cache(
                report,
                binary_data,
                cached_ast,
                inline_yara,
                pass,
                &cache,
                None,
            );

            if dep_findings.is_empty() {
                break;
            }

            let mut new_ids = Vec::new();
            for f in dep_findings {
                if !settled.contains(f.id.as_str()) {
                    settled.insert(f.id.clone().to_string().into());
                    new_ids.push(f.id.clone());
                    findings.push(f);
                }
            }

            if new_ids.is_empty() {
                break;
            }
            changed = new_ids;
        }

        findings
    }

    /// Evaluate trait definitions against an analysis report (without cached AST)
    /// Wrapper for evaluate_traits_with_ast
    #[must_use]
    #[cfg(test)]
    pub(crate) fn evaluate_traits(
        &self,
        report: &AnalysisReport,
        binary_data: &[u8],
    ) -> Vec<Finding> {
        self.evaluate_traits_with_ast(report, binary_data, None, None, None)
    }

    /// Evaluate traits filtered by dependency status.
    /// When `dependent_only` is false, evaluates only traits WITHOUT trait: dependencies.
    /// When `dependent_only` is true, evaluates only traits WITH trait: dependencies.
    ///
    /// This enables proper ordering: independent traits are evaluated first, then
    /// dependent traits can see their results via `report.findings`.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn evaluate_traits_filtered(
        &self,
        report: &AnalysisReport,
        binary_data: &[u8],
        cached_ast: Option<&tree_sitter::Tree>,
        inline_yara: Option<&HashMap<String, Vec<Evidence>>>,
        dependent_only: bool,
    ) -> Vec<Finding> {
        // Compute raw regex matches (this is expensive but necessary if no cache provided)
        let file_type = self.evaluation_file_type(report, binary_data.len());
        let raw_regex_hits = if self.match_indexes().raw_content_regex_index.has_patterns() {
            self.match_indexes()
                .raw_content_regex_index
                .find_matches_detailed(
                    binary_data,
                    &file_type,
                    file_type.uses_raw_text_search_in(report),
                )
        } else {
            crate::capabilities::indexes::RawGateHits::default()
        };
        // Build section map from existing report sections. This keeps the
        // standalone API parse-free; callers that need section constraints must
        // provide a report populated by the structural analyzer.
        let section_map = if file_type.has_sections() && !report.sections.is_empty() {
            SectionMap::from_report_sections(&report.sections, binary_data.len() as u64)
        } else {
            SectionMap::empty(binary_data.len() as u64)
        };

        let text = self.text_indexes(file_type);
        let string_prefilter = super::build_string_prefilter(
            &text.string_match_index,
            &file_type,
            binary_data,
            report,
        );
        let string_matched_traits = string_prefilter.matched;
        let mut cached_evidence = string_prefilter.evidence;
        let regex_candidates = string_prefilter.regex_candidates;
        let regex_candidate_strings = string_prefilter.regex_candidate_strings;
        let source_text_prefiltered = string_prefilter.source_text_prefiltered;
        // Run symbol matching ONCE across exact, substr, and regex patterns.
        // Haystack spans imports/exports plus filefacts call/member/bind/
        // identifier names (see `build_all_symbols`).
        let all_symbols = super::build_all_symbols(report);
        let (symbol_matched_traits, symbol_evidence) = text
            .symbol_match_index
            .find_matches_with_evidence(&all_symbols);
        let symbol_offsets = super::build_symbol_offset_map(report);
        for (trait_idx, mut ev) in symbol_evidence {
            super::fill_symbol_evidence_locations(&mut ev, &symbol_offsets);
            ev.retain(|item| item.location.is_some());
            if !ev.is_empty() {
                cached_evidence
                    .entry(trait_idx)
                    .or_default()
                    .append(&mut ev);
            }
        }

        let literal_candidates = text.literal_match_index.find_candidates(report);
        let hex_matched_traits = if text.hex_match_index.is_empty() {
            None
        } else {
            Some(text.hex_match_index.find_matches(binary_data))
        };
        let file_signatures = OnceLock::new();
        let eval_bits = OnceLock::new();
        let file_caches = crate::composite_rules::context::FileEvalCaches::default();

        self.evaluate_traits_filtered_with_cache(
            report,
            binary_data,
            cached_ast,
            inline_yara,
            TraitPass {
                dependent_only,
                extra_findings: None,
                changed_ids: None,
                settled_ids: None,
                suppressions: None,
            },
            &TraitEvalCache {
                raw_regex_matches: Some(&raw_regex_hits.traits),
                raw_atom_offsets: Some(&raw_regex_hits.atom_offsets),
                decoded_candidates: None,
                decoded_only_traits: None,
                section_map: &section_map,
                string_matched_traits: &string_matched_traits,
                symbol_matched_traits: &symbol_matched_traits,
                cached_evidence: &cached_evidence,
                regex_candidates: &regex_candidates,
                regex_candidate_strings: Some(&regex_candidate_strings),
                literal_candidates: Some(&literal_candidates),
                hex_matched_traits: hex_matched_traits.as_ref(),
                file_signatures: &file_signatures,
                raw_signature: None,
                eval_bits: &eval_bits,
                file_caches: &file_caches,
                arch_ranges: None,
                ast_kind_cache: None,
                source_text_prefiltered,
                ast_query_cache: None,
                ast_nodes_by_kind: None,
                ast_node_text: None,
                content_is_ascii: false,
            },
            None,
        )
    }

    /// Evaluate traits filtered by dependency status, with pre-computed raw regex matches.
    /// This is the optimized version that avoids recomputing regex matches on each call.
    #[must_use]
    pub(crate) fn evaluate_traits_filtered_with_cache(
        &self,
        report: &AnalysisReport,
        binary_data: &[u8],
        cached_ast: Option<&tree_sitter::Tree>,
        inline_yara: Option<&HashMap<String, Vec<Evidence>>>,
        pass: TraitPass<'_>,
        cache: &TraitEvalCache<'_>,
        cancellation: Option<&std::sync::atomic::AtomicBool>,
    ) -> Vec<Finding> {
        let TraitPass {
            dependent_only,
            extra_findings,
            changed_ids,
            settled_ids,
            suppressions,
        } = pass;
        // Determine file type from report
        let file_type = self.evaluation_file_type(report, binary_data.len());
        let use_string_prefilters =
            !file_type.uses_raw_text_search_in(report) || cache.source_text_prefiltered;

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        let mut ctx = EvaluationContext::new(
            report,
            binary_data,
            file_type,
            &self.platforms,
            extra_findings,
            cached_ast,
        )
        .with_suppressions(suppressions)
        .with_file_caches(cache.file_caches)
        .with_section_map(cache.section_map)
        .with_cached_evidence(Some(cache.cached_evidence))
        .with_deadline(deadline)
        .with_slow_rule_ms(self.slow_rule_ms);

        if let Some(flag) = cancellation {
            ctx = ctx.with_cancellation(flag);
        }

        if let Some(ast_cache) = cache.ast_kind_cache {
            ctx = ctx.with_ast_kind_cache(ast_cache);
        }
        ctx.ast_node_text = cache.ast_node_text;
        if let Some(qcache) = cache.ast_query_cache {
            ctx = ctx
                .with_ast_query_cache(qcache)
                .with_measured_ast_queries(self.measured_ast_queries.as_deref());
        }
        if let Some(by_kind) = cache.ast_nodes_by_kind {
            ctx = ctx.with_ast_nodes_by_kind(Some(by_kind));
        }

        if let Some(results) = inline_yara {
            ctx = ctx.with_inline_yara(results);
        }
        if let Some(ranges) = cache.arch_ranges {
            ctx = ctx.with_arch_ranges(ranges);
        }
        ctx = ctx.with_raw_atom_offsets(cache.raw_atom_offsets);

        // Further filter by dependency status; on fixed-point re-iterations,
        // additionally to the worklist — traits already settled, or whose
        // `trait:` refs none of the newly-added ids could satisfy, cannot
        // produce a new deduped finding, so re-running them is pure waste.
        // Static half of the filter — applicability, `can_match_file_type`,
        // dependency class — comes from the per-(file type, pass) memo
        // (`trait_worklist`); only the fixed-point rescan narrowing is
        // dynamic.
        let worklist = self.trait_worklist(file_type, dependent_only);
        let rescan_vec: Vec<usize>;
        let filtered_indices: &[usize] = if let Some(changed) = changed_ids {
            let nominated = self.dependent_trait_ref_index().nominated_by(changed);
            let mut pairs: Vec<(u32, usize)> = nominated
                .into_iter()
                .filter_map(|t_idx| {
                    let &pos = worklist.positions.get(&t_idx)?;
                    let idx = t_idx as usize;
                    if settled_ids
                        .is_some_and(|s| s.contains(self.rules.trait_def(idx).id.as_str()))
                    {
                        return None;
                    }
                    Some((pos, idx))
                })
                .collect();
            pairs.sort_unstable_by_key(|&(pos, _)| pos);
            rescan_vec = pairs.into_iter().map(|(_, idx)| idx).collect();
            &rescan_vec
        } else {
            &worklist.indices
        };

        if filtered_indices.is_empty() {
            return vec![];
        }

        // Use pre-computed raw regex matches (passed in from caller)
        let raw_regex_prefilter_enabled = cache.raw_regex_matches.is_some();

        // Deliberately excludes `raw_regex_matches`: it is a skip-set for the
        // per-trait gate below, not a signal survey. Counting it here made
        // enabling the raw prefilter defeat the tiny-file short-circuit (a
        // sub-100-byte `export {};` stub suddenly grew 12 metadata findings),
        // changing detections as a side effect of a performance switch.
        let has_any_matches =
            !cache.string_matched_traits.is_empty() || !cache.regex_candidates.is_empty();

        // For dependent traits, we can't skip based on string matches alone
        // because the trait: condition might match even if strings don't.
        // Source-AST facts (calls/members/binds/identifiers) also count: a
        // tiny source file like `process.env` carries no extracted strings or
        // imports but does carry member facts that `kind: member` traits match.
        let has_strings = !report.strings.is_empty()
            || !report.imports.is_empty()
            || !report.exports.is_empty()
            || report
                .filefacts
                .as_ref()
                .is_some_and(|v| !v.symbols.is_empty());
        // Structured manifests carry their signal as parsed KV fields, not
        // extracted strings: a 94-byte skeleton `package.json`
        // (`{"name","version","license"}`) has zero strings yet `value:`/kv
        // traits match its fields in the values tree. Skipping it would
        // blind us to sub-100-byte namespace-squatting manifests — exactly the
        // supply-chain shape worth flagging — so never short-circuit them.
        let is_structured_manifest = file_type.is_structured_manifest();
        // On raw-text formats `type: text` searches the file's own bytes, and
        // the raw-source string index above only runs on files of 16 KiB or
        // more, so its emptiness says nothing here. A comment-only source file
        // has no strings, imports or symbols, yet its text is exactly what
        // text rules read. Short-circuiting it dropped those matches, but only
        // for rules without trait dependencies: the dependent pass and
        // `test-rules` never short-circuit, so a rule's verdict flipped with
        // an unrelated `unless:` entry.
        let has_raw_text = file_type.uses_raw_text_search_in(report)
            && binary_data.iter().any(|b| !b.is_ascii_whitespace());
        if !dependent_only
            && !has_any_matches
            && !has_strings
            && !has_raw_text
            && !inline_yara.is_some_and(|results| results.values().any(|e| !e.is_empty()))
            && !is_structured_manifest
            // The follow phase has retained facts but no source bytes. Its
            // located HTTP outcomes must still reach metrics-based traits.
            && !report.filefacts_metrics.as_ref().is_some_and(|metrics| {
                metrics.contains_key("references.declared_count") || metrics.contains_key("references.undeclared_import_count")
            })
            && binary_data.len() < 100
        {
            return vec![];
        }

        let doomed_index = self.doomed_skip_index();
        let indexes = self.match_indexes();
        let eval_flags = self.trait_eval_flags();
        let is_raw_text = file_type.uses_raw_text_search_in(report);
        let can_gate_raw_text =
            is_raw_text && (cache.decoded_candidates.is_some() || ctx.encoded_strings().is_empty());
        let gate_stats = gate_stats_enabled();
        let bits = (cache.eval_bits.get().is_some() || filtered_indices.len() >= 128).then(|| {
            cache
                .eval_bits
                .get_or_init(|| CachedEvalBits::build(self.rules.trait_count(), cache))
        });
        let init_file_sigs = || {
            cache.file_signatures.get_or_init(|| {
                let build_source = is_raw_text;
                let build_raw = build_source || binary_data.len() >= 1024;
                let (raw, source) = match cache.raw_signature {
                    Some(ahead) if !build_source => (Some(ahead.clone()), None),
                    _ if build_raw => super::content_signature::Signature::raw_and_source(
                        binary_data,
                        report,
                        build_source,
                    ),
                    _ => (None, None),
                };
                FileSignatures {
                    raw,
                    source,
                    encoded: build_source
                        .then(|| super::content_signature::Signature::encoded(report))
                        .flatten(),
                    // Every spelling matched by a path condition is a slice of the target path.
                    path: super::content_signature::Signature::ascii(report.target.path.as_bytes()),
                    literals: super::content_signature::Signature::literals(&ctx),
                }
            })
        };
        let trait_sigs = &indexes.signatures;
        let mut doomed_indices: Vec<usize> = Vec::new();
        let mut rest_indices: Vec<usize> = Vec::with_capacity(filtered_indices.len() / 8);

        // Fast path: full worklist with dense bitsets and no per-trait telemetry.
        // Evaluates 64 traits per word against the pre-computed gate bitsets so
        // ~95% of traits are eliminated in L1 cache without touching `eval_flags`,
        // `trait_sigs`, or `doomed_index`. Surviving indices visit in identical
        // ascending order.
        if !gate_stats
            && changed_ids.is_none()
            && let Some(b) = bits
        {
            let all_words = worklist.all_bits.words();
            let exact_words = worklist.exact_gated.words();
            let substr_words = worklist.substr_gated.words();
            let regex_words = worklist.regex_gated.words();
            let symbol_words = worklist.symbol_gated.words();
            let literal_words = worklist.literal_gated.words();
            let hex_words = worklist.hex_gated.words();
            let raw_gated_words = if can_gate_raw_text {
                worklist.raw_or_text_gated.words()
            } else {
                worklist.raw_only_gated.words()
            };
            let non_ascii_words = if can_gate_raw_text {
                worklist.non_ascii_raw_or_text.words()
            } else {
                worklist.non_ascii_raw_only.words()
            };
            let str_matched_words = b.string_matched.words();
            let regex_cand_words = b.regex_candidates.words();
            let sym_matched_words = b.symbol_matched.words();
            let lit_cand_words = b
                .literal_candidates
                .as_ref()
                .map(crate::capabilities::indexes::TraitBitSet::words);
            let hex_matched_words = b
                .hex_matched
                .as_ref()
                .map(crate::capabilities::indexes::TraitBitSet::words);
            let raw_matched_words = b
                .raw_regex_matches
                .as_ref()
                .map(crate::capabilities::indexes::TraitBitSet::words);
            let check_simple_evidence = use_string_prefilters && !dependent_only && !is_raw_text;

            for (w, &all_word) in all_words.iter().enumerate() {
                let mut mask = all_word;
                if mask == 0 {
                    continue;
                }
                if use_string_prefilters {
                    let sm = str_matched_words.get(w).copied().unwrap_or(0);
                    mask &= !exact_words.get(w).copied().unwrap_or(0) | sm;
                    if !is_raw_text {
                        let rc = regex_cand_words.get(w).copied().unwrap_or(0);
                        mask &= !substr_words.get(w).copied().unwrap_or(0) | sm;
                        mask &= !regex_words.get(w).copied().unwrap_or(0) | rc;
                    }
                }
                if !dependent_only {
                    let sym = sym_matched_words.get(w).copied().unwrap_or(0);
                    mask &= !symbol_words.get(w).copied().unwrap_or(0) | sym;
                }
                if let Some(lit) = lit_cand_words {
                    let lc = lit.get(w).copied().unwrap_or(0);
                    mask &= !literal_words.get(w).copied().unwrap_or(0) | lc;
                }
                if let Some(hex) = hex_matched_words {
                    let hm = hex.get(w).copied().unwrap_or(0);
                    mask &= !hex_words.get(w).copied().unwrap_or(0) | hm;
                }
                if raw_regex_prefilter_enabled && let Some(raw) = raw_matched_words {
                    let rm = raw.get(w).copied().unwrap_or(0);
                    mask &= !raw_gated_words.get(w).copied().unwrap_or(0) | rm;
                }
                if cache.content_is_ascii {
                    mask &= !non_ascii_words.get(w).copied().unwrap_or(0);
                }
                let base = w * 64;
                while mask != 0 {
                    let tz = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let idx = base + tz;
                    if check_simple_evidence {
                        let tf = eval_flags[idx];
                        if (tf & (super::flags::SIMPLE_EXACT | super::flags::SIMPLE_SUBSTR)) != 0
                            && (tf & super::flags::TEXT_ENCODING_NONE) == 0
                            && !cache
                                .cached_evidence
                                .get(&idx)
                                .is_some_and(|e| !e.is_empty())
                        {
                            continue;
                        }
                    }
                    let req = trait_sigs[idx].get_or_init(|| {
                        super::content_signature::Requirement::of(self.rules.trait_def(idx))
                    });
                    if !matches!(req, super::content_signature::Requirement::None) {
                        let file_sigs = init_file_sigs();
                        if !req.accepts(
                            file_sigs.raw.as_ref(),
                            file_sigs.source.as_ref(),
                            file_sigs.path.as_ref(),
                            file_sigs.literals.as_ref(),
                        ) {
                            continue;
                        }
                    }
                    if doomed_index.should_skip(
                        idx,
                        &self.rules,
                        &self.platforms,
                        &ctx,
                        indexes,
                        cache,
                    ) {
                        doomed_indices.push(idx);
                    } else {
                        rest_indices.push(idx);
                    }
                }
            }
        } else {
            for &idx in filtered_indices {
                let tf = eval_flags[idx];
                if use_string_prefilters {
                    if !dependent_only
                        && !is_raw_text
                        && (tf & (super::flags::SIMPLE_EXACT | super::flags::SIMPLE_SUBSTR)) != 0
                        && (tf & super::flags::TEXT_ENCODING_NONE) == 0
                        && !cache
                            .cached_evidence
                            .get(&idx)
                            .is_some_and(|e| !e.is_empty())
                    {
                        continue;
                    }
                    if tf & super::flags::IDX_EXACT != 0 {
                        let hit = match bits {
                            Some(b) => b.string_matched.contains(idx),
                            None => cache.string_matched_traits.contains(&idx),
                        };
                        if !hit {
                            continue;
                        }
                    }
                    if !is_raw_text {
                        if tf & super::flags::IDX_SUBSTR != 0 {
                            let hit = match bits {
                                Some(b) => b.string_matched.contains(idx),
                                None => cache.string_matched_traits.contains(&idx),
                            };
                            if !hit {
                                continue;
                            }
                        }
                        if tf & super::flags::IDX_REGEX != 0 {
                            let hit = match bits {
                                Some(b) => b.regex_candidates.contains(idx),
                                None => cache.regex_candidates.contains(&idx),
                            };
                            if !hit {
                                continue;
                            }
                        }
                    }
                }
                if !dependent_only && tf & super::flags::IDX_SYMBOL != 0 {
                    let hit = match bits {
                        Some(b) => b.symbol_matched.contains(idx),
                        None => cache.symbol_matched_traits.contains(&idx),
                    };
                    if !hit {
                        continue;
                    }
                }
                if tf & super::flags::IDX_LITERAL != 0 {
                    let miss = match bits {
                        Some(b) => b
                            .literal_candidates
                            .as_ref()
                            .is_some_and(|bs| !bs.contains(idx)),
                        None => cache
                            .literal_candidates
                            .is_some_and(|cands| !cands.contains_key(&idx)),
                    };
                    if miss {
                        continue;
                    }
                }
                if tf & super::flags::IDX_HEX != 0 {
                    let miss = match bits {
                        Some(b) => b.hex_matched.as_ref().is_some_and(|bs| !bs.contains(idx)),
                        None => cache
                            .hex_matched_traits
                            .is_some_and(|hits| !hits.contains(&idx)),
                    };
                    if miss {
                        continue;
                    }
                }
                let has_content_regex = tf & super::flags::CONTENT_RAW != 0
                    || (tf & super::flags::CONTENT_TEXT != 0 && can_gate_raw_text);
                if has_content_regex {
                    if gate_stats {
                        RAW_GATE_ELIGIBLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if tf & super::flags::RAW_INDEXED != 0 {
                            RAW_GATE_INDEXED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    if raw_regex_prefilter_enabled && tf & super::flags::RAW_INDEXED != 0 {
                        let miss = match bits {
                            Some(b) => b
                                .raw_regex_matches
                                .as_ref()
                                .is_some_and(|bs| !bs.contains(idx)),
                            None => cache.raw_regex_matches.is_some_and(|s| !s.contains(&idx)),
                        };
                        if miss {
                            if gate_stats {
                                RAW_GATE_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            continue;
                        }
                    }
                    if cache.content_is_ascii && tf & super::flags::REQUIRES_NON_ASCII != 0 {
                        if gate_stats {
                            RAW_GATE_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        continue;
                    }
                }
                let req = trait_sigs[idx].get_or_init(|| {
                    super::content_signature::Requirement::of(self.rules.trait_def(idx))
                });
                if !matches!(req, super::content_signature::Requirement::None) {
                    let file_sigs = init_file_sigs();
                    if !req.accepts(
                        file_sigs.raw.as_ref(),
                        file_sigs.source.as_ref(),
                        file_sigs.path.as_ref(),
                        file_sigs.literals.as_ref(),
                    ) {
                        continue;
                    }
                }
                if doomed_index.should_skip(idx, &self.rules, &self.platforms, &ctx, indexes, cache)
                {
                    doomed_indices.push(idx);
                } else {
                    rest_indices.push(idx);
                }
            }
        }

        if rest_indices.is_empty() && doomed_indices.is_empty() {
            return vec![];
        }

        let base_cached_evidence = ctx.cached_evidence;
        // A raw-content trait reads the whole file, and traits of one family
        // sit side by side: on a 41 MB library a job of 64 held several 60 ms
        // sweeps in a row, and the evaluation waited on that one job with the
        // pool idle. So a job's traits shrink as the file grows, to one each
        // from `SWEEP_BYTES_PER_JOB` up, and each chunk is a job of its own
        // (see `eval_parallel`).
        let trait_chunk =
            (SWEEP_BYTES_PER_JOB / binary_data.len().max(1)).clamp(1, PARALLEL_TRAIT_CHUNK);

        // Decoded-layer skip map for `eval_text`: indexed `type: text` traits
        // (regex/word `if:`) whose atoms are absent from every decoded
        // string value. Keyed by trait index and carrying the `if:` pattern
        // text, so only that pattern's evaluation skips — an `unless:` or
        // extra regex sharing the trait index still sweeps the layers.
        let decoded_skip: Option<FxHashMap<usize, &str>> = if is_raw_text
            && !ctx.encoded_strings().is_empty()
        {
            use crate::composite_rules::{Condition, TextQuery};
            let encoded_sig = init_file_sigs().encoded.as_ref();
            let cands = cache.decoded_candidates;
            let map: FxHashMap<usize, &str> = rest_indices
                .iter()
                .chain(&doomed_indices)
                .copied()
                .filter(|&idx| {
                    let tf = eval_flags[idx];
                    if tf & super::flags::CONTENT_TEXT == 0 {
                        return false;
                    }
                    let atom_miss = tf & super::flags::RAW_INDEXED != 0
                        && cands.is_some_and(|c| !c.contains(&idx));
                    if atom_miss {
                        return true;
                    }
                    let req = trait_sigs[idx].get_or_init(|| {
                        super::content_signature::Requirement::of(self.rules.trait_def(idx))
                    });
                    !req.accepts_encoded(encoded_sig)
                })
                .filter_map(|idx| match &self.rules.trait_def(idx).r#if {
                    Condition::Text(TextQuery { regex: Some(r), .. }) => Some((idx, r.as_str())),
                    Condition::Text(TextQuery { word: Some(w), .. }) => Some((idx, w.as_str())),
                    Condition::Text(TextQuery {
                        substr: Some(s), ..
                    }) => Some((idx, s.as_str())),
                    Condition::Text(TextQuery { exact: Some(e), .. }) => Some((idx, e.as_str())),
                    _ => None,
                })
                .collect();
            Some(map)
        } else {
            None
        };
        if let Some(map) = decoded_skip.as_ref() {
            ctx = ctx.with_decoded_skip(Some(map));
        }

        // Symmetric raw-byte skip map for `eval_text`: indexed `type: text`
        // traits admitted only through `decoded_candidates` whose mandatory
        // atoms were proven absent from `binary_data`. Keyed by trait index
        // and `if:` pattern text so `unless:` conditions sharing the trait
        // index still run `eval_raw`.
        let raw_skip: Option<FxHashMap<usize, &str>> = match cache.decoded_only_traits {
            Some(decoded_only) if is_raw_text && !decoded_only.is_empty() => {
                use crate::composite_rules::{Condition, TextQuery};
                let map: FxHashMap<usize, &str> = rest_indices
                    .iter()
                    .chain(&doomed_indices)
                    .copied()
                    .filter(|&idx| {
                        let tf = eval_flags[idx];
                        tf & super::flags::RAW_INDEXED != 0
                            && tf & super::flags::CONTENT_TEXT != 0
                            && decoded_only.contains(&idx)
                    })
                    .filter_map(|idx| match &self.rules.trait_def(idx).r#if {
                        Condition::Text(TextQuery { regex: Some(r), .. }) => {
                            Some((idx, r.as_str()))
                        }
                        Condition::Text(TextQuery { word: Some(w), .. }) => Some((idx, w.as_str())),
                        Condition::Text(TextQuery {
                            substr: Some(s), ..
                        }) => Some((idx, s.as_str())),
                        _ => None,
                    })
                    .collect();
                (!map.is_empty()).then_some(map)
            }
            _ => None,
        };
        if let Some(map) = raw_skip.as_ref() {
            ctx = ctx.with_raw_skip(Some(map));
        }

        // Candidate string lists for `eval_text` on extracted strings: an
        // atom-bearing regex or `word:` `if:` runs only over the strings
        // holding one of its atoms. Keyed by trait index with the `if:`
        // pattern text so an `unless:` sharing the index still sweeps
        // everything; keyed the way `StringMatcher::resolve` picks the
        // pattern (word ahead of regex, never under exact/substr), and only
        // for a string table of the size the lists were built against.
        let regex_candidate_strings: Option<FxHashMap<usize, (&str, &[u32])>> =
            match cache.regex_candidate_strings {
                Some(cands)
                    if !is_raw_text
                        && !cands.lists.is_empty()
                        && cands.native_len == report.strings.len() =>
                {
                    use crate::composite_rules::{Condition, TextQuery};
                    let map: FxHashMap<usize, (&str, &[u32])> = cands
                        .lists
                        .iter()
                        .filter_map(|(&idx, list)| match &self.rules.trait_def(idx).r#if {
                            Condition::Text(TextQuery {
                                word: Some(w),
                                exact: None,
                                substr: None,
                                ..
                            }) => Some((idx, (w.as_str(), list.as_slice()))),
                            Condition::Text(TextQuery {
                                regex: Some(r),
                                exact: None,
                                substr: None,
                                word: None,
                                ..
                            }) => Some((idx, (r.as_str(), list.as_slice()))),
                            _ => None,
                        })
                        .collect();
                    Some(map)
                }
                _ => None,
            };
        if let Some(map) = regex_candidate_strings.as_ref() {
            ctx = ctx.with_regex_candidate_strings(Some(map));
        }

        // Candidate literal string lists for `eval_string_literal_with_options`:
        // keyed by trait index with the `if:` primary pattern text so an
        // `unless:` literal condition sharing the trait index still sweeps all
        // literals.
        let literal_candidate_strings: Option<FxHashMap<usize, (&str, &[u32])>> =
            cache.literal_candidates.and_then(|cands| {
                if cands.is_empty() {
                    return None;
                }
                use crate::composite_rules::{Condition, LiteralQuery};
                let map: FxHashMap<usize, (&str, &[u32])> = cands
                    .iter()
                    .filter_map(|(&idx, list)| match &self.rules.trait_def(idx).r#if {
                        Condition::Literal(LiteralQuery { exact: Some(p), .. })
                        | Condition::Literal(LiteralQuery {
                            substr: Some(p),
                            exact: None,
                            ..
                        })
                        | Condition::Literal(LiteralQuery {
                            word: Some(p),
                            exact: None,
                            substr: None,
                            ..
                        })
                        | Condition::Literal(LiteralQuery {
                            regex: Some(p),
                            exact: None,
                            substr: None,
                            word: None,
                            ..
                        }) => Some((idx, (p.as_str(), list.as_slice()))),
                        _ => None,
                    })
                    .collect();
                Some(map)
            });
        if let Some(map) = literal_candidate_strings.as_ref() {
            ctx = ctx.with_literal_candidate_strings(Some(map));
        }

        // Queries the shared batch walk abandoned (state-limited by the
        // per-group cap, or cut off by the batch's CPU budget) re-run on the
        // per-trait path under the full per-query budget: up to 5 CPU-seconds
        // each on a pathological bundle. Grouped by trait id, several of them
        // share one 64-trait chunk and serialize on one worker, and a member
        // holding no inner-parallel owner slot runs every one of them on its
        // own thread: a 5 MB JSFuck bundle spent 58 s that way inside a
        // package corpus, 33 s alone. Evaluate those traits first, one per
        // job. Each still runs its own query with its own limits and guard,
        // and its finding is spliced back at its original position, so the
        // output is byte-identical to the chunked order.
        //
        // Guarded traits (`unless:`) stay off the batch so a suppressor hit
        // can skip their query; on a large source their standalone queries
        // are the same multi-second tail, so they join the pre-pass too, and
        // `eval_one_trait` still runs their suppressors first.
        let unsettled_ast_traits: Vec<usize> = match cache.ast_query_cache {
            Some(qcache)
                if rest_indices.len() > 1 && binary_data.len() >= HEAVY_AST_TAIL_MIN_BYTES =>
            {
                rest_indices
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        self.rules.trait_def(idx)
                            .r#if
                            .ast_query_text()
                            .is_some_and(|q| {
                                !qcache.contains_key(q)
                                    && !crate::composite_rules::evaluators::batch_leaves_out_by_design(q)
                            })
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        let precomputed: FxHashMap<usize, Option<Finding>> =
            if unsettled_ast_traits.len() >= 2 && crate::rayon_nest::heavy_tail_parallel() {
                tracing::debug!(
                    traits = unsettled_ast_traits.len(),
                    "evaluating batch-abandoned AST traits in parallel"
                );
                unsettled_ast_traits
                    .par_iter()
                    .map(|&idx| {
                        let mut trait_ctx = ctx.clone();
                        (
                            idx,
                            self.eval_one_trait(
                                &mut trait_ctx,
                                idx,
                                cache,
                                eval_flags,
                                dependent_only,
                                use_string_prefilters,
                                is_raw_text,
                                base_cached_evidence,
                            ),
                        )
                    })
                    .collect()
            } else {
                FxHashMap::default()
            };

        let eval_chunk = |trait_ctx: &mut _, chunk: &[usize]| -> Vec<Finding> {
            chunk
                .iter()
                .filter_map(|&idx| {
                    if let Some(found) = precomputed.get(&idx) {
                        return found.clone();
                    }
                    self.eval_one_trait(
                        trait_ctx,
                        idx,
                        cache,
                        eval_flags,
                        dependent_only,
                        use_string_prefilters,
                        is_raw_text,
                        base_cached_evidence,
                    )
                })
                .collect::<Vec<_>>()
        };
        let eval_parallel = |indices: &[usize]| -> Vec<Finding> {
            indices
                .par_chunks(trait_chunk)
                // One chunk a job: left to split as it likes, the pool walks
                // a run of chunks on one thread, and the sweeps side by side
                // in that run are a queue again.
                .with_max_len(1)
                .flat_map_iter(|chunk| {
                    let mut trait_ctx = ctx.clone();
                    eval_chunk(&mut trait_ctx, chunk)
                })
                .collect()
        };
        let eval_indices = |indices: &[usize]| -> Vec<Finding> {
            if crate::rayon_nest::inner_work_parallel() {
                return eval_parallel(indices);
            }
            // Serial because other analyses hold the pool. Re-ask at every
            // chunk boundary: an 8 MB bundle that started serial among 400
            // packages kept walking its 15k traits on one thread for 40 s
            // after the rest of the corpus had finished and every other
            // worker sat idle. Chunk results append in index order either
            // way, so the output does not depend on where the switch lands.
            let mut trait_ctx = ctx.clone();
            let mut findings = Vec::new();
            let mut remaining = indices;
            while !remaining.is_empty() {
                let (chunk, rest) = remaining.split_at(remaining.len().min(trait_chunk));
                findings.extend(eval_chunk(&mut trait_ctx, chunk));
                remaining = rest;
                if !remaining.is_empty() && crate::rayon_nest::inner_work_parallel() {
                    findings.extend(eval_parallel(remaining));
                    break;
                }
            }
            findings
        };

        // From the size at which a job is one trait, the pass ends when its
        // longest job does, and that is a raw-content sweep of the whole
        // file: 45 ms on a 43 MB library, begun wherever its place in the
        // order fell, so the pass waited for it with the pool idle. Each
        // such trait is cut out as a piece of its own and the pieces start
        // side by side, the sweeps with the rest. The findings keep the
        // order of `indices`.
        let eval_sweeps_first = |indices: &[usize]| -> Vec<Finding> {
            let sweeps = |idx: &usize| eval_flags[*idx] & super::flags::CONTENT_RAW != 0;
            if trait_chunk > 1
                || !indices.iter().any(sweeps)
                || !crate::rayon_nest::inner_work_parallel()
            {
                return eval_indices(indices);
            }
            let pieces: Vec<&[usize]> = indices.chunk_by(|a, b| !sweeps(a) && !sweeps(b)).collect();
            pieces
                .par_iter()
                .with_max_len(1)
                .flat_map_iter(|piece| eval_indices(piece))
                .collect()
        };

        let mut all_findings = eval_sweeps_first(&rest_indices);
        let has_notable_plus = all_findings.iter().any(|f| f.crit >= Criticality::Notable)
            || extra_findings.is_some_and(|xs| xs.iter().any(|f| f.crit >= Criticality::Notable))
            || report
                .findings
                .iter()
                .any(|f| f.crit >= Criticality::Notable);
        if !doomed_indices.is_empty() && !has_notable_plus {
            all_findings.extend(eval_sweeps_first(&doomed_indices));
        }

        // Deduplicate findings
        let mut seen = rustc_hash::FxHashSet::default();
        let mut unique_findings: Vec<Finding> = all_findings
            .into_iter()
            .filter(|f| seen.insert(f.id.clone()))
            .collect();

        unique_findings.shrink_to_fit();

        const MAX_FINDINGS_PER_FILE: usize = 500;
        if unique_findings.len() > MAX_FINDINGS_PER_FILE {
            unique_findings.sort_unstable_by(|a, b| {
                b.crit.cmp(&a.crit).then_with(|| {
                    let conf_a = (a.conf * 100.0) as i32;
                    let conf_b = (b.conf * 100.0) as i32;
                    // The id breaks ties, so which findings survive the cap
                    // does not depend on the order they were evaluated in.
                    conf_b.cmp(&conf_a).then_with(|| a.id.cmp(&b.id))
                })
            });
            // This pass feeds dependent atoms, composites and negative gates.
            // Dropping their support before evaluation silently changes verdicts
            // on large bundles. Only independent, noncritical observations may
            // consume the presentation budget; required evidence stays bounded
            // by the finite loaded rule set, even when that exceeds 500.
            let references = self.trait_ref_index();
            let protect = |finding: &Finding| {
                finding.crit >= Criticality::Suspicious
                    || references.possibly_referenced(finding.id.as_str())
                    || (finding.crit >= Criticality::Notable
                        && self.rules.diff_references_finding(finding.id.as_str()))
            };
            let protected = unique_findings.iter().filter(|f| protect(f)).count();
            let mut remaining = MAX_FINDINGS_PER_FILE.saturating_sub(protected);
            unique_findings.retain(|f| {
                if protect(f) {
                    true
                } else if remaining > 0 {
                    remaining -= 1;
                    true
                } else {
                    false
                }
            });
            unique_findings.shrink_to_fit();
        }

        // Conditions the deadline cut short reported no match. Say so, so the
        // result is neither read as complete nor cached as if it were.
        if std::time::Instant::now() > deadline {
            report
                .analysis_gaps
                .record(crate::types::AnalysisGap::EvaluationDeadline);
        }

        unique_findings
    }
}

#[cfg(test)]
mod ast_batch_requirements_tests {
    use super::super::CapabilityMapper;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn shared_queries_preserve_count_and_proximity_consumers() {
        let mut mapper = CapabilityMapper::empty();
        for (id, query, extra) in [
            ("boolean", "(identifier) @id", ""),
            ("counted", "(identifier) @id", "count_min: 3"),
            ("near", "(number) @n", ""),
            ("direct", "(string) @s", ""),
            ("plain", "(call_expression) @call", ""),
        ] {
            mapper.rules.push_trait(crate::yaml::from_str(&format!(
                "id: {id}\ndesc: Test\nconf: 1.0\nfor: [javascript]\n{extra}\nif:\n  type: tree-sitter\n  language: javascript\n  query: '{query}'\n"
            )).unwrap());
        }
        mapper.rules.push_composite(crate::yaml::from_str(
            "id: proximity\ndesc: Test\nconf: 1.0\nnear_bytes: 10\nall:\n  - id: near\n  - type: tree-sitter\n    language: javascript\n    query: '(string) @s'\n"
        ).unwrap());
        let boolean = mapper.boolean_ast_queries();
        assert_eq!(boolean.len(), 1, "{boolean:?}");
        assert!(boolean.contains("(call_expression) @call"));
    }
}
