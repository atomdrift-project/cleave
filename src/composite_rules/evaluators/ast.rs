//! AST-based condition evaluators for source code analysis.
//!
//! This module handles evaluation of Abstract Syntax Tree conditions:
//! - Pattern matching within specific AST node types
//! - Tree-sitter query execution
//! - Safe AST traversal with depth limits

use super::ast_gate::{
    Anchors, DeferredPredicates, NodeTextIndex, RequiredLiterals, RequiredNodes, RequiredSubqueries,
};
use super::truncate_evidence;
use crate::analyzers::ast_walker::{AST_QUERY_CPU_BUDGET, thread_cpu_time};
use crate::composite_rules::ast_kinds::map_kind_to_node_types;
use crate::composite_rules::context::{AnalysisWarning, ConditionResult, EvaluationContext};
use crate::composite_rules::types::FileType;
use crate::types::{Evidence, MAX_EVIDENCE_PER_TRAIT};
use parking_lot::{Mutex, RwLock};
use rustc_hash::FxHashMap;
use std::cell::Cell;
use std::ops::ControlFlow;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use streaming_iterator::StreamingIterator;

/// Whole-command predicates belong after structural matching. Running a
/// pipeline/command regex as soon as its root is visited pays regex costs on
/// candidates whose command names/arguments later reject the pattern. Scalar
/// captures retain early pruning; QueryMatches checks every text predicate on
/// each completed match in both the independent and combined cursor paths.
fn capture_satisfies_early_predicates(
    query: &tree_sitter::Query,
    deferred: &DeferredPredicates,
    pattern: usize,
    capture: u32,
    node: tree_sitter::Node<'_>,
    previous: &[tree_sitter::QueryCapture<'_>],
    source: &[u8],
) -> bool {
    deferred.contains(pattern, capture)
        || query.capture_satisfies_match_predicates(pattern, capture, node, previous, source)
}

/// Maximum number of compiled tree-sitter queries to cache.
/// Process-wide compiled-query cache, keyed by (FileType, query_string).
///
/// Was previously per-thread — but `tree_sitter::Query` is `Send + Sync` via
/// `Arc`, and CPU profiles showed `ts_query_new` consuming thousands of
/// samples because each rayon worker recompiled the same queries
/// independently. Sharing across threads eliminates that redundancy. Reads are
/// frequent and run in parallel on the `RwLock` read path; compilation (a
/// cache miss) is one-time per key.
///
/// CORRECTNESS-CRITICAL — guards against nondeterministic finding loss during
/// parallel archive analysis (`tests/archive_determinism_test.rs`).
///
/// **Must stay unbounded.** The keyspace is bounded by the trait set (~thousands
/// of entries, ~10-50 KB each), so the cache never needs to evict. A bounded LRU
/// here (formerly 256) thrashed under multi-language archives, and the resulting
/// eviction-driven concurrent recompilation churn intermittently produced a
/// query that matched nothing — the nondeterminism bug. With no eviction each
/// query compiles ~once and is never recompiled, which is what fixes it.
///
/// Design: **unbounded** (eviction was the original drift trigger — a bounded LRU
/// thrashed under multi-language archives and recompiled queries concurrently) +
/// **once-per-key compile** (a sharded compiler mutex and double-checked
/// cache ensure no two `Query::new` calls for the same key overlap). Cache
/// hits remain readable while another query compiles. Compiles of different
/// keys proceed in parallel: under one global compiler lock, `cleave
/// validate`'s sixteen lanes met the cold cache together and fifteen waited
/// while one compiled, a tenth of the run's samples.
/// `None` records a query that failed to compile for this language: traits are
/// written against several grammars, so a JS file sees a handful of foreign
/// `query:` strings whose compile always errors. Without the negative entry
/// those recompiled (serially, under the write lock) on every archive member —
/// ~150 s CPU and a lock convoy on a 54k-member zip. Compilation is
/// deterministic, so a cached failure is exactly as correct as retrying it.
type QueriesByGrammar =
    FxHashMap<tree_sitter::Language, FxHashMap<Box<str>, Option<Arc<CompiledAstQuery>>>>;
static QUERY_CACHE: LazyLock<RwLock<QueriesByGrammar>> =
    LazyLock::new(|| RwLock::new(FxHashMap::default()));

// Separate compiler ownership from cache publication so hits never wait for
// an unrelated compilation. Individual queries compile under a shard chosen
// by key, so one key compiles once while unrelated keys compile alongside;
// the combined bank keeps its single compiler domain.
const QUERY_COMPILER_SHARDS: usize = 64;
static QUERY_COMPILERS: [Mutex<()>; QUERY_COMPILER_SHARDS] =
    [const { Mutex::new(()) }; QUERY_COMPILER_SHARDS];

/// The compiler lock for `key`.
fn query_compiler(lang: &tree_sitter::Language, query: &str) -> &'static Mutex<()> {
    use std::hash::{Hash, Hasher};
    let mut hasher = rustc_hash::FxHasher::default();
    (lang, query).hash(&mut hasher);
    &QUERY_COMPILERS[(hasher.finish() as usize) % QUERY_COMPILER_SHARDS]
}
static COMBINED_QUERY_COMPILER: Mutex<()> = Mutex::new(());

/// A compiled `query:` and the literals its matches require of the source.
struct CompiledAstQuery {
    query: tree_sitter::Query,
    literals: RequiredLiterals,
    nodes: RequiredNodes,
    subqueries: RequiredSubqueries,
    deferred: DeferredPredicates,
    ignore_comments: bool,
    /// Tree-sitter's regex predicates need separate scratch during timing.
    has_match_predicates: bool,
    /// Node kinds the patterns are rooted at, when every pattern is one
    /// node (see [`super::ast_gate::pattern_root_kinds`]): the query can then
    /// run per node of those kinds. Sorted for binary search.
    root_kinds: Option<Box<[u16]>>,
    /// Where every pattern's matches must be rooted, read from a capture
    /// whose predicate requires a literal (see [`super::ast_gate::Anchors`]).
    anchors: Option<Anchors>,
    /// Runs alone under its own budget (see [`batch_leaves_out_by_design`]).
    multi_wildcard: bool,
    /// Number of larger (>8 KiB) fixtures on which validation has already
    /// verified anchored vs. whole-tree equivalence for this compiled query.
    anchor_checks: std::sync::atomic::AtomicU32,
}

impl CompiledAstQuery {
    fn prune_subqueries(
        &self,
        tree: &tree_sitter::Tree,
        source: &str,
        index: Option<&NodeTextIndex<'_>>,
        enabled: &mut [bool],
        deadline: Option<Instant>,
        cancellation: Option<&AtomicBool>,
    ) {
        if source.len() >= 64 * 1024
            && let Some(index) = index
        {
            self.subqueries
                .prune_indexed(tree, source, index, enabled, deadline, cancellation);
        }
    }

    /// Whether `source` holds every literal some pattern requires. `false`
    /// proves the query cannot match, so the walk can be skipped.
    fn may_match(&self, source: &[u8]) -> bool {
        self.literals
            .may_match(|literal, ci| super::ast_gate::source_contains(source, literal, ci))
    }
}

/// Combined `query:` set for one (language, sorted query list). `pattern_to_query[i]`
/// is the index into that list for combined-query pattern `i`.
struct CombinedAstQuery {
    query: Arc<tree_sitter::Query>,
    deferred: DeferredPredicates,
    pattern_to_query: Vec<usize>,
}

/// `None` records a combined source that failed to compile (or whose pattern
/// count didn't line up): same negative-caching rationale as [`QUERY_CACHE`].
static COMBINED_QUERY_CACHE: LazyLock<
    RwLock<FxHashMap<(String, String), Option<Arc<CombinedAstQuery>>>>,
> = LazyLock::new(|| RwLock::new(FxHashMap::default()));

/// Must stay within tree-sitter's accepted `set_match_limit` range
/// (`1..=65_536`). Keep the cap below the binding maximum so pathological
/// queries truncate predictably instead of relying on binding/runtime behavior.
const AST_QUERY_MATCH_LIMIT: u32 = 50_000;
/// Cap on in-progress states one pattern may hold at one start depth (tree-sitter
/// abandons the rest and flags the result as limited). A pattern with several
/// unanchored wildcard siblings (`argument: (_) @a argument: (_) @b`) explores
/// every alignment against a node with thousands of children, and tree-sitter's
/// per-step state dedup is quadratic in that count: a Tcl file parsed as bash
/// held 50k states for one pattern and burned 30+ CPU-seconds per query with no
/// interruptible step. 16384 gives wide but ordinary objects more headroom
/// while keeping pathological wildcard expansion tightly bounded. A 8192-state
/// cap still truncated ordinary samples with several independent sibling
/// wildcards, so this doubles that headroom while preserving a firm ceiling.
pub(super) const AST_QUERY_GROUP_STATE_LIMIT: u32 = 16384;
pub(crate) const AST_QUERY_BYTE_LIMIT: usize = 10 * 1024 * 1024;
pub(crate) const AST_QUERY_CAPTURE_LIMIT: usize = 100_000;
const AST_QUERY_MULTI_WILDCARD_CPU_BUDGET: std::time::Duration =
    std::time::Duration::from_millis(100);

/// Every AST query has a CPU ceiling, including direct scans without an outer
/// scan deadline. The deadline remains a separate wall-clock/cancellation
/// mechanism; its absence must not disable the per-query safety bound.
pub(super) fn ast_query_cpu_budget(query: &str, _deadline: Option<Instant>) -> std::time::Duration {
    // Two unbounded wildcard siblings can enumerate combinatorial alignments
    // inside a wide object. Keep the normal budget for ordinary queries, but
    // cap this expensive shape before it stalls archive workers for 30s.
    if count_unbounded_any_wildcards(query) >= 2 {
        AST_QUERY_MULTI_WILDCARD_CPU_BUDGET
    } else {
        AST_QUERY_CPU_BUDGET
    }
}

/// `true` when a shared batch leaves `query` to the per-trait path for a
/// reason other than cost: a comment-stripped view needs its own tree, and
/// a multi-wildcard shape runs alone under its 100 ms budget. Both are
/// ordinary standalone work, not the abandoned-query tail that
/// `evaluate_traits` spreads across workers.
pub(crate) fn batch_leaves_out_by_design(query: &str) -> bool {
    count_unbounded_any_wildcards(query) >= 2 || query.contains("cleave.ignore-comments")
}

fn count_unbounded_any_wildcards(query: &str) -> usize {
    let bytes = query.as_bytes();
    let mut count = 0;
    for i in 0..bytes.len() {
        if bytes[i] != b'(' {
            continue;
        }
        let mut j = i + 1;
        while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
            j += 1;
        }
        if bytes.get(j) != Some(&b'_') {
            continue;
        }
        j += 1;
        while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
            j += 1;
        }
        if bytes.get(j) != Some(&b')') {
            continue;
        }
        j += 1;
        while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
            j += 1;
        }
        if bytes.get(j) == Some(&b'*') {
            count += 1;
        }
    }
    count
}

/// Match mode for AST pattern matching
#[derive(Clone, Copy)]
enum MatchMode {
    /// Exact equality match
    Exact,
    /// Substring/contains match
    Substr,
    /// Regex pattern match
    Regex,
}

/// Evaluate unified AST condition
/// Handles both simple mode (kind/node + exact/substr/regex) and advanced mode (query)
pub(crate) fn eval_ast<'a>(
    kind: Option<&str>,
    node: Option<&str>,
    exact: Option<&str>,
    substr: Option<&str>,
    regex: Option<&str>,
    query: Option<&str>,
    case_insensitive: bool,
    ctx: &EvaluationContext<'a>,
) -> ConditionResult {
    // Only types with a tree-sitter parser support AST queries.
    if !ctx.file_type.supports_ast_queries() {
        return ConditionResult::no_match();
    }

    // Advanced mode: use tree-sitter query
    if let Some(query_str) = query {
        return eval_ast_query(query_str, ctx);
    }

    // Simple mode: kind/node + exact/substr/regex
    // Determine match mode: exact (equality), substr (contains), or regex
    let (pattern, match_mode) = if let Some(e) = exact {
        (e, MatchMode::Exact)
    } else if let Some(s) = substr {
        (s, MatchMode::Substr)
    } else if let Some(r) = regex {
        (r, MatchMode::Regex)
    } else {
        ("", MatchMode::Substr) // default to substr for empty pattern
    };

    // Get node types to search for
    let node_types: &[&str] = if let Some(k) = kind {
        map_kind_to_node_types(k, ctx.file_type)
    } else if let Some(n) = node.as_ref() {
        std::slice::from_ref(n)
    } else {
        return ConditionResult::no_match();
    };

    if node_types.is_empty()
        || ctx
            .ast_kind_cache
            .is_some_and(|cache| node_types.iter().all(|kind| !cache.contains_key(*kind)))
    {
        return ConditionResult::no_match();
    }

    // A literal the pattern requires that the file lacks: no node can match.
    if let Some(source) = ctx.ast_source()
        && !simple_pattern_may_match(source.as_bytes(), pattern, match_mode, case_insensitive)
    {
        return ConditionResult::no_match();
    }

    // Idea 9: Use batch AST cache if available
    if let Some(cache) = ctx.ast_kind_cache
        && let Some(source) = ctx.ast_source()
    {
        let mut scratch = String::new();
        let mut evidence = Vec::new();
        let mut match_count = 0;

        // Build the matcher once so it's shared between value/alt_value tries.
        // The regex LRU probe (lock + key alloc + clone) and the pattern
        // lowercasing are hoisted out of the per-node calls.
        let compiled = matches!(match_mode, MatchMode::Regex)
            .then(|| node_regex(pattern, case_insensitive))
            .flatten();
        let pattern_lower = (matches!(match_mode, MatchMode::Substr) && case_insensitive)
            .then(|| pattern.to_lowercase());
        let test_match = |candidate: &str| -> bool {
            match match_mode {
                MatchMode::Exact => {
                    if case_insensitive {
                        candidate.eq_ignore_ascii_case(pattern)
                    } else {
                        candidate == pattern
                    }
                }
                MatchMode::Substr => {
                    if let Some(pl) = &pattern_lower {
                        candidate.to_lowercase().contains(pl)
                    } else {
                        candidate.contains(pattern)
                    }
                }
                MatchMode::Regex => compiled.as_ref().is_some_and(|re| re.is_match(candidate)),
            }
        };
        for &nt in node_types {
            if let Some(nodes) = cache.get(nt) {
                for node_ev in nodes {
                    // Try the primary value first (full node text), then
                    // the alternate value if one is set. For call-kind
                    // nodes `alt_value` holds the extracted function
                    // name, so `exact: foo` matches `foo(args)` via the
                    // alt path while `substr:`/`regex:` still resolve
                    // against the full call-expression text via `value`.
                    // Each node counts at most once.
                    let value = node_ev.value(source, &mut scratch);
                    let matched =
                        test_match(value) || node_ev.alt_value.as_deref().is_some_and(test_match);

                    if matched {
                        match_count += 1;
                        if evidence.len() < MAX_EVIDENCE_PER_TRAIT {
                            evidence.push(node_ev.evidence(value));
                        }
                    }
                }
            }
        }

        if match_count > 0 {
            return ConditionResult {
                matched: true,
                evidence,
                match_count,
                warnings: Vec::new(),
                precision: 2.0, // Same as simple mode
                matched_trait_ids: Vec::new(),
            };
        } else {
            return ConditionResult::no_match();
        }
    }

    // Use cached AST or parse. Prefer the per-file cached UTF-8 view populated in
    // `EvaluationContext::new` — it avoids re-running from_utf8 on the full file
    // once per rule, which dominated CPU on large source archives.
    let Some(source) = ctx.ast_source() else {
        return ConditionResult::no_match();
    };

    let Some(cached_tree) = ctx.cached_ast else {
        return ConditionResult::no_match();
    };
    eval_ast_pattern_multi(
        cached_tree,
        source,
        node_types,
        pattern,
        match_mode,
        case_insensitive,
        ctx.deadline,
    )
}

/// The matcher of a simple-mode `regex:`, multi-line so `^` and `$` anchor at
/// each line of a node's text.
///
/// It is the trait-regex store's engine, whose scratch is leased from the
/// shared pool: the lazy DFA one file warmed serves the next. A private copy
/// per evaluation rebuilt that DFA for every file, a quarter of the time
/// spent on AST conditions across a 17,949-file Python wheel.
fn node_regex(
    pattern: &str,
    case_insensitive: bool,
) -> Option<std::sync::Arc<crate::composite_rules::condition::TraitRegex>> {
    let flags = if case_insensitive { "(?im)" } else { "(?m)" };
    crate::composite_rules::condition::cached_regex(&format!("{flags}{pattern}"))
}

/// Whether a simple-mode pattern could match some node of `source`.
///
/// Every string a node is tested against comes from the source: its text,
/// possibly truncated with a `...` suffix, or, for a call, a callee name
/// assembled from source identifiers joined by `.`. So each `.`-free piece of
/// a literal the pattern requires occurs in the source verbatim. Pieces under
/// 3 bytes are not looked for. `false` proves no match; anything this cannot
/// reason about answers `true`.
fn simple_pattern_may_match(
    source: &[u8],
    pattern: &str,
    match_mode: MatchMode,
    case_insensitive: bool,
) -> bool {
    let present = |literal: &[u8], ci| {
        literal
            .split(|&b| b == b'.')
            .filter(|piece| piece.len() >= 3)
            .all(|piece| super::ast_gate::source_contains(source, piece, ci))
    };
    match match_mode {
        MatchMode::Regex => {
            let folded;
            let pattern = if case_insensitive {
                folded = format!("(?i){pattern}");
                &folded
            } else {
                pattern
            };
            super::ast_gate::regex_requirement(pattern)
                .is_none_or(|atoms| atoms.iter().any(|(literal, ci)| present(literal, *ci)))
        }
        MatchMode::Exact => present(pattern.as_bytes(), case_insensitive),
        // Substring matching lowercases Unicode. A non-ASCII source character
        // can lowercase to an ASCII character absent from the original bytes.
        MatchMode::Substr => case_insensitive || present(pattern.as_bytes(), false),
    }
}

/// Evaluate AST pattern matching against multiple node types
fn eval_ast_pattern_multi(
    tree: &tree_sitter::Tree,
    source: &str,
    node_types: &[&str],
    pattern: &str,
    match_mode: MatchMode,
    case_insensitive: bool,
    deadline: Option<std::time::Instant>,
) -> ConditionResult {
    // Track parse errors but continue — tree-sitter recovers from minor errors
    let has_parse_errors = tree.root_node().has_error();

    // Build the pattern matcher based on match mode
    let matcher: Box<dyn Fn(&str) -> bool> = match match_mode {
        MatchMode::Regex => match node_regex(pattern, case_insensitive) {
            Some(re) => Box::new(move |s: &str| re.is_match(s)),
            None => return ConditionResult::no_match(),
        },
        MatchMode::Exact => {
            let pattern_owned = pattern.to_string();
            if case_insensitive {
                Box::new(move |s: &str| s.eq_ignore_ascii_case(&pattern_owned))
            } else {
                Box::new(move |s: &str| s == pattern_owned)
            }
        }
        MatchMode::Substr => {
            let pattern_owned = pattern.to_string();
            if case_insensitive {
                let pattern_lower = pattern.to_lowercase();
                Box::new(move |s: &str| s.to_lowercase().contains(&pattern_lower))
            } else {
                Box::new(move |s: &str| s.contains(&pattern_owned))
            }
        }
    };

    // Walk the AST and find matching nodes
    let mut evidence = Vec::new();
    let mut match_count: usize = 0;
    let mut cursor = tree.walk();
    let stats = walk_ast_for_pattern_multi(
        &mut cursor,
        source.as_bytes(),
        node_types,
        &matcher,
        &mut evidence,
        &mut match_count,
        deadline,
    );

    let mut warnings = Vec::new();
    if has_parse_errors {
        warnings.push(AnalysisWarning::AstParseError);
    }
    if stats.depth_limit_hit {
        warnings.push(AnalysisWarning::AstTooDeep {
            max_depth: stats.max_depth_reached,
        });
    }

    // Calculate precision: base 2.0 + 1.0 for node type + 1.0 for pattern + case_insensitive penalty
    let mut precision = 2.0f32; // Base for AST
    precision += 1.0; // node_types are always present here (from kind or node)

    // Pattern type specificity
    match match_mode {
        MatchMode::Exact | MatchMode::Regex => precision += 1.0, // Most specific / pattern matching
        MatchMode::Substr => precision += 0.5,                   // Least specific
    }

    if case_insensitive {
        precision *= 0.5;
    }

    ConditionResult {
        matched: match_count > 0,
        evidence,
        match_count,
        warnings,
        precision,
        matched_trait_ids: Vec::new(),
    }
}

/// Iteratively walk AST looking for nodes matching any of the target types
fn walk_ast_for_pattern_multi<'a>(
    cursor: &mut tree_sitter::TreeCursor<'a>,
    source: &[u8],
    target_node_types: &[&str],
    matcher: &dyn Fn(&str) -> bool,
    evidence: &mut Vec<Evidence>,
    match_count: &mut usize,
    deadline: Option<std::time::Instant>,
) -> crate::analyzers::ast_walker::WalkStats {
    crate::analyzers::ast_walker::walk_tree_with_stats(cursor, deadline, |node, _depth| {
        // Check if this node matches any of the target types
        let node_kind = node.kind();
        if target_node_types.contains(&node_kind)
            && let Ok(text) = node.utf8_text(source)
        {
            // For call-kind nodes, also try the extracted function
            // name as a fallback so `exact: foo` matches `foo(args)`.
            // Mirrors the cache path; see `Evidence.alt_value` docs.
            let alt = crate::analyzers::symbol_extraction::extract_function_name(&node, source);
            let matched = matcher(text) || alt.as_deref().is_some_and(matcher);
            if matched {
                *match_count += 1;
                if evidence.len() < MAX_EVIDENCE_PER_TRAIT {
                    evidence.push(Evidence {
                        method: "ast".to_string(),
                        source: "tree-sitter".to_string(),
                        value: truncate_evidence(text, 100),
                        location: Some(format!(
                            "{}:{}",
                            node.start_position().row + 1,
                            node.start_position().column + 1
                        )),
                        offsets: vec![node.start_byte() as u64],
                        alt_value: alt,
                        ..Default::default()
                    });
                }
            }
        }
        true // continue traversal into children
    })
}

/// Evaluate full tree-sitter query condition
#[must_use]
pub(crate) fn eval_ast_query<'a>(query_str: &str, ctx: &EvaluationContext<'a>) -> ConditionResult {
    // The two answers that need no run, given before the budget is worked
    // out: that reads the whole query text, and most evaluations end here.
    if let Some(cached) = ctx.ast_query_cache.and_then(|cache| cache.get(query_str)) {
        return cached.clone();
    }
    if ctx.cached_ast.is_none() {
        return ConditionResult::no_match();
    }
    eval_ast_query_with_budget(
        query_str,
        ctx,
        ast_query_cpu_budget(query_str, ctx.deadline),
    )
}

pub(super) fn eval_ast_query_with_budget<'a>(
    query_str: &str,
    ctx: &EvaluationContext<'a>,
    cpu_budget: std::time::Duration,
) -> ConditionResult {
    eval_ast_query_once(query_str, ctx, cpu_budget, true)
}

/// `eval_ast_query` with the per-root walk forced on or off, for tests that
/// compare the two walks.
#[cfg(test)]
pub(super) fn eval_ast_query_with_mode<'a>(
    query_str: &str,
    ctx: &EvaluationContext<'a>,
    per_root: bool,
) -> ConditionResult {
    eval_ast_query_once(
        query_str,
        ctx,
        ast_query_cpu_budget(query_str, ctx.deadline),
        per_root,
    )
}

/// Run `query_str` on `ctx` again for its cost alone: validation confirms a
/// fixture's cost outliers this way once the fixture is evaluated (see
/// [`crate::validation_performance::confirm_outliers`]). `None` when the
/// run was cut short, so a bounded run never certifies a cost.
pub(crate) fn remeasure_ast_query(
    query_str: &str,
    ctx: &EvaluationContext<'_>,
) -> Option<std::time::Duration> {
    let probe = crate::validation_performance::AstProbe::begin();
    let result = eval_ast_query_once(
        query_str,
        ctx,
        ast_query_cpu_budget(query_str, ctx.deadline),
        true,
    );
    let cost = probe.cost();
    drop(probe);
    let bounded = result.warnings.iter().any(|warning| {
        matches!(
            warning,
            AnalysisWarning::AstTooDeep { max_depth: 0 } | AnalysisWarning::AstQueryLimited { .. }
        )
    });
    if bounded || ctx.is_cancelled() {
        return None;
    }
    cost
}

fn eval_ast_query_once<'a>(
    query_str: &str,
    ctx: &EvaluationContext<'a>,
    cpu_budget: std::time::Duration,
    per_root: bool,
) -> ConditionResult {
    let mut check_anchor = false;
    let result = run_ast_query(query_str, ctx, cpu_budget, per_root, &mut check_anchor);
    if check_anchor {
        crate::validation_performance::unmeasured(|| {
            anchor_check::check_anchoring(query_str, ctx, cpu_budget, &result);
        });
    }
    result
}

/// One evaluation of `query_str` on `ctx`. `per_root` allows the rooted
/// runs; `anchored` reports whether anchoring placed the roots.
fn run_ast_query<'a>(
    query_str: &str,
    ctx: &EvaluationContext<'a>,
    cpu_budget: std::time::Duration,
    per_root: bool,
    anchored_used: &mut bool,
) -> ConditionResult {
    if let Some(cache) = ctx.ast_query_cache
        && let Some(cached) = cache.get(query_str)
    {
        return cached.clone();
    }

    // Only works for source code files — prefer the cached UTF-8 view when available.
    let Some(source) = ctx.ast_source() else {
        return ConditionResult::no_match();
    };

    // Trust filefacts's cached parse — cleave no longer carries its own
    // tree-sitter grammars or fallback parser. If filefacts has no tree
    // for this file (unsupported language, oversized source), the AST
    // query has nothing to match against.
    let Some(tree) = ctx.cached_ast else {
        return ConditionResult::no_match();
    };
    let lang = &*tree.language();

    // Required literal predicates read the original source in both views, so
    // a file missing them cannot match. Asked before compiling when an earlier
    // process recorded the query's literals: most queries a file meets fail
    // here, and compiling one costs ~5 ms, more than the evaluation it gates.
    let Some(compiled) =
        cached_ast_query_for_source(lang, ctx.file_type, query_str, Some(source.as_bytes()))
    else {
        return ConditionResult::no_match();
    };
    // Reject impossible queries before walking or reparsing for comment removal.
    if !compiled.may_match(source.as_bytes()) {
        return ConditionResult::no_match();
    }
    let normalization_start = compiled.ignore_comments.then(thread_cpu_time);
    if compiled.ignore_comments && ctx.cached_commentless_ast.get().is_none() {
        let view = ctx.cached_commentless_ast.get_or_try_init(|| {
            let _timer = crate::validation_performance::ast_execution_started();
            super::ast_comment_view::build(
                tree,
                source,
                ctx.file_type,
                ctx.ast_node_text.and_then(NodeTextIndex::comment_ranges),
                AST_QUERY_BYTE_LIMIT,
                cpu_budget,
                ctx.deadline,
                ctx.cancellation,
            )
        });
        if let Err(reason) = view {
            let warnings = match reason {
                super::ast_comment_view::ViewError::Limited => {
                    vec![AnalysisWarning::AstTooDeep { max_depth: 0 }]
                }
                super::ast_comment_view::ViewError::ParseChanged => {
                    vec![AnalysisWarning::AstParseError]
                }
                super::ast_comment_view::ViewError::Cancelled => vec![],
            };
            return ConditionResult {
                matched: false,
                evidence: vec![],
                warnings,
                match_count: 0,
                ..ConditionResult::no_match()
            };
        }
    }
    let cpu_budget = if let Some(start) = normalization_start {
        cpu_budget.saturating_sub(thread_cpu_time().saturating_sub(start))
    } else {
        cpu_budget
    };
    let alternate = compiled
        .ignore_comments
        .then(|| ctx.cached_commentless_ast.get())
        .flatten()
        .and_then(Option::as_ref);
    let tree = alternate.unwrap_or(tree);
    // Original-tree structure indexes cannot certify an alternate-tree negative.
    let node_text = if alternate.is_some() {
        None
    } else {
        ctx.ast_node_text
    };
    let has_parse_errors = tree.root_node().has_error();
    if node_text.is_some_and(|index| !compiled.nodes.may_match(index)) {
        return ConditionResult::no_match();
    }
    // Include necessary-child pruning in measured execution cost. Validation
    // uses the same semantics-preserving gate as ordinary scans, while still
    // executing queries independently rather than reusing a shared batch.
    // Normal batches usually narrow a private query copy. Independent measured
    // validation must also isolate regex cache pools: shared Regex instances
    // contend on tiny inputs and charge that contention as AST execution.
    // deep_clone reuses compiled regex code while giving caches private pools;
    // copying stays outside cursor timing and inside the whole-rule deadline.
    // Thread-local private clones of `CompiledAstQuery.query` for measured
    // validation: each thread gets its own zero-contention regex cache pool
    // without calling `deep_clone()` on every fixture evaluation.
    // Keyed by the stable heap address of the `Arc<CompiledAstQuery>` (which
    // lives forever in `QUERY_CACHE`).
    thread_local! {
        static MEASURED_QUERY_TLS: std::cell::RefCell<FxHashMap<usize, Arc<tree_sitter::Query>>> =
            std::cell::RefCell::new(FxHashMap::default());
    }
    let measured_query = (compiled.has_match_predicates
        && crate::validation_performance::judges(query_str, ctx))
    .then(|| {
        let key = Arc::as_ptr(&compiled) as usize;
        MEASURED_QUERY_TLS.with(|cell| {
            let mut map = cell.borrow_mut();
            Arc::clone(
                map.entry(key)
                    .or_insert_with(|| Arc::new(compiled.query.deep_clone())),
            )
        })
    });
    let byte_limit = source.len().min(AST_QUERY_BYTE_LIMIT);
    let _execution_timer = crate::validation_performance::ast_execution_started();
    if RequiredSubqueries::enabled() {
        let mut enabled = vec![true; compiled.query.pattern_count()];
        compiled.prune_subqueries(
            tree,
            source,
            node_text,
            &mut enabled,
            ctx.deadline,
            ctx.cancellation,
        );
        if !enabled.iter().any(|&active| active) {
            return ConditionResult::no_match();
        }
    }
    let query = measured_query.as_deref().unwrap_or(&compiled.query);
    // Predicate captures establish relationships; an explicit @evidence
    // capture chooses the source occurrence a proximity consumer may join.
    // Queries without it retain their existing all-captures behavior.
    let evidence_capture = query
        .capture_names()
        .iter()
        .position(|name| *name == "evidence")
        .and_then(|index| u32::try_from(index).ok());

    // Reuse a thread-local QueryCursor to avoid C malloc/free per query eval.
    // Re-entrant calls (e.g. `anchor_check`) fall back to a fresh cursor.
    thread_local! {
        static QUERY_CURSOR_TLS: std::cell::RefCell<Option<tree_sitter::QueryCursor>> =
            const { std::cell::RefCell::new(None) };
    }
    struct CursorGuard(Option<tree_sitter::QueryCursor>);
    impl CursorGuard {
        fn take() -> Self {
            let cursor = QUERY_CURSOR_TLS
                .with(|cell| cell.borrow_mut().take())
                .unwrap_or_default();
            Self(Some(cursor))
        }
        fn as_mut(&mut self) -> &mut tree_sitter::QueryCursor {
            self.0.get_or_insert_with(tree_sitter::QueryCursor::new)
        }
    }
    impl Drop for CursorGuard {
        fn drop(&mut self) {
            if let Some(cursor) = self.0.take() {
                let _ = QUERY_CURSOR_TLS.try_with(|cell| {
                    if let Ok(mut slot) = cell.try_borrow_mut()
                        && slot.is_none()
                    {
                        *slot = Some(cursor);
                    }
                });
            }
        }
    }
    let mut cursor_guard = CursorGuard::take();
    let query_cursor = cursor_guard.as_mut();

    // Set limits to prevent runaway queries on pathological inputs.
    query_cursor.set_match_limit(AST_QUERY_MATCH_LIMIT);
    query_cursor.set_max_states_per_group(AST_QUERY_GROUP_STATE_LIMIT);
    query_cursor.set_byte_range(0..byte_limit);
    query_cursor.set_max_start_depth(None);

    // Bound the query by CPU time (not wall-clock) via the progress callback.
    // Without a bound, pathological inputs can burn minutes of CPU; with a
    // wall-clock bound, a thread descheduled under oversubscription gets cut off
    // spuriously and silently drops detections. CPU time avoids both.
    let cpu_start = thread_cpu_time();
    let deadline = ctx.deadline;
    let timed_out = Cell::new(false);
    // Break out of a runaway query on any of three signals: the per-rule CPU
    // budget, the wall-clock deadline, or cooperative cancellation (SIGTERM).
    // The progress callback fires mid-query, so a single pathological pattern
    // can no longer pin a rayon thread for minutes — which is what let one stuck
    // member hang an entire worker and block graceful shutdown.
    let mut progress_cb = |_state: &tree_sitter::QueryCursorState| -> ControlFlow<()> {
        if ctx.is_cancelled() {
            return ControlFlow::Break(());
        }
        if let Some(dl) = deadline
            && Instant::now() > dl
        {
            return ControlFlow::Break(());
        }
        if thread_cpu_time().saturating_sub(cpu_start) >= cpu_budget {
            timed_out.set(true);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    };
    let mut capture_predicate =
        |pattern,
         capture,
         node: tree_sitter::Node<'_>,
         previous: &[tree_sitter::QueryCapture<'_>]| {
            capture_satisfies_early_predicates(
                query,
                &compiled.deferred,
                pattern,
                capture,
                node,
                previous,
                source.as_bytes(),
            )
        };
    let mut sink = MatchSink {
        evidence_capture,
        source: source.as_bytes(),
        evidence: Vec::new(),
        match_count: 0,
        capture_count: 0,
        capture_limited: false,
    };
    // Mirror the progress-callback guards between matches: cancellation and
    // the wall-clock deadline stop work promptly; the CPU budget marks a
    // genuine analysis-bomb timeout.
    let stop = || -> bool {
        if ctx.is_cancelled() || deadline.is_some_and(|dl| Instant::now() > dl) {
            return true;
        }
        if thread_cpu_time().saturating_sub(cpu_start) >= cpu_budget {
            timed_out.set(true);
            return true;
        }
        false
    };
    let mut exceeded_match_limit = false;
    // Rooted runs need no whole-tree walk: where the matches can start is
    // known, either from the literal occurrences an anchor capture needs or
    // from the node kinds every pattern is rooted at.
    let anchors = per_root
        .then_some(compiled.anchors.as_ref())
        .flatten()
        .filter(|_| super::ast_gate::anchors_enabled());
    let anchored = anchors.and_then(|anchors| anchors.roots(tree, source.as_bytes()));
    let anchored_hit = anchored.as_ref().is_some_and(|roots| !roots.is_empty());
    // Always verify anchoring on small fixtures (<= 8 KiB), and sample the
    // first 4 larger fixtures (<= 256 KiB) per distinct compiled query so
    // every anchored query is soundness-checked without walking 100+ KiB trees
    // thousands of redundant times.
    const ANCHOR_CHECK_ALWAYS_MAX_BYTES: usize = 8 * 1024;
    const ANCHOR_CHECK_LARGE_SAMPLE: u32 = 4;
    *anchored_used = anchored_hit
        && crate::validation_performance::judges(query_str, ctx)
        && (source.len() <= ANCHOR_CHECK_ALWAYS_MAX_BYTES
            || (source.len() <= anchor_check::ANCHOR_CHECK_MAX_BYTES
                && compiled
                    .anchor_checks
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    < ANCHOR_CHECK_LARGE_SAMPLE));
    if anchored.is_none() {
        crate::validation_performance::note_unanchored_run();
    }
    let root_kinds = compiled.root_kinds.as_deref().filter(|_| per_root);
    if anchored.is_some() || root_kinds.is_some() {
        // One cursor run per candidate root, each confined to starting there
        // (`max_start_depth` 0), so the cursor only descends as far as that
        // node's own match needs. A whole-tree walk keeps one in-progress
        // state per open candidate root, and on a deeply nested tree -- a
        // 5 MB JSFuck expression nests calls and subscripts thousands of
        // levels -- a self-nesting pattern such as
        // `(call_expression function: (subscript_expression))` holds
        // thousands of states at once: the shared batch drops it at its
        // state cap, and the walk alone then spends its whole CPU budget on
        // a partial result (87 s to finish). Per root, each run holds one
        // state. The matches are the same set: a pattern matches only at its
        // candidate roots. Only their order differs (an enclosing root now
        // comes before the roots inside it), which matters to nothing but
        // which of more than MAX_EVIDENCE_PER_TRAIT matches are kept as
        // evidence. Anchored runs of a wildcard-rooted pattern start one level
        // down, and keep only the matches rooted at their node (see
        // `Anchors::rooted_at`).
        let anchors = anchors.filter(|_| anchored.is_some());
        query_cursor.set_max_start_depth(Some(anchors.map_or(0, Anchors::start_depth)));
        // `true` once the evaluation should stop.
        let mut run_at = |node: tree_sitter::Node<'_>| -> bool {
            let options = tree_sitter::QueryCursorOptions::default()
                .progress_callback(&mut progress_cb)
                .capture_match_predicate(&mut capture_predicate);
            let mut matches =
                query_cursor.matches_with_options(query, node, source.as_bytes(), options);
            while let Some(m) = matches.next() {
                if anchors.is_some_and(|anchors| {
                    !anchors.rooted_at(m.pattern_index, node, m.captures(), |name| {
                        query.capture_index_for_name(name)
                    })
                }) {
                    continue;
                }
                if stop() || sink.accept(m).is_break() {
                    return true;
                }
            }
            drop(matches);
            exceeded_match_limit |= query_cursor.did_exceed_match_limit();
            timed_out.get() || ctx.is_cancelled()
        };
        if let Some(roots) = anchored {
            for node in roots {
                // Nodes starting past the byte limit cannot intersect it.
                if node.start_byte() < byte_limit
                    && root_kinds.is_none_or(|kinds| kinds.binary_search(&node.kind_id()).is_ok())
                    && run_at(node)
                {
                    break;
                }
            }
        } else if let Some(root_kinds) = root_kinds {
            let indexed = alternate
                .is_none()
                .then_some(ctx.ast_nodes_by_kind)
                .flatten();
            if let Some(by_kind) = indexed {
                let mut visited: usize = 0;
                'kinds: for &kind in root_kinds {
                    for &node in by_kind.get(kind) {
                        if node.start_byte() < byte_limit && run_at(node) {
                            break 'kinds;
                        }
                        visited += 1;
                        if visited.is_multiple_of(4096) && stop() {
                            break 'kinds;
                        }
                    }
                }
            } else {
                let mut walk = tree.walk();
                let mut visited: usize = 0;
                'roots: loop {
                    let node = walk.node();
                    if node.start_byte() < byte_limit {
                        if root_kinds.binary_search(&node.kind_id()).is_ok() && run_at(node) {
                            break 'roots;
                        }
                        visited += 1;
                        if visited.is_multiple_of(4096) && stop() {
                            break 'roots;
                        }
                        if walk.goto_first_child() {
                            continue;
                        }
                    }
                    loop {
                        if walk.goto_next_sibling() {
                            continue 'roots;
                        }
                        if !walk.goto_parent() {
                            break 'roots;
                        }
                    }
                }
            }
        }
    } else {
        let options = tree_sitter::QueryCursorOptions::default()
            .progress_callback(&mut progress_cb)
            .capture_match_predicate(&mut capture_predicate);
        let mut matches =
            query_cursor.matches_with_options(query, tree.root_node(), source.as_bytes(), options);
        while let Some(m) = matches.next() {
            if stop() || sink.accept(m).is_break() {
                break;
            }
        }
        drop(matches);
        exceeded_match_limit = query_cursor.did_exceed_match_limit();
    }
    let MatchSink {
        evidence,
        match_count,
        capture_limited,
        ..
    } = sink;
    let mut warnings = Vec::new();
    if has_parse_errors {
        warnings.push(AnalysisWarning::AstParseError);
    }
    if timed_out.get() {
        warnings.push(AnalysisWarning::AstTooDeep { max_depth: 0 });
    }
    if exceeded_match_limit || capture_limited {
        warnings.push(AnalysisWarning::AstQueryLimited {
            limit: if capture_limited {
                AST_QUERY_CAPTURE_LIMIT
            } else {
                AST_QUERY_MATCH_LIMIT as usize
            },
        });
    }
    ConditionResult {
        matched: match_count > 0,
        evidence,
        match_count,
        warnings,
        precision: 2.0, // Tree-sitter queries are complex and specific
        matched_trait_ids: Vec::new(),
    }
}

/// The node kinds `query` can be rooted at, as sorted grammar ids, when every
/// pattern is one named node (see `pattern_root_kinds`). Supertypes and
/// unknown kinds disqualify: no node carries a supertype's id.
fn per_root_kinds(
    lang: &tree_sitter::Language,
    query: &tree_sitter::Query,
    source: &str,
) -> Option<Box<[u16]>> {
    if (0..query.pattern_count()).any(|pattern| !query.is_pattern_rooted(pattern)) {
        return None;
    }
    let mut ids = super::ast_gate::pattern_root_kinds(source)?
        .into_iter()
        .map(|kind| {
            let id = lang.id_for_node_kind(kind, true);
            (id != 0 && !lang.node_kind_is_supertype(id)).then_some(id)
        })
        .collect::<Option<Vec<u16>>>()?;
    ids.sort_unstable();
    ids.dedup();
    Some(ids.into_boxed_slice())
}

/// Tree-sitter's `set_match_limit` accepts at most this many matches per cursor.
/// Combined `query:` batches share one cursor, so a bomb can starve later
/// patterns — on exceed we drop the batch and fall back to per-query eval.
const COMBINED_AST_QUERY_MATCH_LIMIT: u32 = 65_536;
// A shared cursor must not let one combinatorial pattern spend the whole
// batch's CPU budget. Its per-pattern overflow bit sends only that query to
// the ordinary evaluator, which retains the full standalone state limit.
const COMBINED_AST_QUERY_GROUP_STATE_LIMIT: u32 = 64;
/// The shared batch walk's CPU budget is the per-query budget times the
/// active queries it stands in for, up to this many (12 x 5 s = 60 s).
const BATCH_CPU_BUDGET_MAX_QUERIES: usize = 12;
/// Trees nested at least this deep run the shared batch per root node. One whole-tree cursor keeps up to
/// `COMBINED_AST_QUERY_GROUP_STATE_LIMIT` live states per pattern for every
/// level of nesting of its root kind, and visits each node against all of
/// them: a 5 MB JSFuck expression nested past 1,000 levels burned the whole
/// 60 s budget without settling any of its 27 active queries. Per root, each
/// run holds one state per pattern and only descends as far as that root's
/// own match needs.
const BATCH_PER_ROOT_DEPTH: u32 = 512;

fn batch_per_root_depth() -> u32 {
    #[cfg(test)]
    if let Some(depth) = BATCH_PER_ROOT_DEPTH_OVERRIDE.with(Cell::get) {
        return depth;
    }
    BATCH_PER_ROOT_DEPTH
}

#[cfg(test)]
thread_local! {
    /// Test override for [`batch_per_root_depth`] on this thread.
    pub(super) static BATCH_PER_ROOT_DEPTH_OVERRIDE: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Run every applicable `query:` in one `QueryCursor` walk. `None` means
/// "do not use a batch" — caller keeps the per-trait `eval_ast_query` path
/// (fewer than two compiling queries, combined compile failed, match-limit
/// overflow, timeout, or cancel). Results are keyed by the original query
/// string so `unless:` / duplicate `if:` share one bucket.
#[cfg(test)]
pub(crate) fn batch_ast_queries(
    tree: &tree_sitter::Tree,
    source: &str,
    file_type: FileType,
    query_strs: &[&str],
    deadline: Option<Instant>,
    cancellation: Option<&AtomicBool>,
) -> Option<FxHashMap<String, ConditionResult>> {
    batch_ast_queries_with_budget(
        tree,
        source,
        file_type,
        query_strs,
        deadline,
        cancellation,
        None,
    )
}

#[cfg(test)]
pub(super) fn batch_ast_queries_with_budget(
    tree: &tree_sitter::Tree,
    source: &str,
    file_type: FileType,
    query_strs: &[&str],
    deadline: Option<Instant>,
    cancellation: Option<&AtomicBool>,
    cpu_budget_override: Option<std::time::Duration>,
) -> Option<FxHashMap<String, ConditionResult>> {
    batch_ast_queries_with_index(
        tree,
        source,
        file_type,
        query_strs,
        deadline,
        cancellation,
        cpu_budget_override,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn batch_ast_queries_with_index(
    tree: &tree_sitter::Tree,
    source: &str,
    file_type: FileType,
    query_strs: &[&str],
    deadline: Option<Instant>,
    cancellation: Option<&AtomicBool>,
    cpu_budget_override: Option<std::time::Duration>,
    node_text: Option<&NodeTextIndex<'_>>,
    boolean_queries: Option<&rustc_hash::FxHashSet<String>>,
) -> Option<FxHashMap<String, ConditionResult>> {
    let mut out = batch_ast_bank(
        tree,
        source,
        file_type,
        query_strs,
        deadline,
        cancellation,
        cpu_budget_override,
        node_text,
        boolean_queries,
        false,
    );
    // Comment-ignoring queries read a comment-masked reparse, so they share a
    // second walk over that tree instead of walking it one query at a time
    // (each also outside the structural gate). The view is built only when
    // two of them can match the file's literals; when it cannot be built
    // they stay on the per-query path, which reports why.
    if source.len() <= AST_QUERY_BYTE_LIMIT {
        let lang = &*tree.language();
        let candidates = query_strs
            .iter()
            .filter(|q| q.contains("cleave.ignore-comments"))
            .filter_map(|q| cached_ast_query(lang, file_type, q))
            .filter(|compiled| {
                compiled.ignore_comments
                    && !compiled.multi_wildcard
                    && compiled.may_match(source.as_bytes())
            })
            .take(2)
            .count();
        if candidates >= 2
            && let Ok(view) = super::ast_comment_view::build(
                tree,
                source,
                file_type,
                node_text.and_then(NodeTextIndex::comment_ranges),
                AST_QUERY_BYTE_LIMIT,
                AST_QUERY_CPU_BUDGET,
                deadline,
                cancellation,
            )
        {
            let (view_tree, view_index) = match &view {
                Some(view) => (view, None),
                None => (tree, node_text),
            };
            if let Some(comment_out) = batch_ast_bank(
                view_tree,
                source,
                file_type,
                query_strs,
                deadline,
                cancellation,
                cpu_budget_override,
                view_index,
                boolean_queries,
                true,
            ) {
                out.get_or_insert_with(FxHashMap::default)
                    .extend(comment_out);
            }
        }
    }
    out
}

/// One shared walk for the queries of one tree view: ordinary queries over the
/// parsed tree (`comment_view == false`) or comment-ignoring queries over the
/// comment-masked reparse (`comment_view == true`).
#[allow(clippy::too_many_arguments)]
fn batch_ast_bank(
    tree: &tree_sitter::Tree,
    source: &str,
    file_type: FileType,
    query_strs: &[&str],
    deadline: Option<Instant>,
    cancellation: Option<&AtomicBool>,
    cpu_budget_override: Option<std::time::Duration>,
    node_text: Option<&NodeTextIndex<'_>>,
    boolean_queries: Option<&rustc_hash::FxHashSet<String>>,
    comment_view: bool,
) -> Option<FxHashMap<String, ConditionResult>> {
    if query_strs.len() < 2 || source.len() > AST_QUERY_BYTE_LIMIT {
        return None;
    }
    let lang = &*tree.language();
    let mut compiling: Vec<(&str, Arc<CompiledAstQuery>)> = Vec::new();
    let mut active = Vec::new();
    // Per query: whether it joins the shared walk (an anchored query does not).
    let mut walked = Vec::new();
    // Per combined pattern: whether it can match, and the start depth of its
    // anchored runs when it runs anchored (see `Anchors::start_depth`).
    let mut pattern_active = Vec::new();
    let mut pattern_anchored: Vec<Option<u32>> = Vec::new();
    // Where the anchored queries' matches can start, by start depth.
    let mut anchored_roots: [Vec<tree_sitter::Node<'_>>; 2] = [Vec::new(), Vec::new()];
    let owned_node_text;
    let node_text = match node_text {
        Some(index) => index,
        None => {
            owned_node_text = NodeTextIndex::new(tree, source);
            &owned_node_text
        }
    };
    // Queries whose required literals the file lacks: answered "no match"
    // without joining the walk. Queries share literals (`require`, `exec`),
    // so each is searched for once.
    let mut out: FxHashMap<String, ConditionResult> = FxHashMap::default();
    let mut presence: FxHashMap<(Vec<u8>, bool), bool> = FxHashMap::default();
    let mut contains = |literal: &[u8], ci: bool| {
        let key = (literal.to_vec(), ci);
        if let Some(&found) = presence.get(&key) {
            return found;
        }
        let found = super::ast_gate::source_contains(source.as_bytes(), literal, ci);
        presence.insert(key, found);
        found
    };
    compile_missing(lang, file_type, query_strs);
    // Keep this set independent of source text: filtering before building the
    // bank would recompile one native query for each file-specific subset.
    for &q in query_strs {
        // A batch runs under the tightest budget among its queries, and a
        // multi-wildcard query's is 100ms. Batched, it capped every ordinary
        // query beside it at that, so on a loaded machine the walk stopped
        // early and their matches later in the file came and went with load.
        // Left out of the map, it runs alone under its own budget.
        if let Some(compiled) = cached_ast_query(lang, file_type, q) {
            // A comment-ignoring query reads the comment-masked tree; each
            // bank holds only the queries of the tree it walks.
            if compiled.ignore_comments != comment_view {
                continue;
            }
            let mut enabled: Vec<bool> = (0..compiled.query.pattern_count())
                .map(|pattern| {
                    compiled.nodes.pattern_may_match(pattern, node_text)
                        && compiled.literals.pattern_may_match(pattern, &mut contains)
                })
                .collect();
            compiled.prune_subqueries(
                tree,
                source,
                Some(node_text),
                &mut enabled,
                deadline,
                cancellation,
            );
            let possible = enabled.iter().any(|&enabled| enabled);
            if !possible {
                out.insert(q.to_string(), ConditionResult::no_match());
            }
            if compiled.multi_wildcard {
                continue;
            }
            // A query anchored on its literals (see `Anchors`) sits out the
            // shared walk and runs after it at just the nodes its literals
            // place. The bank's query set stays the same for every file.
            let anchoring = possible
                .then_some(compiled.anchors.as_ref())
                .flatten()
                .filter(|_| super::ast_gate::anchors_enabled())
                .and_then(|anchors| {
                    let roots = anchors.roots(tree, source.as_bytes())?;
                    Some((anchors.start_depth(), roots))
                });
            let depth = anchoring.as_ref().map(|(depth, _)| *depth);
            if let Some((depth, roots)) = anchoring
                && let Some(bucket) = anchored_roots.get_mut(depth as usize)
            {
                bucket.extend(roots);
            }
            active.push(possible);
            walked.push(possible && depth.is_none());
            pattern_anchored.extend(enabled.iter().map(|&enabled| depth.filter(|_| enabled)));
            pattern_active.extend(enabled);
            compiling.push((q, compiled));
        }
    }
    if active.iter().filter(|&&enabled| enabled).count() < 2 {
        // Too few left to share a walk; the gate's answers still stand, and a
        // lone query left out of the map walks on the per-trait path.
        return (!out.is_empty()).then_some(out);
    }
    query_timing::log_query_costs(tree, source, file_type, &compiling, &active);

    let combined_source: String = compiling
        .iter()
        .map(|(q, _)| *q)
        .collect::<Vec<_>>()
        .join("\n");
    let lang_key = ast_query_language_key(lang, file_type);
    let cache_key = (lang_key, combined_source.clone());
    let cached = COMBINED_QUERY_CACHE.read().get(&cache_key).cloned();
    let combined = if let Some(entry) = cached {
        entry?
    } else {
        let wait_started = tracing::enabled!(tracing::Level::DEBUG).then(Instant::now);
        let _compiler = COMBINED_QUERY_COMPILER.lock();
        if let Some(started) = wait_started
            && started.elapsed().as_millis() >= 10
        {
            tracing::debug!(wait_ms = started.elapsed().as_millis(),
                file_type = ?file_type, grammar = %cache_key.0,
                "waited for AST query bank compiler");
        }
        let cached = COMBINED_QUERY_CACHE.read().get(&cache_key).cloned();
        if let Some(entry) = cached {
            entry?
        } else {
            // Compile (or fail) once and record the outcome either way; a
            // failure or pattern-count mismatch is deterministic for this
            // combined source, so retrying it per member only burns CPU.
            let entry = (|| {
                let compile_started = Instant::now();
                let query = compile_query(lang, &combined_source)?;
                tracing::debug!(
                    queries = compiling.len(),
                    patterns = query.pattern_count(),
                    file_type = ?file_type,
                    grammar = %cache_key.0,
                    compile_ms = compile_started.elapsed().as_millis(),
                    "compiled AST query bank"
                );
                let mut pattern_to_query = Vec::new();
                let mut expected = 0usize;
                for (i, (_, q)) in compiling.iter().enumerate() {
                    let n = q.query.pattern_count();
                    expected = expected.saturating_add(n);
                    pattern_to_query.extend(std::iter::repeat_n(i, n));
                }
                if query.pattern_count() != expected {
                    return None;
                }
                let deferred = DeferredPredicates::of(&query, &combined_source);
                Some(Arc::new(CombinedAstQuery {
                    deferred,
                    query: Arc::new(query),
                    pattern_to_query,
                }))
            })();
            COMBINED_QUERY_CACHE
                .write()
                .insert(cache_key, entry.clone());
            entry?
        }
    };

    // Compile the same query set once across archive members. File-specific
    // literal gates only disable patterns on a private copy; they must not
    // create another expensive ts_query_new for each surviving subset, or
    // mutate the shared query observed by concurrent archive workers.
    // The copy shares the bank's compiled predicates, so it is cheap.
    // The shared walk's patterns: those that can match and are not anchored.
    let pattern_walked: Vec<bool> = pattern_active
        .iter()
        .zip(&pattern_anchored)
        .map(|(&active, anchored)| active && anchored.is_none())
        .collect();
    let mut narrowed = pattern_walked.iter().any(|&enabled| !enabled).then(|| {
        let mut query = combined.query.deep_clone();
        for (pattern, &enabled) in pattern_walked.iter().enumerate() {
            if !enabled {
                query.disable_pattern(pattern);
            }
        }
        query
    });
    // On a deep tree the shared walk runs once per node of the kinds the
    // queries are rooted at. A query not rooted at one kind (sibling
    // patterns, alternation or wildcard roots) cannot be served that way
    // and walks alone like a query the gates left out.
    let per_root_kinds = (node_text.max_depth() >= batch_per_root_depth()).then(|| {
        let mut query = narrowed
            .take()
            .unwrap_or_else(|| combined.query.deep_clone());
        let mut kinds = Vec::new();
        for (qi, (_, compiled)) in compiling.iter().enumerate() {
            if !walked[qi] {
                continue;
            }
            match compiled.root_kinds.as_deref() {
                Some(root_kinds) => kinds.extend_from_slice(root_kinds),
                None => {
                    active[qi] = false;
                    for (pattern, &owner) in combined.pattern_to_query.iter().enumerate() {
                        if owner == qi {
                            query.disable_pattern(pattern);
                        }
                    }
                }
            }
        }
        kinds.sort_unstable();
        kinds.dedup();
        narrowed = Some(query);
        kinds
    });
    let query = narrowed.as_ref().unwrap_or(&combined.query);
    let shared_evidence_capture = query
        .capture_names()
        .iter()
        .position(|name| *name == "evidence")
        .and_then(|index| u32::try_from(index).ok());
    // Capture names are shared by a query bank. Opt-in belongs to each
    // original query, so one query cannot hide a sibling's evidence.
    let evidence_captures: Vec<Option<u32>> = compiling
        .iter()
        .map(|(_, compiled)| {
            if compiled.query.capture_names().contains(&"evidence") {
                shared_evidence_capture
            } else {
                None
            }
        })
        .collect();

    struct Bucket {
        evidence: Vec<Evidence>,
        match_count: usize,
        query_matches: usize,
        capture_count: usize,
        capture_limited: bool,
        match_limited: bool,
        complete: bool,
    }
    let n = compiling.len();
    let mut buckets: Vec<Bucket> = (0..n)
        .map(|_| Bucket {
            evidence: Vec::new(),
            match_count: 0,
            query_matches: 0,
            capture_count: 0,
            capture_limited: false,
            match_limited: false,
            complete: false,
        })
        .collect();

    let mut query_cursor = tree_sitter::QueryCursor::new();
    query_cursor.set_match_limit(COMBINED_AST_QUERY_MATCH_LIMIT);
    query_cursor.set_max_states_per_group(COMBINED_AST_QUERY_GROUP_STATE_LIMIT);
    // A limited pattern will be retried independently. Stop spending shared
    // traversal time on it so unrelated patterns can finish within the budget.
    query_cursor.set_stop_on_pattern_limit(true);
    query_cursor.set_byte_range(0..source.len().min(AST_QUERY_BYTE_LIMIT));

    let cancelled = || cancellation.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed));
    // The shared walk replaces one standalone walk per active query, so it
    // gets their budgets, not one query's: a 10 MB JavaScript bundle (449
    // traits, 10.15 MB) under the single-query ceiling hit it after 5 s and
    // then paid ~1 s for every standalone walk that followed (142 CPU-s);
    // with the walks' combined budget the batch settles every query (70
    // CPU-s, identical findings). The sum is capped so a pathological tree
    // cannot hold a worker for minutes before the fallback; above the cap
    // the standalone walks were going to cost more than the cap anyway.
    // Every query here has the ordinary budget: a multi-wildcard one, with
    // its shorter budget, never joins a bank.
    let active_queries = active.iter().filter(|&&enabled| enabled).count();
    let default_cpu_budget = AST_QUERY_CPU_BUDGET.saturating_mul(
        u32::try_from(active_queries.clamp(1, BATCH_CPU_BUDGET_MAX_QUERIES)).unwrap_or(1),
    );
    // Diagnostic override for measuring the cost of repeated standalone
    // walks after the shared batch reaches its CPU budget. An unfinished
    // query still falls back to its ordinary per-query budget below.
    let cpu_budget = cpu_budget_override
        .or_else(|| {
            crate::env::parse::<u64>("CLEAVE_AST_BATCH_CPU_MS")
                .filter(|&ms| ms > 0)
                .map(std::time::Duration::from_millis)
        })
        .unwrap_or(default_cpu_budget);
    let cpu_start = thread_cpu_time();
    let timed_out = Cell::new(false);
    let mut progress_cb = |_state: &tree_sitter::QueryCursorState| -> ControlFlow<()> {
        if cancelled() {
            return ControlFlow::Break(());
        }
        if let Some(dl) = deadline
            && Instant::now() > dl
        {
            return ControlFlow::Break(());
        }
        if thread_cpu_time().saturating_sub(cpu_start) >= cpu_budget {
            timed_out.set(true);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    };
    let mut capture_predicate =
        |pattern,
         capture,
         node: tree_sitter::Node<'_>,
         previous: &[tree_sitter::QueryCapture<'_>]| {
            capture_satisfies_early_predicates(
                query,
                &combined.deferred,
                pattern,
                capture,
                node,
                previous,
                source.as_bytes(),
            )
        };
    // One match's bookkeeping, shared by both walks. Patterns to switch off
    // on the cursor come back in `disable`: the match borrows the cursor's
    // iterator, so they are applied after it is released.
    let mut accept = |m: &tree_sitter::QueryMatch<'_, '_>, disable: &mut Vec<usize>| {
        if m.captures().is_empty() {
            return;
        }
        let Some(&qi) = combined.pattern_to_query.get(m.pattern_index) else {
            return;
        };
        let evidence_capture = evidence_captures[qi];
        if evidence_capture
            .is_some_and(|selected| !m.captures().iter().any(|capture| capture.index == selected))
        {
            return;
        }
        let bucket = &mut buckets[qi];
        if bucket.complete || bucket.capture_limited || bucket.match_limited {
            disable.push(m.pattern_index);
            return;
        }
        if bucket.query_matches >= AST_QUERY_MATCH_LIMIT as usize {
            bucket.match_limited = true;
            disable.push(m.pattern_index);
            return;
        }
        if bucket.capture_count >= AST_QUERY_CAPTURE_LIMIT {
            bucket.capture_limited = true;
            disable.push(m.pattern_index);
            return;
        }
        bucket.query_matches += 1;
        bucket.match_count += 1;
        for capture in m.captures() {
            if bucket.capture_count >= AST_QUERY_CAPTURE_LIMIT {
                bucket.capture_limited = true;
                break;
            }
            bucket.capture_count += 1;
            if evidence_capture.is_some_and(|selected| capture.index != selected) {
                continue;
            }
            if let Ok(text) = capture.node.utf8_text(source.as_bytes())
                && bucket.evidence.len() < MAX_EVIDENCE_PER_TRAIT
            {
                bucket.evidence.push(Evidence {
                    method: "ast_query".to_string(),
                    source: "tree-sitter".to_string(),
                    value: truncate_evidence(text, 100),
                    location: Some(format!(
                        "{}:{}",
                        capture.node.start_position().row + 1,
                        capture.node.start_position().column + 1
                    )),
                    offsets: vec![capture.node.start_byte() as u64],
                    ..Default::default()
                });
            }
        }
        if boolean_queries.is_some_and(|queries| queries.contains(compiling[qi].0)) {
            bucket.complete = true;
            // A query can contain several patterns. Stop all of them without
            // mutating the shared compiled Query or the other queries' states.
            for (pattern, &owner) in combined.pattern_to_query.iter().enumerate() {
                if owner == qi {
                    disable.push(pattern);
                }
            }
        }
    };
    let over_budget = || thread_cpu_time().saturating_sub(cpu_start) >= cpu_budget;
    let mut disable = Vec::new();
    // Patterns whose states were abandoned (the per-group state cap or the
    // shared capture-list pool): their queries have partial results.
    let mut exceeded = vec![false; n];
    let note_exceeded = |query_cursor: &tree_sitter::QueryCursor, exceeded: &mut [bool]| {
        if query_cursor.did_exceed_match_limit() {
            for (pattern, &qi) in combined.pattern_to_query.iter().enumerate() {
                if query_cursor.pattern_exceeded(pattern) {
                    exceeded[qi] = true;
                }
            }
        }
    };
    // Every pattern may sit out the walk: all anchored, or none can match.
    let walk_any = pattern_walked.iter().any(|&enabled| enabled);
    match per_root_kinds.as_deref().filter(|_| walk_any) {
        None if !walk_any => {}
        None => {
            let options = tree_sitter::QueryCursorOptions::default()
                .progress_callback(&mut progress_cb)
                .capture_match_predicate(&mut capture_predicate);
            let mut matches = query_cursor.matches_with_options(
                query,
                tree.root_node(),
                source.as_bytes(),
                options,
            );
            while let Some(m) = matches.next() {
                if cancelled() || deadline.is_some_and(|dl| Instant::now() > dl) {
                    return None;
                }
                if over_budget() {
                    timed_out.set(true);
                    break;
                }
                accept(m, &mut disable);
                for pattern in disable.drain(..) {
                    matches.disable_pattern(pattern);
                }
            }
            drop(matches);
            note_exceeded(&query_cursor, &mut exceeded);
        }
        Some(root_kinds) => {
            // As in `eval_ast_query_once`: each run may only start a match at
            // the node it is given, and the walk is iterative so the depth
            // that made the tree pathological costs no stack.
            query_cursor.set_max_start_depth(Some(0));
            let byte_limit = source.len().min(AST_QUERY_BYTE_LIMIT);
            let mut walk = tree.walk();
            let mut visited: usize = 0;
            'roots: loop {
                let node = walk.node();
                if node.start_byte() < byte_limit {
                    if root_kinds.binary_search(&node.kind_id()).is_ok() {
                        let options = tree_sitter::QueryCursorOptions::default()
                            .progress_callback(&mut progress_cb)
                            .capture_match_predicate(&mut capture_predicate);
                        let mut matches = query_cursor.matches_with_options(
                            query,
                            node,
                            source.as_bytes(),
                            options,
                        );
                        while let Some(m) = matches.next() {
                            if cancelled() || deadline.is_some_and(|dl| Instant::now() > dl) {
                                return None;
                            }
                            if over_budget() {
                                timed_out.set(true);
                                break 'roots;
                            }
                            accept(m, &mut disable);
                            for pattern in disable.drain(..) {
                                matches.disable_pattern(pattern);
                            }
                        }
                        drop(matches);
                        note_exceeded(&query_cursor, &mut exceeded);
                        if timed_out.get() {
                            break 'roots;
                        }
                    }
                    visited += 1;
                    if visited.is_multiple_of(4096) {
                        if cancelled() || deadline.is_some_and(|dl| Instant::now() > dl) {
                            return None;
                        }
                        if over_budget() {
                            timed_out.set(true);
                            break 'roots;
                        }
                    }
                    if walk.goto_first_child() {
                        continue;
                    }
                }
                loop {
                    if walk.goto_next_sibling() {
                        continue 'roots;
                    }
                    if !walk.goto_parent() {
                        break 'roots;
                    }
                }
            }
        }
    }
    // Then the anchored queries, at the roots their literals place: those
    // rooted at their root node confined to start there, and wildcard-rooted
    // ones one level down, keeping only matches rooted at the run's node
    // (see `Anchors`). Each pass runs only its own patterns at its own roots.
    let first_pattern: Vec<usize> = compiling
        .iter()
        .scan(0, |next, (_, compiled)| {
            let first = *next;
            *next += compiled.query.pattern_count();
            Some(first)
        })
        .collect();
    let byte_limit = source.len().min(AST_QUERY_BYTE_LIMIT);
    'passes: for (depth, roots) in (0_u32..).zip(anchored_roots.iter_mut()) {
        if timed_out.get() || roots.is_empty() {
            continue;
        }
        roots.sort_by_key(|node| (node.start_byte(), std::cmp::Reverse(node.end_byte())));
        roots.dedup_by_key(|node| node.id());
        let mut anchored_query = combined.query.deep_clone();
        for (pattern, &anchored) in pattern_anchored.iter().enumerate() {
            if anchored != Some(depth) {
                anchored_query.disable_pattern(pattern);
            }
        }
        query_cursor.set_max_start_depth(Some(depth));
        for &node in roots.iter() {
            if node.start_byte() >= byte_limit {
                continue;
            }
            let options = tree_sitter::QueryCursorOptions::default()
                .progress_callback(&mut progress_cb)
                .capture_match_predicate(&mut capture_predicate);
            let mut matches = query_cursor.matches_with_options(
                &anchored_query,
                node,
                source.as_bytes(),
                options,
            );
            while let Some(m) = matches.next() {
                if cancelled() || deadline.is_some_and(|dl| Instant::now() > dl) {
                    return None;
                }
                if over_budget() {
                    timed_out.set(true);
                    break 'passes;
                }
                if depth > 0 {
                    let rooted = combined
                        .pattern_to_query
                        .get(m.pattern_index)
                        .and_then(|&qi| {
                            let anchors = compiling.get(qi)?.1.anchors.as_ref()?;
                            let local = m.pattern_index.checked_sub(*first_pattern.get(qi)?)?;
                            Some(anchors.rooted_at(local, node, m.captures(), |name| {
                                anchored_query.capture_index_for_name(name)
                            }))
                        })
                        .unwrap_or(false);
                    if !rooted {
                        continue;
                    }
                }
                accept(m, &mut disable);
                for pattern in disable.drain(..) {
                    matches.disable_pattern(pattern);
                }
            }
            drop(matches);
            note_exceeded(&query_cursor, &mut exceeded);
            if timed_out.get() {
                break 'passes;
            }
        }
    }
    if timed_out.get() {
        tracing::debug!(
            queries = n,
            source_bytes = source.len(),
            budget_ms = cpu_budget.as_millis(),
            "tree-sitter query batch hit its CPU budget; unresolved queries walk alone"
        );
    }
    // An interrupted shared walk has not established absence for queries it
    // never reached. Do not cache those partial negatives: evaluating each
    // query independently gives later source nodes their own bounded walk.
    if cancelled() || deadline.is_some_and(|dl| Instant::now() > dl) {
        // The gates proved these negatives before the interrupted cursor ran.
        // Keep them so fallback does not re-run queries known to be impossible.
        return (!out.is_empty()).then_some(out);
    }
    // A query with partial results (see `exceeded`) is left out of the map
    // so `eval_ast_query` walks it alone with its own limits, and every other
    // query keeps its complete result rather than re-walking the tree once
    // per query for all of them.

    tracing::debug!(
        queries = n,
        active_queries = active.iter().filter(|&&enabled| enabled).count(),
        per_root = per_root_kinds.is_some(),
        tree_depth = node_text.max_depth(),
        limited_queries = exceeded.iter().filter(|&&limited| limited).count(),
        settled_queries = buckets.iter().filter(|b| b.complete).count(),
        source_bytes = source.len(),
        cpu_ms = thread_cpu_time().saturating_sub(cpu_start).as_millis(),
        timed_out = timed_out.get(),
        "AST query batch summary"
    );
    let has_parse_errors = tree.root_node().has_error();
    for (i, (qstr, _)) in compiling.iter().enumerate() {
        if !active[i] {
            continue;
        }
        if (exceeded[i] || timed_out.get()) && !buckets[i].complete {
            continue;
        }
        let bucket = &mut buckets[i];
        let mut warnings = Vec::new();
        if has_parse_errors {
            warnings.push(AnalysisWarning::AstParseError);
        }
        if timed_out.get() {
            warnings.push(AnalysisWarning::AstTooDeep { max_depth: 0 });
        }
        if exceeded[i] {
            warnings.push(AnalysisWarning::AstQueryLimited {
                limit: AST_QUERY_GROUP_STATE_LIMIT as usize,
            });
        }
        if bucket.capture_limited || bucket.match_limited {
            warnings.push(AnalysisWarning::AstQueryLimited {
                limit: if bucket.capture_limited {
                    AST_QUERY_CAPTURE_LIMIT
                } else {
                    AST_QUERY_MATCH_LIMIT as usize
                },
            });
        }
        out.insert(
            (*qstr).to_string(),
            ConditionResult {
                matched: bucket.match_count > 0,
                evidence: std::mem::take(&mut bucket.evidence),
                match_count: bucket.match_count,
                warnings,
                precision: 2.0,
                matched_trait_ids: Vec::new(),
            },
        );
    }
    (!out.is_empty()).then_some(out)
}

fn ast_query_language_key(lang: &tree_sitter::Language, file_type: FileType) -> String {
    format!(
        "{}:{}:{}:{}:{file_type:?}",
        lang.name().unwrap_or("<unnamed>"),
        lang.abi_version(),
        lang.node_kind_count(),
        lang.field_count()
    )
}

#[cfg(test)]
pub(super) fn combined_bank_cached_for_test(
    lang: &tree_sitter::Language,
    file_type: FileType,
    queries: &[&str],
) -> bool {
    COMBINED_QUERY_CACHE
        .read()
        .get(&(ast_query_language_key(lang, file_type), queries.join("\n")))
        .is_some_and(Option::is_some)
}

mod query_timing;

#[cfg(test)]
mod batch_design_exclusion_tests;

#[cfg(test)]
mod cache_lock_tests;

mod anchor_check;
mod cache;
mod compile;
mod match_sink;
#[cfg(feature = "lint")]
pub(crate) use cache::{
    PrecompiledAstQuery, compile_source_query_for_cache, insert_precompiled_queries,
};
use cache::{cached_ast_query, cached_ast_query_for_source};
use compile::compile_missing;
pub(super) use compile::compile_query;
use match_sink::MatchSink;
