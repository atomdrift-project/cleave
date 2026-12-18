//! Compilation and process-wide caching for individual tree-sitter queries.

use super::{
    Anchors, CompiledAstQuery, DeferredPredicates, QUERY_CACHE, RequiredLiterals, RequiredNodes,
    RequiredSubqueries, compile_query, count_unbounded_any_wildcards, query_compiler,
    roots::{per_root_kinds, per_sibling_kinds},
};
use crate::composite_rules::types::FileType;
use std::sync::Arc;
use std::time::Instant;

pub(super) fn cached_ast_query(
    lang: &tree_sitter::Language,
    file_type: FileType,
    query_str: &str,
) -> Option<Arc<CompiledAstQuery>> {
    cached_ast_query_for_source(lang, file_type, query_str, None)
}

pub(super) fn build_compiled_ast_query(
    lang: &tree_sitter::Language,
    query: tree_sitter::Query,
    query_str: &str,
) -> Arc<CompiledAstQuery> {
    let literals = RequiredLiterals::of(&query, query_str);
    crate::capabilities::derivation_memo::record_ast_literals(query_str, literals.to_stored());
    let nodes = RequiredNodes::of(lang, &query, query_str);
    let required_kind_ids = nodes.common_required_kind_ids(lang);
    let subqueries = if RequiredSubqueries::enabled() {
        RequiredSubqueries::of(lang, &query, query_str)
    } else {
        RequiredSubqueries::default()
    };
    let deferred = DeferredPredicates::of(&query, query_str);
    let ignore_comments = super::super::ast_comment_view::requested(&query);
    let root_kinds = per_root_kinds(lang, &query, query_str);
    let anchors = Anchors::of(lang, &query, query_str);
    Arc::new(CompiledAstQuery {
        query,
        deferred,
        literals,
        nodes,
        required_kind_ids,
        subqueries,
        ignore_comments,
        // Includes #any-match?, #not-match?, and #any-not-match?.
        // Text or comments containing "match?" can only cause an
        // unnecessary clone.
        has_match_predicates: query_str.contains("match?"),
        root_kinds,
        sibling_kinds: per_sibling_kinds(lang, query_str),
        anchors,
        multi_wildcard: count_unbounded_any_wildcards(query_str) >= 2,
        anchor_checks: std::sync::atomic::AtomicU32::new(0),
    })
}

/// A compiled AST query produced during validation, ready to publish into
/// `QUERY_CACHE` so fixture analysis reuses the exact compilation instead of
/// compiling every query a second time.
#[cfg(feature = "lint")]
pub(crate) struct PrecompiledAstQuery(tree_sitter::Language, Box<str>, Arc<CompiledAstQuery>);

/// Resolve `tree_sitter::Language` for `language` once per grammar name.
#[cfg(feature = "lint")]
fn cached_language_for_name(language: &str) -> Result<tree_sitter::Language, String> {
    use parking_lot::RwLock;
    use rustc_hash::FxHashMap;
    use std::sync::OnceLock;
    static LANGS: OnceLock<RwLock<FxHashMap<String, Result<tree_sitter::Language, String>>>> =
        OnceLock::new();
    let map = LANGS.get_or_init(|| RwLock::new(FxHashMap::default()));
    if let Some(res) = map.read().get(language) {
        return res.clone();
    }
    let resolved = filefacts::compile_source_query(language, "(_)")
        .map(|(lang, _)| lang)
        .map_err(|e| e.to_string());
    map.write().insert(language.to_owned(), resolved.clone());
    resolved
}

/// Compile `query_str` against `language` and prepare it for `QUERY_CACHE`,
/// reusing persisted `ast_analysis` when available.
#[cfg(feature = "lint")]
pub(crate) fn compile_source_query_for_cache(
    language: &str,
    query_str: &str,
) -> Result<PrecompiledAstQuery, String> {
    if let Ok(lang) = cached_language_for_name(language)
        && let Some(query) = compile_query(&lang, query_str)
    {
        let compiled = build_compiled_ast_query(&lang, query, query_str);
        return Ok(PrecompiledAstQuery(lang, query_str.into(), compiled));
    }
    let (lang, query) =
        filefacts::compile_source_query(language, query_str).map_err(|e| e.to_string())?;
    let compiled = build_compiled_ast_query(&lang, query, query_str);
    Ok(PrecompiledAstQuery(lang, query_str.into(), compiled))
}

/// Publish precompiled AST queries into the process-wide `QUERY_CACHE`.
#[cfg(feature = "lint")]
pub(crate) fn insert_precompiled_queries(entries: impl IntoIterator<Item = PrecompiledAstQuery>) {
    let mut cache = QUERY_CACHE.write();
    for PrecompiledAstQuery(lang, query_str, compiled) in entries {
        cache
            .entry(lang)
            .or_default()
            .entry(query_str)
            .or_insert(Some(compiled));
    }
}

pub(super) fn cached_ast_query_for_source(
    lang: &tree_sitter::Language,
    file_type: FileType,
    query_str: &str,
    source: Option<&[u8]>,
) -> Option<Arc<CompiledAstQuery>> {
    let lookup = || QUERY_CACHE.read().get(lang)?.get(query_str).cloned();
    if let Some(entry) = lookup() {
        return entry;
    }
    if let Some(source) = source
        && remembered_literals_may_match(query_str, source) == Some(false)
    {
        return None;
    }
    let diagnostic = tracing::enabled!(tracing::Level::DEBUG);
    let wait_started = diagnostic.then(Instant::now);
    let _compiler = query_compiler(lang, query_str).lock();
    if let Some(started) = wait_started
        && started.elapsed().as_millis() >= 10
    {
        tracing::debug!(wait_ms = started.elapsed().as_millis(), file_type = ?file_type, grammar = ?lang.name(),
            "waited for AST query compiler");
    }
    if let Some(entry) = lookup() {
        return entry;
    }
    let compile_started = diagnostic.then(Instant::now);
    let compiled = compile_query(lang, query_str)
        .map(|query| build_compiled_ast_query(lang, query, query_str));
    if let Some(started) = compile_started {
        tracing::debug!(compile_us = started.elapsed().as_micros(), file_type = ?file_type, grammar = ?lang.name(),
            success = compiled.is_some(), query = ?query_str, "compiled individual AST query");
    }
    QUERY_CACHE
        .write()
        .entry(lang.clone())
        .or_default()
        .insert(query_str.into(), compiled.clone());
    compiled
}

/// Whether `source` holds the literals some pattern of `query_str` requires,
/// by the requirements an earlier process recorded. `None` when there is no
/// record. Mirrors [`RequiredLiterals::may_match`].
pub(super) fn remembered_literals_may_match(query_str: &str, source: &[u8]) -> Option<bool> {
    crate::capabilities::derivation_memo::with_ast_literals(query_str, |patterns| {
        patterns.is_empty()
            || patterns.iter().any(|requirements| {
                requirements.iter().all(|any| {
                    any.iter().any(|(literal, ci)| {
                        super::super::ast_gate::source_contains(source, literal, *ci)
                    })
                })
            })
    })
}
