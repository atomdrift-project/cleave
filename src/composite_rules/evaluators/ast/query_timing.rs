//! `CLEAVE_AST_QUERY_TIMING`: which tree-sitter queries make a batch slow.

use streaming_iterator::StreamingIterator;

use super::{
    AST_QUERY_BYTE_LIMIT, AST_QUERY_MATCH_LIMIT, Arc, COMBINED_AST_QUERY_GROUP_STATE_LIMIT,
    COMBINED_AST_QUERY_MATCH_LIMIT, CompiledAstQuery, FileType, Instant,
};

/// Log the slowest of a batch's active queries, each walked alone over the
/// whole tree under the batch's cursor limits (`CLEAVE_AST_QUERY_TIMING`).
/// The trait timings cannot show these: the batch walks every query at once,
/// before any trait evaluates. A query's time alone is not its exact share of
/// the shared walk, but it ranks them.
pub(super) fn log_query_costs(
    tree: &tree_sitter::Tree,
    source: &str,
    file_type: FileType,
    compiling: &[(&str, Arc<CompiledAstQuery>)],
    active: &[bool],
) {
    if !crate::env::flag("CLEAVE_AST_QUERY_TIMING") {
        return;
    }
    let mut costs: Vec<(std::time::Duration, usize, &str)> = compiling
        .iter()
        .zip(active)
        .filter(|(_, enabled)| **enabled)
        .map(|((query, compiled), _)| {
            let mut cursor = tree_sitter::QueryCursor::new();
            cursor.set_match_limit(COMBINED_AST_QUERY_MATCH_LIMIT);
            cursor.set_max_states_per_group(COMBINED_AST_QUERY_GROUP_STATE_LIMIT);
            cursor.set_byte_range(0..source.len().min(AST_QUERY_BYTE_LIMIT));
            let started = Instant::now();
            let mut matches = cursor.matches(&compiled.query, tree.root_node(), source.as_bytes());
            let mut count = 0usize;
            while matches.next().is_some() && count < AST_QUERY_MATCH_LIMIT as usize {
                count += 1;
            }
            (started.elapsed(), count, *query)
        })
        .collect();
    costs.sort_unstable_by_key(|cost| std::cmp::Reverse(cost.0));
    let total: std::time::Duration = costs.iter().map(|(time, _, _)| *time).sum();
    tracing::info!(
        file_type = ?file_type,
        source_bytes = source.len(),
        queries = costs.len(),
        total_ms = total.as_millis() as u64,
        "AST query batch, each query timed alone"
    );
    for (time, matches, query) in costs.iter().take(10) {
        let query: String = query.split_whitespace().collect::<Vec<_>>().join(" ");
        tracing::info!(
            micros = time.as_micros() as u64,
            matches,
            query = %query.chars().take(160).collect::<String>(),
            "slow AST query"
        );
    }
}
