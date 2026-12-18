//! Running a query where its matches can start finds what walking the whole
//! tree finds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{eval_ast_query_with_mode, roots};
use crate::composite_rules::context::{ConditionResult, EvaluationContext};
use crate::composite_rules::evaluators::ast_gate::pattern_sibling_kinds;
use crate::composite_rules::evaluators::symbol_string::MatchCountGuard;
use crate::composite_rules::types::FileType;
use crate::types::{AnalysisReport, TargetInfo};

/// Nested blocks, comments between and inside statements, a switch, one
/// kind of sibling at several depths, and a syntax error.
const SOURCE: &str = r#"
// head
var s = "x"; for (i = 0; i < 64; i++) { s += s; }
function f(a) { /* first */ let t = "y"; /* gap */ for (var j = 0; j < 9; j++) { t += t; }
  switch (a) { case 1: var u = "z"; for (i = 0; i < 40; i++) { u += u; } break; } }
import "\x41b"; export { q } from "m"; export * from "\x42c";
function g() { for (;;) {} var after = 1; return !a.b && 1 < 2; }
var v = "w"; call(); for (i = 0; i < 3; i++) { v += v; }
{ let open = "q"; for (i = 0; i < 64; i++) { open += open; } ) }
"#;

fn both_ways(source: &str, query: &str) -> [ConditionResult; 2] {
    let parsed = filefacts::OpenOptions::new()
        .path(std::path::Path::new("roots.js"))
        .cache(false)
        .open(source.as_bytes());
    let _ = parsed.values();
    let tree = parsed.source_ast().unwrap().tree;
    let report = AnalysisReport::new(TargetInfo {
        path: "roots.js".into(),
        file_type: "javascript".into(),
        size_bytes: source.len() as u64,
        sha256: "fixture".into(),
        architectures: None,
    });
    let nodes = EvaluationContext::index_ast_nodes_by_kind(tree, usize::MAX);
    let mut ctx =
        EvaluationContext::test_only_new(&report, source.as_bytes(), FileType::JavaScript)
            .with_ast_nodes_by_kind(Some(&nodes));
    ctx.cached_ast = Some(tree);
    [false, true].map(|per_root| eval_ast_query_with_mode(query, &ctx, per_root))
}

fn assert_same_matches(source: &str, query: &str) -> usize {
    let _count = MatchCountGuard::set(true);
    let [whole, rooted] = both_ways(source, query);
    let values = |result: &ConditionResult| {
        let mut values: Vec<_> = result
            .evidence
            .iter()
            .map(|e| (e.offsets.clone(), e.value.clone(), e.location.clone()))
            .collect();
        values.sort();
        values
    };
    assert_eq!(whole.match_count, rooted.match_count, "{query}");
    assert_eq!(values(&whole), values(&rooted), "{query}");
    assert_eq!(
        format!("{:?}", whole.warnings),
        format!("{:?}", rooted.warnings),
        "{query}"
    );
    whole.match_count
}

#[test]
fn sibling_patterns_match_under_the_parents_of_a_required_sibling() {
    for (query, matches) in [
        ("((variable_declaration) (for_statement) @loop)", true),
        ("((variable_declaration) . (for_statement)) @loop", true),
        (
            "([(lexical_declaration) (variable_declaration)] @d . (for_statement) @loop)",
            true,
        ),
        ("((for_statement) (variable_declaration) @after)", true),
        ("((comment)? (for_statement) @loop (_))", true),
        (
            "((for_statement) @a (variable_declaration))\n((comment) (function_declaration) @b)",
            true,
        ),
        ("((for_statement) . (for_statement))", false),
    ] {
        assert!(pattern_sibling_kinds(query).is_some(), "{query}");
        assert_eq!(assert_same_matches(SOURCE, query) > 0, matches, "{query}");
    }
}

/// A kind the tree lacks settles the query before it runs, so the result
/// carries no warning about the parse, like those of the text gates.
#[test]
fn an_absent_kind_rules_out_a_match() {
    for query in [
        "((for_statement) (while_statement))",
        "(while_statement) @x",
    ] {
        let [whole, rooted] = both_ways(SOURCE, query);
        assert!(!whole.matched && !rooted.matched, "{query}");
        assert!(rooted.warnings.is_empty(), "{query}");
    }
}

#[test]
fn alternation_roots_match_as_the_whole_tree_does() {
    for query in [
        r#"([(import_statement source: (string) @s) (export_statement source: (string) @s)]
          (#match? @s "^[\"']\\\\x"))"#,
        "[(for_statement) (switch_statement)] @x",
        "[(unary_expression) (call_expression function: (identifier))] @x",
    ] {
        assert!(assert_same_matches(SOURCE, query) > 0, "{query}");
    }
}

#[test]
fn comment_free_trees_are_run_from_their_own_index() {
    for query in [
        "((for_statement) @x (#set! cleave.ignore-comments \"true\"))",
        "((identifier) @x (#set! cleave.ignore-comments \"true\"))",
        "([(string) (number) (statement_block)] @x (#set! cleave.ignore-comments \"true\"))",
        // Adjacent only once the comment between them is gone.
        "((statement_block (lexical_declaration) . (for_statement) @x)
          (#set! cleave.ignore-comments \"true\"))",
    ] {
        assert!(assert_same_matches(SOURCE, query) > 0, "{query}");
    }
    for query in [
        "((comment) @x (#set! cleave.ignore-comments \"true\"))",
        "((for_statement (while_statement)) @x (#set! cleave.ignore-comments \"true\"))",
    ] {
        assert_eq!(assert_same_matches(SOURCE, query), 0, "{query}");
    }
}

#[test]
fn every_kind_is_visited_once_in_tree_order() {
    let mut parser = tree_sitter::Parser::new();
    let parsed = filefacts::OpenOptions::new()
        .path(std::path::Path::new("roots.js"))
        .cache(false)
        .open(SOURCE.as_bytes());
    let _ = parsed.values();
    let language = parsed.source_ast().unwrap().tree.language();
    parser.set_language(&language).unwrap();
    let tree = parser.parse(SOURCE, None).unwrap();
    let mut by_kind = std::collections::BTreeMap::<u16, Vec<std::ops::Range<usize>>>::new();
    let mut walk = tree.walk();
    'walk: loop {
        let node = walk.node();
        if node.is_named() {
            by_kind
                .entry(node.kind_id())
                .or_default()
                .push(node.byte_range());
        }
        if walk.goto_first_child() {
            continue;
        }
        while !walk.goto_next_sibling() {
            if !walk.goto_parent() {
                break 'walk;
            }
        }
    }
    assert!(by_kind.len() > 20);
    let view = roots::CommentFreeAst::new(tree.clone());
    for (&kind, expected) in &by_kind {
        let mut seen = Vec::new();
        view.visit_kinds(
            &[kind],
            &[],
            || false,
            |node| {
                seen.push(node.byte_range());
                false
            },
        );
        assert_eq!(&seen, expected, "{:?}", language.node_kind_for_id(kind));
    }
    let mut visits = 0;
    view.visit_kinds(
        &[*by_kind.keys().next().unwrap()],
        &[u16::MAX - 1],
        || false,
        |_| {
            visits += 1;
            false
        },
    );
    assert_eq!(visits, 0, "a required kind is absent");
}

#[test]
fn sibling_kinds_are_read_only_from_sibling_groups() {
    assert_eq!(
        pattern_sibling_kinds("((a) @x . [(b) (c)] (d)? (e)+ (_) (#eq? @x \"(\"))"),
        Some(vec![vec!["a", "e"]])
    );
    for query in [
        "(a (b) (c))",
        "((a) @x (#eq? @x \"1\"))",
        "([(a) (b)] . (_))",
        "((a) (b))+",
        "((a) \";\" (b))",
        "((a) (b))\n(c)",
        "((a) (b)",
        "",
    ] {
        assert_eq!(pattern_sibling_kinds(query), None, "{query}");
    }
}
