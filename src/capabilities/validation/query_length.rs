//! `long-query`: tree-sitter `query:` and inline YARA `source:` bodies past
//! [`MAX_QUERY_CHARS`] characters or [`MAX_QUERY_WORDS`] words.
//!
//! Both are escape hatches. A long one packs a whole detection into one
//! opaque body: other rules can't reuse its pieces, an author can't tell which
//! part fired, and a reviewer has to hold all of it in their head at once.
//! Native traits split the same logic into small named atoms, such as `kv`
//! values and keys, `metrics`, and `symbol`/`literal`/`hex` matches, joined
//! by composites.

use super::helpers::find_line_number;
use crate::composite_rules::{
    CompositeTrait, Condition, DowngradeConditions, TraitDefinition, TreeSitterQuery,
};
use std::path::Path;

/// The most characters a query body may hold.
pub(crate) const MAX_QUERY_CHARS: usize = 2000;

/// The most words a query body may hold, as [`query_words`] counts them.
///
/// Characters alone can be gamed with terse spelling; words count the names,
/// strings and numbers a query matches on however they are spelled. Measured
/// over the full rule feed (2026-12-04), the median tree-sitter query and
/// YARA rule both hold about 50 words, so 192 only catches the long tail.
pub(crate) const MAX_QUERY_WORDS: usize = 192;

/// Words in `body`: maximal runs of ASCII letters, digits and `_`, so a node
/// type, field, capture, predicate name, string fragment, hex byte or integer
/// each counts once, and punctuation counts for nothing.
fn query_words(body: &str) -> usize {
    body.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .count()
}

/// The query body a condition carries and what to call it, if it is a
/// tree-sitter or YARA condition.
fn query_body(condition: &Condition) -> Option<(&str, &'static str)> {
    match condition {
        Condition::TreeSitter(TreeSitterQuery {
            query: Some(query), ..
        }) => Some((query, "tree-sitter `query:`")),
        Condition::Yara { source, .. } => Some((source, "YARA `source:`")),
        _ => None,
    }
}

/// Report every tree-sitter `query:` and YARA `source:` over
/// [`MAX_QUERY_CHARS`] or [`MAX_QUERY_WORDS`], wherever a rule lists it: a
/// trait's `if:`, `unless:` and `downgrade:` legs, and a composite's `all:`,
/// `any:`, `unless:` and `downgrade:` legs.
pub(crate) fn find_long_queries(
    traits: &[TraitDefinition],
    composites: &[CompositeTrait],
    warnings: &mut Vec<String>,
) {
    each_leg(traits, composites, |kind, id, defined_in, place, leg| {
        let Some((body, label)) = query_body(leg) else {
            return;
        };
        let body = body.trim();
        let chars = body.chars().count();
        let words = query_words(body);
        if chars <= MAX_QUERY_CHARS && words <= MAX_QUERY_WORDS {
            return;
        }
        let file = defined_in.to_str().unwrap_or("unknown");
        let location = match find_line_number(file, id) {
            Some(line) => format!("{file}:{line}"),
            None => file.to_string(),
        };
        warnings.push(format!(
            "Long query: {kind} '{id}' in {location} has a {label} in `{place}` of {chars} \
             characters and {words} words (caps: {MAX_QUERY_CHARS} characters, \
             {MAX_QUERY_WORDS} words). Split it into small native traits (values and other \
             keys with `type: kv`, sizes and counts with `type: metrics`, calls and constants \
             with `symbol`/`literal`/`hex`) and combine them in a composite (`all:`/`any:`, \
             with `near_lines:` where position matters). The rewrite need not match exactly \
             what the query did, only enough to keep out false positives."
        ));
    });
}

/// Call `check` with every condition a rule lists, the rule's kind, id and
/// file, and the list it sits in: a trait's `if:`, `unless:` and `downgrade:`
/// legs, and a composite's `all:`, `any:`, `unless:` and `downgrade:` legs.
pub(super) fn each_leg(
    traits: &[TraitDefinition],
    composites: &[CompositeTrait],
    mut check: impl FnMut(&str, &str, &Path, &str, &Condition),
) {
    for t in traits {
        let mut leg = |place, condition| check("trait", &t.id, &t.defined_in, place, condition);
        leg("if:", &t.r#if);
        for condition in t.unless.iter().flatten() {
            leg("unless:", condition);
        }
        for condition in downgrade_legs(t.downgrade.as_ref()) {
            leg("downgrade:", condition);
        }
    }
    for rule in composites {
        let mut leg =
            |place, condition| check("composite", &rule.id, &rule.defined_in, place, condition);
        for (place, legs) in [
            ("all:", &rule.all),
            ("any:", &rule.any),
            ("unless:", &rule.unless),
        ] {
            for condition in legs.iter().flatten() {
                leg(place, condition);
            }
        }
        for condition in downgrade_legs(rule.downgrade.as_ref()) {
            leg("downgrade:", condition);
        }
    }
}

/// Every condition in a downgrade block's `any:` and `all:` lists.
fn downgrade_legs(downgrade: Option<&DowngradeConditions>) -> impl Iterator<Item = &Condition> {
    downgrade
        .into_iter()
        .flat_map(|d| [&d.any, &d.all])
        .flatten()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ast(query: &str) -> Condition {
        Condition::TreeSitter(TreeSitterQuery {
            query: Some(query.to_string()),
            ..Default::default()
        })
    }

    fn yara(source: &str) -> Condition {
        Condition::Yara {
            source: source.to_string(),
            compiled: None,
            namespace: None,
        }
    }

    fn trait_with(condition: Condition) -> TraitDefinition {
        TraitDefinition {
            id: "t".to_string(),
            r#if: condition,
            ..Default::default()
        }
    }

    fn warnings_for(traits: &[TraitDefinition], composites: &[CompositeTrait]) -> Vec<String> {
        let mut warnings = Vec::new();
        find_long_queries(traits, composites, &mut warnings);
        warnings
    }

    /// A query of `n` words, each `w` repeated `width` times.
    fn words(n: usize, width: usize) -> String {
        vec!["w".repeat(width); n].join(" ")
    }

    #[test]
    fn words_are_runs_of_identifier_characters_and_digits() {
        assert_eq!(
            query_words(r#"((call_expression function: (identifier) @fn) (#eq? @fn "eval"))"#),
            7
        );
        assert_eq!(query_words("$a = { 4d 5a ?? 90 } condition: $a at 0"), 8);
        assert_eq!(query_words("  ( ) [ ] \"\" ?? "), 0);
    }

    #[test]
    fn word_cap_is_inclusive() {
        assert!(warnings_for(&[trait_with(ast(&words(MAX_QUERY_WORDS, 1)))], &[]).is_empty());
        let warnings = warnings_for(&[trait_with(ast(&words(MAX_QUERY_WORDS + 1, 1)))], &[]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains(&format!("{} words", MAX_QUERY_WORDS + 1)),
            "{}",
            warnings[0]
        );
        assert!(warnings[0].contains("type: kv"), "{}", warnings[0]);
        assert!(warnings[0].contains("composite"), "{}", warnings[0]);
    }

    #[test]
    fn character_cap_catches_terse_spelling_the_word_cap_misses() {
        // One unspaced run is one word, however long.
        let packed = format!("{{ {} }}", "a".repeat(MAX_QUERY_CHARS));
        assert_eq!(query_words(&packed), 1);
        let warnings = warnings_for(&[trait_with(yara(&packed))], &[]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("YARA `source:`"), "{}", warnings[0]);
    }

    #[test]
    fn character_cap_is_inclusive_and_counts_characters_not_bytes() {
        let at_cap = "é".repeat(MAX_QUERY_CHARS);
        assert!(warnings_for(&[trait_with(ast(&at_cap))], &[]).is_empty());
        let past_cap = "é".repeat(MAX_QUERY_CHARS + 1);
        assert_eq!(warnings_for(&[trait_with(ast(&past_cap))], &[]).len(), 1);
    }

    #[test]
    fn surrounding_whitespace_is_not_counted() {
        let padded = format!("\n\n{}\n\n", "a".repeat(MAX_QUERY_CHARS));
        assert!(warnings_for(&[trait_with(ast(&padded))], &[]).is_empty());
    }

    #[test]
    fn reaches_unless_downgrade_and_composite_legs() {
        let long = ast(&words(MAX_QUERY_WORDS + 1, 1));
        let short = ast("(a)");
        let t = TraitDefinition {
            id: "t".to_string(),
            r#if: short.clone(),
            unless: Some(vec![long.clone()]),
            downgrade: Some(DowngradeConditions {
                any: None,
                all: Some(vec![long.clone()]),
                needs: None,
                scope: None,
            }),
            ..Default::default()
        };
        let c = CompositeTrait {
            id: "c".to_string(),
            all: Some(vec![short]),
            any: Some(vec![long.clone()]),
            unless: Some(vec![long]),
            ..Default::default()
        };
        let warnings = warnings_for(&[t], &[c]);
        assert_eq!(warnings.len(), 4, "{warnings:?}");
        for (warning, place) in warnings
            .iter()
            .zip(["unless:", "downgrade:", "any:", "unless:"])
        {
            assert!(
                warning.contains(&format!("`{place}`")),
                "{place}: {warning}"
            );
        }
    }

    #[test]
    fn ignores_other_condition_types() {
        let t = trait_with(Condition::Trait {
            id: words(MAX_QUERY_WORDS * 2, 8),
        });
        assert!(warnings_for(&[t], &[]).is_empty());
    }
}
