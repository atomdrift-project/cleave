//! A hostile rule that claims certainty must rest on two kinds of evidence.
//!
//! `conf: 1.0` says a false positive is impossible. Precision cannot vouch for
//! that: it adds up how much a rule asks for, so enough byte searches outscore
//! one parsed fact, and a scanner's signature list or a write-up of the attack
//! contains every one of them.
use super::{Report, ValidationInput, enabled, is_dynamic_metadata_ref, report};
use crate::capabilities::validation::find_line_number;
use crate::composite_rules::condition::{EncodingSpec, TextEncodingScope};
use crate::composite_rules::{CompositeTrait, Condition, TraitDefinition};
use crate::types::Criticality;
use std::collections::{BTreeSet, HashMap};

const MIN_KINDS: usize = 2;

/// What a matcher reads. A path is absent: a name says nothing certain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Evidence<'a> {
    /// Undecoded bytes, however they are searched: text, raw, hex or YARA.
    Bytes,
    /// Text in the bytes or in any layer decoded from them.
    AnyLayer,
    /// Text recovered through this encoding.
    Decoded(&'a str),
    /// A quoted string of a parsed program.
    Literal,
    Metrics,
    Section,
    /// The value names one exact file.
    Sha256,
    Symbol,
    /// What this trait finds in the syntax tree. Each trait asks for its own shape
    /// of the program, so two of them corroborate each other.
    Syntax(&'a str),
    Syscall,
    Value,
}

type Kinds<'a> = BTreeSet<Evidence<'a>>;

/// Independent kinds in `kinds`. A search of every layer may have found just
/// what a search of one layer did.
fn independent(kinds: &Kinds<'_>) -> usize {
    let one_layer = kinds
        .iter()
        .any(|kind| matches!(kind, Evidence::Bytes | Evidence::Decoded(_)));
    kinds.len() - usize::from(one_layer && kinds.contains(&Evidence::AnyLayer))
}

/// Keep the ways to match that leave a claim of certainty unsupported, less
/// every one that needs all a lesser one does. More evidence never undoes
/// support, so a way that has it needs no following further.
fn unsupported(mut ways: Vec<Kinds<'_>>) -> Vec<Kinds<'_>> {
    ways.retain(|way| independent(way) < MIN_KINDS);
    ways.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    let mut kept: Vec<Kinds<'_>> = Vec::new();
    for way in ways {
        if !kept.iter().any(|lesser| lesser.is_subset(&way)) {
            kept.push(way);
        }
    }
    kept
}

/// The unsupported ways to match both of two things.
fn both<'a>(left: &[Kinds<'a>], right: &[Kinds<'a>]) -> Vec<Kinds<'a>> {
    unsupported(
        left.iter()
            .flat_map(|l| right.iter().map(move |r| l | r))
            .collect(),
    )
}

/// Finds the least evidence each rule can match on.
struct Audit<'a> {
    traits: HashMap<&'a str, &'a TraitDefinition>,
    composites: HashMap<&'a str, &'a CompositeTrait>,
    /// Unsupported ways to match each rule or directory seen so far.
    known: HashMap<&'a str, Vec<Kinds<'a>>>,
}

impl<'a> Audit<'a> {
    fn new(traits: &'a [TraitDefinition], composites: &'a [CompositeTrait]) -> Self {
        Self {
            traits: traits.iter().map(|r| (r.id.as_str(), r)).collect(),
            composites: composites.iter().map(|r| (r.id.as_str(), r)).collect(),
            known: HashMap::new(),
        }
    }

    /// The minimal sets of evidence too weak for certainty on which `id`, a rule
    /// or a directory of them, can match.
    fn ways(&mut self, id: &'a str) -> Vec<Kinds<'a>> {
        if let Some(ways) = self.known.get(id) {
            return ways.clone();
        }
        // A rule reached from itself cannot match that way.
        self.known.insert(id, Vec::new());
        let ways = if let Some(rule) = self.composites.get(id).copied() {
            let all = rule.all.as_deref().unwrap_or_default();
            let any = rule.any.as_deref().unwrap_or_default();
            let required = self.at_least(id, all, all.len());
            let chosen = self.at_least(id, any, rule.needs.unwrap_or(1).min(any.len()));
            both(&required, &chosen)
        } else if let Some(rule) = self.traits.get(id).copied() {
            unsupported(self.condition(id, &rule.r#if))
        } else if id.starts_with("metadata/import/") || id.starts_with("metadata/dylib") {
            vec![Kinds::from([Evidence::Symbol])]
        } else if is_dynamic_metadata_ref(id) {
            vec![Kinds::from([Evidence::Value])]
        } else {
            let directory = id.trim_end_matches('/');
            let members: Vec<&'a str> = self
                .traits
                .iter()
                .map(|(id, rule)| (*id, rule.crit))
                .chain(self.composites.iter().map(|(id, rule)| (*id, rule.crit)))
                .filter(|(member, crit)| {
                    *crit != Criticality::Exception
                        && member
                            .strip_prefix(directory)
                            .is_some_and(|rest| rest.starts_with('/') || rest.starts_with("::"))
                })
                .map(|(member, _)| member)
                .collect();
            unsupported(members.into_iter().flat_map(|m| self.ways(m)).collect())
        };
        self.known.insert(id, ways.clone());
        ways
    }

    /// The unsupported ways to match `needs` of the `conditions` of `owner`.
    fn at_least(
        &mut self,
        owner: &'a str,
        conditions: &'a [Condition],
        needs: usize,
    ) -> Vec<Kinds<'a>> {
        let mut matched = vec![Vec::new(); needs + 1];
        matched[0].push(Kinds::new());
        for condition in conditions {
            let ways = self.condition(owner, condition);
            for count in (0..needs).rev() {
                let more = both(&matched[count], &ways);
                matched[count + 1].extend(more);
                matched[count + 1] = unsupported(std::mem::take(&mut matched[count + 1]));
            }
        }
        matched.pop().unwrap_or_default()
    }

    fn condition(&mut self, owner: &'a str, condition: &'a Condition) -> Vec<Kinds<'a>> {
        let kinds = match condition {
            Condition::Trait { id } | Condition::Gained { id } | Condition::Lost { id } => {
                return self.ways(id);
            }
            Condition::Path(_) => Kinds::new(),
            Condition::Text(query) if query.encoding != Some(TextEncodingScope::None) => {
                Kinds::from([Evidence::AnyLayer])
            }
            Condition::Text(_)
            | Condition::Raw(_)
            | Condition::Hex(_)
            | Condition::Comment(_)
            | Condition::Yara { .. } => Kinds::from([Evidence::Bytes]),
            Condition::Encoded(query) => match &query.encoding {
                Some(EncodingSpec::Single(name)) => Kinds::from([Evidence::Decoded(name)]),
                Some(EncodingSpec::Multiple(names)) => {
                    return names
                        .iter()
                        .map(|name| Kinds::from([Evidence::Decoded(name)]))
                        .collect();
                }
                None if query.key.is_some() => Kinds::from([Evidence::Decoded("xor")]),
                None => Kinds::from([Evidence::AnyLayer]),
            },
            Condition::Kv(query)
                if query.exact.as_ref().is_some_and(|value| {
                    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
                }) =>
            {
                Kinds::from([Evidence::Value, Evidence::Sha256])
            }
            Condition::Kv(_) => Kinds::from([Evidence::Value]),
            Condition::Literal(_) => Kinds::from([Evidence::Literal]),
            Condition::Metrics(_) => Kinds::from([Evidence::Metrics]),
            Condition::Section(_) => Kinds::from([Evidence::Section]),
            Condition::Symbol(_) => Kinds::from([Evidence::Symbol]),
            Condition::Syscall { .. } => Kinds::from([Evidence::Syscall]),
            Condition::TreeSitter(_) => Kinds::from([Evidence::Syntax(owner)]),
        };
        vec![kinds]
    }
}

/// Names what a rule can match on, for its author.
fn describe(kinds: &Kinds<'_>) -> String {
    let names: BTreeSet<String> = kinds
        .iter()
        .map(|kind| match kind {
            Evidence::Bytes | Evidence::AnyLayer => "text, raw, hex or YARA searches".to_owned(),
            Evidence::Decoded(encoding) => format!("{encoding}-decoded text"),
            Evidence::Literal => "string literals".to_owned(),
            Evidence::Metrics => "metrics".to_owned(),
            Evidence::Section => "sections".to_owned(),
            Evidence::Sha256 => "an exact SHA-256".to_owned(),
            Evidence::Symbol => "symbols".to_owned(),
            Evidence::Syntax(_) => "one syntax match".to_owned(),
            Evidence::Syscall => "system calls".to_owned(),
            Evidence::Value => "manifest or file values".to_owned(),
        })
        .collect();
    if names.is_empty() {
        return "a path".to_owned();
    }
    names.into_iter().collect::<Vec<_>>().join(" and ")
}

pub(super) fn certainty_from_one_kind<'a>(input: &'a ValidationInput<'a>) -> Report<'a> {
    if !enabled("certain-one-kind") {
        return report(|_| {});
    }
    let mut audit = Audit::new(input.trait_definitions, input.composite_rules);
    let traits = input
        .trait_definitions
        .iter()
        .map(|rule| (rule.id.as_str(), rule.crit, rule.conf, &rule.defined_in));
    let composites = input
        .composite_rules
        .iter()
        .map(|rule| (rule.id.as_str(), rule.crit, rule.conf, &rule.defined_in));
    let mut messages: Vec<String> = traits
        .chain(composites)
        .filter(|(_, crit, conf, _)| *crit == Criticality::Hostile && *conf >= 1.0)
        .filter_map(|(id, _, _, defined_in)| {
            let weakest = audit.ways(id).into_iter().next()?;
            let file = defined_in.to_str().unwrap_or("unknown");
            let location = match find_line_number(file, id) {
                Some(line) => format!("{file}:{line}"),
                None => file.to_owned(),
            };
            let others = [
                (Evidence::Symbol, "a call (`type: symbol`)"),
                (Evidence::Literal, "a string literal (`type: literal`)"),
                (Evidence::Value, "a manifest field (`type: value`)"),
                (Evidence::Metrics, "a metric (`type: metrics`)"),
            ];
            let others: Vec<&str> =
                std::iter::once("a different syntax match (`type: tree-sitter`)")
                    .chain(
                        others
                            .iter()
                            .filter(|(kind, _)| !weakest.contains(kind))
                            .map(|(_, name)| *name),
                    )
                    .collect();
            Some(format!(
                "Unsupported certainty: '{id}' in {location} states `conf: 1.0`, that a false \
                 positive is impossible, but can match on {} alone. Set `conf: 0.99`, or add a \
                 leg to `all:` that reads something else: {}. In an `any:`, every choice that \
                 satisfies it counts.",
                describe(&weakest),
                others.join(", ")
            ))
        })
        .collect();
    messages.sort_unstable();
    report(move |warnings| {
        for message in messages {
            warnings.push_id("certain-one-kind", message);
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Whether a rule with these clauses may claim certainty.
    fn supported(clauses: &str) -> bool {
        let traits: Vec<TraitDefinition> = [
            ("a/text::one", "{type: text, substr: one}"),
            ("a/text::two", "{type: text, substr: two}"),
            ("a::raw", "{type: raw, substr: three}"),
            ("a::hex", "{type: hex, pattern: 'DE AD BE EF'}"),
            ("a::plain", "{type: text, substr: one, encoding: none}"),
            ("a::xor", "{type: encoded, encoding: xor, substr: one}"),
            ("a::path", "{type: path, substr: evil}"),
            ("a::literal", "{type: literal, substr: one}"),
            ("a::call", "{type: symbol, exact: system}"),
            ("a::name", "{type: value, path: name, exact: evil}"),
            (
                "a::shape",
                "{type: tree-sitter, query: '(call_expression) @c'}",
            ),
            ("a::flow", "{type: tree-sitter, query: '(if_statement) @c'}"),
            (
                "a::digest",
                &format!(
                    "{{type: value, path: file.sha256, exact: {}}}",
                    "ab".repeat(32)
                ),
            ),
        ]
        .into_iter()
        .map(|(id, matcher)| {
            crate::yaml::from_str(&format!("{{id: '{id}', desc: probe, if: {matcher}}}")).unwrap()
        })
        .collect();
        let composites: Vec<CompositeTrait> = [
            ("b::inner", "any: [{id: 'a::raw'}, {id: 'a::call'}]"),
            ("b::rule", clauses),
        ]
        .into_iter()
        .map(|(id, clauses)| {
            crate::yaml::from_str(&format!(
                "{{id: '{id}', desc: probe, conf: 1.0, {clauses}}}"
            ))
            .unwrap()
        })
        .collect();
        Audit::new(&traits, &composites).ways("b::rule").is_empty()
    }

    #[test]
    fn byte_searches_are_one_kind_however_many() {
        let four = "all: [{id: 'a/text::one'}, {id: 'a::raw'}, {id: 'a::hex'}, {id: 'a::plain'}]";
        assert!(!supported(four));
        assert!(supported("all: [{id: 'a/text::one'}, {id: 'a::literal'}]"));
        assert!(supported("all: [{id: 'a/text::one'}, {id: 'a::call'}]"));
    }

    #[test]
    fn encodings_differ_only_when_one_match_cannot_satisfy_both() {
        assert!(supported("all: [{id: 'a::plain'}, {id: 'a::xor'}]"));
        // The default text search reads decoded layers, so finds the same text.
        assert!(!supported("all: [{id: 'a/text::one'}, {id: 'a::xor'}]"));
    }

    #[test]
    fn two_different_syntax_matches_corroborate_each_other() {
        assert!(supported("all: [{id: 'a::shape'}, {id: 'a::flow'}]"));
        assert!(!supported("all: [{id: 'a::shape'}]"));
        assert!(!supported("all: [{id: 'a::shape'}, {id: 'a::shape'}]"));
        assert!(!supported("any: [{id: 'a::shape'}, {id: 'a::flow'}]"));
    }

    #[test]
    fn paths_add_nothing_and_an_exact_digest_suffices() {
        assert!(!supported("all: [{id: 'a/text::one'}, {id: 'a::path'}]"));
        assert!(!supported("all: [{id: 'a::name'}]"));
        assert!(supported("all: [{id: 'a::digest'}]"));
    }

    #[test]
    fn the_weakest_way_to_match_counts() {
        let any = "any: [{id: 'a/text::one'}, {id: 'a::raw'}, {id: 'a::call'}]";
        assert!(!supported(any));
        assert!(!supported(&format!("{any}, needs: 2")));
        assert!(supported(&format!("{any}, needs: 3")));
        // Through a composite, and through a directory.
        assert!(!supported("all: [{id: 'a/text::one'}, {id: 'b::inner'}]"));
        assert!(supported("all: [{id: 'a/text'}, {id: 'a::call'}]"));
        assert!(!supported("all: [{id: 'a/text'}, {id: 'a::hex'}]"));
    }
}
