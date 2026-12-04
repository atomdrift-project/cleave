//! Regex Thompson-NFA memory-budget validation (`regex-memory`).

use super::rule_regexes;
use crate::composite_rules::{
    CommentQuery, CompositeTrait, Condition, EncodedQuery, KvQuery, LiteralQuery, PathQuery,
    RawQuery, SectionQuery, SymbolQuery, TextQuery, TraitDefinition, TreeSitterQuery,
};
use rayon::prelude::*;
use std::collections::HashMap;

/// Per-pattern budget for the resident engine's compiled Thompson NFA, checked
/// by the `regex-memory` validator. Swept over the full trait corpus (23,251
/// unique patterns, July 2026): the median resident NFA is ~2 KB, 400 patterns
/// exceed 32 KB, 55 exceed 64 KB, and 14 exceed this budget — every one a
/// counted repetition over a broad class (`[\s\S]{0,3000}` gap-spans,
/// `[A-Za-z0-9+/]{20000,}` mega-runs) that unrolls into one NFA state per
/// repetition. Two small atoms joined by a `near_lines:`/`near_bytes:`
/// composite express the same detection for a few KB and scan faster.
pub(super) const REGEX_NFA_BUDGET_BYTES: usize = 128 * 1024;

/// Build the Thompson NFA for `pattern` the way the evaluation engines do
/// (implicit-only capture states, the runtime size ceiling). `ascii` selects
/// the byte-mode engine (`unicode(false)`/`utf8(false)`, as `compile_bytes`
/// and the raw byte-regex path use); otherwise Unicode `regex::Regex`
/// semantics. `None` means the engine cannot be built at evaluation time.
fn engine_nfa_bytes_from_hir(hir: &regex_syntax::hir::Hir, ascii: bool) -> Option<usize> {
    use regex_automata::nfa::thompson;
    let mut config = thompson::Config::new()
        .which_captures(thompson::WhichCaptures::Implicit)
        .nfa_size_limit(Some(crate::composite_rules::evaluators::REGEX_SIZE_LIMIT));
    if ascii {
        config = config.utf8(false);
    }
    thompson::Compiler::new()
        .configure(config)
        .build_from_hir(hir)
        .ok()
        .map(|nfa| nfa.memory_usage())
}

fn engine_nfa_bytes(pattern: &str, ascii: bool) -> Option<usize> {
    use regex_automata::nfa::thompson;
    let mut syntax = regex_automata::util::syntax::Config::new();
    let mut config = thompson::Config::new()
        .which_captures(thompson::WhichCaptures::Implicit)
        .nfa_size_limit(Some(crate::composite_rules::evaluators::REGEX_SIZE_LIMIT));
    if ascii {
        syntax = syntax.unicode(false).utf8(false);
        config = config.utf8(false);
    }
    thompson::Compiler::new()
        .configure(config)
        .syntax(syntax)
        .build(pattern)
        .ok()
        .map(|nfa| nfa.memory_usage())
}

/// Conservative upper bound on the byte-mode Thompson NFA size in bytes for
/// an ASCII `hir`. Each `State` in `regex-automata` is at most 40 bytes and
/// each sparse transition is 8 bytes; staying safely below `REGEX_NFA_BUDGET_BYTES`
/// lets us skip constructing a Thompson NFA for tiny patterns that happen to
/// contain `{` (literal `\{` or small `{0,40}` bounds).
fn hir_byte_nfa_upper_bound_bytes(hir: &regex_syntax::hir::Hir) -> u64 {
    use regex_syntax::hir::{Class, HirKind};
    match hir.kind() {
        HirKind::Empty => 0,
        HirKind::Look(_) => 48,
        HirKind::Literal(lit) => (lit.0.len() as u64).saturating_mul(48),
        HirKind::Class(Class::Bytes(c)) => {
            48u64.saturating_add((c.ranges().len() as u64).saturating_mul(16))
        }
        HirKind::Class(Class::Unicode(c)) => {
            48u64.saturating_add((c.ranges().len() as u64).saturating_mul(64))
        }
        HirKind::Capture(cap) => 96u64.saturating_add(hir_byte_nfa_upper_bound_bytes(&cap.sub)),
        HirKind::Concat(subs) => subs.iter().fold(0u64, |acc, s| {
            acc.saturating_add(hir_byte_nfa_upper_bound_bytes(s))
        }),
        HirKind::Alternation(subs) => {
            let overhead = 48u64.saturating_add((subs.len() as u64).saturating_mul(16));
            subs.iter().fold(overhead, |acc, s| {
                acc.saturating_add(hir_byte_nfa_upper_bound_bytes(s))
            })
        }
        HirKind::Repetition(rep) => {
            let copies = match rep.max {
                Some(max) => u64::from(max.max(1)),
                None => u64::from(rep.min).saturating_add(1),
            };
            let sub = hir_byte_nfa_upper_bound_bytes(&rep.sub).saturating_add(64);
            sub.saturating_mul(copies).saturating_add(96)
        }
    }
}

/// Conservative upper bound on the number of unrolled character-class units in
/// `hir`. Even a maximal Unicode class (`\w` or `\p{L}`) compiles to well under
/// 32 KiB of Thompson NFA states, so a pattern with at most 200 unrolled class
/// units cannot reach the 10 MiB `REGEX_SIZE_LIMIT` in Unicode mode.
fn hir_unrolled_class_units(hir: &regex_syntax::hir::Hir) -> u64 {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => 0,
        HirKind::Literal(lit) => {
            // Case-insensitive letters expand slightly in Unicode mode; count
            // each byte conservatively as 1/8 of a full class (at least 1).
            (lit.0.len() as u64).div_ceil(8)
        }
        HirKind::Class(_) => 1,
        HirKind::Capture(cap) => hir_unrolled_class_units(&cap.sub),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => subs.iter().fold(0u64, |acc, s| {
            acc.saturating_add(hir_unrolled_class_units(s))
        }),
        HirKind::Repetition(rep) => {
            let copies = match rep.max {
                Some(max) => u64::from(max.max(1)),
                None => u64::from(rep.min).saturating_add(1),
            };
            hir_unrolled_class_units(&rep.sub).saturating_mul(copies)
        }
    }
}

/// Whether the engines compile an ASCII/byte-mode variant of `pattern` — the
/// same gate `composite_rules::condition::ascii_compatible` uses. For these
/// patterns the byte-mode engine is the resident one and the Unicode engine
/// is built lazily, only for non-ASCII haystacks.
fn regex_ascii_compatible(pattern: &str) -> bool {
    pattern.is_ascii()
        && !pattern.contains("\\u")
        && !pattern.contains("\\p")
        && !pattern.contains("\\P")
}

/// How a rule regex spends engine memory at evaluation time.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) enum RegexMemoryIssue {
    /// The resident engine compiles but its NFA exceeds the budget.
    OverBudget(usize),
    /// No engine compiles under the runtime ceiling — the pattern can never
    /// match at evaluation time.
    NeverCompiles,
    /// The resident byte-mode engine is fine, but the Unicode engine exceeds
    /// the runtime ceiling — matching silently degrades on non-ASCII content.
    UnicodeDegrades,
}

/// Measure `pattern` against the engine memory budget, mirroring
/// `TraitRegex::compile`: ASCII-compatible patterns are judged by their
/// resident byte-mode engine (falling back to Unicode when byte-mode won't
/// build, as the runtime does), and additionally checked for a Unicode engine
/// too large to ever compile. Returns `None` for patterns that are cheap or
/// that don't parse (unparseable regexes never reach the engine caches and
/// belong to other validators).
pub(super) fn regex_memory_issue(pattern: &str) -> Option<RegexMemoryIssue> {
    // NFA size only escapes the O(pattern length) regime through counted
    // repetition, so brace-free patterns can't approach the budget: the
    // largest one in the corpus compiles to 8.8 KB resident (~15x headroom).
    if !pattern.contains('{') {
        return None;
    }
    let ascii = regex_ascii_compatible(pattern);
    if ascii {
        // Patterns with inline `(?-u)` + non-UTF-8 byte ranges are rejected by
        // `regex_syntax::parse` (which validates UTF-8 mode); keep that exact
        // gate without re-parsing ordinary `(?i)` case-insensitive patterns.
        if pattern.contains("-u") && regex_syntax::parse(pattern).is_err() {
            return None;
        }
        // Parse once in byte mode instead of parsing three times (and avoid
        // building a Unicode Thompson NFA when the unrolled class count is
        // orders of magnitude below the 10 MiB Unicode size ceiling).
        if let Ok(ascii_hir) = regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(pattern)
        {
            if hir_byte_nfa_upper_bound_bytes(&ascii_hir) <= (REGEX_NFA_BUDGET_BYTES as u64) / 2
                && hir_unrolled_class_units(&ascii_hir) <= 800
            {
                return None;
            }
            let resident = engine_nfa_bytes_from_hir(&ascii_hir, true);
            return match resident {
                Some(bytes) if bytes > REGEX_NFA_BUDGET_BYTES => {
                    Some(RegexMemoryIssue::OverBudget(bytes))
                }
                Some(bytes) => {
                    if bytes <= 64 * 1024 && hir_unrolled_class_units(&ascii_hir) <= 800 {
                        None
                    } else if engine_nfa_bytes(pattern, false).is_none() {
                        Some(RegexMemoryIssue::UnicodeDegrades)
                    } else {
                        None
                    }
                }
                None => match engine_nfa_bytes(pattern, false) {
                    None => Some(RegexMemoryIssue::NeverCompiles),
                    Some(bytes) if bytes > REGEX_NFA_BUDGET_BYTES => {
                        Some(RegexMemoryIssue::OverBudget(bytes))
                    }
                    Some(_) => None,
                },
            };
        }
    }
    let unicode_hir = regex_syntax::parse(pattern).ok()?;
    match engine_nfa_bytes_from_hir(&unicode_hir, false) {
        None => Some(RegexMemoryIssue::NeverCompiles),
        Some(bytes) if bytes > REGEX_NFA_BUDGET_BYTES => Some(RegexMemoryIssue::OverBudget(bytes)),
        Some(_) => None,
    }
}

/// The `regex:` field of a condition plus its case-insensitivity flag, for
/// every condition type that hands a regex to the shared engine caches.
pub(super) fn condition_regex(condition: &Condition) -> Option<(&str, bool)> {
    match condition {
        Condition::Symbol(SymbolQuery { regex, .. }) => regex.as_deref().map(|r| (r, false)),
        Condition::Text(TextQuery {
            regex,
            case_insensitive,
            ..
        })
        | Condition::Raw(RawQuery {
            regex,
            case_insensitive,
            ..
        })
        | Condition::Encoded(EncodedQuery {
            regex,
            case_insensitive,
            ..
        })
        | Condition::Comment(CommentQuery {
            regex,
            case_insensitive,
            ..
        })
        | Condition::Literal(LiteralQuery {
            regex,
            case_insensitive,
            ..
        })
        | Condition::TreeSitter(TreeSitterQuery {
            regex,
            case_insensitive,
            ..
        })
        | Condition::Section(SectionQuery {
            regex,
            case_insensitive,
            ..
        })
        | Condition::Path(PathQuery {
            regex,
            case_insensitive,
            ..
        })
        | Condition::Kv(KvQuery {
            regex,
            case_insensitive,
            ..
        }) => regex.as_deref().map(|r| (r, *case_insensitive)),
        _ => None,
    }
}

/// Detect rule regexes whose compiled engines hog memory.
///
/// Every distinct `regex:` in a rule — including `unless:`, `downgrade:`, and
/// `not:` exception legs — compiles into the process-global engine stores at
/// evaluation time, and counted repetitions over broad classes unroll into
/// one NFA state per repetition: a `[\s\S]{0,3000}` gap-span costs hundreds
/// of KB resident and scans slower, where two small atoms joined by a
/// `near_lines:`/`near_bytes:` composite express the same detection for a few
/// KB. Also calls out patterns so large an engine cannot compile them at all
/// under the runtime ceiling, which silently loses detection.
pub(crate) fn find_memory_hungry_regex_patterns(
    traits: &[TraitDefinition],
    composites: &[CompositeTrait],
    warnings: &mut Vec<String>,
) {
    // Every regex in rule order, then measured in parallel: each measurement
    // compiles NFAs, which made this ~15s of the load when run one by one.
    let regexes = rule_regexes(traits, composites);

    // Measured once per distinct pattern: the same regex recurs across many
    // rules, and each measurement compiles NFAs.
    let mut slot_of: HashMap<(&str, bool), usize> = HashMap::new();
    let mut distinct: Vec<(&str, bool)> = Vec::new();
    let slots: Vec<usize> = regexes
        .iter()
        .map(|r| {
            *slot_of
                .entry((r.pattern, r.case_insensitive))
                .or_insert_with(|| {
                    distinct.push((r.pattern, r.case_insensitive));
                    distinct.len() - 1
                })
        })
        .collect();
    let facts = super::super::facts_cache::active();
    let issues: Vec<Option<RegexMemoryIssue>> = distinct
        .par_iter()
        .map(|&(pattern, case_insensitive)| {
            // Measure what evaluation compiles: `lazy_regex` prepends `(?i)`.
            let measure = || {
                if case_insensitive {
                    regex_memory_issue(&format!("(?i){pattern}"))
                } else {
                    regex_memory_issue(pattern)
                }
            };
            match &facts {
                Some(facts) => facts.memoized(
                    super::super::facts_cache::key(
                        "regex-memory",
                        &[pattern.as_bytes(), &[u8::from(case_insensitive)]],
                    ),
                    measure,
                ),
                None => measure(),
            }
        })
        .collect();

    for (r, slot) in regexes.iter().zip(slots) {
        let Some(issue) = &issues[slot] else {
            continue;
        };
        let (rule, place, pattern) = (r.rule(), r.place, r.pattern);
        let split_hint = "replace the counted run with a loop plus length_min \
                          (e.g. `[A-Za-z0-9]+` + `length_min: 4000`), or split the wide gap \
                          into atomic traits joined by a near_lines/near_bytes composite";
        warnings.push(match *issue {
            RegexMemoryIssue::OverBudget(bytes) => format!(
                "Regex memory: {rule} compiles '{pattern}' in its {place} to a {} KB NFA \
                 (budget {} KB) — {split_hint}",
                bytes / 1024,
                REGEX_NFA_BUDGET_BYTES / 1024,
            ),
            RegexMemoryIssue::NeverCompiles => format!(
                "Regex memory: {rule} has pattern '{pattern}' in its {place} beyond the \
                 {} MB engine compile limit — no engine can be built, so it never matches; \
                 {split_hint}",
                crate::composite_rules::evaluators::REGEX_SIZE_LIMIT >> 20,
            ),
            RegexMemoryIssue::UnicodeDegrades => format!(
                "Regex memory: {rule} has pattern '{pattern}' in its {place} whose Unicode \
                 engine exceeds the {} MB compile limit — matching silently degrades to no-match \
                 on non-ASCII content; {split_hint}",
                crate::composite_rules::evaluators::REGEX_SIZE_LIMIT >> 20,
            ),
        });
    }
}
