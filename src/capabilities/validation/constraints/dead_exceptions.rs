//! `not:` exceptions that cannot apply to what their regex condition matches.
//!
//! A `not:` judges only the text its condition matched, never the text around
//! it. `regex: '^http://'` matches `http://` and nothing more, so an exception
//! naming the rest of a URL (`^http://localhost/`) never applies, and the rule
//! fires on every URL it was meant to excuse. Spotting that by eye takes
//! knowing what each match can span; this check decides it on the automata.
//!
//! The question is one of languages. Let `M` be the strings the condition can
//! report as its match and `X` the strings an exception matches somewhere
//! inside. The exception is dead when no string in `M` contains a match of
//! `X`, and the exceptions together exclude every match when every string in
//! `M` does. Both are decided by walking the two DFAs in lockstep ([`walk`]).
//!
//! The automata are determinized only as far as a walk reaches. Nearly every
//! exception is alive, and the string that shows it lies a few states from
//! the start; building both automata out in full before the first step was
//! half the cost of linting a trait tree.
//!
//! `M` is over-approximated, never under: the condition is compiled from its
//! syntax tree with every word-boundary assertion dropped, because a match's
//! boundary assertions were judged against the text around it, which a
//! standalone span does not have. Text-start and text-end assertions are kept:
//! a span always satisfies them where the match did. A larger `M` can only
//! make an exception look more alive, so every reported exception really is
//! dead. Anything the automata cannot settle within budget is not reported.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

use crate::composite_rules::CommentQuery;
use crate::composite_rules::condition::NotException;
use crate::composite_rules::condition::NotExceptionStructured;
use regex_automata::hybrid::{LazyStateID, dfa};
use regex_automata::nfa::thompson;
use regex_syntax::hir::{Capture, Hir, HirKind, Look, Repetition};
use std::path::Path;

/// One finding: the rule it is in, and what is wrong.
pub(crate) struct DeadException {
    pub(crate) rule: String,
    pub(crate) file: String,
    pub(crate) problem: String,
}

type PatternDfaShard = parking_lot::Mutex<rustc_hash::FxHashMap<String, Vec<Lazy>>>;

struct PatternDfaPool {
    shards: [PatternDfaShard; 64],
}

impl PatternDfaPool {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                parking_lot::Mutex::new(rustc_hash::FxHashMap::default())
            }),
        }
    }

    fn shard(&self, pattern: &str) -> &PatternDfaShard {
        use std::hash::{Hash, Hasher};
        let mut h = rustc_hash::FxHasher::default();
        pattern.hash(&mut h);
        &self.shards[(h.finish() as usize) % self.shards.len()]
    }

    fn checkout(&self, pattern: &str) -> Option<Lazy> {
        let reused = self
            .shard(pattern)
            .lock()
            .get_mut(pattern)
            .and_then(Vec::pop);
        reused.or_else(|| match_language(pattern))
    }

    fn checkin(&self, pattern: String, lazy_dfa: Lazy) {
        let mut guard = self.shard(&pattern).lock();
        let slot = guard.entry(pattern).or_default();
        if slot.len() < 4 {
            slot.push(lazy_dfa);
        }
        drop(guard);
    }
}

type CanApplyShard = parking_lot::Mutex<rustc_hash::FxHashMap<(String, String), Option<bool>>>;

struct CanApplyMemo {
    shards: [CanApplyShard; 64],
}

impl CanApplyMemo {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                parking_lot::Mutex::new(rustc_hash::FxHashMap::default())
            }),
        }
    }

    fn shard(&self, pattern: &str, ex_key: &str) -> &CanApplyShard {
        use std::hash::{Hash, Hasher};
        let mut h = rustc_hash::FxHasher::default();
        pattern.hash(&mut h);
        ex_key.hash(&mut h);
        &self.shards[(h.finish() as usize) % self.shards.len()]
    }

    fn get(&self, pattern: &str, ex_key: &str) -> Option<Option<bool>> {
        self.shard(pattern, ex_key)
            .lock()
            .get(&(pattern.to_owned(), ex_key.to_owned()))
            .copied()
    }

    fn insert(&self, pattern: &str, ex_key: &str, value: Option<bool>) {
        self.shard(pattern, ex_key)
            .lock()
            .insert((pattern.to_owned(), ex_key.to_owned()), value);
    }
}

fn exception_cache_key(exception: &NotException) -> String {
    match exception {
        NotException::Shorthand(s) => format!("S:{s}"),
        NotException::Structured(NotExceptionStructured {
            exact: Some(e),
            regex: None,
            substr: None,
            ..
        }) => format!("E:{e}"),
        NotException::Structured(NotExceptionStructured {
            exact: None,
            regex: None,
            substr: Some(s),
            ..
        }) => format!("U:{s}"),
        NotException::Structured(NotExceptionStructured {
            exact: None,
            regex: Some(r),
            substr: None,
            ..
        }) => format!("R:{r}"),
        NotException::Structured(_) => format!("O:{}", exception.shown()),
    }
}

fn rule_fact_key(
    rule: &RuleConditions<'_>,
) -> crate::capabilities::validation::facts_cache::FactKey {
    let mut buf = Vec::with_capacity(256);
    if let Some(rule_nots) = rule.not {
        buf.extend_from_slice(&(rule_nots.len() as u32).to_le_bytes());
        for ex in rule_nots {
            let k = exception_cache_key(ex);
            buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
            buf.extend_from_slice(k.as_bytes());
        }
    } else {
        buf.extend_from_slice(&0u32.to_le_bytes());
    }
    buf.extend_from_slice(&(rule.conditions.len() as u32).to_le_bytes());
    for &cond in &rule.conditions {
        let tn = cond.type_name();
        buf.extend_from_slice(&(tn.len() as u32).to_le_bytes());
        buf.extend_from_slice(tn.as_bytes());
        buf.push(u8::from(takes_rule_not(cond)));
        if let Some((pattern, own)) = matcher(cond) {
            buf.push(1);
            buf.extend_from_slice(&(pattern.len() as u32).to_le_bytes());
            buf.extend_from_slice(pattern.as_bytes());
            let own_slice = own.map_or(&[][..], Vec::as_slice);
            buf.extend_from_slice(&(own_slice.len() as u32).to_le_bytes());
            for ex in own_slice {
                let k = exception_cache_key(ex);
                buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
                buf.extend_from_slice(k.as_bytes());
            }
        } else {
            buf.push(0);
        }
    }
    crate::capabilities::validation::facts_cache::key("dead-regex-exceptions-v1", &[&buf])
}

/// Every regex or `word:` condition, wherever it sits, whose `not:`
/// exceptions are dead or exclude every match, and every rule-level `not:`
/// that applies to none of its rule's matches.
#[must_use]
pub(crate) fn find_dead_regex_exceptions(
    traits: &[TraitDefinition],
    composites: &[CompositeTrait],
) -> Vec<DeadException> {
    let mut targets = rules_with_not(traits, composites);
    // Process exception-heavy rules first with fine-grained work stealing so
    // rules with dozens of `not:` clauses do not clump in one tail chunk.
    targets.sort_unstable_by_key(|r| {
        let own_nots: usize = r
            .conditions
            .iter()
            .map(|c| match c {
                Condition::Text(TextQuery { not, .. })
                | Condition::Encoded(EncodedQuery { not, .. })
                | Condition::Comment(CommentQuery { not, .. })
                | Condition::Raw(RawQuery { not, .. })
                | Condition::Literal(LiteralQuery { not, .. })
                | Condition::Kv(KvQuery { not, .. })
                | Condition::Symbol(SymbolQuery { not, .. }) => not.as_ref().map_or(0, Vec::len),
                _ => 0,
            })
            .sum();
        let rule_nots = r.not.map_or(0, <[NotException]>::len);
        std::cmp::Reverse(own_nots + rule_nots * r.conditions.len())
    });
    let facts = crate::capabilities::validation::facts_cache::active();
    let memo = CanApplyMemo::new();
    let pool = PatternDfaPool::new();
    targets
        .par_iter()
        .with_max_len(1)
        .flat_map_iter(|rule| {
            let problems = match &facts {
                Some(facts) => {
                    facts.memoized(rule_fact_key(rule), || rule_problems(rule, &memo, &pool))
                }
                None => rule_problems(rule, &memo, &pool),
            };
            problems.into_iter().map(|problem| DeadException {
                rule: rule.id.to_owned(),
                file: rule.file.display().to_string(),
                problem,
            })
        })
        .collect()
}

/// A rule, every condition it lists (`if:`, `unless:`, composite legs and
/// `downgrade:` legs), and its rule-level `not:`.
pub(super) struct RuleConditions<'a> {
    pub(super) id: &'a str,
    pub(super) file: &'a Path,
    pub(super) conditions: Vec<&'a Condition>,
    pub(super) not: Option<&'a [NotException]>,
}

fn condition_has_not(condition: &Condition) -> bool {
    match condition {
        Condition::Text(TextQuery { not, .. })
        | Condition::Encoded(EncodedQuery { not, .. })
        | Condition::Comment(CommentQuery { not, .. })
        | Condition::Raw(RawQuery { not, .. })
        | Condition::Literal(LiteralQuery { not, .. })
        | Condition::Kv(KvQuery { not, .. })
        | Condition::Symbol(SymbolQuery { not, .. }) => not.as_ref().is_some_and(|n| !n.is_empty()),
        _ => false,
    }
}

/// Every rule, for sibling checks (`is_subjects`) that inspect conditions
/// without requiring a `not:` clause.
pub(super) fn rules<'a>(
    traits: &'a [TraitDefinition],
    composites: &'a [CompositeTrait],
) -> Vec<RuleConditions<'a>> {
    let traits = traits.iter().map(|t| RuleConditions {
        id: &t.id,
        file: &t.defined_in,
        conditions: std::iter::once(&t.r#if)
            .chain(t.unless.iter().flatten())
            .chain(downgrade_conditions(t.downgrade.as_ref()))
            .collect(),
        not: t.not.as_deref(),
    });
    let composites = composites.iter().map(|c| RuleConditions {
        id: &c.id,
        file: &c.defined_in,
        conditions: [&c.all, &c.any, &c.unless]
            .into_iter()
            .flatten()
            .flatten()
            .chain(downgrade_conditions(c.downgrade.as_ref()))
            .collect(),
        not: c.not.as_deref(),
    });
    traits.chain(composites).collect()
}

fn rules_with_not<'a>(
    traits: &'a [TraitDefinition],
    composites: &'a [CompositeTrait],
) -> Vec<RuleConditions<'a>> {
    let traits = traits.iter().filter_map(|t| {
        let has_rule_not = t.not.as_ref().is_some_and(|n| !n.is_empty());
        let has_cond_not = condition_has_not(&t.r#if)
            || t.unless.iter().flatten().any(condition_has_not)
            || downgrade_conditions(t.downgrade.as_ref()).any(condition_has_not);
        if !has_rule_not && !has_cond_not {
            return None;
        }
        Some(RuleConditions {
            id: &t.id,
            file: &t.defined_in,
            conditions: std::iter::once(&t.r#if)
                .chain(t.unless.iter().flatten())
                .chain(downgrade_conditions(t.downgrade.as_ref()))
                .collect(),
            not: t.not.as_deref(),
        })
    });
    let composites = composites.iter().filter_map(|c| {
        let has_rule_not = c.not.as_ref().is_some_and(|n| !n.is_empty());
        let has_cond_not = [&c.all, &c.any, &c.unless]
            .into_iter()
            .flatten()
            .flatten()
            .any(condition_has_not)
            || downgrade_conditions(c.downgrade.as_ref()).any(condition_has_not);
        if !has_rule_not && !has_cond_not {
            return None;
        }
        Some(RuleConditions {
            id: &c.id,
            file: &c.defined_in,
            conditions: [&c.all, &c.any, &c.unless]
                .into_iter()
                .flatten()
                .flatten()
                .chain(downgrade_conditions(c.downgrade.as_ref()))
                .collect(),
            not: c.not.as_deref(),
        })
    });
    traits.chain(composites).collect()
}

fn downgrade_conditions(
    downgrade: Option<&DowngradeConditions>,
) -> impl Iterator<Item = &Condition> {
    downgrade
        .into_iter()
        .flat_map(|d| d.any.iter().chain(&d.all).flatten())
}

/// Whether evaluation merges the rule-level `not:` into this condition's own
/// (see `eval_condition`): `id:` references and structural conditions do not.
fn takes_rule_not(condition: &Condition) -> bool {
    matches!(
        condition,
        Condition::Text(_)
            | Condition::Raw(_)
            | Condition::Encoded(_)
            | Condition::Comment(_)
            | Condition::Literal(_)
            | Condition::Kv(_)
            | Condition::Symbol(_)
            | Condition::Hex(_)
    )
}

/// What is wrong with one rule's exceptions. A condition's own `not:` is
/// judged against that condition's matches; a rule-level `not:` applies to
/// every leg that takes it, so it is dead only when it can apply to none.
fn rule_problems(
    rule: &RuleConditions<'_>,
    memo: &CanApplyMemo,
    pool: &PatternDfaPool,
) -> Vec<String> {
    let rule_not: Vec<&NotException> = rule.not.into_iter().flatten().collect();
    // Per rule-level exception: `Some(false)` while no leg it applies to was
    // found to admit it, `Some(true)` once one does, `None` when some leg
    // could not be settled.
    let mut applies: Vec<Option<bool>> = vec![Some(false); rule_not.len()];
    let mut judged_against = Vec::new();
    let mut problems = Vec::new();
    for &condition in &rule.conditions {
        let inherited: &[&NotException] = if takes_rule_not(condition) {
            &rule_not
        } else {
            &[]
        };
        let analyzed = matcher(condition).and_then(|(pattern, own)| {
            let own: Vec<&NotException> = own.into_iter().flatten().collect();
            if own.is_empty() && inherited.is_empty() {
                return Some(());
            }
            let mut matched = pool.checkout(&pattern)?;
            let mut prefixes: Option<Vec<LazyStateID>> = None;
            problems.extend(leg_problems(
                &pattern,
                &mut matched,
                &mut prefixes,
                &own,
                inherited,
                memo,
            ));
            for (state, exception) in applies.iter_mut().zip(inherited) {
                if *state == Some(false) {
                    *state =
                        can_apply_cached(&pattern, &mut matched, &mut prefixes, exception, memo);
                }
            }
            pool.checkin(pattern.clone(), matched);
            if !inherited.is_empty() {
                judged_against.push(pattern);
            }
            Some(())
        });
        if analyzed.is_none() && !inherited.is_empty() {
            applies.fill(None);
        }
    }
    for (exception, state) in rule_not.iter().zip(applies) {
        if state != Some(false) {
            continue;
        }
        problems.push(match judged_against.as_slice() {
            [] => format!(
                "rule-level not: exception {} applies to none of its conditions ({}) - only text, raw, encoded, comment, string_literal, value, symbol and hex conditions take it; put it on the leg it is meant for, or use unless:",
                exception.shown(),
                condition_types(&rule.conditions)
            ),
            [pattern] => dead_message(exception, pattern),
            patterns => format!(
                "rule-level not: exception {} can never apply to what any of the {} conditions it filters match - a not: judges only the matched text, not the text around it",
                exception.shown(),
                patterns.len()
            ),
        });
    }
    problems
}

/// `text, trait` - the distinct `type:`s of `conditions`, for messages.
fn condition_types(conditions: &[&Condition]) -> String {
    let mut types: Vec<&str> = conditions.iter().map(|c| c.type_name()).collect();
    types.sort_unstable();
    types.dedup();
    types.join(", ")
}

fn dead_message(exception: &NotException, pattern: &str) -> String {
    format!(
        "not: exception {} can never apply to what regex '{pattern}' matches - a not: judges only the matched text, not the text around it; take the context into the regex as an optional group, or use unless:",
        exception.shown()
    )
}

/// The condition's match, as the regex the engine compiles for it, and its
/// own `not:` list. `None` for conditions whose match is not a regex or word
/// span (substr and exact are checked where the trait is loaded).
fn matcher(condition: &Condition) -> Option<(String, Option<&Vec<NotException>>)> {
    let (regex, word, case_insensitive, not, multi_line) = match condition {
        Condition::Text(TextQuery {
            regex,
            word,
            case_insensitive,
            not,
            ..
        })
        | Condition::Encoded(EncodedQuery {
            regex,
            word,
            case_insensitive,
            not,
            ..
        })
        | Condition::Comment(CommentQuery {
            regex,
            word,
            case_insensitive,
            not,
            ..
        }) => (regex, word, *case_insensitive, not, false),
        Condition::Raw(RawQuery {
            regex,
            word,
            case_insensitive,
            not,
            ..
        }) => (regex, word, *case_insensitive, not, true),
        Condition::Literal(LiteralQuery {
            regex,
            case_insensitive,
            not,
            ..
        })
        | Condition::Kv(KvQuery {
            regex,
            case_insensitive,
            not,
            ..
        }) => (regex, &None, *case_insensitive, not, false),
        // Symbol names match case-sensitively.
        Condition::Symbol(SymbolQuery { regex, not, .. }) => (regex, &None, false, not, false),
        _ => return None,
    };
    let body = match (regex, word) {
        (Some(regex), _) => regex.clone(),
        (None, Some(word)) => format!(r"\b{}\b", regex::escape(word)),
        (None, None) => return None,
    };
    let flags = match (case_insensitive, multi_line) {
        (false, false) => "",
        (true, false) => "(?i)",
        (false, true) => "(?m)",
        (true, true) => "(?im)",
    };
    Some((format!("{flags}{body}"), not.as_ref()))
}

/// What is wrong with one condition's exceptions: each of its `own` that can
/// never apply, or, when none is dead, `own` and `inherited` together
/// excluding every match.
fn can_apply_cached(
    pattern: &str,
    matched: &mut Lazy,
    prefixes: &mut Option<Vec<LazyStateID>>,
    exception: &NotException,
    memo: &CanApplyMemo,
) -> Option<bool> {
    let ex_key = exception_cache_key(exception);
    if let Some(cached) = memo.get(pattern, &ex_key) {
        return cached;
    }
    let outcome = can_apply(matched, prefixes, exception);
    memo.insert(pattern, &ex_key, outcome);
    outcome
}

fn leg_problems(
    pattern: &str,
    matched: &mut Lazy,
    prefixes: &mut Option<Vec<LazyStateID>>,
    own: &[&NotException],
    inherited: &[&NotException],
    memo: &CanApplyMemo,
) -> Vec<String> {
    let problems: Vec<String> = own
        .iter()
        .filter(|exception| {
            can_apply_cached(pattern, matched, prefixes, exception, memo) == Some(false)
        })
        .map(|exception| dead_message(exception, pattern))
        .collect();
    if !problems.is_empty() {
        return problems;
    }
    if own.is_empty() && inherited.is_empty() {
        return Vec::new();
    }
    // Fast witness check: most patterns have a short accepting string that no
    // exception excludes, settling the check without building a union DFA.
    if has_unexcluded_witness(matched, own, inherited) {
        return Vec::new();
    }
    let alternatives: Vec<String> = own
        .iter()
        .chain(inherited)
        .filter_map(|exception| exception_regex(exception))
        .map(|regex| format!("(?:{regex})"))
        .collect();
    if !alternatives.is_empty()
        && let Some(mut contains) = containing(&alternatives.join("|"))
        // Deepest first: nearly every string the condition matches is free of
        // the exceptions, so the first one completed settles it.
        && walk(
            matched,
            &mut contains,
            |m, x| m && !x,
            |depth, _| Some(u32::MAX - depth),
        ) == Some(false)
    {
        return vec![format!(
            "not: exceptions exclude every match of regex '{pattern}', so it can never fire"
        )];
    }
    Vec::new()
}

/// Try to find a short UTF-8 string accepted by `matched` that none of the
/// exceptions match. A concrete witness proves the exceptions do not exclude
/// every match without compiling a union automaton.
fn has_unexcluded_witness(
    matched: &mut Lazy,
    own: &[&NotException],
    inherited: &[&NotException],
) -> bool {
    let Some(start) = matched.start() else {
        return false;
    };
    let mut seen_classes = rustc_hash::FxHashSet::default();
    let alphabet: Vec<u8> = (0..=127u8)
        .filter(|&byte| seen_classes.insert(matched.dfa.byte_classes().get(byte)))
        .collect();
    let mut visited = rustc_hash::FxHashSet::default();
    let mut stack: Vec<(LazyStateID, Vec<u8>)> = vec![(start, Vec::new())];
    visited.insert(start);
    let mut steps = 0usize;
    let mut witnesses = 0usize;
    while let Some((state, bytes)) = stack.pop() {
        if steps >= 128 || witnesses >= 4 {
            break;
        }
        steps += 1;
        if matched.accepts(state) == Some(true) {
            witnesses += 1;
            if let Ok(text) = std::str::from_utf8(&bytes)
                && !own.iter().chain(inherited).any(|ex| ex.matches(text))
            {
                return true;
            }
        }
        if bytes.len() >= 128 {
            continue;
        }
        for &byte in &alphabet {
            let Some(next) = matched.next(state, byte) else {
                return false;
            };
            if next.is_dead() || next.is_quit() {
                continue;
            }
            if visited.insert(next) {
                let mut next_bytes = bytes.clone();
                next_bytes.push(byte);
                stack.push((next, next_bytes));
            }
        }
    }
    false
}

/// Minimal KMP automaton for an ASCII substring exception (case-sensitive or
/// ASCII case-insensitive). States are `0..=needle.len()`, where
/// `needle.len()` is absorbing/accepting.
struct AsciiKmp {
    needle: Vec<u8>,
    fail: Vec<usize>,
    in_needle: [bool; 128],
    case_insensitive: bool,
}

impl AsciiKmp {
    fn new(bytes: &[u8], case_insensitive: bool) -> Self {
        let needle: Vec<u8> = if case_insensitive {
            bytes.iter().map(u8::to_ascii_lowercase).collect()
        } else {
            bytes.to_vec()
        };
        let mut fail = vec![0usize; needle.len()];
        let mut k = 0usize;
        for i in 1..needle.len() {
            while k > 0 && needle[k] != needle[i] {
                k = fail[k - 1];
            }
            if needle[k] == needle[i] {
                k += 1;
            }
            fail[i] = k;
        }
        let mut in_needle = [false; 128];
        for &b in &needle {
            if b < 128 {
                in_needle[usize::from(b)] = true;
            }
        }
        Self {
            needle,
            fail,
            in_needle,
            case_insensitive,
        }
    }

    fn normalize(&self, byte: u8) -> u8 {
        if self.case_insensitive {
            byte.to_ascii_lowercase()
        } else {
            byte
        }
    }

    fn byte_class(&self, byte: u8) -> u8 {
        let norm = self.normalize(byte);
        if norm < 128 && self.in_needle[usize::from(norm)] {
            norm
        } else {
            u8::MAX
        }
    }

    fn next(&self, mut state: usize, byte: u8) -> usize {
        if state == self.needle.len() {
            return state;
        }
        let norm = self.normalize(byte);
        while state > 0 && self.needle[state] != norm {
            state = self.fail[state - 1];
        }
        if self.needle[state] == norm {
            state += 1;
        }
        state
    }
}

/// Whether `matched` can reach any accepting state starting from `start_state`.
fn can_reach_accept(matched: &mut Lazy, start_state: LazyStateID) -> Option<bool> {
    if matched.accepts(start_state)? {
        return Some(true);
    }
    let mut seen_classes = rustc_hash::FxHashSet::default();
    let alphabet: Vec<u8> = (0..=255u8)
        .filter(|&byte| seen_classes.insert(matched.dfa.byte_classes().get(byte)))
        .collect();
    let mut seen = rustc_hash::FxHashSet::default();
    seen.insert(start_state);
    let mut queue = std::collections::VecDeque::with_capacity(32);
    queue.push_back(start_state);
    let mut budget = 64_000usize;
    while let Some(state) = queue.pop_front() {
        budget = budget.checked_sub(1)?;
        for &byte in &alphabet {
            let next = matched.next(state, byte)?;
            if next.is_dead() || next.is_quit() {
                continue;
            }
            if matched.accepts(next)? {
                return Some(true);
            }
            if seen.insert(next) {
                queue.push_back(next);
            }
        }
    }
    Some(false)
}

/// Try matching `kmp.needle` directly from `state`, returning the end state if
/// a direct path exists in `matched`.
fn try_match_needle_from(
    matched: &mut Lazy,
    start: LazyStateID,
    kmp: &AsciiKmp,
) -> Option<LazyStateID> {
    let mut state = start;
    for &want in &kmp.needle {
        let next = matched.next(state, want)?;
        if !next.is_dead() && !next.is_quit() {
            state = next;
            continue;
        }
        if kmp.case_insensitive && want.is_ascii_lowercase() {
            let alt = matched.next(state, want.to_ascii_uppercase())?;
            if !alt.is_dead() && !alt.is_quit() {
                state = alt;
                continue;
            }
        }
        return None;
    }
    Some(state)
}

/// Up to 16 shallow reachable states from `matched.start()`, computed lazily
/// only when a direct probe at `start_a` fails.
fn reachable_prefix_states(matched: &mut Lazy) -> Vec<LazyStateID> {
    let Some(start) = matched.start() else {
        return Vec::new();
    };
    let mut seen_classes = rustc_hash::FxHashSet::default();
    let alphabet: Vec<u8> = (0..=127u8)
        .filter(|&byte| seen_classes.insert(matched.dfa.byte_classes().get(byte)))
        .collect();
    let mut visited = rustc_hash::FxHashSet::default();
    visited.insert(start);
    let mut out = Vec::with_capacity(16);
    out.push(start);
    let mut idx = 0usize;
    while idx < out.len() && out.len() < 16 {
        let state = out[idx];
        idx += 1;
        for &byte in &alphabet {
            let Some(next) = matched.next(state, byte) else {
                return out;
            };
            if next.is_dead() || next.is_quit() {
                continue;
            }
            if visited.insert(next) {
                out.push(next);
                if out.len() >= 16 {
                    break;
                }
            }
        }
    }
    out
}

/// Lockstep walk of `matched` against an ASCII substring KMP automaton. Exact
/// equivalent of `walk(matched, containing(...), ...)` without compiling a
/// regex NFA/DFA or running `remaining_bytes` BFS.
fn walk_kmp(
    matched: &mut Lazy,
    prefixes: &mut Option<Vec<LazyStateID>>,
    kmp: &AsciiKmp,
) -> Option<bool> {
    use std::cmp::Reverse;
    let start_a = matched.start()?;
    let target = kmp.needle.len();
    if target == 0 {
        return can_reach_accept(matched, start_a);
    }
    // Fast probe at start state first (zero extra determinization).
    if let Some(end) = try_match_needle_from(matched, start_a, kmp)
        && can_reach_accept(matched, end) == Some(true)
    {
        return Some(true);
    }
    // Lazily probe up to 15 shallow prefix states before building the full
    // product alphabet and priority queue.
    let states = prefixes.get_or_insert_with(|| reachable_prefix_states(matched));
    for &q in states.iter().skip(1) {
        if let Some(end) = try_match_needle_from(matched, q, kmp)
            && can_reach_accept(matched, end) == Some(true)
        {
            return Some(true);
        }
    }
    let mut seen_classes = rustc_hash::FxHashSet::default();
    let alphabet: Vec<u8> = (0..=255u8)
        .filter(|&byte| {
            seen_classes.insert((matched.dfa.byte_classes().get(byte), kmp.byte_class(byte)))
        })
        .collect();
    let mut seen = rustc_hash::FxHashSet::default();
    seen.insert((start_a, 0usize));
    let mut queue = std::collections::BinaryHeap::new();
    queue.push(Reverse((target as u32, 0u32, start_a, 0usize)));
    let mut budget = 250_000usize;
    while let Some(Reverse((_, depth, state_a, state_b))) = queue.pop() {
        budget = budget.checked_sub(1)?;
        if state_b == target {
            if matched.accepts(state_a)? {
                return Some(true);
            }
            // Once the substring has been matched, any suffix accepted by
            // `matched` settles the check; no need to track KMP states.
            if let Some(true) = can_reach_accept(matched, state_a) {
                return Some(true);
            }
            continue;
        }
        // Fast greed: try advancing directly along the expected needle byte
        // before expanding the full product alphabet.
        let want = kmp.needle[state_b];
        let want_candidates = if kmp.case_insensitive && want.is_ascii_lowercase() {
            [want, want.to_ascii_uppercase()]
        } else {
            [want, want]
        };
        for &byte in &want_candidates {
            let next_a = matched.next(state_a, byte)?;
            if !next_a.is_dead() && !next_a.is_quit() {
                let next_b = state_b + 1;
                if next_b == target && matched.accepts(next_a)? {
                    return Some(true);
                }
                if seen.insert((next_a, next_b)) {
                    let remaining = (target - next_b) as u32;
                    queue.push(Reverse((remaining, depth + 1, next_a, next_b)));
                }
            }
            if want_candidates[0] == want_candidates[1] {
                break;
            }
        }
        for &byte in &alphabet {
            let next_a = matched.next(state_a, byte)?;
            if next_a.is_dead() || next_a.is_quit() {
                continue;
            }
            let next_b = kmp.next(state_b, byte);
            if seen.insert((next_a, next_b)) {
                let remaining = (target - next_b) as u32;
                queue.push(Reverse((remaining, depth + 1, next_a, next_b)));
            }
        }
    }
    Some(false)
}

/// Flatten top-level alternations (through capturing groups and 1-element
/// concats) so `M ∩ (⋃ B_i) ≠ ∅` can be settled branch-by-branch without
/// building a single giant subset-construction DFA over `.*(B_1|...|B_k).*`.
fn collect_top_level_branches<'a>(hir: &'a Hir, out: &mut Vec<&'a Hir>) {
    match hir.kind() {
        HirKind::Capture(cap) => collect_top_level_branches(&cap.sub, out),
        HirKind::Concat(subs) if subs.len() == 1 => collect_top_level_branches(&subs[0], out),
        HirKind::Alternation(subs) => {
            for sub in subs {
                collect_top_level_branches(sub, out);
            }
        }
        _ => out.push(hir),
    }
}

/// Simple ASCII literal shape extracted from a branch HIR, if the branch is a
/// pure (optionally start/end anchored) ASCII literal or ASCII case-insensitive
/// literal.
struct AsciiBranchLiteral {
    bytes: Vec<u8>,
    case_insensitive: bool,
    anchored_start: bool,
    anchored_end: bool,
}

fn extract_ascii_branch_literal(hir: &Hir) -> Option<AsciiBranchLiteral> {
    let mut parts: Vec<&Hir> = Vec::new();
    fn flatten_concat<'a>(h: &'a Hir, out: &mut Vec<&'a Hir>) {
        match h.kind() {
            HirKind::Capture(c) => flatten_concat(&c.sub, out),
            HirKind::Concat(subs) => {
                for s in subs {
                    flatten_concat(s, out);
                }
            }
            HirKind::Empty => {}
            _ => out.push(h),
        }
    }
    flatten_concat(hir, &mut parts);
    let mut anchored_start = false;
    let mut anchored_end = false;
    let mut slice = parts.as_slice();
    if let Some((first, rest)) = slice.split_first()
        && matches!(first.kind(), HirKind::Look(Look::Start))
    {
        anchored_start = true;
        slice = rest;
    }
    if let Some((last, rest)) = slice.split_last()
        && matches!(last.kind(), HirKind::Look(Look::End))
    {
        anchored_end = true;
        slice = rest;
    }
    if slice.is_empty() {
        return None;
    }
    let mut bytes = Vec::new();
    let mut has_ci_letter = false;
    let mut has_cs_letter = false;
    for h in slice {
        match h.kind() {
            HirKind::Literal(lit) => {
                if !lit.0.is_ascii() {
                    return None;
                }
                for &b in &lit.0 {
                    if b.is_ascii_alphabetic() {
                        has_cs_letter = true;
                    }
                    bytes.push(b);
                }
            }
            HirKind::Class(regex_syntax::hir::Class::Bytes(cls)) => {
                let mut iter = cls.iter();
                let r1 = iter.next()?;
                match iter.next() {
                    None if r1.start() == r1.end() && r1.start() < 128 => {
                        let b = r1.start();
                        if b.is_ascii_alphabetic() {
                            has_cs_letter = true;
                        }
                        bytes.push(b);
                    }
                    Some(r2)
                        if iter.next().is_none()
                            && r1.start() == r1.end()
                            && r2.start() == r2.end()
                            && r1.start().is_ascii_uppercase()
                            && r2.start() == r1.start().to_ascii_lowercase() =>
                    {
                        has_ci_letter = true;
                        bytes.push(r2.start());
                    }
                    _ => return None,
                }
            }
            HirKind::Class(regex_syntax::hir::Class::Unicode(cls)) => {
                let mut iter = cls.iter();
                let r1 = iter.next()?;
                match iter.next() {
                    None if r1.start() == r1.end() && r1.start().is_ascii() => {
                        let b = r1.start() as u8;
                        if b.is_ascii_alphabetic() {
                            has_cs_letter = true;
                        }
                        bytes.push(b);
                    }
                    Some(r2)
                        if iter.next().is_none()
                            && r1.start() == r1.end()
                            && r2.start() == r2.end()
                            && r1.start().is_ascii_uppercase()
                            && r2.start() == r1.start().to_ascii_lowercase() =>
                    {
                        has_ci_letter = true;
                        bytes.push(r2.start() as u8);
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    if has_ci_letter && has_cs_letter {
        return None;
    }
    Some(AsciiBranchLiteral {
        bytes,
        case_insensitive: has_ci_letter,
        anchored_start,
        anchored_end,
    })
}

fn can_apply_ascii_branch(
    matched: &mut Lazy,
    prefixes: &mut Option<Vec<LazyStateID>>,
    lit: &AsciiBranchLiteral,
) -> Option<bool> {
    if lit.anchored_start {
        // Walk prefix directly from start state. For CI letters, branch over
        // lower/upper (typically 1 active path in `matched`).
        let start = matched.start()?;
        let mut states = vec![start];
        let mut next_states = Vec::new();
        for &b in &lit.bytes {
            next_states.clear();
            let cands = if lit.case_insensitive && b.is_ascii_alphabetic() {
                [b.to_ascii_lowercase(), b.to_ascii_uppercase()]
            } else {
                [b, b]
            };
            for &s in &states {
                for &ch in &cands {
                    let ns = matched.next(s, ch)?;
                    if !ns.is_dead() && !ns.is_quit() && !next_states.contains(&ns) {
                        next_states.push(ns);
                    }
                    if cands[0] == cands[1] {
                        break;
                    }
                }
            }
            if next_states.is_empty() {
                return Some(false);
            }
            if next_states.len() > 64 {
                return None;
            }
            std::mem::swap(&mut states, &mut next_states);
        }
        if lit.anchored_end {
            for s in states {
                if matched.accepts(s)? {
                    return Some(true);
                }
            }
            return Some(false);
        }
        for s in states {
            if can_reach_accept(matched, s)? {
                return Some(true);
            }
        }
        return Some(false);
    }
    if !lit.anchored_end {
        let kmp = AsciiKmp::new(&lit.bytes, lit.case_insensitive);
        return walk_kmp(matched, prefixes, &kmp);
    }
    None
}

fn hir_starts_with_text_start(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Look(Look::Start) => true,
        HirKind::Capture(c) => hir_starts_with_text_start(&c.sub),
        HirKind::Concat(subs) => subs.first().is_some_and(hir_starts_with_text_start),
        HirKind::Alternation(subs) => {
            !subs.is_empty() && subs.iter().all(hir_starts_with_text_start)
        }
        _ => false,
    }
}

fn hir_ends_with_text_end(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Look(Look::End) => true,
        HirKind::Capture(c) => hir_ends_with_text_end(&c.sub),
        HirKind::Concat(subs) => subs.last().is_some_and(hir_ends_with_text_end),
        HirKind::Alternation(subs) => !subs.is_empty() && subs.iter().all(hir_ends_with_text_end),
        _ => false,
    }
}

fn containing_hir(branch: &Hir, utf8: bool) -> Option<Lazy> {
    let any = if utf8 {
        Hir::dot(regex_syntax::hir::Dot::AnyChar)
    } else {
        Hir::dot(regex_syntax::hir::Dot::AnyByte)
    };
    let any_star = || {
        Hir::repetition(Repetition {
            min: 0,
            max: None,
            greedy: true,
            sub: Box::new(any.clone()),
        })
    };
    let mut seq = Vec::with_capacity(3);
    if !hir_starts_with_text_start(branch) {
        seq.push(any_star());
    }
    seq.push(branch.clone());
    if !hir_ends_with_text_end(branch) {
        seq.push(any_star());
    }
    let wrapped = Hir::concat(seq);
    let nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .utf8(utf8)
                .which_captures(thompson::WhichCaptures::None),
        )
        .build_from_hir(&wrapped)
        .ok()?;
    let dfa = dfa::Builder::new()
        .configure(dfa_config())
        .build_from_nfa(nfa)
        .ok()?;
    Some(lazy(dfa))
}

/// Whether `exception` applies to some string in `matched`; `None` when the
/// automata cannot settle it.
fn can_apply(
    matched: &mut Lazy,
    prefixes: &mut Option<Vec<LazyStateID>>,
    exception: &NotException,
) -> Option<bool> {
    match exception {
        // Exact exception: simply test whether `matched` accepts `text` whole.
        NotException::Structured(NotExceptionStructured {
            exact: Some(text), ..
        }) => {
            let mut state = matched.start()?;
            for &byte in text.as_bytes() {
                state = matched.next(state, byte)?;
                if state.is_dead() || state.is_quit() {
                    return Some(false);
                }
            }
            matched.accepts(state)
        }
        // ASCII case-insensitive substring: exact KMP automaton, zero regex build.
        NotException::Shorthand(text)
        | NotException::Structured(NotExceptionStructured {
            exact: None,
            regex: None,
            substr: Some(text),
            ..
        }) if text.is_ascii() && !text.is_empty() => {
            let kmp = AsciiKmp::new(text.as_bytes(), true);
            walk_kmp(matched, prefixes, &kmp)
        }
        NotException::Structured(NotExceptionStructured {
            regex: Some(regex), ..
        }) => {
            let (hir, utf8) = if regex.is_ascii()
                && let Ok(hir) = regex_syntax::ParserBuilder::new()
                    .unicode(false)
                    .utf8(false)
                    .build()
                    .parse(regex)
            {
                (hir, false)
            } else {
                let hir = regex_syntax::ParserBuilder::new()
                    .build()
                    .parse(regex)
                    .ok()?;
                (hir, true)
            };
            let mut branches = Vec::new();
            collect_top_level_branches(&hir, &mut branches);
            // Try simple ASCII literal branches first (shortest first) so an
            // alternation with 20 branches settles on its first matching literal
            // without compiling a combined `.*(a|b|...).*` DFA.
            let mut literal_branches: Vec<(AsciiBranchLiteral, &Hir)> = Vec::new();
            let mut complex_branches: Vec<&Hir> = Vec::new();
            for branch in branches {
                if let Some(lit) = extract_ascii_branch_literal(branch) {
                    literal_branches.push((lit, branch));
                } else {
                    complex_branches.push(branch);
                }
            }
            literal_branches.sort_by_key(|(lit, _)| lit.bytes.len());
            let mut any_uncertain = false;
            for (lit, branch) in literal_branches {
                match can_apply_ascii_branch(matched, prefixes, &lit) {
                    Some(true) => return Some(true),
                    Some(false) => continue,
                    None => complex_branches.push(branch),
                }
            }
            for branch in complex_branches {
                let Some(mut contains) = containing_hir(branch, utf8) else {
                    any_uncertain = true;
                    continue;
                };
                let remaining = remaining_bytes(&mut contains);
                match walk(
                    matched,
                    &mut contains,
                    |m, x| m && x,
                    |_, state| match &remaining {
                        Some(remaining) => remaining.get(&state).copied(),
                        None => Some(0),
                    },
                ) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => any_uncertain = true,
                }
            }
            if any_uncertain { None } else { Some(false) }
        }
        _ => {
            let mut contains = containing(&exception_regex(exception)?)?;
            let remaining = remaining_bytes(&mut contains);
            walk(
                matched,
                &mut contains,
                |m, x| m && x,
                |_, state| match &remaining {
                    Some(remaining) => remaining.get(&state).copied(),
                    None => Some(0),
                },
            )
        }
    }
}

/// States of an exception's automaton mapped before a walk goes unguided.
const GUIDE_STATES: usize = 512;

/// For every state of `contains` that can still accept, the fewest bytes
/// until it does. `None` when the automaton has more than [`GUIDE_STATES`]
/// states or outgrows its cache.
fn remaining_bytes(contains: &mut Lazy) -> Option<rustc_hash::FxHashMap<LazyStateID, u32>> {
    let mut seen_classes = rustc_hash::FxHashSet::default();
    let alphabet: Vec<u8> = (0..=255u8)
        .filter(|&byte| seen_classes.insert(contains.dfa.byte_classes().get(byte)))
        .collect();
    let start = contains.start()?;
    let mut index = rustc_hash::FxHashMap::default();
    index.insert(start, 0usize);
    let mut states = vec![start];
    // `into[s]`: the states with a transition to state `s`.
    let mut into: Vec<Vec<usize>> = vec![Vec::new()];
    let mut next = 0;
    while let Some(&state) = states.get(next) {
        for &byte in &alphabet {
            let target = contains.next(state, byte)?;
            if target.is_dead() || target.is_quit() {
                continue;
            }
            let id = match index.get(&target) {
                Some(&id) => id,
                None => {
                    if states.len() == GUIDE_STATES {
                        return None;
                    }
                    index.insert(target, states.len());
                    states.push(target);
                    into.push(Vec::new());
                    states.len() - 1
                }
            };
            into[id].push(next);
        }
        next += 1;
    }
    let mut remaining = rustc_hash::FxHashMap::default();
    let mut queue = std::collections::VecDeque::new();
    for (id, &state) in states.iter().enumerate() {
        if contains.accepts(state)? {
            remaining.insert(state, 0u32);
            queue.push_back((id, 0u32));
        }
    }
    while let Some((id, bytes)) = queue.pop_front() {
        for &source in &into[id] {
            if let std::collections::hash_map::Entry::Vacant(slot) = remaining.entry(states[source])
            {
                slot.insert(bytes + 1);
                queue.push_back((source, bytes + 1));
            }
        }
    }
    Some(remaining)
}

/// A language read whole, determinized as it is walked. The cache keeps what
/// earlier walks reached, so a condition's automaton is worked out once
/// however many exceptions are judged against it.
struct Lazy {
    dfa: dfa::DFA,
    cache: dfa::Cache,
}

impl Lazy {
    fn start(&mut self) -> Option<LazyStateID> {
        let anchored =
            regex_automata::util::start::Config::new().anchored(regex_automata::Anchored::Yes);
        self.dfa.start_state(&mut self.cache, &anchored).ok()
    }

    fn next(&mut self, state: LazyStateID, byte: u8) -> Option<LazyStateID> {
        self.dfa.next_state(&mut self.cache, state, byte).ok()
    }

    /// Whether the string that led to `state` is in the language.
    fn accepts(&mut self, state: LazyStateID) -> Option<bool> {
        let end = self.dfa.next_eoi_state(&mut self.cache, state).ok()?;
        Some(end.is_match())
    }
}

/// Whether some string, read whole by both automata, is a `witness` given
/// which of them accept it. `None` when the search outgrows its budget or
/// either automaton its cache.
///
/// `rank` orders the search. It is given a pair's depth and its `b` state:
/// the pair ranked lowest is expanded first, the shallowest among equals, and
/// a pair without a rank is not expanded at all. A search told where its
/// witness lies heads straight for it; breadth-first, a witness forty bytes
/// deep cost every pair of states nearer the start, each of them determinized
/// on the way, and those searches were most of this check's time.
fn walk(
    a: &mut Lazy,
    b: &mut Lazy,
    witness: impl Fn(bool, bool) -> bool,
    rank: impl Fn(u32, LazyStateID) -> Option<u32>,
) -> Option<bool> {
    use std::cmp::Reverse;
    // Two bytes are interchangeable only when both automata treat them
    // alike: one representative per distinct pair of byte classes, typically
    // a dozen bytes rather than 256.
    let mut seen_classes = rustc_hash::FxHashSet::default();
    let alphabet: Vec<u8> = (0..=255u8)
        .filter(|&byte| {
            seen_classes.insert((
                a.dfa.byte_classes().get(byte),
                b.dfa.byte_classes().get(byte),
            ))
        })
        .collect();

    let start = (a.start()?, b.start()?);
    let mut seen = rustc_hash::FxHashSet::default();
    seen.insert(start);
    let mut queue = std::collections::BinaryHeap::new();
    if let Some(first) = rank(0, start.1) {
        queue.push(Reverse((first, 0u32, start.0, start.1)));
    }
    let mut budget = 250_000usize;
    while let Some(Reverse((_, depth, state_a, state_b))) = queue.pop() {
        budget = budget.checked_sub(1)?;
        if witness(a.accepts(state_a)?, b.accepts(state_b)?) {
            return Some(true);
        }
        for &byte in &alphabet {
            let next_a = a.next(state_a, byte)?;
            if next_a.is_dead() || next_a.is_quit() {
                continue;
            }
            // A dead `b` stays in the walk: it is what a witness that needs
            // `b` not to match is looking for.
            let next_b = b.next(state_b, byte)?;
            if next_b.is_quit() {
                continue;
            }
            if let Some(ranked) = rank(depth + 1, next_b)
                && seen.insert((next_a, next_b))
            {
                queue.push(Reverse((ranked, depth + 1, next_a, next_b)));
            }
        }
    }
    Some(false)
}

/// An exception as the regex its `matches` applies to the matched span.
fn exception_regex(exception: &NotException) -> Option<String> {
    Some(match exception {
        // Case-insensitive substrings.
        NotException::Shorthand(text)
        | NotException::Structured(NotExceptionStructured {
            exact: None,
            regex: None,
            substr: Some(text),
            ..
        }) => format!("(?i:{})", regex::escape(text)),
        NotException::Structured(NotExceptionStructured {
            exact: Some(text), ..
        }) => format!(r"\A{}\z", regex::escape(text)),
        NotException::Structured(NotExceptionStructured {
            regex: Some(regex), ..
        }) => regex.clone(),
        NotException::Structured(_) => return None,
    })
}

/// The strings with a match of `regex` somewhere in them, read whole.
fn containing(regex: &str) -> Option<Lazy> {
    let syntax = syntax_for(regex);
    let any = if syntax.get_unicode() {
        "(?s:.)"
    } else {
        "(?s-u:.)"
    };
    let dfa = dfa::Builder::new()
        .configure(dfa_config())
        .syntax(syntax)
        .thompson(thompson::Config::new().utf8(syntax.get_utf8()))
        .build(&format!("{any}*(?:{regex}){any}*"))
        .ok()?;
    Some(lazy(dfa))
}

/// The strings `pattern` can report as its match, read whole, with
/// word-boundary assertions dropped (see the module docs).
fn match_language(pattern: &str) -> Option<Lazy> {
    let (hir, utf8) = if pattern.is_ascii()
        && let Ok(hir) = regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(pattern)
    {
        (hir, false)
    } else {
        let hir = regex_syntax::ParserBuilder::new()
            .build()
            .parse(pattern)
            .ok()?;
        (hir, true)
    };
    let nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .utf8(utf8)
                .which_captures(thompson::WhichCaptures::None),
        )
        .build_from_hir(&without_word_boundaries(&hir))
        .ok()?;
    let dfa = dfa::Builder::new()
        .configure(dfa_config())
        .build_from_nfa(nfa)
        .ok()?;
    Some(lazy(dfa))
}

/// The engine's choice of semantics: bytes for an ASCII pattern that parses
/// that way, codepoints otherwise (see `TraitRegex::compile`).
fn syntax_for(pattern: &str) -> regex_automata::util::syntax::Config {
    let bytes = regex_automata::util::syntax::Config::new()
        .unicode(false)
        .utf8(false);
    if pattern.is_ascii() && regex_automata::util::syntax::parse_with(pattern, &bytes).is_ok() {
        bytes
    } else {
        regex_automata::util::syntax::Config::new()
    }
}

fn lazy(dfa: dfa::DFA) -> Lazy {
    let cache = dfa.create_cache();
    Lazy { dfa, cache }
}

/// Every match is reported, not only the leftmost, which is what "does any
/// string satisfy this" needs. A full cache is an error rather than a reset:
/// a reset would hand the states a walk still holds to other states, and a
/// pattern that large is one the automata cannot settle.
fn dfa_config() -> dfa::Config {
    dfa::Config::new()
        .match_kind(regex_automata::MatchKind::All)
        .cache_capacity(4 << 20)
        .minimum_cache_clear_count(Some(0))
}

/// `hir` with every assertion other than text and line boundaries replaced by
/// the empty match.
fn without_word_boundaries(hir: &Hir) -> Hir {
    match hir.kind() {
        HirKind::Look(
            Look::Start | Look::End | Look::StartLF | Look::EndLF | Look::StartCRLF | Look::EndCRLF,
        )
        | HirKind::Empty
        | HirKind::Literal(_)
        | HirKind::Class(_) => hir.clone(),
        HirKind::Look(_) => Hir::empty(),
        HirKind::Repetition(rep) => Hir::repetition(Repetition {
            sub: Box::new(without_word_boundaries(&rep.sub)),
            ..rep.clone()
        }),
        HirKind::Capture(cap) => Hir::capture(Capture {
            sub: Box::new(without_word_boundaries(&cap.sub)),
            ..cap.clone()
        }),
        HirKind::Concat(subs) => Hir::concat(subs.iter().map(without_word_boundaries).collect()),
        HirKind::Alternation(subs) => {
            Hir::alternation(subs.iter().map(without_word_boundaries).collect())
        }
    }
}

#[cfg(test)]
#[path = "dead_exceptions_tests.rs"]
mod tests;
