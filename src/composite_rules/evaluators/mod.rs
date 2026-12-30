//! Condition evaluators for composite rules.
//!
//! This module contains evaluation functions for different condition types:
//! - **symbol_string**: Symbol and string matching (imports, exports, strings, decoded content)
//! - **binary**: Binary analysis (sections, imports, syscalls)
//! - **ast**: AST pattern and query evaluation for source code
//! - **metrics**: Metric-based thresholds (code metrics, binary metrics)
//! - **yara**: YARA rules and hex patterns
//! - **misc**: Miscellaneous evaluators (structure, traits, filesize)
//!
//! ## Performance Optimizations
//! - Regex patterns are cached globally to avoid recompilation
//! - YARA scanners are cached thread-locally for ~5x speedup
//! - Hex pattern matching uses atom extraction for efficient searching

use parking_lot::RwLock;
use regex::Regex;
use std::num::NonZeroUsize;
use std::sync::{Arc, OnceLock};

// Re-export all evaluator modules
pub(crate) mod ast;
mod ast_comment_view;
mod ast_gate;
mod byte_rank;
pub(crate) use ast_gate::{NodeTextIndex, indexed_kind};
pub(crate) mod binary;
pub(crate) mod kv;
pub(crate) mod metrics;
pub(crate) mod misc;
pub(crate) use misc::{path_basename, path_dirname};
pub(crate) mod symbol_string;
pub(crate) mod yara;

pub(crate) use ast::*;
pub(crate) use binary::*;
pub(crate) use kv::*;
pub(crate) use metrics::*;
pub(crate) use misc::*;
pub(crate) use symbol_string::*;
pub(crate) use yara::*;

// Test modules
#[cfg(test)]
mod ast_comment_view_tests;
#[cfg(test)]
mod ast_tests;
#[cfg(test)]
mod binary_tests;
#[cfg(test)]
mod kv_tests;
#[cfg(test)]
mod metrics_tests;
#[cfg(test)]
mod misc_tests;
#[cfg(test)]
mod symbol_string_tests;
#[cfg(test)]
mod yara_tests;

// =============================================================================
// Shared Utilities
// =============================================================================

/// Entry limit for the legacy string-regex cache used by lint and auxiliary matchers.
const REGEX_CACHE_MAX_SIZE: usize = 1_024;

/// Per-regex lazy-DFA scratch budget in bytes (`RegexBuilder::dfa_size_limit`,
/// i.e. regex-automata's `hybrid_cache_capacity`). The default is 2 MiB per
/// compiled regex *per thread that searches with it*; scanning one large
/// high-entropy input (a 24 MB Go binary) fills thousands of trait-regex
/// caches to that budget, and because the compiled regexes live in the LRU
/// caches above, the scratch never shrinks — measured at ~4.2 GB live heap of
/// a ~5 GB peak RSS. The lazy DFA is purely an optimization: when its cache is
/// too small it evicts states or the meta engine falls back to another
/// match-equivalent engine, so results are identical by construction — only
/// speed is at stake. 256 KiB measured wall-neutral on the trait corpus at
/// the time; on a corpus (many small text members) it
/// forced measurable PikeVM fallback, and 1 MiB bought −8.5% total CPU for
/// +8% RSS. 2 MiB added RSS without further CPU gain.
pub(crate) const REGEX_DFA_CACHE_BYTES: usize = 1 << 20;

/// Compiled-program ceiling for every rule regex engine, the `regex` facade's
/// default. Validation rejects patterns over it (`validation::patterns`), since
/// at evaluation time they would fail to compile and never match.
pub(crate) const REGEX_SIZE_LIMIT: usize = 10 << 20;

/// Global bounded LRU cache for compiled regex patterns to avoid repeated compilation.
/// Key is (pattern, case_insensitive), value is compiled Regex.
/// Bounded to prevent unbounded memory growth in long-running processes.
static REGEX_CACHE: OnceLock<
    RwLock<lru::LruCache<(String, bool), Regex, rustc_hash::FxBuildHasher>>,
> = OnceLock::new();

const REGEX_CACHE_SIZE: NonZeroUsize = match NonZeroUsize::new(REGEX_CACHE_MAX_SIZE) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

/// Access the global regex cache, initializing it on first call
fn regex_cache() -> &'static RwLock<lru::LruCache<(String, bool), Regex, rustc_hash::FxBuildHasher>>
{
    REGEX_CACHE.get_or_init(|| {
        RwLock::new(lru::LruCache::with_hasher(
            REGEX_CACHE_SIZE,
            rustc_hash::FxBuildHasher,
        ))
    })
}

/// Raw and extracted-string matchers share the compiled engine and scratch pool.
pub(crate) use super::condition::Engine as LeanRegex;

impl LeanRegex {
    /// Iterate non-overlapping leftmost-first matches over `haystack`, invoking
    /// `f(start, end)` (byte offsets); `f` returns `false` to stop early.
    pub(crate) fn for_each_match(&self, haystack: &[u8], mut f: impl FnMut(usize, usize) -> bool) {
        crate::composite_rules::regex_scratch::with_cache(self.id, &self.re, |cache| {
            // `Searcher` reproduces `find_iter`'s exact iteration protocol,
            // including the empty-match advancement rules.
            let mut it =
                regex_automata::util::iter::Searcher::new(regex_automata::Input::new(haystack));
            loop {
                let m = it.advance(|input| Ok(self.search(cache, input)));
                let Some(m) = m else { return };
                if !f(m.start(), m.end()) {
                    return;
                }
            }
        });
    }

    /// Search only `spans` (byte ranges in `haystack`). Offsets passed to `f`
    /// stay haystack-absolute. `Input::span` keeps `\A`/`\b`/`^` relative to
    /// the full haystack, not the window — no second memmem, no new haystack.
    pub(crate) fn for_each_match_spans(
        &self,
        haystack: &[u8],
        spans: &[(usize, usize)],
        mut f: impl FnMut(usize, usize) -> bool,
    ) {
        crate::composite_rules::regex_scratch::with_cache(self.id, &self.re, |cache| {
            for &(lo, hi) in spans {
                if lo >= hi || hi > haystack.len() {
                    continue;
                }
                let input = regex_automata::Input::new(haystack).span(lo..hi);
                let mut it = regex_automata::util::iter::Searcher::new(input);
                loop {
                    let m = it.advance(|input| Ok(self.search(cache, input)));
                    let Some(m) = m else { break };
                    if !f(m.start(), m.end()) {
                        return;
                    }
                }
            }
        });
    }

    /// Heap footprint of the compiled engine, for the byte-budgeted store.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.re.memory_usage() + std::mem::size_of::<Self>()
    }

    /// Whether the pattern matches anywhere in `haystack`.
    pub(crate) fn is_match(&self, haystack: &[u8]) -> bool {
        crate::composite_rules::regex_scratch::with_cache(self.id, &self.re, |cache| {
            self.has_match(cache, haystack)
        })
    }
}

/// Byte-budgeted LRU cache for ASCII byte-regex engines ([`LeanRegex`]) —
/// matches directly against raw file bytes, skipping UTF-8 validation. Only
/// ASCII callers populate it; callers gate on `can_use_byte_matching` before
/// requesting one.
type BytesRegexCache =
    crate::composite_rules::regex_store::BudgetedStore<(String, bool), LeanRegex>;
static BYTES_REGEX_CACHE: OnceLock<RwLock<BytesRegexCache>> = OnceLock::new();

/// Default entry cap of the raw-bytes store: comfortably above the ~17,000
/// byte-mode trait patterns. The byte budget
/// ([`crate::composite_rules::regex_store::raw_budget_bytes`])
/// is the real bound; this count is a backstop, and it only has to sit above
/// the pattern set to stop being one. At [`REGEX_CACHE_MAX_SIZE`] it sat
/// *below* that set, so a 10 MB bundle evicted and recompiled ~3,100 engines
/// per member and the 510-archive npm corpus 7,344 per run. Raising it costs
/// ~17 MB and removes all of them.
const BYTES_REGEX_CACHE_ENTRIES: NonZeroUsize = match NonZeroUsize::new(65_536) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

/// Access the bytes regex cache.
pub(crate) fn bytes_regex_cache() -> &'static RwLock<BytesRegexCache> {
    BYTES_REGEX_CACHE.get_or_init(|| {
        RwLock::new(crate::composite_rules::regex_store::BudgetedStore::new(
            BYTES_REGEX_CACHE_ENTRIES,
            crate::composite_rules::regex_store::raw_budget_bytes(),
        ))
    })
}

/// Compile an ASCII-only pattern into a lean [`LeanRegex`] for
/// zero-UTF-8-validation matching against raw file bytes. Returns `None` if the
/// pattern uses features both engines reject (e.g. backreferences) — callers must
/// gate on `can_use_byte_matching` first.
/// Thread-local front cache over [`bytes_regex_cache`], keyed by the raw
/// pattern text. The shared store is an RwLock'd LRU probed with an owned
/// `(String, bool)` key — one allocation plus a lock per raw evaluation, on
/// a path that runs once per (text rule x file). Slots hold `Weak` handles so
/// the store's budget still decides what stays compiled: an evicted engine
/// simply misses here and takes the shared path again.
const BYTES_REGEX_TLS_SLOTS: usize = 65_536;

// Most slots stay empty. Keep the direct lookup but pay one pointer per
// empty slot instead of reserving the pattern and engine tuple on every thread.
type BytesRegexTlsSlot = Option<Box<(Box<str>, bool, std::sync::Weak<LeanRegex>)>>;

thread_local! {
    static BYTES_REGEX_TLS: std::cell::RefCell<Vec<BytesRegexTlsSlot>> =
        std::cell::RefCell::new((0..BYTES_REGEX_TLS_SLOTS).map(|_| None).collect());
}

fn bytes_regex_tls_index(pattern: &str, case_insensitive: bool) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    pattern.hash(&mut h);
    case_insensitive.hash(&mut h);
    (h.finish() as usize) % BYTES_REGEX_TLS_SLOTS
}

pub(crate) fn bytes_regex_tls_get(
    pattern: &str,
    case_insensitive: bool,
) -> Option<std::sync::Arc<LeanRegex>> {
    let idx = bytes_regex_tls_index(pattern, case_insensitive);
    BYTES_REGEX_TLS.with(|slots| {
        let slots = slots.borrow();
        let (pat, ci, weak) = slots[idx].as_deref()?;
        if *ci == case_insensitive && &**pat == pattern {
            weak.upgrade()
        } else {
            None
        }
    })
}

pub(crate) fn bytes_regex_tls_put(
    pattern: &str,
    case_insensitive: bool,
    re: &std::sync::Arc<LeanRegex>,
) {
    let idx = bytes_regex_tls_index(pattern, case_insensitive);
    BYTES_REGEX_TLS.with(|slots| {
        slots.borrow_mut()[idx] = Some(Box::new((
            Box::from(pattern),
            case_insensitive,
            std::sync::Arc::downgrade(re),
        )));
    });
}

pub(crate) fn compile_bytes_regex(pattern: &str, case_insensitive: bool) -> Option<Arc<LeanRegex>> {
    if let Some(engine) = super::condition::shared_byte_engine(pattern, case_insensitive, true) {
        return Some(engine);
    }
    // Preserve the raw matcher's Unicode fallback, which permits invalid UTF-8
    // in its haystack and treats line anchors as multiline.
    let re = regex_automata::meta::Regex::builder()
        .configure(super::condition::engine_config().utf8_empty(false))
        .syntax(
            regex_automata::util::syntax::Config::new()
                .case_insensitive(case_insensitive)
                .multi_line(true)
                .utf8(false),
        )
        .build(pattern)
        .ok()?;
    Some(Arc::new(LeanRegex::new(re)))
}

/// Smallest atom length worth using as a prefilter. Shorter literals occur too
/// often to be selective (too many candidate verifications). 3 is the floor the
/// symbol- and text-index gates already used.
const MIN_ATOM_LEN: usize = 3;

/// Whether every match of `pattern` must contain a byte >= 0x80.
///
/// Called for every raw/text trait regex when a process first evaluates
/// traits, so it must be cheap: the full parse below translates each pattern
/// to HIR, which case-folds every `(?i)` class through the Unicode tables, and
/// over the whole trait set that was a quarter of a small file's analysis.
/// Most patterns are decided from their text alone (see
/// [`text_cannot_require_non_ascii`]); only the rest are parsed.
pub(crate) fn requires_non_ascii(pattern: &str) -> bool {
    !text_cannot_require_non_ascii(pattern) && requires_non_ascii_parsed(pattern)
}

/// Whether `pattern`'s text alone proves no match needs a non-ASCII byte.
///
/// Printable ASCII text can only require one through an escape that names a
/// code point or Unicode class (`\x`, `\u`, `\U`, `\p`, `\P`) or a class
/// that subtracts ASCII: negation (`[^`, `[:^`) or set operations (`--`,
/// `&&`, `~~`, e.g. `[\w--[:ascii:]]`). Without those every literal is
/// ASCII, and every class -- `.`, Perl, POSIX, ranges, their union, and any
/// `(?i)` folding, which only adds members -- keeps an ASCII member. Text
/// containing any of them falls back to the parse.
fn text_cannot_require_non_ascii(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    bytes.iter().all(|b| (0x20..0x7f).contains(b))
        && !bytes
            .windows(2)
            .any(|w| w[0] == b'\\' && matches!(w[1], b'x' | b'u' | b'U' | b'p' | b'P'))
        && !["[^", "[:^", "--", "&&", "~~"]
            .iter()
            .any(|op| pattern.contains(op))
}

fn requires_non_ascii_parsed(pattern: &str) -> bool {
    use regex_syntax::hir::{Class, Hir, HirKind};
    fn class_is_non_ascii(class: &Class) -> bool {
        match class {
            Class::Unicode(c) => {
                !c.ranges().is_empty() && c.ranges().iter().all(|r| r.start() as u32 >= 0x80)
            }
            Class::Bytes(c) => {
                !c.ranges().is_empty() && c.ranges().iter().all(|r| r.start() >= 0x80)
            }
        }
    }
    fn walk(hir: &Hir) -> bool {
        match hir.kind() {
            HirKind::Literal(lit) => lit.0.iter().any(|&b| b >= 0x80),
            HirKind::Class(class) => class_is_non_ascii(class),
            HirKind::Concat(items) => items.iter().any(walk),
            HirKind::Alternation(items) => !items.is_empty() && items.iter().all(walk),
            HirKind::Repetition(r) => r.min >= 1 && walk(&r.sub),
            HirKind::Capture(c) => walk(&c.sub),
            HirKind::Empty | HirKind::Look(_) => false,
        }
    }
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .utf8(false)
        .build()
        .parse(pattern)
    else {
        return false;
    };
    walk(&hir)
}

pub(crate) fn best_mandatory_atom(pattern: &str) -> Option<Vec<u8>> {
    fn walk(hir: &regex_syntax::hir::Hir, best: &mut Vec<u8>) {
        use regex_syntax::hir::HirKind;
        match hir.kind() {
            HirKind::Literal(lit) if lit.0.len() > best.len() => {
                *best = lit.0.to_vec();
            }
            HirKind::Concat(subs) => {
                for s in subs {
                    walk(s, best);
                }
            }
            HirKind::Capture(c) => walk(&c.sub, best),
            // A repetition that runs at least once still guarantees its sub-literal.
            HirKind::Repetition(r) if r.min >= 1 => walk(&r.sub, best),
            // Alternation / optional / class / look-around: no single guaranteed literal.
            _ => {}
        }
    }
    let hir = regex_syntax::parse(pattern).ok()?;
    let mut best = Vec::new();
    walk(&hir, &mut best);
    (best.len() >= MIN_ATOM_LEN).then_some(best)
}

/// Widest any-of set worth gating on. Wider alternations gate poorly (one of
/// many common literals is nearly always present) and bloat the automaton.
const MAX_ATOM_SET: usize = 32;

/// Extract a mandatory **any-of** atom set from `pattern`: a set of literals
/// such that every match is guaranteed to contain at least one of them (the
/// flag marks atoms that must be looked up ASCII-case-insensitively). This
/// generalizes [`best_mandatory_atom`] in two ways that unlock the most
/// expensive previously-ungated `type: text` traits:
///
/// - **Alternations**: `@(gmail|googlemail)\.com` has no single mandatory
///   literal, but every match contains `gmail` or `googlemail` — an any-of set.
///   Each branch must yield its own guaranteed set or the alternation is
///   inextractable.
/// - **`(?i)` literals**: the HIR expands case-insensitive letters into
///   two-element classes (`[gG]`), which the single-literal walk cannot see.
///   Runs of case-pair classes and literals are reassembled into one literal
///   flagged case-insensitive — the substring gate's CI Aho-Corasick automaton
///   checks those natively.
///
/// Every returned atom is ≥ [`MIN_ATOM_LEN`] bytes of valid UTF-8, and the set
/// holds at most [`MAX_ATOM_SET`] atoms; otherwise `None` (pattern stays
/// ungated). Correctness bar: an atom set that is not truly mandatory turns
/// the gate into a false-negative machine, so every branch of the walk only
/// returns sets it can guarantee.
pub(crate) fn mandatory_atom_set(pattern: &str) -> Option<Vec<(String, bool)>> {
    use regex_syntax::hir::{Class, Hir, HirKind};

    /// `Some((byte, ci))` when `class` matches exactly one ASCII byte, or
    /// exactly the upper/lower pair of one ASCII letter (`ci = true`).
    fn class_as_ci_byte(class: &Class) -> Option<(u8, bool)> {
        let mut bytes: Vec<u8> = Vec::with_capacity(2);
        match class {
            Class::Unicode(cls) => {
                for r in cls.ranges() {
                    let (s, e) = (r.start(), r.end());
                    if s != e || !s.is_ascii() {
                        return None;
                    }
                    bytes.push(s as u8);
                    if bytes.len() > 2 {
                        return None;
                    }
                }
            }
            Class::Bytes(cls) => {
                for r in cls.ranges() {
                    let (s, e) = (r.start(), r.end());
                    if s != e || !s.is_ascii() {
                        return None;
                    }
                    bytes.push(s);
                    if bytes.len() > 2 {
                        return None;
                    }
                }
            }
        }
        match bytes.as_slice() {
            [b] => Some((*b, false)),
            [a, b] => {
                // Uppercase ASCII sorts below lowercase ('G' = 0x47 < 'g' = 0x67).
                let (upper, lower) = (*a.min(b), *a.max(b));
                (upper.is_ascii_uppercase() && lower == upper.to_ascii_lowercase())
                    .then_some((lower, true))
            }
            _ => None,
        }
    }

    /// A set is usable only when every member is long enough to be selective
    /// (any-of semantics: dropping a short member would break the guarantee,
    /// so the whole set is rejected instead) and small enough to gate well.
    fn valid(set: &[(Vec<u8>, bool)]) -> bool {
        !set.is_empty()
            && set.len() <= MAX_ATOM_SET
            && set.iter().all(|(a, _)| a.len() >= MIN_ATOM_LEN)
    }

    /// Rank competing candidate sets from the same pattern: the one expected
    /// to hit least (see `expected_hits`) gates best. Over 56 MB of
    /// JavaScript, Python and HTML, choosing so instead of by `min_len ×
    /// count` (which favoured larger sets) cut the files the trait regexes'
    /// atoms made candidates by 72%. Near-equal estimates fall back to that
    /// score, then the longer minimum atom, then the smaller set.
    fn better(a: &[(Vec<u8>, bool)], b: &[(Vec<u8>, bool)]) -> bool {
        let (ha, hb) = (expected_hits(a), expected_hits(b));
        if ha * NEAR_TIE < hb || hb * NEAR_TIE < ha {
            return ha < hb;
        }
        let score = |s: &[(Vec<u8>, bool)]| {
            let min = s.iter().map(|(x, _)| x.len()).min().unwrap_or(0);
            (min * s.len(), min, std::cmp::Reverse(s.len()))
        };
        score(a) > score(b)
    }

    /// Estimates within this factor of each other are a tie: the byte model
    /// cannot tell them apart (`PING` against `PONG`), and changing atoms on
    /// noise only churns. Measured to keep 98% of the gain.
    const NEAR_TIE: f64 = 2.0;

    /// How often the set is expected to hit per byte of content: each atom's
    /// bytes' frequencies multiplied, summed over the set. Every member is
    /// one more way to hit, so a set of common words (`{send, add}`) loses to
    /// one rarer literal (`tox`) its pattern also guarantees.
    fn expected_hits(set: &[(Vec<u8>, bool)]) -> f64 {
        set.iter()
            .map(|(atom, ci)| {
                atom.iter()
                    .map(|&b| byte_rank::frequency(b, *ci))
                    .product::<f64>()
            })
            .sum()
    }

    /// A guaranteed set plus whether every atom in it is guaranteed to occur
    /// at the very *start* of this node's sub-match. Anchoredness is what
    /// makes prefix composition sound: gluing a preceding literal run onto a
    /// branch atom is only valid when that atom begins the branch.
    type SetAnchored = (Vec<(Vec<u8>, bool)>, bool);

    fn walk(hir: &Hir) -> Option<SetAnchored> {
        match hir.kind() {
            HirKind::Literal(lit) => {
                let set = vec![(lit.0.to_vec(), false)];
                valid(&set).then_some((set, true))
            }
            HirKind::Capture(c) => walk(&c.sub),
            // A repetition that runs at least once still guarantees its
            // sub-pattern's atoms; the first iteration starts where the
            // repetition starts, so anchoredness carries through.
            HirKind::Repetition(r) if r.min >= 1 => walk(&r.sub),
            HirKind::Alternation(branches) => {
                let mut out: Vec<(Vec<u8>, bool)> = Vec::new();
                let mut anchored = true;
                for b in branches {
                    // Every branch must guarantee a set, else a match through
                    // the uncovered branch would carry no atom.
                    let (s, a) = walk(b)?;
                    out.extend(s);
                    anchored &= a;
                    if out.len() > MAX_ATOM_SET {
                        return None;
                    }
                }
                valid(&out).then_some((out, anchored))
            }
            HirKind::Concat(children) => {
                let mut best: Option<SetAnchored> = None;
                let mut consider = |cand: Vec<(Vec<u8>, bool)>, anchored: bool| {
                    if valid(&cand) && best.as_ref().is_none_or(|(b, _)| better(&cand, b)) {
                        best = Some((cand, anchored));
                    }
                };
                // Coalesce runs of literals and single-byte/case-pair classes
                // into candidate literals ((?i)gmail parses as 5 case-pair
                // classes); recurse into every child for nested candidates.
                // `at_start` tracks whether no byte-consuming child has
                // preceded the current position (look-arounds are zero-width
                // and keep it).
                let mut run: Vec<u8> = Vec::new();
                let mut run_ci = false;
                let mut run_anchored = true;
                let mut at_start = true;
                for child in children {
                    let piece = match child.kind() {
                        HirKind::Literal(lit) => Some((lit.0.to_vec(), false)),
                        HirKind::Class(cls) => class_as_ci_byte(cls).map(|(b, ci)| (vec![b], ci)),
                        _ => None,
                    };
                    match piece {
                        Some((bytes, ci)) => {
                            if run.is_empty() {
                                run_anchored = at_start;
                            }
                            run.extend_from_slice(&bytes);
                            run_ci |= ci;
                            at_start = false;
                        }
                        None => {
                            let sub = walk(child);
                            // The HIR factors shared alternation prefixes out
                            // ((gmail|googlemail) parses as `[Gg](mail|ooglemail)`),
                            // so the run preceding an alternation composes with
                            // every branch atom: `g` + {mail, ooglemail} →
                            // {gmail, googlemail}. Sound only when the branch
                            // set is *anchored* — each atom starts its branch,
                            // i.e. directly abuts the run. (Unanchored example:
                            // `(?i)PING.{0,120}PONG|PONG.{0,120}PING` factors
                            // to `[Pp](ING…PONG|ONG…PING)` whose best branch
                            // atoms {pong, ping} sit mid-branch — gluing the
                            // `p` on would gate on nonexistent "ppong"/"pping".)
                            // A CI run relaxes the composed atom to CI, which
                            // can only over-fire the gate, never miss.
                            if !run.is_empty()
                                && matches!(child.kind(), HirKind::Alternation(_))
                                && let Some((sub_set, true)) = &sub
                            {
                                let composed: Vec<(Vec<u8>, bool)> = sub_set
                                    .iter()
                                    .map(|(a, ci)| {
                                        let mut w = run.clone();
                                        w.extend_from_slice(a);
                                        (w, run_ci || *ci)
                                    })
                                    .collect();
                                consider(composed, run_anchored);
                            }
                            consider(vec![(std::mem::take(&mut run), run_ci)], run_anchored);
                            run_ci = false;
                            if let Some((sub_set, sub_anchored)) = sub {
                                consider(sub_set, sub_anchored && at_start);
                            }
                            // Look-arounds and empties are zero-width; any
                            // other non-piece child may consume bytes.
                            if !matches!(child.kind(), HirKind::Look(_) | HirKind::Empty) {
                                at_start = false;
                            }
                        }
                    }
                }
                consider(vec![(run, run_ci)], run_anchored);
                best
            }
            _ => None,
        }
    }

    // Parse in the mode the engine will actually match with (see
    // `TraitRegex::compile`: unicode iff the pattern has non-ASCII text, plus
    // an error-fallback for `\p{..}`-style constructs). For ASCII patterns,
    // `unicode(false)` folds `(?i)` to exact case pairs instead of dragging in
    // `ſ`/`K` and breaking literal runs on every `s`/`k`. Non-ASCII patterns
    // MUST parse in unicode mode: a byte-mode parse leaves `(?i)ç` as literal
    // bytes and the extractor would emit an atom (`için`) that the unicode
    // engine's case folding is not bound to (content spelled `Için` matches
    // the engine but not the atom — a gate false negative, caught on the
    // VSCodium corpus). Unicode-fold classes at non-ASCII letters simply
    // break the runs there, shortening or voiding the set — sound.
    let hir = if pattern.is_ascii() {
        regex_syntax::ParserBuilder::new()
            .utf8(false)
            .unicode(false)
            .build()
            .parse(pattern)
            .ok()
            .or_else(|| regex_syntax::parse(pattern).ok())?
    } else {
        regex_syntax::parse(pattern).ok()?
    };
    let (set, _anchored) = walk(&hir)?;
    // The substring automata index `String`s; one non-UTF-8 atom voids the
    // whole set (any-of cannot drop members).
    set.into_iter()
        .map(|(bytes, ci)| String::from_utf8(bytes).ok().map(|s| (s, ci)))
        .collect()
}

/// Extended mandatory any-of atom set used exclusively by `RawContentRegexIndex`
/// and `hits_are_pattern_atoms` when [`mandatory_atom_set`] returns `None`:
/// admits wider alternations (up to 48 atoms), small exact ASCII byte-class
/// compositions (e.g. `['"]id['"]`), and rare 2-byte non-space atoms whose
/// expected hit frequency is `<= 0.003`.
pub(crate) fn extended_index_atom_set(pattern: &str) -> Option<Vec<(String, bool)>> {
    use regex_syntax::hir::{Class, Hir, HirKind};

    const MAX_EXT_ATOM_SET: usize = 48;
    const MAX_RARE_PAIR_FREQ: f64 = 0.003;

    fn class_small_ascii(class: &Class) -> Option<Vec<(u8, bool)>> {
        let mut raw: Vec<u8> = Vec::with_capacity(16);
        match class {
            Class::Unicode(cls) => {
                for r in cls.ranges() {
                    let (s, e) = (r.start(), r.end());
                    if !s.is_ascii() || !e.is_ascii() || (e as u32 - s as u32) > 24 {
                        return None;
                    }
                    for b in (s as u8)..=(e as u8) {
                        raw.push(b);
                        if raw.len() > 24 {
                            return None;
                        }
                    }
                }
            }
            Class::Bytes(cls) => {
                for r in cls.ranges() {
                    let (s, e) = (r.start(), r.end());
                    if !s.is_ascii() || !e.is_ascii() || (e - s) > 24 {
                        return None;
                    }
                    for b in s..=e {
                        raw.push(b);
                        if raw.len() > 24 {
                            return None;
                        }
                    }
                }
            }
        }
        if raw.is_empty() {
            return None;
        }
        raw.sort_unstable();
        raw.dedup();
        let mut out: Vec<(u8, bool)> = Vec::with_capacity(16);
        let mut used = vec![false; raw.len()];
        for i in 0..raw.len() {
            if used[i] {
                continue;
            }
            let b = raw[i];
            if b.is_ascii_uppercase()
                && let Ok(j) = raw.binary_search(&b.to_ascii_lowercase())
            {
                used[i] = true;
                used[j] = true;
                out.push((b.to_ascii_lowercase(), true));
                continue;
            }
            used[i] = true;
            out.push((b, false));
        }
        (out.len() <= 16).then_some(out)
    }

    fn expected_hits(set: &[(Vec<u8>, bool)]) -> f64 {
        set.iter()
            .map(|(atom, ci)| {
                atom.iter()
                    .map(|&b| byte_rank::frequency(b, *ci))
                    .product::<f64>()
            })
            .sum()
    }

    fn valid(set: &[(Vec<u8>, bool)]) -> bool {
        !set.is_empty()
            && set.len() <= MAX_EXT_ATOM_SET
            && set
                .iter()
                .all(|(a, _)| !a.is_empty() && !a.iter().all(|&b| b == b' '))
            && (set.iter().all(|(a, _)| a.len() >= 3)
                || (set.iter().all(|(a, _)| a.len() >= 2)
                    && expected_hits(set) <= MAX_RARE_PAIR_FREQ))
    }

    fn better(a: &[(Vec<u8>, bool)], b: &[(Vec<u8>, bool)]) -> bool {
        expected_hits(a) < expected_hits(b)
    }

    fn cross_join(
        left: &[(Vec<u8>, bool)],
        right: &[(Vec<u8>, bool)],
    ) -> Option<Vec<(Vec<u8>, bool)>> {
        if left.len().saturating_mul(right.len()) > MAX_EXT_ATOM_SET {
            return None;
        }
        let mut out = Vec::with_capacity(left.len() * right.len());
        for (la, lci) in left {
            for (ra, rci) in right {
                if la.len() + ra.len() > 64 {
                    return None;
                }
                let mut w = Vec::with_capacity(la.len() + ra.len());
                w.extend_from_slice(la);
                w.extend_from_slice(ra);
                out.push((w, *lci || *rci));
            }
        }
        Some(out)
    }

    fn exact_strings(hir: &Hir) -> Option<Vec<(Vec<u8>, bool)>> {
        match hir.kind() {
            HirKind::Empty => Some(vec![(Vec::new(), false)]),
            HirKind::Literal(lit) => Some(vec![(lit.0.to_vec(), false)]),
            HirKind::Class(cls) => Some(
                class_small_ascii(cls)?
                    .into_iter()
                    .map(|(b, ci)| (vec![b], ci))
                    .collect(),
            ),
            HirKind::Capture(c) => exact_strings(&c.sub),
            HirKind::Repetition(r) if r.max.is_some_and(|mx| mx <= 2 && mx >= r.min) => {
                let mx = r.max? as usize;
                let sub = exact_strings(&r.sub)?;
                let mut acc = Vec::new();
                let mut cur = vec![(Vec::new(), false)];
                for step in 0..=mx {
                    if step >= r.min as usize {
                        acc.extend(cur.iter().cloned());
                        if acc.len() > MAX_EXT_ATOM_SET {
                            return None;
                        }
                    }
                    if step < mx {
                        cur = cross_join(&cur, &sub)?;
                    }
                }
                Some(acc)
            }
            HirKind::Alternation(branches) => {
                let mut out = Vec::new();
                for b in branches {
                    out.extend(exact_strings(b)?);
                    if out.len() > MAX_EXT_ATOM_SET {
                        return None;
                    }
                }
                Some(out)
            }
            HirKind::Concat(children) => {
                let mut cur = vec![(Vec::new(), false)];
                for child in children {
                    if matches!(child.kind(), HirKind::Look(_)) {
                        return None;
                    }
                    cur = cross_join(&cur, &exact_strings(child)?)?;
                }
                Some(cur)
            }
            _ => None,
        }
    }

    type SetAnchored = (Vec<(Vec<u8>, bool)>, bool);

    fn walk(hir: &Hir) -> Option<SetAnchored> {
        if let Some(ex) = exact_strings(hir)
            && valid(&ex)
        {
            return Some((ex, true));
        }
        match hir.kind() {
            HirKind::Capture(c) => walk(&c.sub),
            HirKind::Repetition(r) if r.min >= 1 => walk(&r.sub),
            HirKind::Alternation(branches) => {
                let mut out = Vec::new();
                let mut anchored = true;
                for b in branches {
                    let (s, a) = walk(b)?;
                    out.extend(s);
                    anchored &= a;
                    if out.len() > MAX_EXT_ATOM_SET {
                        return None;
                    }
                }
                valid(&out).then_some((out, anchored))
            }
            HirKind::Concat(children) => {
                let mut best: Option<SetAnchored> = None;
                let mut consider = |cand: Vec<(Vec<u8>, bool)>, anchored: bool| {
                    if valid(&cand) && best.as_ref().is_none_or(|(b, _)| better(&cand, b)) {
                        best = Some((cand, anchored));
                    }
                };
                let mut exact_run: Option<(Vec<(Vec<u8>, bool)>, bool)> = None;
                let mut at_start = true;
                for child in children {
                    if matches!(child.kind(), HirKind::Look(_) | HirKind::Empty) {
                        continue;
                    }
                    if let Some(pieces) = exact_strings(child) {
                        exact_run = match exact_run.take() {
                            None => Some((pieces, at_start)),
                            Some((prev, anc)) => match cross_join(&prev, &pieces) {
                                Some(joined) => Some((joined, anc)),
                                None => {
                                    consider(prev, anc);
                                    Some((pieces, false))
                                }
                            },
                        };
                        if let Some((cur, anc)) = &exact_run {
                            consider(cur.clone(), *anc);
                        }
                    } else {
                        let sub = walk(child);
                        if let (Some((prefix, anc)), Some((sub_set, true))) = (&exact_run, &sub)
                            && let Some(composed) = cross_join(prefix, sub_set)
                        {
                            consider(composed, *anc);
                        }
                        if let Some((prev, anc)) = exact_run.take() {
                            consider(prev, anc);
                        }
                        if let Some((sub_set, sub_anchored)) = sub {
                            consider(sub_set, sub_anchored && at_start);
                        }
                    }
                    at_start = false;
                }
                if let Some((prev, anc)) = exact_run {
                    consider(prev, anc);
                }
                best
            }
            _ => None,
        }
    }

    let hir = parse_hir_like_engine(pattern)?;
    let (set, _) = walk(&hir)?;
    set.into_iter()
        .map(|(bytes, ci)| String::from_utf8(bytes).ok().map(|s| (s, ci)))
        .collect()
}

/// Don't window haystacks this small: offset recording plus tiny windows
/// costs more than it saves. 256 B is large enough for bounded-pattern windows to beat a
/// full `eval_raw` scan on 256 B–1 KiB JS stubs, and small enough that
/// 100-byte files still full-scan. Pair with `find_matches_detailed`: do
/// not record offsets below this floor.
pub(crate) const MIN_HAYSTACK_TO_WINDOW: usize = 256;
/// Patterns whose match can exceed this stay full-scan (windowing is pointless).
const MAX_WINDOW_RADIUS: usize = 8192;
/// Upper bound used only for window radius when a repetition is `\s*` / `[ \t]*`
/// with no explicit max. Real matches with more than this many whitespace bytes
/// between tokens would FN; trait authors write `\s*` for formatting, not 256
/// spaces. `.*` / `[^\n]*` stay unbounded (full-scan).
const UNBOUNDED_WS_CAP: usize = 256;

fn parse_hir_like_engine(pattern: &str) -> Option<regex_syntax::hir::Hir> {
    if pattern.is_ascii() {
        regex_syntax::ParserBuilder::new()
            .utf8(false)
            .unicode(false)
            .build()
            .parse(pattern)
            .ok()
            .or_else(|| regex_syntax::parse(pattern).ok())
    } else {
        regex_syntax::parse(pattern).ok()
    }
}

/// Perl/`regex` ASCII `\s` bytes (`[ \t\n\r\x0B\x0C]`). Used to decide whether
/// an unbounded repetition can be capped for windowing.
fn is_ascii_ws_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | b' ')
}

fn class_contains_byte(class: &regex_syntax::hir::Class, b: u8) -> bool {
    use regex_syntax::hir::Class;
    match class {
        Class::Bytes(c) => c.ranges().iter().any(|r| r.start() <= b && b <= r.end()),
        Class::Unicode(c) => {
            let ch = char::from(b);
            c.ranges().iter().any(|r| r.start() <= ch && ch <= r.end())
        }
    }
}

/// Whether `hir` can consume the given byte.
fn hir_can_match_byte(hir: &regex_syntax::hir::Hir, byte: u8) -> bool {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => false,
        HirKind::Literal(lit) => lit.0.contains(&byte),
        HirKind::Class(c) => class_contains_byte(c, byte),
        HirKind::Capture(c) => hir_can_match_byte(&c.sub, byte),
        HirKind::Repetition(r) => r.max != Some(0) && hir_can_match_byte(&r.sub, byte),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => {
            subs.iter().any(|s| hir_can_match_byte(s, byte))
        }
    }
}

/// Whether this HIR can consume a newline. `.` without `(?s)` cannot; `[\s\S]`
/// and `\s` can.
fn hir_can_match_newline(hir: &regex_syntax::hir::Hir) -> bool {
    hir_can_match_byte(hir, b'\n')
}

/// Excluded statement/token delimiter for patterns without line anchors (`^`/`$`)
/// that cannot consume the delimiter anywhere in a match. Used on >64 KiB
/// minified single-line bundles so line-local token/identifier/URL patterns
/// bound at `;` / `"` / ` ` instead of widening across a multi-MB line.
fn pattern_minified_delim(pattern: &str) -> Option<u8> {
    use std::sync::RwLock;
    static MEMO: std::sync::LazyLock<RwLock<rustc_hash::FxHashMap<Box<str>, Option<u8>>>> =
        std::sync::LazyLock::new(|| RwLock::new(rustc_hash::FxHashMap::default()));
    if let Some(hit) = MEMO.read().ok().and_then(|m| m.get(pattern).copied()) {
        return hit;
    }
    let computed = (|| {
        let hir = parse_hir_like_engine(pattern)?;
        let (abs, line, _) = look_info(&hir);
        if abs || line {
            return None;
        }
        b";}{\"')(, \t"
            .iter()
            .copied()
            .find(|&d| !hir_can_match_byte(&hir, d))
    })();
    if let Ok(mut m) = MEMO.write() {
        m.insert(Box::from(pattern), computed);
    }
    computed
}

/// `foo.*bar` / `foo[^\n]*bar` without `(?s)` cannot leave the atom's line.
/// Windowing that line is sound and is **not** an 8 KiB match-length cap.
/// Any pattern that can consume a newline (`[\s\S]`, `(?s).*`, `\s`) stays
/// full-scan — even when some *other* unbounded rep (`\w+`) is line-local.
/// Specimen: `readdirSync[\s\S]{0,300}\w+\.push` (node-recursive-file-walk).
fn unbounded_reps_are_line_local(hir: &regex_syntax::hir::Hir) -> bool {
    has_unbounded_rep(hir) && !hir_can_match_newline(hir)
}

fn has_unbounded_rep(hir: &regex_syntax::hir::Hir) -> bool {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Capture(c) => has_unbounded_rep(&c.sub),
        HirKind::Repetition(r) => r.max.is_none() || has_unbounded_rep(&r.sub),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => subs.iter().any(has_unbounded_rep),
        _ => false,
    }
}

/// True when `hir` can only match ASCII whitespace (literals, `\s`, `[ \t]`).
/// `.*` / `[^\n]` / mixed classes stay false so those patterns keep full-scan.
fn hir_is_whitespace_atom(hir: &regex_syntax::hir::Hir) -> bool {
    use regex_syntax::hir::{Class, HirKind};
    match hir.kind() {
        HirKind::Literal(lit) => lit.0.iter().copied().all(is_ascii_ws_byte),
        HirKind::Class(Class::Bytes(cls)) => cls
            .ranges()
            .iter()
            .all(|r| (r.start()..=r.end()).all(is_ascii_ws_byte)),
        HirKind::Class(Class::Unicode(cls)) => cls.ranges().iter().all(|r| {
            let (s, e) = (r.start(), r.end());
            let span = (e as u32).saturating_sub(s as u32);
            span <= 32 && (s..=e).all(|c| c.is_ascii() && is_ascii_ws_byte(c as u8))
        }),
        HirKind::Capture(c) => hir_is_whitespace_atom(&c.sub),
        _ => false,
    }
}

/// How far a match can reach from any byte in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reach {
    /// What its bounded parts can consume in total, whitespace repetitions
    /// counted at [`UNBOUNDED_WS_CAP`].
    pub(crate) bytes: usize,
    /// Its unbounded repetitions that cannot consume a newline. Each ends on
    /// the line it began on, however long that line is.
    pub(crate) line_runs: usize,
}

/// A match with more line-bound repetitions than this is not windowed: every
/// one widens the window by a line and by [`Reach::bytes`] again.
const MAX_LINE_RUNS: usize = 4;

/// The [`Reach`] of `pattern`. `None` when a repetition is unbounded and can
/// cross lines through more than whitespace (`[\s\S]*`, `(?s).*`, `[^"]*`),
/// or a bound exceeds [`MAX_WINDOW_RADIUS`] or [`MAX_LINE_RUNS`].
/// ASCII-class assumption: each `Class` is one byte (the `compile_bytes_regex`
/// path).
fn match_reach(hir: &regex_syntax::hir::Hir) -> Option<Reach> {
    use regex_syntax::hir::HirKind;
    let bounded = |bytes: usize, line_runs: usize| {
        (bytes <= MAX_WINDOW_RADIUS && line_runs <= MAX_LINE_RUNS)
            .then_some(Reach { bytes, line_runs })
    };
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => bounded(0, 0),
        HirKind::Literal(lit) => bounded(lit.0.len(), 0),
        HirKind::Class(_) => bounded(1, 0),
        HirKind::Capture(c) => match_reach(&c.sub),
        HirKind::Concat(subs) => subs.iter().try_fold(
            Reach {
                bytes: 0,
                line_runs: 0,
            },
            |sum, s| {
                let part = match_reach(s)?;
                bounded(
                    sum.bytes.checked_add(part.bytes)?,
                    sum.line_runs + part.line_runs,
                )
            },
        ),
        HirKind::Alternation(subs) => subs.iter().try_fold(
            Reach {
                bytes: 0,
                line_runs: 0,
            },
            |max, s| {
                let part = match_reach(s)?;
                bounded(max.bytes.max(part.bytes), max.line_runs.max(part.line_runs))
            },
        ),
        HirKind::Repetition(r) => match r.max {
            Some(max) => {
                let part = match_reach(&r.sub)?;
                let max = max as usize;
                bounded(
                    part.bytes.checked_mul(max)?,
                    part.line_runs.checked_mul(max)?,
                )
            }
            None if hir_is_whitespace_atom(&r.sub) => {
                bounded(match_reach(&r.sub)?.bytes.checked_mul(UNBOUNDED_WS_CAP)?, 0)
            }
            None if !hir_can_match_newline(&r.sub) => bounded(0, 1),
            None => None,
        },
    }
}

/// Upper bound on bytes a match can consume. `None` if any repetition is
/// unbounded (except whitespace `\s*` / `[ \t]*`, capped at
/// [`UNBOUNDED_WS_CAP`]) or the bound exceeds [`MAX_WINDOW_RADIUS`].
#[cfg(test)]
pub(crate) fn bounded_consumed_bytes(pattern: &str) -> Option<usize> {
    match_reach(&parse_hir_like_engine(pattern)?)
        .filter(|reach| reach.line_runs == 0)
        .map(|reach| reach.bytes)
}

/// How to window one pattern around its atom hits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WindowShape {
    /// Widen each window to whole lines: the pattern has a line anchor, or
    /// cannot leave the line its atom is on.
    pub(crate) line: bool,
    /// A look-around reads one byte beyond the match.
    pub(crate) any_look: bool,
    /// See [`Reach::bytes`].
    pub(crate) radius: usize,
    /// See [`Reach::line_runs`].
    pub(crate) line_runs: usize,
}

/// Pattern-only part of [`windows_from_atom_hits`], or `None` when the
/// pattern must not be windowed. Memoized by pattern — the derivation parses
/// the regex to HIR, and it used to run on every evaluation of every
/// windowable rule (0.8 s of pool time on one 37 MB archive). Patterns are
/// rule-derived, so the map is bounded by the rule set.
fn window_shape(pattern: &str) -> Option<WindowShape> {
    use std::sync::RwLock;
    static MEMO: std::sync::LazyLock<RwLock<rustc_hash::FxHashMap<Box<str>, Option<WindowShape>>>> =
        std::sync::LazyLock::new(|| RwLock::new(rustc_hash::FxHashMap::default()));
    if let Some(hit) = MEMO.read().ok().and_then(|m| m.get(pattern).copied()) {
        return hit;
    }
    let computed = (|| {
        let hir = parse_hir_like_engine(pattern)?;
        let (abs, line, any_look) = look_info(&hir);
        if abs {
            return None;
        }
        // A pattern that cannot consume a newline never leaves its atom's
        // line, whatever its repetitions: that line is the whole window.
        if unbounded_reps_are_line_local(&hir) {
            return Some(WindowShape {
                line: true,
                any_look,
                radius: 0,
                line_runs: 0,
            });
        }
        let reach = match_reach(&hir)?;
        Some(WindowShape {
            line: line && reach.line_runs > 0,
            any_look,
            radius: reach.bytes,
            line_runs: reach.line_runs,
        })
    })();
    if let Ok(mut m) = MEMO.write() {
        m.insert(Box::from(pattern), computed);
    }
    computed
}

fn look_info(hir: &regex_syntax::hir::Hir) -> (bool, bool, bool) {
    use regex_syntax::hir::{HirKind, Look};
    match hir.kind() {
        HirKind::Look(look) => {
            // `\A` / `\z` only — `EndNoLF` is also used for `$` in some
            // encodings and must not disable windowing for line-anchored rules.
            let abs = matches!(look, Look::Start | Look::End);
            let line = matches!(
                look,
                Look::StartLF | Look::EndLF | Look::StartCRLF | Look::EndCRLF
            );
            (abs, line, true)
        }
        HirKind::Capture(c) => look_info(&c.sub),
        HirKind::Repetition(r) => look_info(&r.sub),
        HirKind::Concat(subs) => {
            let mut abs = false;
            let mut line = false;
            let mut any = false;
            for s in subs {
                let (a, l, y) = look_info(s);
                abs |= a;
                line |= l;
                any |= y;
            }
            (abs, line, any)
        }
        HirKind::Alternation(subs) => {
            // `(^|})...atom` is not file-anchored: only one branch is `\A`.
            // ORing abs here used to disable windowing for the CSS font-family
            // rule. Require every branch to be absolute before refusing.
            if subs.is_empty() {
                return (false, false, false);
            }
            let mut abs = true;
            let mut line = false;
            let mut any = false;
            for s in subs {
                let (a, l, y) = look_info(s);
                abs &= a;
                line |= l;
                any |= y;
            }
            (abs, line, any)
        }
        _ => (false, false, false),
    }
}

fn merge_spans(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if spans.len() <= 1 {
        return spans;
    }
    spans.sort_unstable_by_key(|s| s.0);
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (lo, hi) in spans {
        match out.last_mut() {
            Some((_, end)) if lo <= *end => {
                if hi > *end {
                    *end = hi;
                }
            }
            _ => out.push((lo, hi)),
        }
    }
    out
}

/// True when at least one recorded hit is a mandatory atom of `pattern`.
/// Used to refuse windowing an `unless:` regex around `if:` atom offsets.
pub(crate) fn hits_are_pattern_atoms(haystack: &[u8], hits: &[u32], pattern: &str) -> bool {
    let stripped_ci;
    let lookup = if let Some(rest) = pattern.strip_prefix("(?i)(?m)") {
        stripped_ci = format!("(?i){rest}");
        stripped_ci.as_str()
    } else if let Some(rest) = pattern.strip_prefix("(?m)") {
        rest
    } else {
        pattern
    };
    let check_atoms = |atoms: Option<&[(String, bool)]>| -> Option<bool> {
        let atoms = atoms?;
        for &off in hits {
            let o = off as usize;
            for (atom, ci) in atoms {
                let b = atom.as_bytes();
                let Some(slice) = haystack.get(o..o + b.len()) else {
                    continue;
                };
                let ok = if *ci || lookup.starts_with("(?i)") {
                    slice.eq_ignore_ascii_case(b)
                } else {
                    slice == b
                };
                if ok {
                    return Some(true);
                }
            }
        }
        Some(false)
    };
    if let Some(ok) =
        crate::capabilities::derivation_memo::with_mandatory_atom_set(lookup, check_atoms)
    {
        return ok;
    }
    if let Some(ok) =
        crate::capabilities::derivation_memo::with_extended_atom_set(lookup, check_atoms)
    {
        return ok;
    }
    let Some(prefix) = crate::capabilities::derivation_memo::prefix_literal(lookup) else {
        return false;
    };
    let b = prefix.as_bytes();
    let ci = lookup.starts_with("(?i)");
    hits.iter().any(|&off| {
        let o = off as usize;
        haystack.get(o..o + b.len()).is_some_and(|slice| {
            if ci {
                slice.eq_ignore_ascii_case(b)
            } else {
                slice == b
            }
        })
    })
}

/// Windows around gate-supplied atom hits, each holding every match that
/// contains its hit.
///
/// A match reaches at most [`Reach::bytes`] from its atom through its bounded
/// parts, and each of its [`Reach::line_runs`] carries it no further than the
/// end of a line. So the window grows by the bytes, then to the line's end,
/// once per run, and by the bytes once more; a line-anchored or line-bound
/// pattern is widened to whole lines.
///
/// `hits` are absolute starts in `haystack` (the file the gate already
/// scanned). Returns `None` when windowing is unsound or not profitable —
/// caller full-scans. Never walks the haystack looking for atoms.
pub(crate) fn windows_from_atom_hits(
    haystack: &[u8],
    hits: &[u32],
    pattern: &str,
    search_start: usize,
    search_end: usize,
) -> Option<Vec<(usize, usize)>> {
    let search_len = search_end.saturating_sub(search_start);
    if search_len < MIN_HAYSTACK_TO_WINDOW || hits.is_empty() {
        return None;
    }
    let shape = window_shape(pattern)?;
    let minified_delim = if (shape.line || shape.line_runs > 0) && search_len > 4096 {
        pattern_minified_delim(pattern)
    } else {
        None
    };
    let look_pad = usize::from(shape.any_look);
    let step = shape.radius + look_pad;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut covered = 0usize;
    // Hits arrive sorted, which bounds both line searches: forward, every
    // position from where the last search began to the line end it found
    // shares that end; backward, a window that reaches the previous one joins
    // it, so nothing before that window's end is searched. On a minified
    // bundle (lines of 5–100 KB, hundreds of hits per line) an unbounded
    // search per hit was quadratic (+9 s on one corpus).
    let mut known_end = (0usize, 0usize);
    let mut previous_hit = 0usize;
    let mut sorted = true;
    for &hit in hits {
        let hit = hit as usize;
        if hit < search_start || hit >= search_end {
            continue;
        }
        let in_order = hit >= previous_hit;
        sorted &= in_order;
        previous_hit = hit;
        let mut line_end = |from: usize| {
            if from >= search_end {
                return search_end;
            }
            if known_end.0 > from || from >= known_end.1 {
                let end = memchr::memchr(b'\n', &haystack[from..search_end])
                    .map_or(search_end, |n| from + n + 1);
                known_end = (from, end);
            }
            let end = known_end.1;
            if let Some(d) = minified_delim
                && end.saturating_sub(from) > 4096
                && let Some(pos) = memchr::memchr(d, &haystack[from..end])
            {
                return (from + pos + 1 + look_pad).min(end);
            }
            end
        };
        let mut hi = hit;
        for _ in 0..shape.line_runs {
            hi = line_end(hi.saturating_add(step).min(search_end));
        }
        hi = hi.saturating_add(step).min(search_end);
        if shape.line {
            hi = line_end(hi);
        }
        let floor = match spans.last() {
            Some(&(_, end)) if in_order => end.max(search_start),
            _ => search_start,
        };
        let line_start = |before: usize| {
            if before <= floor {
                return floor;
            }
            let nl =
                memchr::memrchr(b'\n', &haystack[floor..before]).map_or(floor, |n| floor + n + 1);
            if let Some(d) = minified_delim
                && before.saturating_sub(nl) > 4096
                && let Some(pos) = memchr::memrchr(d, &haystack[nl..before])
            {
                return (nl + pos).saturating_sub(look_pad).max(nl);
            }
            nl
        };
        let mut lo = hit;
        for _ in 0..shape.line_runs {
            lo = line_start(lo.saturating_sub(step).max(search_start));
        }
        lo = lo.saturating_sub(step).max(search_start);
        if shape.line {
            lo = line_start(lo);
        }
        match spans.last_mut() {
            Some((_, end)) if in_order && lo <= *end => {
                covered += hi.saturating_sub(*end);
                *end = hi.max(*end);
            }
            _ => {
                covered += hi.saturating_sub(lo);
                spans.push((lo, hi));
            }
        }
        if covered > search_len / 2 {
            return None;
        }
    }
    if spans.is_empty() {
        return None;
    }
    Some(if sorted { spans } else { merge_spans(spans) })
}

/// Coverage counters for `eval_raw`'s hit-window confirmation: how many
/// evaluations searched only gate-atom windows vs. the whole member, how many
/// bytes each mode walked, and why each full scan fell back. Logged from
/// `log_scan_stats` so a worker run ends with the aggregate; the counts are
/// what says whether widening the windowing (more offsets, more file types,
/// str-engine coverage) is worth the risk.
pub(crate) mod raw_window_stats {
    use std::sync::atomic::{AtomicU64, Ordering};
    pub(crate) static WINDOWED: AtomicU64 = AtomicU64::new(0);
    pub(crate) static WINDOWED_BYTES: AtomicU64 = AtomicU64::new(0);
    pub(crate) static FULL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static FULL_BYTES: AtomicU64 = AtomicU64::new(0);
    // fallback reasons for FULL
    pub(crate) static NOT_SOURCE_TYPE: AtomicU64 = AtomicU64::new(0);
    pub(crate) static NO_TRAIT_IDX: AtomicU64 = AtomicU64::new(0);
    pub(crate) static NO_ATOMS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static ATOM_MISMATCH: AtomicU64 = AtomicU64::new(0);
    pub(crate) static UNBOUNDED: AtomicU64 = AtomicU64::new(0);
    pub(crate) static STR_ENGINE: AtomicU64 = AtomicU64::new(0);
    // decoded-layer pass of `eval_text`: swept vs. skipped by the atom gate
    pub(crate) static DECODED_SWEPT: AtomicU64 = AtomicU64::new(0);
    pub(crate) static DECODED_SKIPPED: AtomicU64 = AtomicU64::new(0);
    // full-scan bytes attributed to the fallback reason recorded for the eval
    pub(crate) static NO_ATOMS_BYTES: AtomicU64 = AtomicU64::new(0);
    pub(crate) static UNBOUNDED_BYTES: AtomicU64 = AtomicU64::new(0);
    pub(crate) static OTHER_FULL_BYTES: AtomicU64 = AtomicU64::new(0);
    use std::cell::Cell;
    thread_local! {
        /// Reason recorded by the most recent `source_raw_windows` fallback on
        /// this thread, consumed by the byte accounting at the scan site.
        pub(crate) static LAST_REASON: Cell<u8> = const { Cell::new(0) };
    }

    fn stats_enabled() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| crate::env::flag("CLEAVE_PHASE_STATS"))
    }

    #[inline]
    pub(crate) fn bump(counter: &AtomicU64) {
        if stats_enabled() {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn add_bytes(counter: &AtomicU64, n: usize) {
        if stats_enabled() {
            counter.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
    pub(crate) fn log() {
        let w = WINDOWED.load(Ordering::Relaxed);
        let f = FULL.load(Ordering::Relaxed);
        if w + f == 0 {
            return;
        }
        tracing::info!(
            windowed = w,
            windowed_mb = WINDOWED_BYTES.load(Ordering::Relaxed) / (1 << 20),
            full = f,
            full_mb = FULL_BYTES.load(Ordering::Relaxed) / (1 << 20),
            no_atoms_mb = NO_ATOMS_BYTES.load(Ordering::Relaxed) / (1 << 20),
            unbounded_mb = UNBOUNDED_BYTES.load(Ordering::Relaxed) / (1 << 20),
            other_full_mb = OTHER_FULL_BYTES.load(Ordering::Relaxed) / (1 << 20),
            not_source_type = NOT_SOURCE_TYPE.load(Ordering::Relaxed),
            no_trait_idx = NO_TRAIT_IDX.load(Ordering::Relaxed),
            no_atoms = NO_ATOMS.load(Ordering::Relaxed),
            atom_mismatch = ATOM_MISMATCH.load(Ordering::Relaxed),
            unbounded = UNBOUNDED.load(Ordering::Relaxed),
            str_engine = STR_ENGINE.load(Ordering::Relaxed),
            decoded_swept = DECODED_SWEPT.load(Ordering::Relaxed),
            decoded_skipped = DECODED_SKIPPED.load(Ordering::Relaxed),
            "eval_raw window coverage"
        );
    }
}

/// `(entries, bytes, evictions, budget_bytes)` of the raw-bytes regex store.
pub(crate) fn bytes_regex_store_stats() -> (usize, usize, u64, usize) {
    BYTES_REGEX_CACHE.get().map_or((0, 0, 0, 0), |c| {
        let c = c.read();
        (c.len(), c.bytes(), c.evictions(), c.budget())
    })
}

/// Log compiled-regex store occupancy and churn. `*_evictions` near
/// `*_inserts` means the working set exceeds that store's byte budget and
/// engines recompile per use instead of being reused — the signature of
/// budget thrash on archive scans.
pub(crate) fn log_regex_cache_stats() {
    let uni = REGEX_CACHE.get().map_or(0, |c| c.read().len());
    let (bytes_len, bytes_bytes, bytes_inserts, bytes_evictions, bytes_replacements, bytes_budget) =
        BYTES_REGEX_CACHE.get().map_or((0, 0, 0, 0, 0, 0), |c| {
            let c = c.read();
            (
                c.len(),
                c.bytes(),
                c.inserts(),
                c.evictions(),
                c.replacements(),
                c.budget(),
            )
        });
    let (str_len, str_bytes, str_inserts, str_evictions, str_replacements, str_budget) =
        crate::composite_rules::condition::regex_store_stats();
    let scratch = crate::composite_rules::regex_scratch::duplication();
    let (scratch_bytes, scratch_budget) = crate::composite_rules::regex_scratch::usage();
    tracing::info!(
        retained_mb = scratch_bytes / (1 << 20),
        budget_mb = scratch_budget / (1 << 20),
        parked_regexes = scratch.regexes,
        parked_caches = scratch.caches,
        parked_mb = scratch.bytes / (1 << 20),
        one_each_mb = scratch.largest_bytes / (1 << 20),
        shared_regexes = scratch.shared_regexes,
        shared_caches = scratch.shared_caches,
        shared_mb = scratch.shared_bytes / (1 << 20),
        full_caches = scratch.full_caches,
        measured_mb = scratch.measured_bytes / (1 << 20),
        built = crate::composite_rules::regex_scratch::built(),
        "regex scratch stats"
    );
    tracing::info!(
        legacy_unicode_entries = uni,
        bytes_entries = bytes_len,
        bytes_mb = bytes_bytes / (1 << 20),
        bytes_budget_mb = bytes_budget / (1 << 20),
        bytes_inserts,
        bytes_evictions,
        bytes_replacements,
        str_entries = str_len,
        str_mb = str_bytes / (1 << 20),
        str_budget_mb = str_budget / (1 << 20),
        str_inserts,
        str_evictions,
        str_replacements,
        "regex cache stats"
    );
}

/// A scanner for an inline rule, bounded like the engine's own: a scan that
/// runs past the timeout fails instead of stalling the analysis.
#[must_use]
pub(crate) fn inline_scanner(rules: &yara_x::Rules) -> yara_x::Scanner<'_> {
    let mut scanner = yara_x::Scanner::new(rules);
    scanner.set_timeout(crate::yara_engine::SCAN_TIMEOUT);
    scanner.max_matches_per_pattern(crate::yara_engine::MAX_SCANNER_PATTERN_MATCHES);
    scanner
}

/// Borrow `binary_data[range]` as a UTF-8 `str` with **zero copy** when the
/// bytes are valid UTF-8 (the common case for source/text), allocating only for
/// genuinely invalid UTF-8 (lossy replacement, rare for raw-matched content).
///
/// This keeps a **single copy of the file in memory** — the raw bytes — instead
/// of also materializing an owned UTF-8 duplicate (and previously caching up to
/// 32 such duplicates per thread). `std::str::from_utf8` validation is SIMD-fast
/// and re-run per call; the borrow avoids the allocation that dominated peak RSS
/// on large files.
#[must_use]
pub(crate) fn utf8_view(binary_data: &[u8], range: (usize, usize)) -> std::borrow::Cow<'_, str> {
    let slice = &binary_data[range.0..range.1];
    match std::str::from_utf8(slice) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => std::borrow::Cow::Owned(String::from_utf8_lossy(slice).into_owned()),
    }
}

/// Reset per-file thread-local state between files.
///
/// Called once per file/archive member on the current thread (so under rayon it
/// must run inside the parallel context). Today this just clears the IP
/// validator's current-file id; it is intentionally cheap.
///
/// Does NOT touch the thread-local YARA scanner cache. That cache is a bounded
/// `LruCache` whose `Rules` live for the whole process, so its scanners never go
/// stale and it cannot grow past its bound. Clearing it per member forced a full
/// `Scanner::new()` (a wasmtime VM instantiation over ~500 rules) on the next
/// member and dominated archive scan time — the same mistake the AST query cache
/// note below records. Keep the scanners warm.
///
/// Does NOT touch the process-wide AST query cache. Those `tree_sitter::Query`
/// entries are keyed by `(FileType, query_str)` and never become stale — wiping
/// them between archive members forced every rayon worker to recompile the
/// same queries on the next member, which was the dominant hotspot after the
/// symbol-batch/UTF-8 experiments.
///
/// Does NOT touch the process-global regex caches — those are shared across all
/// threads and clearing them here would invalidate other workers' entries. Use
/// `clear_regex_caches()` from a single thread when memory pressure demands it.
pub fn clear_thread_local_caches() {
    crate::ip_validator::clear_cache();
}

/// Clear the process-global regex caches.
///
/// These caches are shared across all threads and can grow up to
/// `REGEX_CACHE_MAX_SIZE` entries (string mode) and 32,768 (raw-bytes mode;
/// see `BYTES_REGEX_CACHE_ENTRIES`) (compiled `Regex` / `regex::bytes::Regex`
/// values can run several MB apiece for complex patterns, putting the cap in the
/// tens of GB range). Once populated by a diverse pattern set they stay at the
/// cap indefinitely, which is the dominant steady-state leak for long-running
/// workers.
///
/// Call this from a single thread under memory pressure — other workers will
/// simply repopulate entries they still need on their next access.
pub fn clear_regex_caches() {
    if let Some(cache) = REGEX_CACHE.get() {
        cache.write().clear();
    }
    if let Some(cache) = BYTES_REGEX_CACHE.get() {
        cache.write().clear();
    }
    crate::composite_rules::condition::clear_cached_regex();
    crate::composite_rules::regex_scratch::clear_parked();
}

/// Build a regex with optional case insensitivity.
/// Results are cached globally for reuse across files.
pub(crate) fn build_regex(pattern: &str, case_insensitive: bool) -> anyhow::Result<Regex> {
    let cache = regex_cache();
    let key = (pattern.to_string(), case_insensitive);

    // Check cache with read lock using peek (no LRU promotion, no write needed)
    {
        let cache_guard = cache.read();
        if let Some(re) = cache_guard.peek(&key) {
            return Ok(re.clone());
        }
    }

    // Compile outside the lock. Multi-line is enabled so `^` / `$` line-anchor in
    // raw-text mode (source/manifests), matching the per-line semantic of
    // `text exact:`. Strings extracted from binaries contain no `\n`, so the
    // alternate anchors have nothing extra to match — behavior is unchanged there.
    let regex = {
        let mut builder = regex::RegexBuilder::new(pattern);
        builder.case_insensitive(case_insensitive);
        builder.multi_line(true);
        builder.dfa_size_limit(REGEX_DFA_CACHE_BYTES);
        builder.build()?
    };

    // Insert with write lock (LRU will evict oldest if at capacity)
    {
        let mut cache_guard = cache.write();
        cache_guard.put(key, regex.clone());
    }
    Ok(regex)
}

/// Truncate evidence string to max length for display.
#[must_use]
pub(crate) fn truncate_evidence(s: &str, max_len: usize) -> String {
    // Stop at the first char past the limit instead of counting every char:
    // callers hand this whole AST node spans (5 MB on a JSFuck bundle), and a
    // full count per node was 19% of that file's main-thread time.
    match s.char_indices().nth(max_len) {
        None => s.to_string(),
        Some((end, _)) => format!("{}...", &s[..end]),
    }
}

/// Render evidence for a substring match inside a containing string.
///
/// When the containing string is short, return it as-is. Otherwise return a
/// window of `context` chars on each side of the match, with leading/trailing
/// `…` to mark truncation. Byte offsets are snapped to UTF-8 char boundaries.
#[must_use]
pub(crate) fn match_window(
    source: &str,
    mat_start: usize,
    mat_end: usize,
    context: usize,
) -> String {
    // Short enough to show in full — no windowing needed. `nth` stops at the
    // limit instead of counting every char of a multi-megabyte source.
    if source.chars().nth(context * 2 + 40).is_none() {
        return source.to_string();
    }

    // Snap match bounds to char boundaries (Aho-Corasick gives byte offsets).
    let mut start = mat_start.min(source.len());
    while start > 0 && !source.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = mat_end.min(source.len());
    while end < source.len() && !source.is_char_boundary(end) {
        end += 1;
    }

    // Walk back `context` chars from the match start.
    let prefix_start = source[..start]
        .char_indices()
        .rev()
        .take(context)
        .last()
        .map(|(i, _)| i)
        .unwrap_or(start);
    let prefix_truncated = prefix_start > 0;

    // Walk forward `context` chars past the match end.
    let suffix_end = source[end..]
        .char_indices()
        .nth(context)
        .map(|(i, _)| end + i)
        .unwrap_or(source.len());
    let suffix_truncated = suffix_end < source.len();

    let mut out = String::with_capacity(suffix_end - prefix_start + 6);
    if prefix_truncated {
        out.push('…');
    }
    out.push_str(&source[prefix_start..suffix_end]);
    if suffix_truncated {
        out.push('…');
    }
    out
}

/// What a content condition matches: its `exact`/`substr`/`regex`/`word`
/// pattern as the rule wrote it, optionally case-insensitive. It borrows the
/// rule's own strings, so building one per evaluation copies nothing.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TextPattern<'a> {
    pub exact: Option<&'a String>,
    pub substr: Option<&'a String>,
    pub regex: Option<&'a String>,
    pub word: Option<&'a String>,
    pub case_insensitive: bool,
}

/// Parameters for location-constrained content evaluation.
#[derive(Debug, Clone, Default)]
pub(crate) struct ContentLocationParams {
    /// Binary section name constraint (e.g., ".text", "TEXT")
    pub section: Option<String>,
    /// Absolute file offset constraint (negative = from end of file)
    pub offset: Option<i64>,
    /// Absolute file offset range [start, end)
    pub offset_range: Option<(i64, Option<i64>)>,
    /// Offset relative to the section start
    pub section_offset: Option<i64>,
    /// Offset range relative to the section start
    pub section_offset_range: Option<(i64, Option<i64>)>,
    /// Architecture clamp range for fat/universal binaries.
    /// When set, the search is restricted to this byte range.
    pub arch_clamp: Option<(usize, usize)>,
}

/// Resolve the effective byte range for content search based on location constraints.
/// Returns (start, end) as absolute offsets into binary data.
/// When `arch_clamp` is set (fat/universal binaries), the result is intersected
/// with the architecture's byte range to prevent cross-slice false positives.
#[must_use]
pub(crate) fn resolve_effective_range<'a>(
    location: &ContentLocationParams,
    ctx: &crate::composite_rules::context::EvaluationContext<'a>,
) -> (usize, usize) {
    let file_size = ctx.binary_data.len();

    // Compute base range from location constraints
    let (base_start, base_end) = if location.section.is_none()
        && location.offset.is_none()
        && location.offset_range.is_none()
        && location.section_offset.is_none()
        && location.section_offset_range.is_none()
    {
        (0, file_size)
    } else if let Some(section_map) = ctx.section_map {
        if let Some((start, end)) = section_map.resolve_range(
            location.section.as_deref(),
            location.offset,
            location.offset_range,
            location.section_offset,
            location.section_offset_range,
        ) {
            (start as usize, end as usize)
        } else if location.section.is_some()
            || location.section_offset.is_some()
            || location.section_offset_range.is_some()
        {
            resolve_report_section_constraints(location, &ctx.report.sections)
        } else {
            resolve_offset_constraints(location, file_size)
        }
    } else if location.section.is_some()
        || location.section_offset.is_some()
        || location.section_offset_range.is_some()
    {
        resolve_report_section_constraints(location, &ctx.report.sections)
    } else {
        resolve_offset_constraints(location, file_size)
    };

    // Apply architecture clamp for fat/universal binaries
    if let Some((clamp_start, clamp_end)) = location.arch_clamp {
        (base_start.max(clamp_start), base_end.min(clamp_end))
    } else {
        (base_start, base_end)
    }
}

fn resolve_report_section_constraints(
    location: &ContentLocationParams,
    sections: &[crate::types::Section],
) -> (usize, usize) {
    let Some(section_name) = location.section.as_deref() else {
        return (0, 0);
    };

    let (base_start, base_end) = if section_name.eq_ignore_ascii_case("any") {
        let start = sections
            .iter()
            .filter_map(|section| section.offset.or(section.address))
            .min();
        let end = sections
            .iter()
            .filter_map(|section| {
                section
                    .offset
                    .or(section.address)
                    .map(|base| base.saturating_add(section.size))
            })
            .max();
        match (start, end) {
            (Some(start), Some(end)) if start < end => (start as usize, end as usize),
            _ => return (0, 0),
        }
    } else {
        let Some(section) = sections.iter().find(|section| {
            crate::composite_rules::section_map::SectionMap::section_matches(
                section.name.as_str(),
                section_name,
            )
        }) else {
            return (0, 0);
        };

        let Some(base_start) = section.offset.or(section.address).map(|v| v as usize) else {
            return (0, 0);
        };
        (base_start, base_start.saturating_add(section.size as usize))
    };

    if let Some(sec_off) = location.section_offset {
        let start = resolve_relative_offset(sec_off, base_start, base_end, false);
        return start
            .map(|start| (start, start.saturating_add(1)))
            .unwrap_or((0, 0));
    }

    if let Some((rel_start, rel_end)) = location.section_offset_range {
        let Some(start) = resolve_relative_offset(rel_start, base_start, base_end, false) else {
            return (0, 0);
        };
        let end = match rel_end {
            Some(rel_end) => {
                let Some(end) = resolve_relative_offset(rel_end, base_start, base_end, true) else {
                    return (0, 0);
                };
                end
            }
            None => base_end,
        };
        return if start < end { (start, end) } else { (0, 0) };
    }

    (base_start, base_end)
}

/// Resolve absolute offset constraints without SectionMap.
fn resolve_offset_constraints(
    location: &ContentLocationParams,
    file_size: usize,
) -> (usize, usize) {
    if location.section.is_some()
        || location.section_offset.is_some()
        || location.section_offset_range.is_some()
    {
        return (0, 0);
    }

    match (location.offset, &location.offset_range) {
        (Some(off), None) => {
            let resolved = if off < 0 {
                (file_size as i64 + off).max(0) as usize
            } else {
                off as usize
            };
            (resolved, (resolved + 1).min(file_size))
        }
        (None, Some((start, end_opt))) => {
            let file_size_i64 = file_size as i64;
            let resolved_start = if *start < 0 {
                (file_size_i64 + *start).max(0) as usize
            } else {
                *start as usize
            };
            let resolved_end = match end_opt {
                Some(end) if *end < 0 => (file_size_i64 + *end).max(0) as usize,
                Some(end) => *end as usize,
                None => file_size,
            };
            (resolved_start, resolved_end)
        }
        _ => (0, file_size),
    }
}

fn resolve_relative_offset(
    offset: i64,
    base_start: usize,
    base_end: usize,
    allow_end: bool,
) -> Option<usize> {
    let base_size = base_end.saturating_sub(base_start);
    let abs_rel_offset = if offset >= 0 {
        offset as usize
    } else {
        base_size.checked_sub(offset.unsigned_abs() as usize)?
    };

    if allow_end {
        (abs_rel_offset <= base_size).then_some(base_start + abs_rel_offset)
    } else if abs_rel_offset < base_size {
        Some(base_start + abs_rel_offset)
    } else {
        None
    }
}

/// Resolve effective range as Option for string offset filtering.
/// Returns None if no location constraints (no filtering needed).
#[must_use]
pub(crate) fn resolve_effective_range_opt<'a>(
    location: &ContentLocationParams,
    ctx: &crate::composite_rules::context::EvaluationContext<'a>,
) -> Option<(u64, u64)> {
    // If no location constraints, return None (no filtering)
    if location.section.is_none()
        && location.offset.is_none()
        && location.offset_range.is_none()
        && location.section_offset.is_none()
        && location.section_offset_range.is_none()
    {
        return None;
    }

    let (start, end) = resolve_effective_range(location, ctx);
    Some((start as u64, end as u64))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod mandatory_atom_set_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod mandatory_atom_set_probe;

#[cfg(test)]
mod window_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod window_shape_probe;
