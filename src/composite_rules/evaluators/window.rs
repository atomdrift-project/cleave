//! Atom-hit windowing for raw/text regex confirmation and its coverage counters.

use super::atom_extract::parse_hir_like_engine;

/// Don't window haystacks this small: offset recording plus tiny windows
/// costs more than it saves. 256 B is large enough for bounded-pattern windows to beat a
/// full `eval_raw` scan on 256 B–1 KiB JS stubs, and small enough that
/// 100-byte files still full-scan. Pair with `find_matches_detailed`: do
/// not record offsets below this floor.
pub(crate) const MIN_HAYSTACK_TO_WINDOW: usize = 256;
/// Patterns whose match can exceed this stay full-scan (windowing is pointless).
pub(super) const MAX_WINDOW_RADIUS: usize = 8192;
/// Upper bound used only for window radius when a repetition is `\s*` / `[ \t]*`
/// with no explicit max. Real matches with more than this many whitespace bytes
/// between tokens would FN; trait authors write `\s*` for formatting, not 256
/// spaces. `.*` / `[^\n]*` stay unbounded (full-scan).
pub(super) const UNBOUNDED_WS_CAP: usize = 256;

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
pub(super) fn hir_can_match_newline(hir: &regex_syntax::hir::Hir) -> bool {
    hir_can_match_byte(hir, b'\n')
}

/// Excluded statement/token delimiter for patterns without line anchors (`^`/`$`)
/// that cannot consume the delimiter anywhere in a match. Used on >64 KiB
/// minified single-line bundles so line-local token/identifier/URL patterns
/// bound at `;` / `"` / ` ` instead of widening across a multi-MB line.
pub(crate) fn minified_delim_of_hir(hir: &regex_syntax::hir::Hir) -> Option<u8> {
    let (abs, line, _) = look_info(hir);
    if abs || line {
        return None;
    }
    b";}{\"')(, \t"
        .iter()
        .copied()
        .find(|&d| !hir_can_match_byte(hir, d))
}

fn pattern_minified_delim(pattern: &str) -> Option<u8> {
    use std::sync::RwLock;
    static MEMO: std::sync::LazyLock<RwLock<rustc_hash::FxHashMap<Box<str>, Option<u8>>>> =
        std::sync::LazyLock::new(|| RwLock::new(rustc_hash::FxHashMap::default()));
    if let Some(hit) = MEMO.read().ok().and_then(|m| m.get(pattern).copied()) {
        return hit;
    }
    let computed = parse_hir_like_engine(pattern).and_then(|hir| minified_delim_of_hir(&hir));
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
pub(super) fn unbounded_reps_are_line_local(hir: &regex_syntax::hir::Hir) -> bool {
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
pub(crate) fn window_shape_of_hir(hir: &regex_syntax::hir::Hir) -> Option<WindowShape> {
    let (abs, line, any_look) = look_info(hir);
    if abs {
        return None;
    }
    // A pattern that cannot consume a newline never leaves its atom's
    // line, whatever its repetitions: that line is the whole window.
    if unbounded_reps_are_line_local(hir) {
        return Some(WindowShape {
            line: true,
            any_look,
            radius: 0,
            line_runs: 0,
        });
    }
    let reach = match_reach(hir)?;
    Some(WindowShape {
        line: line && reach.line_runs > 0,
        any_look,
        radius: reach.bytes,
        line_runs: reach.line_runs,
    })
}

pub(super) fn window_shape(pattern: &str) -> Option<WindowShape> {
    use std::sync::RwLock;
    static MEMO: std::sync::LazyLock<RwLock<rustc_hash::FxHashMap<Box<str>, Option<WindowShape>>>> =
        std::sync::LazyLock::new(|| RwLock::new(rustc_hash::FxHashMap::default()));
    if let Some(hit) = MEMO.read().ok().and_then(|m| m.get(pattern).copied()) {
        return hit;
    }
    let computed = parse_hir_like_engine(pattern).and_then(|hir| window_shape_of_hir(&hir));
    if let Ok(mut m) = MEMO.write() {
        m.insert(Box::from(pattern), computed);
    }
    computed
}

pub(super) fn look_info(hir: &regex_syntax::hir::Hir) -> (bool, bool, bool) {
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

pub(super) fn merge_spans(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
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

/// Compute the atom list used to check whether gate-recorded offsets belong to
/// `(pattern, case_insensitive)`. Cached once per compiled [`super::LeanRegex`].
pub(crate) fn compute_window_atoms(
    pattern: &str,
    case_insensitive: bool,
) -> Option<Box<[(Box<[u8]>, bool)]>> {
    let ci_buf;
    let lookup = if case_insensitive && !pattern.starts_with("(?i)") {
        ci_buf = format!("(?i){pattern}");
        ci_buf.as_str()
    } else {
        pattern
    };
    let pat_ci = lookup.starts_with("(?i)");
    let convert = |atoms: Option<&[(String, bool)]>| -> Option<Box<[(Box<[u8]>, bool)]>> {
        let atoms = atoms?;
        let out: Vec<(Box<[u8]>, bool)> = atoms
            .iter()
            .map(|(a, ci)| (Box::from(a.as_bytes()), *ci || pat_ci))
            .collect();
        Some(out.into_boxed_slice())
    };
    if let Some(atoms) =
        crate::capabilities::derivation_memo::with_mandatory_atom_set(lookup, convert)
    {
        return Some(atoms);
    }
    if let Some(atoms) =
        crate::capabilities::derivation_memo::with_extended_atom_set(lookup, convert)
    {
        return Some(atoms);
    }
    let prefix = crate::capabilities::derivation_memo::prefix_literal(lookup)?;
    Some(vec![(Box::from(prefix.as_bytes()), pat_ci)].into_boxed_slice())
}

/// True when at least one recorded hit offset in `haystack` starts with one of
/// `atoms` (precomputed by [`compute_window_atoms`]).
pub(crate) fn hits_match_window_atoms(
    haystack: &[u8],
    hits: &[u32],
    atoms: &[(Box<[u8]>, bool)],
) -> bool {
    // Every recorded offset for an indexed trait starts at one of its own
    // mandatory atoms, so checking the first few hits distinguishes the
    // indexed `if:` regex from an `unless:` regex in O(1) instead of scanning
    // up to thousands of offsets on mismatch.
    for &off in hits.iter().take(2) {
        let o = off as usize;
        for (atom, ci) in atoms {
            let Some(slice) = haystack.get(o..o + atom.len()) else {
                continue;
            };
            let ok = if *ci {
                slice.eq_ignore_ascii_case(atom)
            } else {
                slice == &**atom
            };
            if ok {
                return true;
            }
        }
    }
    false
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
#[cfg(test)]
pub(crate) fn windows_from_atom_hits(
    haystack: &[u8],
    hits: &[u32],
    pattern: &str,
    search_start: usize,
    search_end: usize,
) -> Option<Vec<(usize, usize)>> {
    let shape = window_shape(pattern)?;
    let search_len = search_end.saturating_sub(search_start);
    let minified_delim = if (shape.line || shape.line_runs > 0) && search_len > 4096 {
        pattern_minified_delim(pattern)
    } else {
        None
    };
    let mut spans = Vec::new();
    windows_from_atom_hits_with_shape_into(
        haystack,
        hits,
        shape,
        minified_delim,
        search_start,
        search_end,
        &mut spans,
    )
    .then_some(spans)
}

/// Resolve window shape (from precomputed engine metadata when available, else
/// memoized HIR parse) and write merged spans into `spans`. Returns `true`
/// when windowing succeeded and `spans` is non-empty.
#[allow(clippy::too_many_arguments)]
pub(crate) fn windows_from_atom_hits_into(
    haystack: &[u8],
    hits: &[u32],
    pattern: &str,
    case_insensitive: bool,
    precomputed_shape: Option<Option<WindowShape>>,
    precomputed_delim: Option<u8>,
    search_start: usize,
    search_end: usize,
    spans: &mut Vec<(usize, usize)>,
) -> bool {
    let search_len = search_end.saturating_sub(search_start);
    if search_len < MIN_HAYSTACK_TO_WINDOW || hits.is_empty() {
        return false;
    }
    let (shape, minified_delim) = match precomputed_shape {
        Some(Some(shape)) => {
            let delim = if (shape.line || shape.line_runs > 0) && search_len > 4096 {
                precomputed_delim
            } else {
                None
            };
            (shape, delim)
        }
        Some(None) => return false,
        None => {
            let flagged =
                crate::composite_rules::condition::raw_regex_pattern(pattern, case_insensitive);
            let Some(shape) = window_shape(&flagged) else {
                return false;
            };
            let delim = if (shape.line || shape.line_runs > 0) && search_len > 4096 {
                pattern_minified_delim(&flagged)
            } else {
                None
            };
            (shape, delim)
        }
    };
    windows_from_atom_hits_with_shape_into(
        haystack,
        hits,
        shape,
        minified_delim,
        search_start,
        search_end,
        spans,
    )
}

fn windows_from_atom_hits_with_shape_into(
    haystack: &[u8],
    hits: &[u32],
    shape: WindowShape,
    minified_delim: Option<u8>,
    search_start: usize,
    search_end: usize,
    spans: &mut Vec<(usize, usize)>,
) -> bool {
    spans.clear();
    let search_len = search_end.saturating_sub(search_start);
    if search_len < MIN_HAYSTACK_TO_WINDOW || hits.is_empty() {
        return false;
    }
    let look_pad = usize::from(shape.any_look);
    let step = shape.radius + look_pad;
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
            spans.clear();
            return false;
        }
    }
    if spans.is_empty() {
        return false;
    }
    if !sorted {
        let merged = merge_spans(std::mem::take(spans));
        *spans = merged;
    }
    true
}

/// Coverage counters for `eval_raw`'s hit-window confirmation: how many
/// evaluations searched only gate-atom windows vs. the whole member, how many
/// bytes each mode walked, and why each full scan fell back. Logged from
/// `log_scan_stats` so a worker run ends with the aggregate; the counts are
/// what says whether widening the windowing (more offsets, more file types,
/// str-engine coverage) is worth the risk.
pub(crate) mod raw_window_stats {
    use std::cell::Cell;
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
