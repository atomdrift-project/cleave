//! Regex HIR analysis and mandatory literal atom extraction for prefilter gates.

use super::byte_rank;

/// Smallest atom length worth using as a prefilter. Shorter literals occur too
/// often to be selective (too many candidate verifications). 3 is the floor the
/// symbol- and text-index gates already used.
const MIN_ATOM_LEN: usize = 3;

/// Widest any-of set worth gating on. Wider alternations gate poorly (one of
/// many common literals is nearly always present) and bloat the automaton.
const MAX_ATOM_SET: usize = 32;

pub(super) fn parse_hir_like_engine(pattern: &str) -> Option<regex_syntax::hir::Hir> {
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
pub(super) fn text_cannot_require_non_ascii(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    bytes.iter().all(|b| (0x20..0x7f).contains(b))
        && !bytes
            .windows(2)
            .any(|w| w[0] == b'\\' && matches!(w[1], b'x' | b'u' | b'U' | b'p' | b'P'))
        && !["[^", "[:^", "--", "&&", "~~"]
            .iter()
            .any(|op| pattern.contains(op))
}

pub(super) fn requires_non_ascii_parsed(pattern: &str) -> bool {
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
