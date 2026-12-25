//! A pattern that is one long run of a byte class, matched without an
//! automaton.

use regex_syntax::hir::{Class, Hir, HirKind};

/// A pattern of the shape `[class]{min,}`, optionally followed by
/// `[tail]{0,max}`: a run of at least `min` bytes of one class, then at most
/// `max` bytes of another the first does not hold. `[A-Za-z0-9+/]{2048,}={0,2}`
/// is one.
///
/// The automaton of such a pattern is `min` states long. The lazy DFA
/// outgrows its cache on it and the search falls back to simulating the
/// NFA, a state for each byte of the run so far: one 2,048-byte floor took
/// 1.8 s over a script that carries its payload as text, on the thread its
/// archive then waited for. A run is found by looking at one byte in `min`.
#[derive(Debug)]
pub(crate) struct ClassRun {
    class: ByteSet,
    min: usize,
    tail: Option<(ByteSet, usize)>,
}

/// The shortest floor worth leaving the automaton for; below it the lazy DFA
/// holds the whole pattern.
const MIN_RUN: usize = 32;

#[derive(Debug)]
struct ByteSet([bool; 256]);

impl ByteSet {
    /// The bytes `hir` matches, when it matches exactly one byte.
    fn of(hir: &Hir) -> Option<Self> {
        let mut set = [false; 256];
        let mut add = |first: u8, last: u8| {
            for slot in set
                .iter_mut()
                .take(usize::from(last) + 1)
                .skip(usize::from(first))
            {
                *slot = true;
            }
        };
        match hir.kind() {
            HirKind::Class(Class::Bytes(class)) => {
                for range in class.ranges() {
                    add(range.start(), range.end());
                }
            }
            // A codepoint class matches one byte only where it is ASCII.
            HirKind::Class(Class::Unicode(class)) => {
                for range in class.ranges() {
                    let first = u8::try_from(range.start()).ok().filter(u8::is_ascii)?;
                    let last = u8::try_from(range.end()).ok().filter(u8::is_ascii)?;
                    add(first, last);
                }
            }
            HirKind::Literal(literal) => match *literal.0 {
                [byte] => add(byte, byte),
                _ => return None,
            },
            _ => return None,
        }
        Some(Self(set))
    }

    fn has(&self, byte: u8) -> bool {
        self.0.get(usize::from(byte)).copied().unwrap_or(false)
    }
}

impl ClassRun {
    /// `hir` as a run, when it is one whose floor is long enough to be worth
    /// it. Only a greedy run is taken: a lazy one ends at its floor.
    pub(crate) fn of(hir: &Hir) -> Option<Self> {
        let (run, tail) = match hir.kind() {
            HirKind::Concat(parts) => match parts.as_slice() {
                [run, tail] => (run, Some(tail)),
                _ => return None,
            },
            _ => (hir, None),
        };
        let HirKind::Repetition(run) = run.kind() else {
            return None;
        };
        let min = usize::try_from(run.min).ok()?;
        if !run.greedy || run.max.is_some() || min < MIN_RUN {
            return None;
        }
        let class = ByteSet::of(&run.sub)?;
        let tail = match tail {
            None => None,
            Some(tail) => {
                let HirKind::Repetition(tail) = tail.kind() else {
                    return None;
                };
                let max = usize::try_from(tail.max?).ok()?;
                let set = ByteSet::of(&tail.sub)?;
                // A tail byte the run also takes would make where the run
                // ends a choice; with none, the run takes all it can.
                let shared = (0..=u8::MAX).any(|byte| set.has(byte) && class.has(byte));
                if !tail.greedy || tail.min != 0 || shared {
                    return None;
                }
                Some((set, max))
            }
        };
        Some(Self { class, min, tail })
    }

    /// The leftmost match within `range` of `haystack`, as the compiled
    /// pattern finds it: `(start, end)`.
    pub(crate) fn find(
        &self,
        haystack: &[u8],
        range: std::ops::Range<usize>,
    ) -> Option<(usize, usize)> {
        let hay = haystack.get(..range.end)?;
        let outside = |byte: &u8| !self.class.has(*byte);
        // No match starts before `start`.
        let mut start = range.start;
        loop {
            // The last byte of the floor, were the match to start here. A
            // byte outside the class rules out every start up to itself.
            let last = start.checked_add(self.min.saturating_sub(1))?;
            if outside(hay.get(last)?) {
                start = last + 1;
                continue;
            }
            if let Some(at) = hay.get(start..last)?.iter().rposition(outside) {
                start += at + 1;
                continue;
            }
            let rest = hay.get(last..)?;
            let mut end = last + rest.iter().position(outside).unwrap_or(rest.len());
            if let Some((tail, max)) = &self.tail {
                end += hay
                    .get(end..)?
                    .iter()
                    .take(*max)
                    .take_while(|&&byte| tail.has(byte))
                    .count();
            }
            return Some((start, end));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn parse(pattern: &str, insensitive: bool) -> Hir {
        regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .case_insensitive(insensitive)
            .build()
            .parse(pattern)
            .unwrap()
    }

    #[test]
    fn takes_only_long_greedy_runs_of_one_class() {
        for pattern in [
            "[A-Za-z0-9+/]{2048,}={0,2}",
            "[0-9A-Fa-f]{1024,}",
            r"(?-u:\x90{128,})",
            r"(?-u)[\x80-\xFF]{128,}",
            "[a-f]{32,}",
            "x{40,}[yz]{0,3}",
        ] {
            assert!(ClassRun::of(&parse(pattern, false)).is_some(), "{pattern}");
        }
        for pattern in [
            "[a-f]{31,}",           // below the floor worth taking
            "[a-f]{32,64}",         // bounded above
            "[a-f]{32,}?",          // lazy
            "[a-f]{32,}[a-z]{0,2}", // the tail shares bytes with the run
            "[a-f]{32,}={1,2}",     // the tail is required
            "[a-f]{32,}=*",         // the tail is unbounded
            "([a-f]{32,})",         // a group
            "^[a-f]{32,}",          // an anchor
            "[a-f]{32,}=",          // a literal after it
            "(ab){32,}",            // more than one byte a turn
            r"\b[a-f]{32,}",
        ] {
            assert!(ClassRun::of(&parse(pattern, false)).is_none(), "{pattern}");
        }
    }

    /// Every match of the run, in every span, is the engine's own.
    #[test]
    fn finds_what_the_engine_finds() {
        let cases = [
            ("[a-c]{32,}", false),
            ("[a-c]{32,}", true),
            ("[a-c]{40,}={0,2}", false),
            ("a{33,}[=.]{0,5}", false),
        ];
        // A fixed sequence of runs and breaks of every length about the floor.
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut haystacks: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".repeat(31),
            b"a".repeat(32),
            b"a".repeat(33),
            [b"b".repeat(40), b"==".to_vec()].concat(),
            [b"b".repeat(40), b"=====x".to_vec(), b"A".repeat(50)].concat(),
        ];
        for _ in 0..40 {
            let mut hay = Vec::new();
            while hay.len() < 600 {
                let run = usize::try_from(next() % 80).unwrap();
                let byte = *b"abcABC".get(usize::try_from(next() % 6).unwrap()).unwrap();
                hay.extend(std::iter::repeat_n(byte, run % 7 + 1));
                if next() % 3 == 0 {
                    hay.extend(std::iter::repeat_n(b'a', run));
                }
                hay.extend(b"=.x ".iter().take(usize::try_from(next() % 5).unwrap()));
            }
            haystacks.push(hay);
        }
        for (pattern, insensitive) in cases {
            let hir = parse(pattern, insensitive);
            let run = ClassRun::of(&hir).unwrap();
            let re = regex_automata::meta::Regex::builder()
                .build_from_hir(&hir)
                .unwrap();
            for hay in &haystacks {
                let spans = [
                    0..hay.len(),
                    hay.len().min(3)..hay.len(),
                    0..hay.len().saturating_sub(5),
                    hay.len() / 3..hay.len() - hay.len() / 4,
                ];
                for span in spans {
                    let mut at = span.start;
                    loop {
                        let input = regex_automata::Input::new(hay).span(at..span.end);
                        let theirs = re.search(&input).map(|m| (m.start(), m.end()));
                        let ours = run.find(hay, at..span.end);
                        assert_eq!(ours, theirs, "{pattern} from {at} in {span:?}");
                        match ours {
                            Some((_, end)) => at = end,
                            None => break,
                        }
                    }
                }
            }
        }
    }
}
