//! The atoms of a raw-content set as one automaton, read once a file.
//!
//! A set gates its traits on six kinds of atom: the literal atoms of raw
//! patterns, words, and the substring atoms of text patterns, each
//! case-sensitive or not. As six automata they read every file six times,
//! and that was most of what the gate cost on a large binary. One automaton
//! that takes letters of either case holds them all: a case-sensitive atom it
//! reports is one only where the bytes are the atom's own.

use super::raw_index::{FileTypeRegexSet, OffsetRecorder, record_mapped};
use aho_corasick::AhoCorasick;
use rustc_hash::FxHashSet;

/// The kinds of atom, in the order their patterns stand in the automaton:
/// literal atoms, words and substring atoms, the case-sensitive ones of each
/// before the case-insensitive ones.
const KINDS: usize = 6;

/// What a sweep found.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Swept {
    /// The raw patterns with a literal atom in the content.
    pub(super) literals: FxHashSet<usize>,
    /// The traits with a word in the content, between word boundaries.
    pub(super) words: FxHashSet<usize>,
    /// The traits with a substring atom in the content.
    pub(super) substr: FxHashSet<usize>,
}

impl Swept {
    /// Where the atoms of `kind` are kept.
    fn of(&mut self, kind: usize) -> &mut FxHashSet<usize> {
        match kind / 2 {
            0 => &mut self.literals,
            1 => &mut self.words,
            _ => &mut self.substr,
        }
    }

    fn union(mut self, other: Self) -> Self {
        self.literals.extend(other.literals);
        self.words.extend(other.words);
        self.substr.extend(other.substr);
        self
    }
}

/// One automaton over every atom of a set.
#[derive(Clone)]
pub(super) struct Atoms {
    /// Takes letters of either case.
    automaton: AhoCorasick,
    /// What the atoms of each kind stand for: a literal atom for raw pattern
    /// indices, a word or a substring atom for trait indices.
    maps: [Vec<Vec<usize>>; KINDS],
    /// The automaton pattern each kind starts at.
    starts: [usize; KINDS],
    /// The bytes of each pattern that is case-sensitive, and none for the
    /// others.
    exact: Vec<Box<[u8]>>,
}

impl Atoms {
    /// The automaton over the atoms of each kind and what they stand for.
    /// `None` without an atom, or when the automaton does not build (logged
    /// where it is built).
    pub(super) fn build(kinds: [(Vec<String>, Vec<Vec<usize>>); KINDS]) -> Option<Self> {
        let patterns: Vec<&[u8]> = kinds
            .iter()
            .flat_map(|(atoms, _)| atoms.iter().map(String::as_bytes))
            .collect();
        let automaton = super::build_index_automaton(&patterns, true)?;
        let mut starts = [0; KINDS];
        let mut next = 0;
        for (start, (atoms, _)) in starts.iter_mut().zip(&kinds) {
            *start = next;
            next += atoms.len();
        }
        let exact = kinds
            .iter()
            .enumerate()
            .flat_map(|(kind, (atoms, _))| {
                atoms.iter().map(move |atom| {
                    if kind % 2 == 0 {
                        atom.as_bytes().into()
                    } else {
                        Box::default()
                    }
                })
            })
            .collect();
        Some(Self {
            automaton,
            maps: kinds.map(|(_, map)| map),
            starts,
            exact,
        })
    }

    /// The atoms in `content`. A large one is read in overlapping chunks
    /// side by side: what occurs is the union of what occurs in each.
    pub(super) fn sweep(&self, content: &[u8]) -> Swept {
        if content.len() >= 2 * FileTypeRegexSet::AC_CHUNK_BYTES
            && crate::rayon_nest::inner_work_parallel()
        {
            use rayon::prelude::*;
            let overlap = self.automaton.max_pattern_len().saturating_sub(1);
            return FileTypeRegexSet::ac_chunk_ranges(content.len(), overlap)
                .par_iter()
                .map(|&(lo, hi)| self.sweep_range(content, lo, hi))
                .reduce(Swept::default, Swept::union);
        }
        self.sweep_range(content, 0, content.len())
    }

    /// The atoms in `content[lo..hi]`. A word's boundaries are read from the
    /// whole content, so the edge of a range is none.
    fn sweep_range(&self, content: &[u8], lo: usize, hi: usize) -> Swept {
        let mut swept = Swept::default();
        // An atom is found once: its later matches are passed over, and
        // with every atom found there is nothing left to read for.
        let mut found = vec![0_u64; self.exact.len().div_ceil(64)];
        let mut left = self.exact.len();
        let range = content.get(lo..hi).unwrap_or_default();
        // Overlapping matches: an atom inside another's match (`.readdirSync`
        // in `fs.readdirSync`) is still an occurrence of its own.
        for mat in self.automaton.find_overlapping_iter(range) {
            let pattern = mat.pattern().as_usize();
            let (slot, bit) = (pattern >> 6, 1_u64 << (pattern & 63));
            if found[slot] & bit != 0 {
                continue;
            }
            let (kind, index) = self.locate(pattern);
            if !self.occurs(kind, pattern, content, lo + mat.start(), lo + mat.end()) {
                continue;
            }
            found[slot] |= bit;
            if let Some(mapped) = self.maps[kind].get(index) {
                swept.of(kind).extend(mapped);
            }
            left -= 1;
            if left == 0 {
                break;
            }
        }
        swept
    }

    /// [`Self::sweep`], with the start of each occurrence recorded for the
    /// traits it gates. `pattern_to_traits` names the traits of each raw
    /// pattern a literal atom stands for.
    ///
    /// The six kinds were six passes over the content, each recording after
    /// the one before, and how many offsets a trait is given before it is
    /// dropped depends on that order. So each kind records apart here, and
    /// `rec` takes them in the order of the passes.
    pub(super) fn sweep_recording(
        &self,
        content: &[u8],
        rec: &mut OffsetRecorder,
        pattern_to_traits: &[Vec<usize>],
    ) -> Swept {
        let mut swept = Swept::default();
        let slots = self.exact.len().div_ceil(64);
        // An atom whose traits take no more offsets is passed over.
        let (mut found, mut full) = (vec![0_u64; slots], vec![0_u64; slots]);
        let mut passes: [OffsetRecorder; KINDS] =
            std::array::from_fn(|_| OffsetRecorder::with_cap(rec.cap()));
        for mat in self.automaton.find_overlapping_iter(content) {
            let pattern = mat.pattern().as_usize();
            let (slot, bit) = (pattern >> 6, 1_u64 << (pattern & 63));
            if full[slot] & bit != 0 {
                continue;
            }
            let (kind, index) = self.locate(pattern);
            if !self.occurs(kind, pattern, content, mat.start(), mat.end()) {
                continue;
            }
            let Some(mapped) = self.maps[kind].get(index) else {
                full[slot] |= bit;
                continue;
            };
            if found[slot] & bit == 0 {
                found[slot] |= bit;
                swept.of(kind).extend(mapped);
            }
            let via = (kind < 2).then_some(pattern_to_traits);
            if record_mapped(&mut passes[kind], mapped, via, mat.start() as u32) {
                full[slot] |= bit;
            }
        }
        for pass in passes {
            rec.absorb(pass);
        }
        swept
    }

    /// The kind of `pattern` and its place among the atoms of that kind.
    fn locate(&self, pattern: usize) -> (usize, usize) {
        let kind = self
            .starts
            .iter()
            .rposition(|&start| start <= pattern)
            .unwrap_or(0);
        (kind, pattern - self.starts[kind])
    }

    /// Whether the automaton's match of `pattern` at `start..end` is an
    /// occurrence of the atom: in the atom's own letter case if it is
    /// case-sensitive, and with no word byte on either side if it is a word.
    fn occurs(
        &self,
        kind: usize,
        pattern: usize,
        content: &[u8],
        start: usize,
        end: usize,
    ) -> bool {
        let boundary =
            |byte: Option<&u8>| byte.is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
        (kind % 2 == 1 || content.get(start..end) == self.exact.get(pattern).map(|atom| &**atom))
            && (kind / 2 != 1
                || boundary(start.checked_sub(1).and_then(|before| content.get(before)))
                    && boundary(content.get(end)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::indexes::build_index_automaton;
    use crate::capabilities::indexes::raw_index::MAX_ATOM_OFFSETS;
    use anyhow::Context as _;

    type Kind = (Vec<String>, Vec<Vec<usize>>);

    /// Atoms that overlap, repeat across kinds and differ only by case, with
    /// traits and patterns shared between kinds.
    fn kinds() -> [Kind; KINDS] {
        let kind = |atoms: &[(&str, &[usize])]| -> Kind {
            atoms
                .iter()
                .map(|&(atom, mapped)| (atom.to_owned(), mapped.to_vec()))
                .unzip()
        };
        [
            kind(&[
                ("ab", &[0]),
                ("aB", &[1, 2]),
                ("Ab.", &[3]),
                ("b_a", &[0, 4]),
                ("zz", &[5]),
            ]),
            kind(&[("ab", &[6]), ("ba ", &[1]), ("a.a", &[7, 0])]),
            kind(&[("ab", &[10]), ("Ba", &[11, 12]), ("a", &[13])]),
            kind(&[("ab", &[10, 14]), ("b", &[15])]),
            kind(&[("aab", &[12]), ("B", &[16]), ("q", &[17])]),
            kind(&[("bb", &[18, 10]), ("ab", &[19])]),
        ]
    }

    fn built() -> anyhow::Result<Atoms> {
        Atoms::build(kinds()).context("the atoms build")
    }

    /// The traits of each raw pattern the literal atoms of [`kinds`] name.
    fn pattern_to_traits() -> Vec<Vec<usize>> {
        (0..8)
            .map(|pattern| vec![20 + pattern, 10 + pattern % 3])
            .collect()
    }

    /// Bytes of a small alphabet, so that atoms are dense: the same for the
    /// same `seed`.
    fn content(len: usize, alphabet: &[u8], mut seed: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                alphabet[(seed >> 33) as usize % alphabet.len()]
            })
            .collect()
    }

    fn contents() -> Vec<Vec<u8>> {
        let mut all = vec![
            Vec::new(),
            b"a".to_vec(),
            b"ab".to_vec(),
            b"AB aB.Ab._b_a ba a.a".to_vec(),
        ];
        for (seed, alphabet) in [&b"aAbB_ ."[..], b"ab", b"aB q", b"AB.z"]
            .into_iter()
            .enumerate()
        {
            for len in [7, 60, 900, 9000] {
                all.push(content(len, alphabet, seed as u64));
            }
        }
        all
    }

    /// The six automata the atoms were, each over its own kind.
    fn apart(kinds: &[Kind; KINDS]) -> Vec<Option<AhoCorasick>> {
        kinds
            .iter()
            .enumerate()
            .map(|(kind, (atoms, _))| build_index_automaton(atoms, kind % 2 == 1))
            .collect()
    }

    fn word_bounded(content: &[u8], start: usize, end: usize) -> bool {
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        (start == 0 || !word(content[start - 1])) && (end == content.len() || !word(content[end]))
    }

    /// The six passes as they were, each automaton over the content in turn.
    fn sweep_apart(kinds: &[Kind; KINDS], content: &[u8]) -> Swept {
        let mut swept = Swept::default();
        for (kind, automaton) in apart(kinds).iter().enumerate() {
            let Some(automaton) = automaton else { continue };
            for mat in automaton.find_overlapping_iter(content) {
                if kind / 2 != 1 || word_bounded(content, mat.start(), mat.end()) {
                    swept
                        .of(kind)
                        .extend(&kinds[kind].1[mat.pattern().as_usize()]);
                }
            }
        }
        swept
    }

    /// The six recording passes as they were, one after another into `rec`.
    fn record_apart(
        kinds: &[Kind; KINDS],
        content: &[u8],
        rec: &mut OffsetRecorder,
        pattern_to_traits: &[Vec<usize>],
    ) -> Swept {
        let mut swept = Swept::default();
        for (kind, automaton) in apart(kinds).iter().enumerate() {
            let Some(automaton) = automaton else { continue };
            let map = &kinds[kind].1;
            let mut full = vec![false; map.len()];
            for mat in automaton.find_overlapping_iter(content) {
                let pattern = mat.pattern().as_usize();
                if full[pattern] || kind / 2 == 1 && !word_bounded(content, mat.start(), mat.end())
                {
                    continue;
                }
                swept.of(kind).extend(&map[pattern]);
                let via = (kind < 2).then_some(pattern_to_traits);
                full[pattern] = record_mapped(rec, &map[pattern], via, mat.start() as u32);
            }
        }
        swept
    }

    #[test]
    fn one_sweep_finds_what_the_six_passes_found() -> anyhow::Result<()> {
        let kinds = kinds();
        let atoms = built()?;
        for content in contents() {
            let want = sweep_apart(&kinds, &content);
            assert_eq!(atoms.sweep(&content), want, "{}", content.escape_ascii());
            // Read in ranges that overlap by the longest atom less a byte,
            // as a large file is.
            for chunk in [1, 2, 5, 64] {
                let ranges = (0..content.len())
                    .step_by(chunk)
                    .map(|lo| (lo, (lo + chunk + 2).min(content.len())));
                let swept = ranges
                    .map(|(lo, hi)| atoms.sweep_range(&content, lo, hi))
                    .fold(Swept::default(), Swept::union);
                assert_eq!(swept, want, "in {chunk}s: {}", content.escape_ascii());
            }
        }
        Ok(())
    }

    #[test]
    fn one_sweep_records_what_the_six_passes_recorded() -> anyhow::Result<()> {
        let kinds = kinds();
        let atoms = built()?;
        let pattern_to_traits = pattern_to_traits();
        let (mut dropped, mut kept) = (0, 0);
        for content in contents() {
            let (mut got, mut want) = (
                OffsetRecorder::with_cap(MAX_ATOM_OFFSETS),
                OffsetRecorder::with_cap(MAX_ATOM_OFFSETS),
            );
            // Twice into the same recorder, as a second set of the same file
            // records after the first.
            for _ in 0..2 {
                let swept = atoms.sweep_recording(&content, &mut got, &pattern_to_traits);
                assert_eq!(
                    swept,
                    record_apart(&kinds, &content, &mut want, &pattern_to_traits),
                    "{}",
                    content.escape_ascii()
                );
                assert_eq!(got.map, want.map, "{}", content.escape_ascii());
                assert_eq!(
                    got.overflowed,
                    want.overflowed,
                    "{}",
                    content.escape_ascii()
                );
            }
            dropped += want.overflowed.len();
            kept += want
                .map
                .values()
                .filter(|offsets| offsets.len() > MAX_ATOM_OFFSETS / 2)
                .count();
        }
        // Traits on both sides of the limit were among them.
        assert!(dropped > 5 && kept > 5, "{dropped} dropped, {kept} nearly");
        Ok(())
    }

    #[test]
    fn an_atom_across_the_seam_of_two_chunks_is_found() -> anyhow::Result<()> {
        let atoms = built()?;
        let seam = FileTypeRegexSet::AC_CHUNK_BYTES;
        let mut content = vec![b' '; 2 * seam];
        content[seam - 1..seam + 2].copy_from_slice(b"Ab.");
        let swept = atoms.sweep(&content);
        // `Ab.` as itself, and as the `ab` of either case it holds.
        assert_eq!(swept.literals, [3, 6].into_iter().collect());
        assert_eq!(swept.words, [10, 14].into_iter().collect());
        assert_eq!(swept.substr, [19].into_iter().collect());
        Ok(())
    }
}
