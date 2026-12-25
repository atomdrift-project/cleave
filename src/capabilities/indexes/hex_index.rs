//! Prefilter index over `type: hex` (`Condition::Hex`) traits.
//!
//! Batches all `Condition::Hex` traits with a sound mandatory byte atom (or
//! alternation atom set) into a single Aho-Corasick sweep per file. Binary
//! formats (PE, ELF, Mach-O, data) carry hundreds of `type: hex` traits;
//! replacing hundreds of independent `memmem` full-file sweeps with one
//! Aho-Corasick pass skips ~95%+ of non-matching hex traits in O(1).

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

/// Whether a hex check's location pins it to a slice small enough that
/// sweeping the whole file for its atoms would do strictly more work than
/// the check itself (`offset`, a bounded `offset_range`, `section_offset*`).
///
/// A range from a fixed start to the end of the file (`offset_range:
/// [0, null]`, `[4096, null]`) pins nothing: left out of the gate, each such
/// trait swept the rest of every binary for itself. Across a 327-file folder
/// the 59 slowest of them spent 8 s that way, as much as every `section:`
/// hex trait together, and mostly for an atom the file does not hold. A
/// negative start counts from the end of the file, and is a slice.
fn pins_a_slice(
    offset: Option<i64>,
    offset_range: Option<(i64, Option<i64>)>,
    section_offset: bool,
) -> bool {
    let to_end_of_file = matches!(offset_range, Some((start, None)) if start >= 0);
    offset.is_some() || (offset_range.is_some() && !to_end_of_file) || section_offset
}

/// Index for fast batched `Condition::Hex` candidate gating.
#[derive(Clone, Default, Debug)]
pub(crate) struct HexMatchIndex {
    /// Case-sensitive byte-atom automaton.
    automaton: Option<AhoCorasick>,
    /// Pattern index -> trait indices whose mandatory atom set includes it.
    pattern_to_traits: Vec<Vec<usize>>,
    /// All on-platform `Condition::Hex` traits soundly gated by this index.
    indexed_traits: FxHashSet<usize>,
}

impl HexMatchIndex {
    /// Build index over on-platform `Condition::Hex` traits accepted by `keep`.
    /// `indexed_traits` records every on-platform gateable hex trait even when
    /// `keep` rejects it (matching `StringMatchIndex::build_filtered`).
    pub(crate) fn build_filtered(
        traits: &crate::capabilities::mapper::store::RuleStore,
        platforms: &[Platform],
        keep: &(dyn Fn(usize) -> bool + Sync),
    ) -> Self {
        let mut indexed_traits: FxHashSet<usize> = FxHashSet::default();
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut pattern_map: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
        let mut pattern_to_traits: Vec<Vec<usize>> = Vec::new();

        for (trait_idx, trait_def) in traits.loaded_traits() {
            if !platforms_intersect(&trait_def.platforms, platforms) {
                continue;
            }
            let Condition::Hex(q) = &trait_def.r#if else {
                continue;
            };
            if pins_a_slice(
                q.offset,
                q.offset_range,
                q.section_offset.is_some() || q.section_offset_range.is_some(),
            ) {
                continue;
            }
            let Some(atoms) =
                crate::composite_rules::evaluators::extract_hex_gate_atoms(&q.pattern)
            else {
                continue;
            };
            indexed_traits.insert(trait_idx);
            if !keep(trait_idx) {
                continue;
            }
            for atom in atoms {
                if let Some(&slot) = pattern_map.get(&atom) {
                    pattern_to_traits[slot].push(trait_idx);
                } else {
                    let slot = patterns.len();
                    pattern_map.insert(atom.clone(), slot);
                    patterns.push(atom);
                    pattern_to_traits.push(vec![trait_idx]);
                }
            }
        }

        let automaton = build_index_automaton(&patterns, false);
        Self {
            automaton,
            pattern_to_traits,
            indexed_traits,
        }
    }

    /// True if `trait_idx` is soundly gated by this index.
    #[inline]
    pub(crate) fn is_indexed_trait(&self, trait_idx: usize) -> bool {
        self.indexed_traits.contains(&trait_idx)
    }

    /// True if this file type has no hex patterns to scan.
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.automaton.is_none()
    }

    /// Return the set of indexed `Condition::Hex` trait indices that have at
    /// least one mandatory byte atom present in `data`.
    #[must_use]
    pub(crate) fn find_matches(&self, data: &[u8]) -> FxHashSet<usize> {
        FileTypeRegexSet::ac_first_occurrence_pass(
            self.automaton.as_ref(),
            &self.pattern_to_traits,
            data,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_range_to_the_end_of_the_file_is_gated() {
        assert!(!pins_a_slice(None, None, false));
        assert!(!pins_a_slice(None, Some((0, None)), false));
        assert!(!pins_a_slice(None, Some((4096, None)), false));
        assert!(pins_a_slice(None, Some((-1024, None)), false));
        assert!(pins_a_slice(None, Some((0, Some(512))), false));
        assert!(pins_a_slice(Some(0), None, false));
        assert!(pins_a_slice(None, Some((0, None)), true));
    }

    #[test]
    fn overlapping_hex_atoms_cross_chunk_boundaries() -> anyhow::Result<()> {
        let index = HexMatchIndex {
            automaton: Some(AhoCorasick::new(["abcde", "bcd", "absent"])?),
            pattern_to_traits: vec![vec![1, 2], vec![2, 3], vec![4]],
            ..Default::default()
        };
        let boundary = FileTypeRegexSet::AC_CHUNK_BYTES;
        let mut bytes = vec![0; 2 * boundary];
        bytes[boundary - 2..boundary + 3].copy_from_slice(b"abcde");
        assert_eq!(index.find_matches(&bytes), [1, 2, 3].into_iter().collect());
        assert!(index.find_matches(&[]).is_empty());
        Ok(())
    }
}
