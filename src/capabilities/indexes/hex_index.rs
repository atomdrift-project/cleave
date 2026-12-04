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
            // Pinned hex checks (`offset`, `offset_range`, `section_offset*`)
            // already inspect a tiny fixed slice in nanoseconds; scanning the
            // whole file for their atoms would do strictly more work.
            if q.offset.is_some()
                || q.offset_range.is_some()
                || q.section_offset.is_some()
                || q.section_offset_range.is_some()
            {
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
        let Some(ac) = self.automaton.as_ref() else {
            return FxHashSet::default();
        };
        if data.is_empty() {
            return FxHashSet::default();
        }
        let mut out = FxHashSet::default();
        let total = self.pattern_to_traits.len();
        let mut seen = vec![0u64; total.div_ceil(64)];
        let mut seen_count = 0usize;
        for mat in ac.find_overlapping_iter(data) {
            let idx = mat.pattern().as_usize();
            let word = &mut seen[idx >> 6];
            let bit = 1u64 << (idx & 63);
            if *word & bit == 0 {
                *word |= bit;
                seen_count += 1;
                if let Some(traits) = self.pattern_to_traits.get(idx) {
                    out.extend(traits.iter().copied());
                }
                if seen_count == total {
                    break;
                }
            }
        }
        out
    }
}
