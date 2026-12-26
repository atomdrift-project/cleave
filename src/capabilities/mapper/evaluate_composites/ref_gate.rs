//! Which composites a set of findings could satisfy, by required reference.

use crate::capabilities::indexes::TraitBitSet;

/// A composite with a required trait reference can only match after some
/// finding supplies that reference. Index one mandatory all-leg, or every
/// alternative when an any-clause consists entirely of references.
#[derive(Debug)]
pub(in crate::capabilities::mapper) struct CompositeRefGate {
    by_reference: rustc_hash::FxHashMap<String, Vec<usize>>,
    pub(super) unconditional: TraitBitSet,
}

/// The canonical table form of a [`CompositeRefGate`].
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct GateTable {
    pub(in crate::capabilities::mapper) by_reference: Vec<(String, Vec<usize>)>,
    pub(in crate::capabilities::mapper) unconditional: Vec<u64>,
}

impl CompositeRefGate {
    pub(in crate::capabilities::mapper) fn to_table(&self) -> GateTable {
        let mut by_reference: Vec<(String, Vec<usize>)> = self
            .by_reference
            .iter()
            .map(|(id, rules)| (id.clone(), rules.clone()))
            .collect();
        by_reference.sort_unstable();
        GateTable {
            by_reference,
            unconditional: self.unconditional.words().to_vec(),
        }
    }

    pub(in crate::capabilities::mapper) fn from_table(table: GateTable) -> Self {
        Self {
            by_reference: table.by_reference.into_iter().collect(),
            unconditional: TraitBitSet::from_words(table.unconditional),
        }
    }

    pub(in crate::capabilities::mapper) fn build(
        rules: &[crate::composite_rules::CompositeTrait],
    ) -> Self {
        use crate::composite_rules::Condition;
        let mut gate = Self {
            by_reference: Default::default(),
            unconditional: TraitBitSet::with_capacity(rules.len()),
        };
        for (idx, rule) in rules.iter().enumerate() {
            let mut register = |id: &str| {
                gate.by_reference
                    .entry(id.trim_end_matches('/').to_owned())
                    .or_default()
                    .push(idx);
            };
            if let Some(id) = rule.all.iter().flatten().find_map(|c| match c {
                Condition::Trait { id } => Some(id),
                _ => None,
            }) {
                register(id);
            } else if let Some(any) = &rule.any
                && !any.is_empty()
                && rule.needs.unwrap_or(1) > 0
                && any.iter().all(|c| matches!(c, Condition::Trait { .. }))
            {
                for c in any {
                    if let Condition::Trait { id } = c {
                        register(id);
                    }
                }
            } else {
                gate.unconditional.insert(idx);
            }
        }
        gate
    }

    /// [`Self::add`] for the id of every finding, once for each id.
    ///
    /// An id is one interned string, shared by every finding that carries
    /// it, so its address tells a repeat. A container's pooled findings
    /// repeat a few thousand ids hundreds of thousands of times, and each
    /// `add` looks up the id, its every directory prefix and its leaf: over
    /// a 10,400-member APK that was 44 ms of its two container passes.
    pub(super) fn add_all<'f>(
        &self,
        findings: impl IntoIterator<Item = &'f crate::types::Finding>,
        candidates: &mut TraitBitSet,
    ) {
        let mut added: rustc_hash::FxHashSet<*const u8> = rustc_hash::FxHashSet::default();
        for finding in findings {
            if added.insert(finding.id.as_ptr()) {
                self.add(&finding.id, candidates);
            }
        }
    }

    pub(super) fn add(&self, id: &str, candidates: &mut TraitBitSet) {
        let mut nominate = |reference: &str| {
            if let Some(rules) = self.by_reference.get(reference) {
                for &idx in rules {
                    candidates.insert(idx);
                }
            }
        };
        nominate(id);
        // eval_trait also accepts directory prefixes and bare leaf names.
        let mut leaf = 0;
        for i in memchr::memchr2_iter(b'/', b':', id.as_bytes()) {
            if id.as_bytes()[i] == b'/' {
                nominate(&id[..i]);
                leaf = i + 1;
            } else if id.as_bytes().get(i + 1) == Some(&b':') {
                nominate(&id[..i]);
                leaf = i + 2;
            }
        }
        if leaf != 0 {
            nominate(&id[leaf..]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite_rules::{CompositeTrait, Condition};

    #[test]
    fn nominates_exact_directory_and_leaf_references_and_ungated_rules() {
        let reference = |id: &str| Condition::Trait { id: id.to_owned() };
        let all = |id: &str| CompositeTrait {
            all: Some(vec![reference(id)]),
            ..Default::default()
        };
        let any = |needs| CompositeTrait {
            any: Some(vec![reference("a/b::other"), reference("secondary")]),
            needs: Some(needs),
            ..Default::default()
        };
        let gate = CompositeRefGate::build(&[
            all("a/b::leaf"),
            all("a/b/"),
            all("leaf"),
            all("a/b::missing"),
            any(1),
            any(0),
            CompositeTrait::default(),
        ]);
        let mut candidates = gate.unconditional.clone();
        gate.add("a/b::leaf", &mut candidates);
        assert_eq!(
            (0..7)
                .filter(|&i| candidates.contains(i))
                .collect::<Vec<_>>(),
            [0, 1, 2, 5, 6]
        );
        gate.add("other/path/secondary", &mut candidates);
        assert!(candidates.contains(4));
    }
}
