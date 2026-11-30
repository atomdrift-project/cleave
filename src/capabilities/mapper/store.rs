//! The mapper's rules, by load-order index.
//!
//! Every read of a rule goes through here, so that how rules are held can
//! change without touching their readers (PACK_PLAN phase 4). A store holds
//! every rule, or the subset one file type needs; either way rules keep their
//! load-order index, which bitsets, worklists and the whole-set tables use.
//! Three kinds of read:
//! - [`RuleStore::trait_def`] / [`RuleStore::composite`]: one rule, by index.
//!   On a subset store, a rule outside the subset is a bug.
//! - [`RuleStore::loaded_traits`] / [`RuleStore::loaded_composites`]: every
//!   rule held, with its index. Readers that serve only the file types being
//!   evaluated (match indexes, worklists, flags) use these.
//! - [`RuleStore::all_traits`] / [`RuleStore::all_composites`]: every rule.
//!   Whole-set readers; a subset store has these from tables instead.

use crate::composite_rules::{CompositeTrait, TraitDefinition};
use rayon::prelude::*;

/// Rules of one kind: every one, or a subset, each at its load-order index.
#[derive(Clone, Debug)]
struct Rules<T> {
    /// The rules held, in index order.
    held: Vec<T>,
    /// For a subset: each held rule's index, and for every index its place
    /// in `held` (`ABSENT` when not held). `None` when every rule is held.
    subset: Option<Subset>,
}

#[derive(Clone, Debug)]
struct Subset {
    index: Vec<u32>,
    place: Vec<u32>,
}

#[cfg(test)]
const ABSENT: u32 = u32::MAX;

impl<T> Default for Rules<T> {
    fn default() -> Self {
        Self {
            held: Vec::new(),
            subset: None,
        }
    }
}

impl<T> Rules<T> {
    fn all(held: Vec<T>) -> Self {
        Self { held, subset: None }
    }

    /// The rules in `held` (index, rule), ascending, out of `count` in all.
    #[cfg(test)]
    fn some(held: Vec<(usize, T)>, count: usize) -> Self {
        let mut place = vec![ABSENT; count];
        let mut index = Vec::with_capacity(held.len());
        let rules = held
            .into_iter()
            .enumerate()
            .map(|(at, (idx, rule))| {
                place[idx] = at as u32;
                index.push(idx as u32);
                rule
            })
            .collect();
        Self {
            held: rules,
            subset: Some(Subset { index, place }),
        }
    }

    fn place(&self, idx: usize) -> usize {
        match &self.subset {
            None => idx,
            Some(subset) => subset.place.get(idx).map_or(usize::MAX, |&p| p as usize),
        }
    }

    fn index_of(&self, at: usize) -> usize {
        self.subset.as_ref().map_or(at, |s| s.index[at] as usize)
    }

    fn get(&self, idx: usize) -> Option<&T> {
        self.held.get(self.place(idx))
    }

    fn count(&self) -> usize {
        self.subset
            .as_ref()
            .map_or(self.held.len(), |s| s.place.len())
    }

    fn loaded(&self) -> impl Iterator<Item = (usize, &T)> + '_ {
        self.held
            .iter()
            .enumerate()
            .map(|(at, rule)| (self.index_of(at), rule))
    }

    fn par_loaded(&self) -> impl IndexedParallelIterator<Item = (usize, &T)> + '_
    where
        T: Sync,
    {
        self.held
            .par_iter()
            .enumerate()
            .map(|(at, rule)| (self.index_of(at), rule))
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RuleStore {
    traits: Rules<TraitDefinition>,
    composites: Rules<CompositeTrait>,
}

impl RuleStore {
    /// A store holding every rule.
    pub(crate) fn new(traits: Vec<TraitDefinition>, composites: Vec<CompositeTrait>) -> Self {
        Self {
            traits: Rules::all(traits),
            composites: Rules::all(composites),
        }
    }

    /// A store holding the given rules, each `(index, rule)` in ascending
    /// index order, out of `trait_count` traits and `composite_count`
    /// composites.
    #[cfg(test)]
    pub(crate) fn subset(
        traits: Vec<(usize, TraitDefinition)>,
        trait_count: usize,
        composites: Vec<(usize, CompositeTrait)>,
        composite_count: usize,
    ) -> Self {
        Self {
            traits: Rules::some(traits, trait_count),
            composites: Rules::some(composites, composite_count),
        }
    }

    /// The trait at `idx`, which must be held.
    pub(crate) fn trait_def(&self, idx: usize) -> &TraitDefinition {
        &self.traits.held[self.traits.place(idx)]
    }

    pub(crate) fn get_trait(&self, idx: usize) -> Option<&TraitDefinition> {
        self.traits.get(idx)
    }

    /// The composite at `idx`, which must be held.
    pub(crate) fn composite(&self, idx: usize) -> &CompositeTrait {
        &self.composites.held[self.composites.place(idx)]
    }

    pub(crate) fn get_composite(&self, idx: usize) -> Option<&CompositeTrait> {
        self.composites.get(idx)
    }

    /// How many traits there are, held or not.
    pub(crate) fn trait_count(&self) -> usize {
        self.traits.count()
    }

    /// How many composites there are, held or not.
    pub(crate) fn composite_count(&self) -> usize {
        self.composites.count()
    }

    /// Every trait held, with its index.
    pub(crate) fn loaded_traits(&self) -> impl Iterator<Item = (usize, &TraitDefinition)> + '_ {
        self.traits.loaded()
    }

    /// [`Self::loaded_traits`] across the pool.
    pub(crate) fn par_loaded_traits(
        &self,
    ) -> impl IndexedParallelIterator<Item = (usize, &TraitDefinition)> + '_ {
        self.traits.par_loaded()
    }

    /// Every composite held, with its index.
    pub(crate) fn loaded_composites(&self) -> impl Iterator<Item = (usize, &CompositeTrait)> + '_ {
        self.composites.loaded()
    }

    /// Every trait, in load order: a whole-set read (see the module docs).
    pub(crate) fn all_traits(&self) -> &[TraitDefinition] {
        debug_assert!(self.traits.subset.is_none(), "whole-set read of a subset");
        &self.traits.held
    }

    /// Every composite, in load order: a whole-set read (see the module docs).
    pub(crate) fn all_composites(&self) -> &[CompositeTrait] {
        debug_assert!(
            self.composites.subset.is_none(),
            "whole-set read of a subset"
        );
        &self.composites.held
    }

    #[cfg(test)]
    pub(crate) fn push_trait(&mut self, rule: TraitDefinition) {
        self.traits.held.push(rule);
    }

    #[cfg(test)]
    pub(crate) fn push_composite(&mut self, rule: CompositeTrait) {
        self.composites.held.push(rule);
    }

    #[cfg(test)]
    pub(crate) fn set_composites(&mut self, rules: Vec<CompositeTrait>) {
        self.composites = Rules::all(rules);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trait_def(id: &str) -> TraitDefinition {
        TraitDefinition {
            id: id.into(),
            ..Default::default()
        }
    }

    /// A subset keeps every rule at its index, and counts the ones it does
    /// not hold.
    #[test]
    fn a_subset_keeps_indices() {
        let store = RuleStore::subset(
            vec![(1, trait_def("b")), (3, trait_def("d"))],
            5,
            Vec::new(),
            0,
        );
        assert_eq!(store.trait_count(), 5);
        assert_eq!(store.trait_def(3).id, "d");
        assert!(store.get_trait(0).is_none());
        assert!(store.get_trait(9).is_none());
        let held: Vec<(usize, &str)> = store
            .loaded_traits()
            .map(|(idx, t)| (idx, t.id.as_str()))
            .collect();
        assert_eq!(held, [(1, "b"), (3, "d")]);
        let par: Vec<usize> = store.par_loaded_traits().map(|(idx, _)| idx).collect();
        assert_eq!(par, [1, 3]);
    }
}
