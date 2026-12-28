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
//!
//! A subset serves one file type speculatively. A point read of a rule it does
//! not hold, or work for a file type it does not cover, marks it
//! [`RuleStore::incomplete`]; whoever ran on it discards that run and runs
//! again on every rule.

use crate::capabilities::diff_rules::DiffRules;
use crate::composite_rules::{CompositeTrait, FileType, TraitDefinition};
use rayon::prelude::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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

    /// `held`, the rules at load-order indices `index` (ascending, each
    /// below `count`), out of `count` in all.
    fn some(held: Vec<T>, index: Vec<u32>, count: usize) -> Self {
        debug_assert_eq!(held.len(), index.len());
        let mut place = vec![ABSENT; count];
        for (at, &idx) in index.iter().enumerate() {
            place[idx as usize] = at as u32;
        }
        Self {
            held,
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
    /// The rules about a difference (see `capabilities::diff_rules`). A subset
    /// does not hold them.
    diff_rules: Arc<DiffRules>,
    /// Selectors for evidence a later diff can read. Subsets carry these too.
    diff_references: Option<Arc<super::TraitRefIndex>>,
    /// For a subset: the file types it holds every rule of.
    covers: Option<Vec<FileType>>,
    /// Set by a read the subset could not serve; shared by clones, which
    /// serve the same run, and by the run itself, which uses it as its
    /// cancellation flag so that it stops at once.
    incomplete: Arc<AtomicBool>,
}

/// What an unserved point read returns: inert, never evaluated for a result
/// anyone keeps, since the run that read it is run again.
static ABSENT_TRAIT: std::sync::LazyLock<TraitDefinition> =
    std::sync::LazyLock::new(TraitDefinition::default);
static ABSENT_COMPOSITE: std::sync::LazyLock<CompositeTrait> =
    std::sync::LazyLock::new(CompositeTrait::default);

impl RuleStore {
    /// A store holding every rule.
    pub(crate) fn new(traits: Vec<TraitDefinition>, composites: Vec<CompositeTrait>) -> Self {
        Self {
            traits: Rules::all(traits),
            composites: Rules::all(composites),
            diff_rules: Arc::default(),
            diff_references: None,
            covers: None,
            incomplete: Arc::default(),
        }
    }

    /// A store holding every rule the `covers` types can use: `traits` at
    /// load-order indices `trait_index` out of `trait_count`, and likewise
    /// composites. It sets `incomplete` when a run needs more.
    pub(crate) fn subset(
        covers: Vec<FileType>,
        (traits, trait_index, trait_count): (Vec<TraitDefinition>, Vec<u32>, usize),
        (composites, composite_index, composite_count): (Vec<CompositeTrait>, Vec<u32>, usize),
        incomplete: Arc<AtomicBool>,
    ) -> Self {
        Self {
            traits: Rules::some(traits, trait_index, trait_count),
            composites: Rules::some(composites, composite_index, composite_count),
            diff_rules: Arc::default(),
            diff_references: None,
            covers: Some(covers),
            incomplete,
        }
    }

    /// This store, holding `rules` about a difference too.
    pub(crate) fn with_diff_rules(self, rules: DiffRules) -> Self {
        let mut store = self.with_diff_references(&rules);
        store.diff_rules = Arc::new(rules);
        store
    }

    pub(super) fn with_diff_references(mut self, rules: &DiffRules) -> Self {
        let references = rules.report_references();
        self.diff_references =
            (!references.is_empty()).then(|| Arc::new(super::TraitRefIndex::build(references)));
        self
    }

    pub(super) fn diff_references_finding(&self, id: &str) -> bool {
        self.diff_references
            .as_ref()
            .is_some_and(|references| references.possibly_referenced(id))
    }

    /// The rules about a difference. Reading them marks a subset incomplete.
    pub(crate) fn diff_rules(&self) -> &DiffRules {
        if self.is_subset() {
            self.mark_incomplete("rules", &"about a difference");
        }
        &self.diff_rules
    }

    /// Whether this store holds one file type's rules only.
    pub(crate) fn is_subset(&self) -> bool {
        self.covers.is_some()
    }

    /// Whether a run on this subset needed a rule or file type it lacks, so
    /// its results must be discarded.
    pub(crate) fn incomplete(&self) -> bool {
        self.incomplete.load(Ordering::Relaxed)
    }

    fn mark_incomplete(&self, why: &str, what: &dyn std::fmt::Display) {
        if !self.incomplete.swap(true, Ordering::Relaxed) {
            tracing::debug!(covers = ?self.covers, %what, why, "rule subset cannot serve this run");
        }
    }

    /// Note that rules are being applied to `file_type`, which a subset must
    /// cover.
    pub(crate) fn note_file_type(&self, file_type: FileType) {
        if let Some(covers) = &self.covers
            && !covers.contains(&file_type)
        {
            self.mark_incomplete("file type", &format_args!("{file_type:?}"));
        }
    }

    /// The trait at `idx`. A subset that does not hold it marks itself
    /// incomplete and returns an inert rule.
    pub(crate) fn trait_def(&self, idx: usize) -> &TraitDefinition {
        self.traits.get(idx).unwrap_or_else(|| {
            self.mark_incomplete("trait", &idx);
            &ABSENT_TRAIT
        })
    }

    pub(crate) fn get_trait(&self, idx: usize) -> Option<&TraitDefinition> {
        self.traits.get(idx)
    }

    /// The composite at `idx`. A subset that does not hold it marks itself
    /// incomplete and returns an inert rule.
    pub(crate) fn composite(&self, idx: usize) -> &CompositeTrait {
        self.composites.get(idx).unwrap_or_else(|| {
            self.mark_incomplete("composite", &idx);
            &ABSENT_COMPOSITE
        })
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
            vec![FileType::Python],
            (vec![trait_def("b"), trait_def("d")], vec![1, 3], 5),
            (Vec::new(), Vec::new(), 0),
            Arc::default(),
        );
        assert_eq!(store.trait_count(), 5);
        assert_eq!(store.trait_def(3).id, "d");
        assert!(store.get_trait(0).is_none());
        assert!(store.get_trait(9).is_none());
        assert!(!store.incomplete(), "optional reads are not misses");
        let held: Vec<(usize, &str)> = store
            .loaded_traits()
            .map(|(idx, t)| (idx, t.id.as_str()))
            .collect();
        assert_eq!(held, [(1, "b"), (3, "d")]);
        let par: Vec<usize> = store.par_loaded_traits().map(|(idx, _)| idx).collect();
        assert_eq!(par, [1, 3]);
    }

    /// A read the subset cannot serve, or another file type, marks the run
    /// incomplete instead of panicking.
    #[test]
    fn unserved_reads_mark_a_subset_incomplete() {
        let store = RuleStore::subset(
            vec![FileType::Python],
            (vec![trait_def("b")], vec![1], 3),
            (Vec::new(), Vec::new(), 2),
            Arc::default(),
        );
        store.note_file_type(FileType::Python);
        assert!(!store.incomplete());
        assert_eq!(store.trait_def(0).id, "");
        assert!(store.incomplete());

        let other = RuleStore::subset(
            vec![FileType::Python],
            (Vec::new(), Vec::new(), 1),
            (Vec::new(), Vec::new(), 1),
            Arc::default(),
        );
        let _ = other.composite(0);
        assert!(other.incomplete());
        let typed = RuleStore::subset(
            vec![FileType::Python],
            (Vec::new(), Vec::new(), 0),
            (Vec::new(), Vec::new(), 0),
            Arc::default(),
        );
        typed.note_file_type(FileType::JavaScript);
        assert!(typed.incomplete());

        let full = RuleStore::new(vec![trait_def("a")], Vec::new());
        full.note_file_type(FileType::JavaScript);
        assert!(!full.incomplete());
    }
}
