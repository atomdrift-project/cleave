//! The mapper's rules, by load-order index.
//!
//! Every read of a rule goes through here, so that how rules are held can
//! change without touching their readers (PACK_PLAN phase 4). Two kinds of
//! read:
//! - [`RuleStore::trait_def`] / [`RuleStore::composite`]: one rule, by index.
//! - [`RuleStore::all_traits`] / [`RuleStore::all_composites`]: every rule.
//!   Each caller is a whole-set reader; one that only needs the rules of the
//!   file types being evaluated says so by not using these.

use crate::composite_rules::{CompositeTrait, TraitDefinition};

#[derive(Clone, Debug, Default)]
pub(crate) struct RuleStore {
    traits: Vec<TraitDefinition>,
    composites: Vec<CompositeTrait>,
}

impl RuleStore {
    pub(crate) fn new(traits: Vec<TraitDefinition>, composites: Vec<CompositeTrait>) -> Self {
        Self { traits, composites }
    }

    /// The trait at `idx`, which must be a valid index.
    pub(crate) fn trait_def(&self, idx: usize) -> &TraitDefinition {
        &self.traits[idx]
    }

    pub(crate) fn get_trait(&self, idx: usize) -> Option<&TraitDefinition> {
        self.traits.get(idx)
    }

    /// The composite at `idx`, which must be a valid index.
    pub(crate) fn composite(&self, idx: usize) -> &CompositeTrait {
        &self.composites[idx]
    }

    pub(crate) fn get_composite(&self, idx: usize) -> Option<&CompositeTrait> {
        self.composites.get(idx)
    }

    pub(crate) fn trait_count(&self) -> usize {
        self.traits.len()
    }

    pub(crate) fn composite_count(&self) -> usize {
        self.composites.len()
    }

    /// Every trait, in load order: a whole-set read (see the module docs).
    pub(crate) fn all_traits(&self) -> &[TraitDefinition] {
        &self.traits
    }

    /// Every composite, in load order: a whole-set read (see the module docs).
    pub(crate) fn all_composites(&self) -> &[CompositeTrait] {
        &self.composites
    }

    #[cfg(test)]
    pub(crate) fn push_trait(&mut self, rule: TraitDefinition) {
        self.traits.push(rule);
    }

    #[cfg(test)]
    pub(crate) fn push_composite(&mut self, rule: CompositeTrait) {
        self.composites.push(rule);
    }

    #[cfg(test)]
    pub(crate) fn set_composites(&mut self, rules: Vec<CompositeTrait>) {
        self.composites = rules;
    }
}
