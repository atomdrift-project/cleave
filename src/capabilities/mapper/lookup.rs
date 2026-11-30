//! Query methods for finding traits and getting counts.
//!
//! This module provides accessor methods for querying the loaded capabilities,
//! including trait/composite rule queries.

#[cfg(feature = "lint")]
use crate::composite_rules::CompositeTrait;
use crate::composite_rules::TraitDefinition;

impl super::CapabilityMapper {
    /// Get the number of loaded composite rules
    #[must_use]
    pub(crate) fn composite_rules_count(&self) -> usize {
        self.rules.composite_count()
    }

    /// Get a reference to the composite rules (for graph generation and analysis)
    #[must_use]
    #[cfg(feature = "lint")]
    pub(crate) fn composite_rules(&self) -> &[CompositeTrait] {
        self.rules.all_composites()
    }

    /// The analysis-cache revision every result this mapper produces must be
    /// stored under: the fingerprint of the traits it was loaded from, pinned
    /// at load. See [`CapabilityMapper::traits_revision`] for why a store must
    /// use this rather than re-reading the process-global traits scan.
    #[must_use]
    pub(crate) fn traits_revision(&self) -> i64 {
        self.traits_revision
    }

    /// Get the number of loaded trait definitions
    #[must_use]
    pub(crate) fn trait_definitions_count(&self) -> usize {
        self.rules.trait_count()
    }

    /// Get a reference to the trait definitions (for debugging/testing)
    #[must_use]
    pub(crate) fn trait_definitions(&self) -> &[TraitDefinition] {
        self.rules.all_traits()
    }

    /// Find a trait definition by ID
    #[must_use]
    #[cfg(feature = "lint")]
    pub(crate) fn find_trait(&self, id: &str) -> Option<&TraitDefinition> {
        self.trait_id_map
            .get(id)
            .map(|&idx| self.rules.trait_def(idx))
    }
}
