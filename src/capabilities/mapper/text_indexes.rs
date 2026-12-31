//! Which string and symbol indexes an evaluation reads: one file type's, or
//! the ones over every trait.

use super::{CapabilityMapper, MAX_TYPE_TEXT_INDEXES, RuleFileType, TextIndexes};
use std::sync::Arc;

impl CapabilityMapper {
    /// The string and symbol indexes for evaluating `file_type`: over just the
    /// traits that can apply to it when it is one of the first
    /// [`MAX_TYPE_TEXT_INDEXES`] types the process indexed, else over every
    /// trait, as for every type when a fan-out built that first
    /// ([`Self::warm_indexes`]). Either gives every applicable trait the same
    /// matches and evidence: searches are overlapping and caps are per
    /// trait, so no pattern shadows another.
    ///
    /// A type keeps the index it was given. An archive's two 40 MB libraries
    /// were indexed with its first members, and when a fifth member type
    /// appeared before they were evaluated they were read against every
    /// trait's patterns instead: 8% more instructions for the same matches,
    /// and which of the two it was depended on the order members finished.
    pub(in crate::capabilities) fn text_indexes(
        &self,
        file_type: RuleFileType,
    ) -> Arc<TextIndexes> {
        self.rules.note_file_type(file_type);
        let slot = {
            let by_type = self.text_indexes.by_type.read();
            if let Some(slot) = by_type.get(&file_type) {
                Some(Arc::clone(slot))
            } else if self.text_indexes.all.get().is_some()
                || by_type.len() >= MAX_TYPE_TEXT_INDEXES
            {
                None
            } else {
                drop(by_type);
                // The limit is read again under the write lock: of the types
                // that arrive together, only the first few are given a slot.
                let mut by_type = self.text_indexes.by_type.write();
                if by_type.len() < MAX_TYPE_TEXT_INDEXES || by_type.contains_key(&file_type) {
                    Some(Arc::clone(by_type.entry(file_type).or_default()))
                } else {
                    None
                }
            }
        };
        let Some(slot) = slot else {
            return self.all_text_indexes();
        };
        // Built with no lock held, and once: the workers that meet a type
        // together wait for one build (see `crate::build_once`).
        Arc::clone(crate::build_once::get_or_build(&slot, || {
            tracing::debug!(?file_type, "building one file type's text indexes");
            Arc::new(TextIndexes::build(&self.rules, &self.platforms, &|idx| {
                crate::composite_rules::FileType::rule_applies_to(
                    &self.rules.trait_def(idx).r#for,
                    file_type,
                )
            }))
        }))
    }

    /// The string and symbol indexes over every trait, built once: an
    /// archive's members reach their ninth type on every worker at once.
    pub(in crate::capabilities) fn all_text_indexes(&self) -> Arc<TextIndexes> {
        Arc::clone(crate::build_once::get_or_build(
            &self.text_indexes.all,
            || {
                tracing::debug!("building the text indexes over every trait");
                Arc::new(TextIndexes::build(&self.rules, &self.platforms, &|_| true))
            },
        ))
    }

    /// Whether any trait applicable to `file_type` (independent or dependent)
    /// is gated by `HexMatchIndex`. Skips whole-file binary hex AC sweeps on
    /// text/source formats that fell back to `all_text_indexes()`.
    pub(super) fn has_hex_traits(&self, file_type: RuleFileType) -> bool {
        self.trait_worklist(file_type, false)
            .hex_gated
            .words()
            .iter()
            .any(|&w| w != 0)
            || self
                .trait_worklist(file_type, true)
                .hex_gated
                .words()
                .iter()
                .any(|&w| w != 0)
    }

    /// Build the string and symbol indexes that evaluating a file of
    /// `file_type` (a report label, such as `elf`) reads, if nothing has yet.
    ///
    /// Only the first request for a type builds. An archive's two libraries
    /// begin together, and a second build beside the first gives nothing and
    /// takes the threads their strings are read on; whichever evaluates first
    /// still builds for itself when the index is not there yet.
    pub(crate) fn warm_text_indexes(&self, file_type: &str) {
        let file_type = self.detect_file_type(file_type);
        if self.text_indexes.warmed.lock().insert(file_type) {
            drop(self.text_indexes(file_type));
        }
    }
}
