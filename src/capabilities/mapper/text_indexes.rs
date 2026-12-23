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
        {
            let by_type = self.text_indexes.by_type.read();
            if let Some(hit) = by_type.get(&file_type) {
                return Arc::clone(hit);
            }
            if self.text_indexes.all.get().is_some() || by_type.len() >= MAX_TYPE_TEXT_INDEXES {
                drop(by_type);
                return self.all_text_indexes();
            }
        }
        // Built before any lock is taken, as in `match_indexes`: it fans out.
        tracing::debug!(?file_type, "building one file type's text indexes");
        let built = Arc::new(TextIndexes::build(&self.rules, &self.platforms, &|idx| {
            crate::composite_rules::FileType::rule_applies_to(
                &self.rules.trait_def(idx).r#for,
                file_type,
            )
        }));
        Arc::clone(
            self.text_indexes
                .by_type
                .write()
                .entry(file_type)
                .or_insert(built),
        )
    }

    /// The string and symbol indexes over every trait.
    pub(in crate::capabilities) fn all_text_indexes(&self) -> Arc<TextIndexes> {
        if let Some(all) = self.text_indexes.all.get() {
            return Arc::clone(all);
        }
        tracing::debug!("building the text indexes over every trait");
        let built = Arc::new(TextIndexes::build(&self.rules, &self.platforms, &|_| true));
        Arc::clone(self.text_indexes.all.get_or_init(|| built))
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
