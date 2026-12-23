//! `whole-file-hash`: inline YARA that digests the whole file, as
//! `hash.sha256(0, filesize)` does.
//!
//! To ask it, YARA reads every byte of every file the rule's `for:` covers,
//! and computes a digest the scanner already holds. `type: value` on
//! `file.sha256` asks the same question without reading anything.

use super::helpers::find_line_number;
use super::query_length::each_leg;
use crate::composite_rules::{CompositeTrait, Condition, TraitDefinition};

/// Report every YARA `source:` that digests the whole file, wherever a rule
/// lists it.
pub(crate) fn find_whole_file_hashes(
    traits: &[TraitDefinition],
    composites: &[CompositeTrait],
    warnings: &mut Vec<String>,
) {
    each_leg(traits, composites, |kind, id, defined_in, place, leg| {
        let Condition::Yara { source, .. } = leg else {
            return;
        };
        if !crate::yara_engine::sources::hashes_whole_file(source) {
            return;
        }
        let file = defined_in.to_str().unwrap_or("unknown");
        let location = match find_line_number(file, id) {
            Some(line) => format!("{file}:{line}"),
            None => file.to_string(),
        };
        warnings.push(format!(
            "Whole-file hash: {kind} '{id}' in {location} has a YARA `source:` in `{place}` \
             that digests the whole file. Name the file with `type: value`, \
             `path: file.sha256` and `exact:` (`regex:` for several digests): the scanner \
             already has that digest, and YARA reads every byte of every file the rule \
             covers to compute it again."
        ));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yara(source: &str) -> TraitDefinition {
        TraitDefinition {
            id: "t".to_string(),
            r#if: Condition::Yara {
                source: source.to_string(),
                compiled: None,
                namespace: None,
            },
            ..Default::default()
        }
    }

    fn warnings_for(source: &str) -> Vec<String> {
        let mut warnings = Vec::new();
        find_whole_file_hashes(&[yara(source)], &[], &mut warnings);
        warnings
    }

    #[test]
    fn a_digest_of_the_whole_file_is_reported_with_its_replacement() {
        let warnings =
            warnings_for(r#"import "hash" rule r { condition: hash.sha256(0, filesize) == "00" }"#);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("trait 't'"), "{}", warnings[0]);
        assert!(warnings[0].contains("path: file.sha256"), "{}", warnings[0]);
    }

    #[test]
    fn a_digest_of_part_of_the_file_is_not() {
        let part = r#"import "hash" rule r { condition: hash.md5(0, 4096) == "00" }"#;
        assert!(warnings_for(part).is_empty());
    }
}
