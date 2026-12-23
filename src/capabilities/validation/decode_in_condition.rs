//! `decode-in-condition`: inline YARA whose condition is itself a decoder,
//! looping over bytes it reads with `uint8()` and XORing or shifting them.
//!
//! YARA interprets such a condition one byte at a time, at every place the
//! rule's strings match, so the scanner does not compile these rules: one
//! that is still written this way matches nothing. What it looked for is to
//! be decoded once, by the string extractor or an unpacker, and matched as
//! it reads.

use super::helpers::find_line_number;
use super::query_length::each_leg;
use crate::composite_rules::{CompositeTrait, Condition, TraitDefinition};

/// Report every YARA `source:` that decodes in its condition, wherever a
/// rule lists it.
pub(crate) fn find_decoders_in_conditions(
    traits: &[TraitDefinition],
    composites: &[CompositeTrait],
    warnings: &mut Vec<String>,
) {
    each_leg(traits, composites, |kind, id, defined_in, place, leg| {
        let Condition::Yara { source, .. } = leg else {
            return;
        };
        if !crate::yara_engine::sources::decodes_in_condition(source) {
            return;
        }
        let file = defined_in.to_str().unwrap_or("unknown");
        let location = match find_line_number(file, id) {
            Some(line) => format!("{file}:{line}"),
            None => file.to_string(),
        };
        warnings.push(format!(
            "Decoder in a condition: {kind} '{id}' in {location} has a YARA `source:` in \
             `{place}` whose condition loops over bytes it reads and XORs or shifts them. \
             The scanner does not run it, so it matches nothing. Match the decoded text \
             with `type: encoded` (the string extractor decodes Base64, XOR and keystream \
             text), or have the stage rebuilt by an unpacker and match that."
        ));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warnings_for(source: &str) -> Vec<String> {
        let rule = TraitDefinition {
            id: "t".to_string(),
            r#if: Condition::Yara {
                source: source.to_string(),
                compiled: None,
                namespace: None,
            },
            ..Default::default()
        };
        let mut warnings = Vec::new();
        find_decoders_in_conditions(&[rule], &[], &mut warnings);
        warnings
    }

    #[test]
    fn a_decoder_over_the_file_is_reported_with_its_replacement() {
        let warnings = warnings_for(
            "rule r { condition: for any i in (0..filesize - 4): \
             (uint8(i) ^ uint8(i + 1) == 0x3c) }",
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("trait 't'"), "{}", warnings[0]);
        assert!(warnings[0].contains("type: encoded"), "{}", warnings[0]);
    }

    #[test]
    fn a_loop_that_only_compares_bytes_is_not() {
        let compare = "rule r { strings: $a = \"MZ\" condition: \
                       for any i in (1..#a): (uint16(@a[i] + 2) == 0x5a4d) }";
        assert!(warnings_for(compare).is_empty());
    }
}
