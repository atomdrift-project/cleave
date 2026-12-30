use super::*;
use crate::composite_rules::{Condition, EvaluationContext, TextQuery};
use crate::types::{AnalysisReport, TargetInfo};

#[test]
#[allow(clippy::expect_used)]
fn raw_regex_proximity_uses_later_calls_in_mapper() {
    let mut mapper = CapabilityMapper::empty();
    for (id, pattern) in [
        ("test::run", r"task\.(run|execute)\(\)"),
        ("test::remote", r"remote\.install\(\)"),
    ] {
        mapper.rules.push_trait(TraitDefinition {
            id: id.into(),
            desc: id.into(),
            r#if: Condition::Text(TextQuery {
                regex: Some(pattern.into()),
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    mapper
        .rules
        .push_composite(crate::composite_rules::CompositeTrait {
            id: "test::cluster".into(),
            all: Some(vec![
                Condition::Trait {
                    id: "test::run".into(),
                },
                Condition::Trait {
                    id: "test::remote".into(),
                },
            ]),
            near_bytes: Some(64),
            ..Default::default()
        });
    for (suffix, expected) in [
        ("remote.install(); task.run();", true),
        ("remote.install(); task.execute();", true),
        ("remote.install();", false),
    ] {
        let source = format!("{}{}{suffix}", "task.run();".repeat(40), " ".repeat(256));
        let mut report = AnalysisReport::new(TargetInfo {
            path: "bundle.js".into(),
            file_type: "javascript".into(),
            size_bytes: source.len() as u64,
            sha256: String::new(),
            architectures: None,
        });
        report.findings = mapper.evaluate_traits(&report, source.as_bytes());
        let ctx = EvaluationContext::new(
            &report,
            source.as_bytes(),
            RuleFileType::JavaScript,
            &[Platform::All],
            None,
            None,
        );
        let matched = mapper.rules.composite(0).evaluate(&ctx);
        assert_eq!(matched.is_some(), expected);
        if let Some(finding) = matched {
            for item in finding.evidence.iter().filter(|item| item.method == "raw") {
                assert_eq!(item.count, item.offsets.len());
                for offset in &item.offsets {
                    let offset =
                        usize::try_from(*offset).expect("test source offsets fit in usize");
                    assert_eq!(
                        &source.as_bytes()[offset..offset + item.value.len()],
                        item.value.as_bytes(),
                        "winning-window evidence must describe its actual match"
                    );
                }
            }
        }
    }
}

/// Evaluates `rev ∧ b85` under `near_bytes`/`near_lines` over a Python
/// `source`. With `whole_file_layer`, the report also carries a decoded
/// layer holding the whole file at offset 0 — what `unicode-escape`
/// extraction yields for a minified one-liner — so the text legs also
/// match inside that layer.
fn reverse_near_decode(
    source: &str,
    whole_file_layer: bool,
    near_bytes: Option<usize>,
    near_lines: Option<usize>,
) -> bool {
    let mut mapper = CapabilityMapper::empty();
    for (id, query) in [
        (
            "test::rev",
            TextQuery {
                regex: Some(r"\[::\s*-\s*1\]".into()),
                ..Default::default()
            },
        ),
        (
            "test::b85",
            TextQuery {
                substr: Some("b85decode".into()),
                ..Default::default()
            },
        ),
    ] {
        mapper.rules.push_trait(TraitDefinition {
            id: id.into(),
            desc: id.into(),
            r#if: Condition::Text(query),
            ..Default::default()
        });
    }
    mapper
        .rules
        .push_composite(crate::composite_rules::CompositeTrait {
            id: "test::rev-near-b85".into(),
            all: Some(vec![
                Condition::Trait {
                    id: "test::rev".into(),
                },
                Condition::Trait {
                    id: "test::b85".into(),
                },
            ]),
            near_bytes,
            near_lines,
            ..Default::default()
        });
    let mut report = AnalysisReport::new(TargetInfo {
        path: "x.py".into(),
        file_type: "python".into(),
        size_bytes: source.len() as u64,
        sha256: String::new(),
        architectures: None,
    });
    if whole_file_layer {
        report.strings.push(crate::types::StringInfo {
            value: source.into(),
            offset: Some(0),
            encoding: "utf8".into(),
            string_type: None,
            section: None,
            encoding_chain: vec!["unicode-escape".into()],
            fragments: None,
        });
    }
    report.findings = mapper.evaluate_traits(&report, source.as_bytes());
    let ctx = EvaluationContext::new(
        &report,
        source.as_bytes(),
        RuleFileType::Python,
        &[Platform::All],
        None,
        None,
    );
    mapper.rules.composite(0).evaluate(&ctx).is_some()
}

#[test]
fn near_bytes_measures_real_distance_on_one_long_line() {
    let pad = "x".repeat(400);
    let far = format!("import base64;a=base64.b85decode(s);{pad}b=s[::-1];print(a,b)\n");
    let near = format!("import base64;{pad}a=base64.b85decode(s[::-1]);print(a)\n");
    for layer in [false, true] {
        assert!(
            !reverse_near_decode(&far, layer, Some(16), None),
            "far-apart legs on one line must not satisfy near_bytes (layer={layer})"
        );
        assert!(
            reverse_near_decode(&near, layer, Some(16), None),
            "adjacent legs on one line must satisfy near_bytes (layer={layer})"
        );
    }
}

#[test]
fn near_lines_measures_real_distance_across_lines() {
    let far = format!(
        "import base64\na=base64.b85decode(s)\n{}b=s[::-1]\n",
        "y=1\n".repeat(50)
    );
    let near = format!("{}a=base64.b85decode(s)\nb=s[::-1]\n", "y=1\n".repeat(50));
    for layer in [false, true] {
        assert!(
            !reverse_near_decode(&far, layer, None, Some(3)),
            "legs 51 lines apart must not satisfy near_lines (layer={layer})"
        );
        assert!(
            reverse_near_decode(&near, layer, None, Some(3)),
            "legs on adjacent lines must satisfy near_lines (layer={layer})"
        );
        assert!(
            !reverse_near_decode(&far, layer, Some(16), None),
            "legs on distant lines must not satisfy near_bytes (layer={layer})"
        );
    }
}

/// A literal leg (`substr:`) whose first occurrence lies far outside the
/// window must still pair with a later occurrence inside it: proximity
/// reads every location, not just the first.
#[test]
fn near_lines_uses_later_occurrence_of_literal_leg() {
    let source = format!(
        "# uses b85decode below\n{}a=base64.b85decode(s[::-1])\n",
        "y=1\n".repeat(50)
    );
    assert!(
        reverse_near_decode(&source, false, None, Some(1)),
        "a later b85decode beside the reversal must satisfy near_lines"
    );
    assert!(
        reverse_near_decode(&source, false, Some(32), None),
        "a later b85decode beside the reversal must satisfy near_bytes"
    );
}
