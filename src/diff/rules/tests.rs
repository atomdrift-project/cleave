use super::*;
use crate::diff::{ScopeMask, diff_pair};
use crate::types::Unit;

fn unit(path: &str, sha: &str, metrics: &[(&str, f64)]) -> DiffUnit {
    DiffUnit {
        file_type: "javascript".to_owned(),
        sha: sha.to_owned(),
        filefacts_metrics: Some(metrics.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()),
        ..DiffUnit::empty(path.to_owned())
    }
}

/// The facts one changed file's rules read.
fn facts(old: Option<DiffUnit>, new: DiffUnit) -> AnalysisReport {
    let pair = UnitPair {
        path: new.path.clone(),
        old,
        new: Some(new),
    };
    let entry = diff_pair(&pair, ScopeMask::all(), 0);
    let summary = DiffSummary {
        files_changed: 2,
        files_added: 1,
        ..DiffSummary::default()
    };
    let release = Release {
        unit: Unit::Minor,
        steps: 2,
    };
    let pairs = [pair];
    let record = Change::of(&pairs, &summary, release).record(&pairs[0], &entry);
    record.unwrap().report
}

#[test]
fn a_record_holds_every_fact_a_rule_may_name() {
    let versioned = |sha, version, lines| {
        let mut unit = unit("a.js", sha, &[("text.lines", lines), ("file.size", 4.0)]);
        let mut identity = Identity::default();
        identity.version = Some(filefacts::Claim::claimed(version, "test"));
        unit.identity = Some(identity);
        unit
    };
    let report = facts(
        Some(versioned("1", "5.4.5", 10.0)),
        versioned("2", "5.6.0", 25.0),
    );
    let metrics = report.filefacts_metrics.as_ref().unwrap();
    for name in crate::capabilities::diff_rules::METRICS {
        assert!(metrics.contains_key(*name), "{name} is not recorded");
    }
    assert_eq!(metrics["delta.files_touched"], 3.0);
    assert_eq!(metrics["delta.old.text.lines"], 10.0);
    assert_eq!(metrics["delta.growth.text.lines"], 2.5);
    assert!(
        !metrics.contains_key("delta.old.file.size"),
        "it did not move"
    );
    let values = report.values_tree.as_ref().unwrap();
    for name in crate::capabilities::diff_rules::VALUES {
        let pointer = format!("/{}", name.replace('.', "/"));
        assert!(values.pointer(&pointer).is_some(), "{name} is not recorded");
    }
    assert_eq!(values["delta"]["unit"], "minor");
    assert_eq!(values["delta"]["status"], "changed");
    assert_eq!(values["delta"]["identity"], json!([]));
    assert_eq!(values["delta"]["old"]["identity"]["version"], "5.4.5");
    assert_eq!(values["delta"]["new"]["identity"]["version"], "5.6.0");
}

#[test]
fn an_added_file_has_no_old_measurements() {
    let report = facts(None, unit("a.js", "2", &[("text.lines", 25.0)]));
    let metrics = report.filefacts_metrics.as_ref().unwrap();
    assert!(
        !metrics
            .keys()
            .any(|k| k.starts_with(OLD) || k.starts_with(GROWTH))
    );
    let values = report.values_tree.as_ref().unwrap();
    assert_eq!(values["delta"]["status"], "added");
    assert!(values.pointer("/delta/old/identity/version").is_none());
    assert!(values.pointer("/delta/new/identity/version").is_none());
}

#[test]
fn an_added_file_is_held_against_the_removed_files_of_its_type() {
    let with = |path: &str, file_type: &str, id: &str| DiffUnit {
        file_type: file_type.to_owned(),
        findings: vec![Finding {
            id: id.into(),
            crit: Criticality::Notable,
            ..Finding::default()
        }],
        ..DiffUnit::empty(path.to_owned())
    };
    let pair = |old: Option<DiffUnit>, new: Option<DiffUnit>| UnitPair {
        path: String::new(),
        old,
        new,
    };
    let kept = || with("kept.js", "javascript", "x::kept");
    let pairs = [
        pair(Some(with("a.js", "javascript", "x::script")), None),
        pair(Some(with("a.py", "python", "x::python")), None),
        pair(Some(kept()), Some(kept())),
    ];
    let change = Change::of(&pairs, &DiffSummary::default(), Release::default());
    let ids = |old: Option<DiffUnit>| -> Vec<String> {
        let pair = pair(old, Some(unit("b.js", "1", &[])));
        let record = change.record(&pair, &diff_pair(&pair, ScopeMask::all(), 0));
        record
            .unwrap()
            .old
            .iter()
            .map(|finding| finding.id.to_string())
            .collect()
    };
    assert_eq!(ids(None), ["x::script"]);
    // A file that kept its name is held against itself alone.
    assert_eq!(ids(Some(kept())), ["x::kept"]);
}

/// A release changes its version and its signature's date; neither is news.
#[test]
fn a_new_version_from_the_same_signer_keeps_its_identity() {
    let signed = |version: &str, by: &str, at: &str| -> Identity {
        serde_json::from_value(json!({
            "name": {"value": "tool", "source": "t", "verified": false},
            "version": {"value": version, "source": "t", "verified": false},
            "signer": {"common_name": by, "signed_at": at, "source": "t"},
            "trust": "unsigned",
        }))
        .unwrap()
    };
    let old = signed("1.0", "Acme", "2026-01-01");
    assert!(identity_changes(Some(&old), Some(&signed("1.1", "Acme", "2026-02-01"))).is_empty());
    assert_eq!(
        identity_changes(Some(&old), Some(&signed("1.1", "Mallory", "2026-02-01"))),
        ["signer"]
    );
    assert!(identity_changes(None, Some(&old)).is_empty());
}
