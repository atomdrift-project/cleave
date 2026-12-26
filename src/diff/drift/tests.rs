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
    let common = release_metrics(&pairs, &summary, release);
    record(
        pairs[0].old.as_ref(),
        pairs[0].new.as_ref().unwrap(),
        &entry,
        &common,
        release,
    )
}

#[test]
fn a_record_holds_every_fact_a_rule_may_name() {
    let report = facts(
        Some(unit(
            "a.js",
            "1",
            &[("text.lines", 10.0), ("file.size", 4.0)],
        )),
        unit("a.js", "2", &[("text.lines", 25.0), ("file.size", 4.0)]),
    );
    let metrics = report.filefacts_metrics.as_ref().unwrap();
    for name in crate::capabilities::drift::METRICS {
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
    for name in crate::capabilities::drift::VALUES {
        let key = name.strip_prefix("delta.").unwrap();
        assert!(!values["delta"][key].is_null(), "{name} is not recorded");
    }
    assert_eq!(values["delta"]["unit"], "minor");
    assert_eq!(values["delta"]["status"], "changed");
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
    assert_eq!(
        report.values_tree.as_ref().unwrap()["delta"]["status"],
        "added"
    );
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
