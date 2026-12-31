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

#[test]
fn an_existing_lockfile_version_requires_both_a_new_origin_and_a_new_pin() {
    let lockfile = |sha: &str, version: &str, resolved: &str, integrity: &str| DiffUnit {
        file_type: "package-lock.json".to_owned(),
        sha: sha.to_owned(),
        kv_flat: [
            ("packages.node_modules/tool.version", version),
            ("packages.node_modules/tool.resolved", resolved),
            ("packages.node_modules/tool.integrity", integrity),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), json!(value)))
        .collect(),
        ..DiffUnit::empty("package-lock.json".to_owned())
    };
    let hash = |byte| {
        use base64::Engine as _;
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode([byte; 64])
        )
    };
    let pin = hash(0);
    let replaced = hash(1);
    let registry = "https://registry.npmjs.org/tool/-/tool-1.0.0.tgz";
    let mirror = "https://mirror.example/tool-1.0.0.tgz";
    let old = || lockfile("a", "1.0.0", registry, &pin);
    let changes = |version, url, digest| {
        let report = facts(Some(old()), lockfile("b", version, url, digest));
        report.values_tree.unwrap()["delta"]["package_lock"]["origin_pin_changes"].clone()
    };
    assert_eq!(
        changes("1.0.0", mirror, &replaced),
        json!(["registry.npmjs.org -> mirror.example"])
    );
    assert_eq!(changes("1.0.1", mirror, &replaced), json!([]));
    assert_eq!(changes("1.0.0", mirror, &pin), json!([]));
    assert_eq!(changes("1.0.0", registry, &replaced), json!([]));
    assert_eq!(
        changes("1.0.0", mirror, pin.trim_end_matches('=')),
        json!([])
    );
    assert_eq!(changes("1.0.0", mirror, "not-an-integrity-pin"), json!([]));
}

#[test]
fn manifest_declarations_reach_only_the_resolved_diff_member() {
    use crate::diff::{pair_units, units_from_report};
    use crate::types::{FileAnalysis, FilefactsView, compact};

    let parsed = filefacts::OpenOptions::new()
        .path(std::path::Path::new("pyproject.toml"))
        .open(b"[build-system]\nbuild-backend = 'backend.module'\nbackend-path = ['src']\n");
    let manifest = FileAnalysis {
        path: "project!!srcdist/pyproject.toml".into(),
        file_type: "pyproject.toml".into(),
        filefacts: Some(FilefactsView {
            references: parsed.references().to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let packed = FileAnalysis {
        precompact_refs: Some(compact::refs_from_file(&manifest)),
        filefacts: None,
        ..manifest.clone()
    };
    let source = "pyproject.toml:build-system.build-backend";
    for manifest in [manifest, packed] {
        let mut report = AnalysisReport::new(TargetInfo::default());
        report.files = vec![
            manifest,
            FileAnalysis {
                path: "project!!srcdist/src/backend/module.py".into(),
                file_type: "python".into(),
                ..Default::default()
            },
            FileAnalysis {
                path: "project!!srcdist/tests/backend/module.py".into(),
                file_type: "python".into(),
                ..Default::default()
            },
        ];
        let pairs = pair_units(Vec::new(), units_from_report(&report, "<root>"));
        let change = Change::of(&pairs, &DiffSummary::default(), Release::default());
        for pair in &pairs {
            let entry = diff_pair(pair, ScopeMask::all(), 0);
            let record = change.record(pair, &entry).unwrap();
            let delta = &record.report.values_tree.unwrap()["delta"];
            if pair.path.ends_with("src/backend/module.py") {
                assert_eq!(delta["local_reference_sources"], json!([source]));
            } else {
                assert_eq!(delta["local_reference_sources"], json!([]), "{}", pair.path);
            }
        }
    }
}

#[test]
fn gained_severity_counts_each_new_id_once_and_no_id_the_old_side_had() {
    let with = |sha: &str, findings: &[(&str, Criticality)]| DiffUnit {
        findings: findings
            .iter()
            .map(|&(id, crit)| Finding {
                id: id.into(),
                crit,
                ..Finding::default()
            })
            .collect(),
        ..unit("a.js", sha, &[])
    };
    let report = facts(
        Some(with(
            "1",
            &[
                ("x::kept", Criticality::Hostile),
                ("x::graver", Criticality::Notable),
            ],
        )),
        with(
            "2",
            &[
                ("x::kept", Criticality::Hostile),
                // `gained` compares ids, so a graver finding is not a new one.
                ("x::graver", Criticality::Hostile),
                ("x::new", Criticality::Hostile),
                ("x::new", Criticality::Hostile),
                ("x::other", Criticality::Suspicious),
                ("x::weak", Criticality::Notable),
            ],
        ),
    );
    let metrics = report.filefacts_metrics.as_ref().unwrap();
    assert_eq!(metrics["delta.gained.hostile"], 1.0);
    assert_eq!(metrics["delta.gained.suspicious"], 1.0);
}
