use super::*;
use crate::capabilities::CapabilityMapper;
use crate::types::{Evidence, Istr, TargetInfo};

/// Ordinary traits on both sides of every test: two HTTP clients in one
/// directory, a launch, and an obfuscation.
const ORDINARY: &str = r#"
defaults: {for: [javascript], platforms: [all], crit: notable}
traits:
  - id: fetch
    desc: Calls fetch
    if: {type: text, substr: "fetch("}
  - id: axios
    desc: Calls axios
    if: {type: text, substr: "axios("}
"#;

fn rule_dir(rules: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in [
        ("micro-behaviors/net/http/client.yaml", ORDINARY),
        ("objectives/release/test.yaml", rules),
    ] {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    dir
}

fn mapper(rules: &str) -> (tempfile::TempDir, CapabilityMapper) {
    let dir = rule_dir(rules);
    let mapper = CapabilityMapper::from_directory_exact(
        dir.path(),
        crate::LoadOptions {
            full_validation: false,
            ..crate::LoadOptions::default()
        },
    )
    .unwrap();
    (dir, mapper)
}

fn finding(id: &str) -> Finding {
    Finding {
        id: id.into(),
        crit: Criticality::Notable,
        ..Finding::default()
    }
}

fn javascript() -> AnalysisReport {
    AnalysisReport::new(TargetInfo {
        file_type: "javascript".to_owned(),
        ..TargetInfo::default()
    })
}

/// What `rules` find when a file goes from the findings `old` to `new`.
fn judged(rules: &str, old: &[&str], new: &[&str], delta: &serde_json::Value) -> Vec<String> {
    let (_dir, mapper) = mapper(rules);
    let side = |ids: &[&str]| ids.iter().map(|id| finding(id)).collect::<Vec<_>>();
    let mut report = javascript();
    report.values_tree = Some(Box::new(serde_json::json!({ "delta": delta })));
    let (old, new) = (side(old), side(new));
    let record = Record {
        report,
        old: visible(&old),
        new: visible(&new),
    };
    mapper
        .rules
        .diff_rules()
        .evaluate(&record.context())
        .into_iter()
        .map(|f| format!("{}={:?}", f.id.rsplit_once("::").unwrap().1, f.crit))
        .collect()
}

const FETCH: &str = "micro-behaviors/net/http::fetch";
const AXIOS: &str = "micro-behaviors/net/http::axios";

#[test]
fn trait_cap_preserves_a_diff_only_reference() {
    use std::fmt::Write as _;

    let dir = rule_dir(
        r#"
composite_rules:
  - id: gains-fetch
    desc: File gains fetch
    for: [javascript]
    platforms: [all]
    crit: suspicious
    all: [{gained: "micro-behaviors/net/http::fetch"}]
"#,
    );
    let mut crowded = ORDINARY.to_owned();
    for index in 0..510 {
        writeln!(
            crowded,
            "  - id: a-{index:03}\n    desc: Independent observation\n    if: {{type: text, substr: filler-marker}}"
        )
        .unwrap();
    }
    std::fs::write(
        dir.path().join("micro-behaviors/net/http/client.yaml"),
        crowded,
    )
    .unwrap();
    let mapper = CapabilityMapper::from_directory_exact(
        dir.path(),
        crate::LoadOptions {
            full_validation: false,
            ..crate::LoadOptions::default()
        },
    )
    .unwrap();
    let findings = mapper.evaluate_traits(&javascript(), b"filler-marker; axios(); fetch();");
    assert_eq!(findings.len(), 500);
    assert!(findings.iter().any(|finding| finding.id == FETCH));
    assert!(findings.iter().all(|finding| finding.id != AXIOS));
}

const GAINS: &str = r#"
defaults: {for: [javascript], platforms: [all]}
composite_rules:
  - id: gains-client
    desc: File gains an HTTP client
    crit: suspicious
    all: [{gained: micro-behaviors/net/http}]
  - id: gains-fetch
    desc: File gains fetch
    crit: suspicious
    all: [{gained: "micro-behaviors/net/http::fetch"}]
  - id: loses-client
    desc: File loses its HTTP client
    crit: notable
    all: [{lost: micro-behaviors/net/http}]
"#;

#[test]
fn a_file_gains_what_only_its_new_side_matches() {
    let none = serde_json::json!({});
    assert_eq!(
        judged(GAINS, &[], &[FETCH], &none),
        ["gains-client=Suspicious", "gains-fetch=Suspicious"]
    );
    assert_eq!(
        judged(GAINS, &[FETCH], &[], &none),
        ["loses-client=Notable"]
    );
    assert!(judged(GAINS, &[FETCH], &[FETCH], &none).is_empty());
}

/// Files are paired by path, so a renamed one is a removal and an addition.
#[test]
fn a_renamed_file_gains_only_what_the_removed_ones_lacked() {
    const PLAIN: &str = "const plain = 1;\nmodule.exports = plain;\n";
    const FETCHES: &str = "const get = (u) => fetch(u);\nmodule.exports = get;\n";
    let (_rules, mapper) = mapper(GAINS);
    let mapper = std::sync::Arc::new(mapper);
    let options = crate::AnalysisOptions {
        yara: false,
        ..Default::default()
    };
    let gained = |old: &[(&str, &str)], new: &[(&str, &str)]| {
        let side = |files: &[(&str, &str)]| {
            let dir = tempfile::tempdir().unwrap();
            for (name, text) in files {
                std::fs::write(dir.path().join(name), text).unwrap();
            }
            dir
        };
        let (old, new) = (side(old), side(new));
        crate::diff::diff_paths_with_mapper(
            old.path(),
            new.path(),
            &options,
            crate::diff::ScopeMask::all(),
            0,
            &mapper,
        )
        .unwrap()
        .diff
        .unwrap()
        .files
        .iter()
        .flat_map(|file| &file.findings)
        .any(|finding| finding.id.ends_with("::gains-fetch"))
    };
    // Renamed, and edited on the way.
    let edited = format!("{FETCHES}// build 2\n");
    assert!(!gained(&[("a.js", FETCHES)], &[("b.js", &edited)]));
    // Added to a package that keeps its own file, even one that fetches.
    assert!(gained(
        &[("a.js", FETCHES)],
        &[("a.js", FETCHES), ("b.js", FETCHES)]
    ));
    // What was removed did not fetch.
    assert!(gained(&[("a.js", PLAIN)], &[("b.js", FETCHES)]));
}

#[test]
fn replacing_a_trait_with_its_sibling_is_a_gain() {
    assert_eq!(
        judged(GAINS, &[AXIOS], &[FETCH], &serde_json::json!({})),
        ["gains-client=Suspicious", "gains-fetch=Suspicious"]
    );
}

#[test]
fn directory_gains_keep_only_new_ids_and_their_evidence() {
    use crate::types::Evidence;
    let with_offset = |id, offset| Finding {
        evidence: vec![Evidence::default().with_offset(offset)],
        ..finding(id)
    };
    let old = [with_offset(FETCH, 5)];
    let new = [
        with_offset(FETCH, 8),
        with_offset("micro-behaviors/net/http-client::outside", 10),
        with_offset(AXIOS, 12),
        with_offset("micro-behaviors/net/http/wrapped::client", 20),
    ];
    let record = Record {
        report: javascript(),
        old: visible(&old),
        new: visible(&new),
    };
    let (_dir, mapper) = mapper(GAINS);
    let found = mapper.rules.diff_rules().evaluate(&record.context());
    assert_eq!(found.len(), 1, "{found:?}");
    let gained = &found[0];
    assert!(gained.id.ends_with("::gains-client"));
    assert_eq!(
        gained
            .trait_refs
            .iter()
            .map(Istr::as_str)
            .collect::<Vec<_>>(),
        [AXIOS, "micro-behaviors/net/http/wrapped::client"]
    );
    let mut offsets: Vec<u64> = gained
        .evidence
        .iter()
        .flat_map(|evidence| evidence.offsets.iter().copied())
        .collect();
    offsets.sort_unstable();
    assert_eq!(offsets, [12, 20]);
}

#[test]
fn directory_gains_only_depend_on_the_original_reports() {
    let rules = r#"
defaults: {for: [javascript], platforms: [all], crit: notable}
composite_rules:
  - id: observes-change
    desc: Record is a change
    unless: [{lost: "micro-behaviors/net/http::fetch"}]
    all: [{id: "micro-behaviors/net/http::fetch"}]
  - id: sees-new-release-trait
    desc: A new ordinary release trait appeared
    all: [{id: observes-change}, {gained: objectives/release}]
  - id: uses-gain
    desc: A new ordinary release trait appeared alongside a client
    all: [{id: sees-new-release-trait}, {id: "micro-behaviors/net/http::fetch"}]
"#;
    let delta = serde_json::json!({});
    assert_eq!(
        judged(rules, &[FETCH], &[FETCH], &delta),
        ["observes-change=Notable"]
    );
    assert_eq!(
        judged(
            rules,
            &[FETCH],
            &[FETCH, "objectives/release::ordinary-trait"],
            &delta
        ),
        [
            "observes-change=Notable",
            "sees-new-release-trait=Notable",
            "uses-gain=Notable"
        ]
    );
}

/// A package's findings are located in its members, and what is measured of
/// the change is located nowhere.
#[test]
fn a_measurement_joins_a_finding_located_in_a_package_member() {
    const RULES: &str = r#"
defaults: {for: [npm], platforms: [all], crit: suspicious}
traits:
  - id: hostile
    desc: Release gains a hostile finding
    if: {type: metrics, field: delta.gained.hostile, min: 1}
composite_rules:
  - id: gains-client
    desc: Release gains a client and a hostile finding
    all: [{id: hostile}, {gained: micro-behaviors/net/http}]
"#;
    let (_dir, mapper) = mapper(RULES);
    let mut client = finding(FETCH);
    client.evidence = vec![Evidence {
        location: Some("archive:package/index.js".to_owned()),
        ..Evidence::default()
    }];
    let mut report = AnalysisReport::new(TargetInfo {
        file_type: "npm".to_owned(),
        ..TargetInfo::default()
    });
    report.filefacts_metrics = Some([("delta.gained.hostile".to_owned(), 1.0)].into());
    let findings = [client];
    let record = Record {
        report,
        old: Vec::new(),
        new: visible(&findings),
    };
    let found = mapper.rules.diff_rules().evaluate(&record.context());
    assert!(
        found.iter().any(|f| f.id.ends_with("::gains-client")),
        "{found:?}"
    );
}

/// Without an old side to compare with, nothing is gained or lost.
#[test]
fn an_ordinary_context_gains_nothing() {
    let findings = [finding(FETCH)];
    let record = Record {
        report: javascript(),
        old: Vec::new(),
        new: visible(&findings),
    };
    let mut ctx = record.context();
    ctx.old_findings = None;
    let (_dir, mapper) = mapper(GAINS);
    assert!(mapper.rules.diff_rules().evaluate(&ctx).is_empty());
}

/// `z-context` sorts after the rules that name it, so evaluating in load
/// order would miss it: `unless:` and `downgrade:` must see what they cite.
#[test]
fn a_rule_is_evaluated_after_everything_it_cites() {
    const RULES: &str = r#"
defaults: {for: [javascript], platforms: [all]}
traits:
  - id: minor
    desc: Change is a minor release
    crit: component
    if: {type: value, path: delta.unit, exact: minor}
composite_rules:
  - id: a-lowered
    desc: File gains fetch
    crit: hostile
    all: [{gained: "micro-behaviors/net/http::fetch"}]
    downgrade: {any: [{id: z-context}]}
  - id: b-withheld
    desc: File gains fetch
    crit: suspicious
    all: [{gained: "micro-behaviors/net/http::fetch"}]
    unless: [{id: z-context}]
  - id: z-context
    desc: Release promises features
    crit: component
    all: [{id: minor}]
"#;
    let unit = |unit: &str| serde_json::json!({ "unit": unit });
    assert_eq!(
        judged(RULES, &[], &[FETCH], &unit("minor")),
        ["a-lowered=Suspicious"]
    );
    assert_eq!(
        judged(RULES, &[], &[FETCH], &unit("patch")),
        ["a-lowered=Hostile", "b-withheld=Suspicious"]
    );
}

/// What a rule reads makes it a diff rule, or citing one by id does. Naming
/// a directory that holds one does not.
#[test]
fn the_loader_sets_diff_rules_apart_by_what_they_read() {
    const RULES: &str = r#"
defaults: {for: [javascript], platforms: [all]}
traits:
  - id: small
    desc: Change touches one file
    crit: notable
    if: {type: metrics, field: delta.files_touched, max: 1}
composite_rules:
  - id: cites-small
    desc: Small change with fetch
    crit: notable
    all: [{id: small}, {id: "micro-behaviors/net/http::fetch"}]
  - id: ordinary
    desc: Names the directory only
    crit: notable
    all: [{id: objectives/release}, {id: "micro-behaviors/net/http::fetch"}]
"#;
    let (_dir, mapper) = mapper(RULES);
    let set_apart = mapper.rules.diff_rules();
    let ids = |rules: &[CompositeTrait]| rules.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
    assert_eq!(set_apart.traits[0].id, "objectives/release::small");
    assert_eq!(
        ids(&set_apart.composites),
        ["objectives/release::cites-small"]
    );
    assert_eq!(
        ids(mapper.rules.all_composites()),
        ["objectives/release::ordinary"]
    );
    assert!(
        mapper
            .rules
            .all_traits()
            .iter()
            .all(|t| !t.id.ends_with("::small"))
    );
}

#[test]
fn a_diff_rule_is_told_what_it_cannot_read() {
    fn problems_of(rules: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let mappings: crate::capabilities::models::TraitMappings =
            crate::yaml::from_str(rules).unwrap();
        drop(dir);
        let traits: Vec<TraitDefinition> = mappings
            .traits
            .into_iter()
            .map(|raw| TraitDefinition {
                id: raw.id,
                crit: Criticality::Baseline,
                r#if: raw.condition.unwrap(),
                ..Default::default()
            })
            .collect();
        let composites: Vec<CompositeTrait> = mappings
            .composite_rules
            .into_iter()
            .map(|raw| CompositeTrait {
                id: raw.id,
                all: raw.all,
                near_lines: raw.near_lines,
                ..Default::default()
            })
            .collect();
        problems(&traits, &composites, |field| field == "text.lines")
            .into_iter()
            .map(|p| {
                // Only a fact by a name not known here may be a newer build's.
                assert_eq!(p.unknown, p.problem.starts_with("no such"), "{p:?}");
                format!("{}: {}\n", p.id, p.problem)
            })
            .collect()
    }
    let clean = "traits:\n  - {id: a, desc: d, if: {type: metrics, field: delta.growth.text.lines, min: 2}}\n";
    assert_eq!(problems_of(clean), "");
    for (rules, says) in [
        (
            "traits:\n  - {id: a, desc: d, if: {type: metrics, field: delta.nonsense, min: 2}}\n",
            "no such measurement",
        ),
        (
            "traits:\n  - {id: a, desc: d, if: {type: metrics, field: delta.old.nonsense, min: 2}}\n",
            "no such measurement",
        ),
        (
            "traits:\n  - {id: a, desc: d, if: {type: value, path: delta.bump, exact: x}}\n",
            "no such value",
        ),
        (
            "composite_rules:\n  - {id: c, desc: d, near_lines: 3, all: [{gained: x/y}]}\n",
            "takes no `near_lines:`",
        ),
        (
            "composite_rules:\n  - {id: c, desc: d, all: [{gained: x/y}, {type: text, substr: abc}]}\n",
            "no file to search",
        ),
        (
            "traits:\n  - {id: b, desc: d, if: {type: text, substr: abc}}\ncomposite_rules:\n  - {id: c, desc: d, all: [{gained: b}]}\n",
            "below notable",
        ),
        (
            "traits:\n  - {id: b, desc: d, if: {type: value, path: delta.unit, exact: x}}\ncomposite_rules:\n  - {id: c, desc: d, all: [{gained: b}]}\n",
            "already about a change",
        ),
    ] {
        let found = problems_of(rules);
        assert!(found.contains(says), "{rules}\nsaid: {found}");
    }
}

/// The compiled form carries the rules, their order and their files.
#[test]
fn compiled_rules_keep_diff_rules() {
    let (dir, loaded) = mapper(GAINS);
    let set = CapabilityMapper::compile(dir.path()).unwrap();
    let file = dir.path().join("rules.compiled");
    crate::compiled_rules::write(&file, dir.path(), &set, "", None, None, None, 1).unwrap();
    let back = crate::compiled_rules::CompiledRules::open(&file)
        .unwrap()
        .load(dir.path(), |_| true)
        .unwrap();
    let shape = |rules: &DiffRules| {
        rules
            .composites
            .iter()
            .map(|r| (r.id.clone(), r.defined_in.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(back.diff_rules.composites.len(), 3);
    let old = [finding(FETCH)];
    let new = [finding(FETCH), finding(AXIOS)];
    let record = Record {
        report: javascript(),
        old: visible(&old),
        new: visible(&new),
    };
    let found = back.diff_rules.evaluate(&record.context());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].id.ends_with("::gains-client"));
    assert_eq!(shape(&back.diff_rules), shape(&set.diff_rules));
    assert_eq!(back.diff_rules.rounds, loaded.rules.diff_rules().rounds);
}

#[test]
fn compact_reports_keep_only_pass_through_findings_read_by_drift() {
    use crate::types::{Facts, compact_from_files};
    use std::sync::Arc;

    let dir = rule_dir(
        r#"
defaults: {for: [javascript], platforms: [all], crit: notable}
composite_rules:
  - id: new-client
    desc: Calls a new HTTP client
    any: [{id: "micro-behaviors/net/http::axios"}]
  - id: unused-client
    desc: Another label for the new client
    any: [{id: "micro-behaviors/net/http::axios"}]
  - id: swaps-client
    desc: The old client disappears when the new client arrives
    all: [{id: new-client}, {lost: micro-behaviors/net/history/}]
  - id: gains-client-wrapper
    desc: The new client appears
    all: [{gained: new-client}]
"#,
    );
    let old_rules = dir.path().join("micro-behaviors/net/history/old.yaml");
    std::fs::create_dir_all(old_rules.parent().unwrap()).unwrap();
    std::fs::write(
        old_rules,
        r#"
defaults: {for: [javascript], platforms: [all], crit: notable}
composite_rules:
  - id: old-client
    desc: Calls the old HTTP client
    any: [{id: "micro-behaviors/net/http::fetch"}]
"#,
    )
    .unwrap();
    let old = dir.path().join("before.js");
    let new = dir.path().join("after.js");
    std::fs::write(&old, "const load = (url) => fetch(url);\n").unwrap();
    std::fs::write(&new, "const load = (url) => axios(url);\n").unwrap();

    let set = CapabilityMapper::compile(dir.path()).unwrap();
    let full = Arc::new(CapabilityMapper::from_rule_set(set.clone(), dir.path()));
    let tables = crate::capabilities::RuleTables::of(&full)
        .unwrap()
        .encode()
        .unwrap();
    let path = dir.path().join("rules.compiled");
    crate::compiled_rules::write(&path, dir.path(), &set, "", None, Some(&tables), None, 1)
        .unwrap();
    let compiled = crate::compiled_rules::CompiledRules::open(&path).unwrap();
    let subset = Arc::new(
        CapabilityMapper::from_compiled_subset(
            &compiled,
            dir.path(),
            &[FileType::JavaScript],
            Arc::default(),
        )
        .unwrap(),
    );
    let options = crate::AnalysisOptions {
        yara: false,
        compact_members: true,
        ..Default::default()
    };
    for mapper in [&full, &subset] {
        for (path, expected) in [
            (&old, "micro-behaviors/net/history::old-client"),
            (&new, "objectives/release::new-client"),
        ] {
            let mut report = crate::analyze_file_with_mapper(path, &options, mapper).unwrap();
            report.finalize();
            report.strip_unmatched_traits();
            let compact = compact_from_files(&report.files, Facts::Model);
            let ids: Vec<&str> = compact
                .files
                .iter()
                .flat_map(|file| &file.findings)
                .map(|finding| finding.id.as_str())
                .collect();
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
            assert!(!ids.contains(&"objectives/release::unused-client"));
        }
    }
    assert!(!subset.subset_incomplete());

    let report = crate::diff::diff_paths_with_mapper(
        &old,
        &new,
        &options,
        crate::diff::ScopeMask::all(),
        0,
        &full,
    )
    .unwrap();
    let diff = report.diff.unwrap();
    let ids: FxHashSet<&str> = diff
        .files
        .iter()
        .flat_map(|file| &file.findings)
        .map(|finding| finding.id.as_str())
        .collect();
    assert!(ids.contains("objectives/release::swaps-client"), "{ids:?}");
    assert!(
        ids.contains("objectives/release::gains-client-wrapper"),
        "{ids:?}"
    );
}

/// The trace says of each condition whether it held, and if not, why.
#[test]
fn a_trace_says_why_a_rule_did_not_fire() {
    const RULES: &str = r#"
defaults: {for: [javascript], platforms: [all]}
traits:
  - id: patch
    desc: Change is a patch
    crit: notable
    if: {type: value, path: delta.unit, exact: patch}
composite_rules:
  - id: patch-gains-client
    desc: Patch gains an HTTP client
    crit: suspicious
    all: [{id: patch}, {gained: micro-behaviors/net/http}]
"#;
    let (_dir, mapper) = mapper(RULES);
    let mut report = javascript();
    report.values_tree = Some(Box::new(serde_json::json!({"delta": {"unit": "minor"}})));
    let (old, new) = ([finding(FETCH)], [finding(FETCH)]);
    let record = Record {
        report,
        old: visible(&old),
        new: visible(&new),
    };
    let said: String = mapper
        .rules
        .diff_rules()
        .trace(&record.context(), "objectives/release")
        .iter()
        .map(|trace| trace.render("a.js"))
        .collect();
    assert!(
        said.contains("✗ if: delta.unit patch (it is \"minor\")"),
        "{said}"
    );
    assert!(said.contains("(the new file lacks it)"), "{said}");
    assert!(
        said.contains("(no new trait matches the reference)"),
        "{said}"
    );
}

/// A weak finding may or may not have survived its report, so neither side is
/// judged by one.
#[test]
fn findings_below_notable_are_not_seen() {
    let weak = Finding {
        crit: Criticality::Baseline,
        ..finding(FETCH)
    };
    assert!(visible(std::slice::from_ref(&weak)).is_empty());
    assert_eq!(visible(&[weak, finding(AXIOS)]).len(), 1);
}
