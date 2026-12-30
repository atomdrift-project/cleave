//! Post-fetch facts must retain source locality through archive retention.
use cleave::{
    AnalysisOptions,
    types::{AnalysisReport, Criticality, Evidence, FileAnalysis, Finding, TargetInfo},
};
use std::collections::BTreeMap;

#[test]
fn located_follow_facts_recheck_local_and_immediate_archive_rules() {
    let _guard = crate::support::global_lock();
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("micro-behaviors/process/create/task");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("test.yaml"),
        r#"
defaults:
  for: [javascript, package.json, vsix]
  platforms: [unix, windows]
  crit: notable
  conf: 1.0
traits:
  - id: command
    desc: Command marker
    if: {type: raw, exact: command}
  - id: startup
    desc: Startup marker
    if: {type: raw, exact: startup}
  - id: absent
    desc: Absent commanded package
    if: {type: metrics, field: references.unavailable_command_count, min: 1}
composite_rules:
  - id: local
    scope: file
    desc: Missing command at matching location
    near_bytes: 0
    all: [{id: command}, {id: absent}]
  - id: archive
    desc: Startup and missing command in archive
    scope: archive
    all: [{id: local}, {id: startup}]
"#,
    )
    .unwrap();
    cleave::traits_repo::set_override_dir(Some(dir.path().to_owned()));
    let id = |name: &str| format!("micro-behaviors/process/create/task::{name}");
    let finding = |name: &str| Finding::capability(id(name), name.to_owned(), 1.0);
    for (offset, startup_parent, count, want_local, want_archive) in [
        (100, "sample.vsix", 1.0, true, true),
        (900, "sample.vsix", 1.0, false, false),
        (100, "other.vsix", 1.0, true, false),
        (100, "sample.vsix", 0.0, false, false),
    ] {
        let mut report = AnalysisReport::new(TargetInfo {
            path: "sample.vsix".into(),
            file_type: "vsix".into(),
            size_bytes: 1,
            sha256: "root".into(),
            architectures: None,
        });
        let mut command = finding("command");
        command.precomputed_spans = Some(vec![[100, 20]]);
        report.files = vec![
            FileAnalysis {
                id: 0,
                path: "sample.vsix".into(),
                file_type: "vsix".into(),
                sha256: "root".into(),
                ..Default::default()
            },
            FileAnalysis {
                id: 1,
                path: "sample.vsix!!main.js".into(),
                file_type: "javascript".into(),
                sha256: "source".into(),
                depth: 1,
                findings: vec![command],
                filefacts_metrics: Some(BTreeMap::from([
                    ("references.declared_count".into(), 1.0),
                    ("references.unavailable_command_count".into(), count),
                ])),
                ..Default::default()
            },
            FileAnalysis {
                id: 2,
                path: format!("{startup_parent}!!package.json"),
                file_type: "package.json".into(),
                sha256: "manifest".into(),
                depth: 1,
                findings: vec![finding("startup")],
                ..Default::default()
            },
        ];
        let spans = BTreeMap::from([(
            "references.unavailable_command_count".into(),
            vec![filefacts::Span::new(offset, 1)],
        )]);
        cleave::graft_located_reference_outcome_traits(
            &mut report,
            "source",
            &AnalysisOptions::default(),
            &spans,
        )
        .unwrap();
        assert_eq!(
            report.files[1]
                .findings
                .iter()
                .any(|f| f.id.as_str() == id("local")),
            want_local,
            "offset={offset}, count={count}, findings={:?}",
            report.files[1].findings
        );
        assert_eq!(
            report.files[0]
                .findings
                .iter()
                .any(|f| f.id.as_str() == id("archive")),
            want_archive,
            "offset={offset}, parent={startup_parent}, count={count}"
        );
    }
    cleave::traits_repo::set_override_dir(None);
}

#[test]
fn follow_container_recheck_preserves_member_attributed_exceptions_and_origin_bounds() {
    let _guard = crate::support::global_lock();
    struct ResetOverride;
    impl Drop for ResetOverride {
        fn drop(&mut self) {
            cleave::traits_repo::set_override_dir(None);
        }
    }
    let _reset = ResetOverride;

    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("micro-behaviors/process/create/task");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("test.yaml"),
        r#"
defaults:
  platforms: [unix, windows]
  crit: notable
  conf: 1.0
traits:
  - id: cookie-read
    for: [javascript]
    desc: Cookie read marker
    if: {type: raw, exact: cookie_read}
  - id: redirect-replay
    for: [javascript]
    desc: Redirect replay marker
    if: {type: raw, exact: redirect_replay}
  - id: gate
    for: [javascript]
    desc: Opt-in gate marker
    if: {type: raw, exact: opt_in_gate}
  - id: absent
    for: [package.json]
    desc: Absent declared dependency
    if: {type: metrics, field: references.unavailable_command_count, min: 1}
composite_rules:
  - id: gated-reader-exception
    for: [npm, javascript, package.json]
    crit: exception
    scope: archive
    desc: Opt-in gated cookie reader context
    all: [{id: cookie-read}, {id: gate}]
  - id: cookie-redirect-hijack
    for: [npm, javascript]
    crit: hostile
    scope: archive
    desc: Harvested cookies replayed across redirects
    all: [{id: cookie-read}, {id: redirect-replay}]
    unless: [{id: gated-reader-exception}]
  - id: npm-only-cannot-see-js-leg
    for: [npm]
    crit: suspicious
    scope: archive
    desc: npm-only rule must not match javascript-only leg
    all: [{id: cookie-read}]
"#,
    )
    .unwrap();
    cleave::traits_repo::set_override_dir(Some(dir.path().to_owned()));

    let id = |name: &str| format!("micro-behaviors/process/create/task::{name}");
    let cap = |name: &str| Finding::capability(id(name), name.to_owned(), 1.0);

    for with_exception in [true, false] {
        let mut report = AnalysisReport::new(TargetInfo {
            path: "pkg.tgz".into(),
            file_type: "npm".into(),
            size_bytes: 10,
            sha256: "root".into(),
            architectures: None,
        });
        if with_exception {
            // Mirror a container-level exception composite whose evidence came
            // from an archive member: finalize() attributes `finding.src` to
            // that member even though the finding lives only on the container.
            let mut exc = Finding::capability(
                id("gated-reader-exception"),
                "Opt-in gated cookie reader context".into(),
                1.0,
            );
            exc.crit = Criticality::Exception;
            exc.evidence.push(
                Evidence::new("raw", "cleave", "cookie_read")
                    .with_location("archive:package/main.js"),
            );
            report.findings.push(exc);
        }
        report.files = vec![
            FileAnalysis {
                id: 1,
                path: "package/main.js".into(),
                file_type: "javascript".into(),
                sha256: "main-js".into(),
                depth: 1,
                findings: vec![cap("cookie-read"), cap("redirect-replay")],
                ..Default::default()
            },
            FileAnalysis {
                id: 2,
                path: "package/package.json".into(),
                file_type: "package.json".into(),
                sha256: "manifest".into(),
                depth: 1,
                filefacts_metrics: Some(BTreeMap::from([
                    ("references.declared_count".into(), 1.0),
                    ("references.unavailable_command_count".into(), 1.0),
                ])),
                ..Default::default()
            },
        ];
        report.finalize();

        if with_exception {
            // Confirm the precondition: finalize tagged the container exception
            // with the member id, while no member carries that exception id.
            let root_exc = report.files[0]
                .findings
                .iter()
                .find(|f| f.id.as_str() == id("gated-reader-exception"))
                .expect("container exception must survive finalize before strip");
            assert_eq!(root_exc.src, Some(1));
        }

        let spans = BTreeMap::from([(
            "references.unavailable_command_count".into(),
            vec![filefacts::Span::new(0, 1)],
        )]);
        cleave::graft_reference_outcomes_batch(
            &mut report,
            &[("manifest", &spans)],
            &AnalysisOptions::default(),
        )
        .unwrap();

        let root_ids: Vec<&str> = report.files[0]
            .findings
            .iter()
            .map(|f| f.id.as_str())
            .collect();
        assert_eq!(
            root_ids.contains(&id("cookie-redirect-hijack").as_str()),
            !with_exception,
            "with_exception={with_exception}, root_ids={root_ids:?}"
        );
        assert!(
            !root_ids.contains(&id("npm-only-cannot-see-js-leg").as_str()),
            "inherited javascript finding must not acquire npm parent origin: {root_ids:?}"
        );
    }
}
