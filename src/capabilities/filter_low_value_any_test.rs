//! Test module.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Tests for filtering low-value composite "any" rules.

#[cfg(test)]
mod tests {
    use crate::capabilities::CapabilityMapper;
    use crate::composite_rules::{Arch, CompositeTrait, Condition};
    use crate::types::{Criticality, Evidence, Finding, FindingKind};

    /// Helper to create a test mapper with specific composite rules
    fn create_test_mapper_with_rules(rules: Vec<CompositeTrait>) -> CapabilityMapper {
        let mut mapper = CapabilityMapper::empty();
        mapper.rules.set_composites(rules);
        mapper
    }

    /// Helper to create a composite rule with `any` and optional `needs`
    fn create_any_rule(
        id: &str,
        conditions: Vec<Condition>,
        needs: Option<usize>,
    ) -> CompositeTrait {
        CompositeTrait {
            required_trait_indices: Vec::new(),
            id: id.to_string(),
            desc: "Test rule".to_string(),
            conf: 0.9,
            crit: Criticality::Suspicious,
            mbc: None,
            attack: None,
            platforms: vec![],
            arch: vec![Arch::All],
            r#for: vec![],
            for_from_groups: false,
            size_min: None,
            size_max: None,
            all: None,
            any: Some(conditions),
            needs,
            near_lines: None,
            near_bytes: None,
            scope: None,
            unless: None,
            not: None,
            downgrade: None,
            defined_in: std::path::PathBuf::new(),
            precision: None,
            ..Default::default()
        }
    }

    /// Helper to create a composite rule with `all` clause (not an "any" rule)
    fn create_all_rule(id: &str, conditions: Vec<Condition>) -> CompositeTrait {
        CompositeTrait {
            required_trait_indices: Vec::new(),
            id: id.to_string(),
            desc: "Test rule".to_string(),
            conf: 0.9,
            crit: Criticality::Suspicious,
            mbc: None,
            attack: None,
            platforms: vec![],
            arch: vec![Arch::All],
            r#for: vec![],
            for_from_groups: false,
            size_min: None,
            size_max: None,
            all: Some(conditions),
            any: None,
            needs: None,
            near_lines: None,
            near_bytes: None,
            scope: None,
            unless: None,
            not: None,
            downgrade: None,
            defined_in: std::path::PathBuf::new(),
            precision: None,
            ..Default::default()
        }
    }

    /// Helper to create a test finding
    fn create_finding(id: &str) -> Finding {
        Finding {
            precomputed_spans: None,
            src: None,
            kind: FindingKind::Capability,
            trait_refs: vec![],
            id: id.to_string().into(),
            desc: "Test finding".to_string().into(),
            conf: 0.9,
            crit: Criticality::Suspicious,
            mbc: None,
            attack: None,
            evidence: vec![],
            match_count: 0,
            source_file: None,
            downgraded: false,
        }
    }

    /// Helper to create a simple trait reference condition
    fn trait_ref(id: &str) -> Condition {
        Condition::Trait { id: id.to_string() }
    }

    /// A finding at `crit` that fired on `legs`.
    fn fired(id: &str, crit: Criticality, legs: &[&str]) -> Finding {
        let mut f = create_finding(id);
        f.crit = crit;
        f.trait_refs = legs.iter().map(|l| (*l).to_string().into()).collect();
        f
    }

    /// The mapper used by the escalation tests: one bare-OR wrapper over two legs.
    fn wrapper_mapper() -> CapabilityMapper {
        create_test_mapper_with_rules(vec![create_any_rule(
            "wrapper",
            vec![trait_ref("leg-a"), trait_ref("leg-b")],
            None,
        )])
    }

    #[test]
    fn escalating_bare_or_is_kept() {
        // The `direct-http-c2` shape: a suspicious wrapper whose only matched
        // leg is a component. Dropping it does not demote the file, it deletes
        // the detection — the component leg is stripped as low-tier noise right
        // after, so nothing survives to report the endpoint.
        let mapper = wrapper_mapper();
        let finding = fired("wrapper", Criticality::Suspicious, &["leg-a"]);
        assert!(
            !mapper.drops_as_low_value(
                &finding,
                |id| (id == "leg-a").then_some(Criticality::Component),
                |_| false,
            ),
            "a wrapper that outranks its matched leg is the verdict, not a restatement"
        );
    }

    #[test]
    fn pass_through_bare_or_is_dropped() {
        // Same criticality as the leg: the leg already says everything the
        // wrapper does, which is exactly what this filter exists to remove.
        let mapper = wrapper_mapper();
        let finding = fired("wrapper", Criticality::Suspicious, &["leg-a"]);
        assert!(
            mapper.drops_as_low_value(
                &finding,
                |id| (id == "leg-a").then_some(Criticality::Suspicious),
                |_| false,
            ),
            "a wrapper level with its leg adds nothing"
        );
    }

    #[test]
    fn bare_or_is_dropped_when_any_matched_leg_already_carries_the_tier() {
        // Legs disagree: one component, one suspicious. The suspicious leg
        // reports on its own, so the wrapper escalates nothing.
        let mapper = wrapper_mapper();
        let finding = fired("wrapper", Criticality::Suspicious, &["leg-a", "leg-b"]);
        assert!(
            mapper.drops_as_low_value(
                &finding,
                |id| Some(match id {
                    "leg-a" => Criticality::Component,
                    _ => Criticality::Suspicious,
                }),
                |_| false,
            ),
            "only the strongest matched leg decides whether the wrapper escalates"
        );
    }

    #[test]
    fn bare_or_with_an_unresolved_leg_is_kept() {
        // Nothing proves it is a pass-through, and keeping a finding is the
        // safe way to be wrong.
        let mapper = wrapper_mapper();
        let finding = fired("wrapper", Criticality::Suspicious, &["leg-a"]);
        assert!(
            !mapper.drops_as_low_value(&finding, |_| None, |_| false),
            "an unresolvable leg must not be read as a pass-through"
        );
    }

    #[test]
    fn cited_bare_or_is_kept() {
        // Pre-existing rule: a composite standing on this one needs it for
        // provenance, regardless of tiers.
        let mapper = wrapper_mapper();
        let finding = fired("wrapper", Criticality::Suspicious, &["leg-a"]);
        assert!(
            !mapper.drops_as_low_value(
                &finding,
                |_| Some(Criticality::Suspicious),
                |id| id == "wrapper",
            ),
            "a cited finding is never low value"
        );
    }

    #[test]
    fn doomed_low_value_ids_names_only_the_pass_throughs() {
        // End-to-end over one finding pool: the escalator stays, the
        // pass-through is named. This is the set context capture must skip.
        let mapper = create_test_mapper_with_rules(vec![
            create_any_rule("escalator", vec![trait_ref("leg-a")], None),
            create_any_rule("passthrough", vec![trait_ref("leg-b")], None),
        ]);
        let findings = vec![
            fired("escalator", Criticality::Suspicious, &["leg-a"]),
            fired("passthrough", Criticality::Suspicious, &["leg-b"]),
            fired("leg-a", Criticality::Component, &[]),
            fired("leg-b", Criticality::Suspicious, &[]),
        ];
        let doomed = mapper.doomed_low_value_ids(&findings);
        assert!(
            !doomed.iter().any(|id| id.as_str() == "escalator"),
            "escalator must survive: {doomed:?}"
        );
        assert!(
            doomed.iter().any(|id| id.as_str() == "passthrough"),
            "pass-through must be named: {doomed:?}"
        );
        assert!(
            !doomed.iter().any(|id| id.as_str().starts_with("leg-")),
            "plain traits are never low-value rules: {doomed:?}"
        );
    }

    #[test]
    fn test_is_low_value_any_rule_with_single_condition() {
        // Rule with only 1 condition in `any` should be filtered (low-value)
        let rules = vec![create_any_rule(
            "rule-single",
            vec![trait_ref("trait-a")],
            None, // needs unset, defaults to 1
        )];
        let mapper = create_test_mapper_with_rules(rules);

        assert!(
            mapper.is_low_value_any_rule("rule-single"),
            "Rule with single condition in `any` should be low-value"
        );
    }

    #[test]
    fn test_is_low_value_any_rule_with_needs_one() {
        // Rule with needs=1 should be filtered (low-value)
        let rules = vec![create_any_rule(
            "rule-needs-one",
            vec![
                trait_ref("trait-a"),
                trait_ref("trait-b"),
                trait_ref("trait-c"),
            ],
            Some(1),
        )];
        let mapper = create_test_mapper_with_rules(rules);

        assert!(
            mapper.is_low_value_any_rule("rule-needs-one"),
            "Rule with needs=1 should be low-value"
        );
    }

    #[test]
    fn test_is_low_value_any_rule_with_implicit_needs_one() {
        // Rule with multiple conditions but no `needs` (defaults to 1) should be filtered
        let rules = vec![create_any_rule(
            "rule-implicit-needs-one",
            vec![trait_ref("trait-a"), trait_ref("trait-b")],
            None, // defaults to 1
        )];
        let mapper = create_test_mapper_with_rules(rules);

        assert!(
            mapper.is_low_value_any_rule("rule-implicit-needs-one"),
            "Rule with implicit needs=1 should be low-value"
        );
    }

    #[test]
    fn test_is_not_low_value_any_rule_with_needs_two() {
        // Rule with needs=2 should NOT be filtered (adds value)
        let rules = vec![create_any_rule(
            "rule-needs-two",
            vec![
                trait_ref("trait-a"),
                trait_ref("trait-b"),
                trait_ref("trait-c"),
            ],
            Some(2),
        )];
        let mapper = create_test_mapper_with_rules(rules);

        assert!(
            !mapper.is_low_value_any_rule("rule-needs-two"),
            "Rule with needs=2 should NOT be low-value"
        );
    }

    #[test]
    fn test_is_not_low_value_any_rule_with_needs_three() {
        // Rule with needs=3 should NOT be filtered (adds value)
        let rules = vec![create_any_rule(
            "rule-needs-three",
            vec![
                trait_ref("trait-a"),
                trait_ref("trait-b"),
                trait_ref("trait-c"),
                trait_ref("trait-d"),
            ],
            Some(3),
        )];
        let mapper = create_test_mapper_with_rules(rules);

        assert!(
            !mapper.is_low_value_any_rule("rule-needs-three"),
            "Rule with needs=3 should NOT be low-value"
        );
    }

    #[test]
    fn test_is_not_low_value_all_rule() {
        // Rule with `all` clause (not `any`) should NOT be filtered
        let rules = vec![create_all_rule(
            "rule-all",
            vec![trait_ref("trait-a"), trait_ref("trait-b")],
        )];
        let mapper = create_test_mapper_with_rules(rules);

        assert!(
            !mapper.is_low_value_any_rule("rule-all"),
            "Rule with `all` clause should NOT be low-value"
        );
    }

    #[test]
    fn test_is_not_low_value_nonexistent_rule() {
        // Non-existent rule should NOT be filtered
        let rules = vec![create_any_rule(
            "rule-exists",
            vec![trait_ref("trait-a")],
            None,
        )];
        let mapper = create_test_mapper_with_rules(rules);

        assert!(
            !mapper.is_low_value_any_rule("rule-does-not-exist"),
            "Non-existent rule should NOT be filtered"
        );
    }

    #[test]
    fn test_filter_low_value_any_rules_removes_single_condition() {
        let rules = vec![create_any_rule(
            "low-value-single",
            vec![trait_ref("trait-a")],
            None,
        )];
        let mapper = create_test_mapper_with_rules(rules);

        let findings = vec![
            create_finding("low-value-single"),
            create_finding("other-finding"),
        ];

        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "other-finding");
    }

    #[test]
    fn test_filter_low_value_any_rules_removes_needs_one() {
        let rules = vec![create_any_rule(
            "low-value-needs-one",
            vec![trait_ref("trait-a"), trait_ref("trait-b")],
            Some(1),
        )];
        let mapper = create_test_mapper_with_rules(rules);

        let findings = vec![
            create_finding("low-value-needs-one"),
            create_finding("other-finding"),
        ];

        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "other-finding");
    }

    #[test]
    fn test_filter_low_value_any_rules_keeps_needs_two() {
        let rules = vec![create_any_rule(
            "valuable-needs-two",
            vec![
                trait_ref("trait-a"),
                trait_ref("trait-b"),
                trait_ref("trait-c"),
            ],
            Some(2),
        )];
        let mapper = create_test_mapper_with_rules(rules);

        let findings = vec![
            create_finding("valuable-needs-two"),
            create_finding("other-finding"),
        ];

        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().any(|f| f.id == "valuable-needs-two"));
        assert!(filtered.iter().any(|f| f.id == "other-finding"));
    }

    #[test]
    fn test_filter_low_value_any_rules_keeps_all_rules() {
        let rules = vec![create_all_rule(
            "valuable-all",
            vec![trait_ref("trait-a"), trait_ref("trait-b")],
        )];
        let mapper = create_test_mapper_with_rules(rules);

        let findings = vec![
            create_finding("valuable-all"),
            create_finding("other-finding"),
        ];

        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().any(|f| f.id == "valuable-all"));
        assert!(filtered.iter().any(|f| f.id == "other-finding"));
    }

    #[test]
    fn test_filter_low_value_any_rules_mixed_findings() {
        let rules = vec![
            create_any_rule("low-value-1", vec![trait_ref("trait-a")], None),
            create_any_rule(
                "low-value-2",
                vec![trait_ref("trait-b"), trait_ref("trait-c")],
                Some(1),
            ),
            create_any_rule(
                "valuable-1",
                vec![
                    trait_ref("trait-d"),
                    trait_ref("trait-e"),
                    trait_ref("trait-f"),
                ],
                Some(2),
            ),
            create_all_rule("valuable-2", vec![trait_ref("trait-g")]),
        ];
        let mapper = create_test_mapper_with_rules(rules);

        let findings = vec![
            create_finding("low-value-1"),
            create_finding("low-value-2"),
            create_finding("valuable-1"),
            create_finding("valuable-2"),
            create_finding("unrelated-finding"),
        ];

        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 3);
        assert!(!filtered.iter().any(|f| f.id == "low-value-1"));
        assert!(!filtered.iter().any(|f| f.id == "low-value-2"));
        assert!(filtered.iter().any(|f| f.id == "valuable-1"));
        assert!(filtered.iter().any(|f| f.id == "valuable-2"));
        assert!(filtered.iter().any(|f| f.id == "unrelated-finding"));
    }

    #[test]
    fn test_filter_low_value_any_rules_empty_findings() {
        let rules = vec![create_any_rule(
            "low-value",
            vec![trait_ref("trait-a")],
            None,
        )];
        let mapper = create_test_mapper_with_rules(rules);

        let findings = vec![];
        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 0);
    }

    #[test]
    fn test_filter_low_value_any_rules_preserves_order() {
        let rules = vec![
            create_any_rule("low-value", vec![trait_ref("trait-a")], None),
            create_any_rule(
                "valuable",
                vec![trait_ref("trait-b"), trait_ref("trait-c")],
                Some(2),
            ),
        ];
        let mapper = create_test_mapper_with_rules(rules);

        let findings = vec![
            create_finding("finding-1"),
            create_finding("low-value"),
            create_finding("finding-2"),
            create_finding("valuable"),
            create_finding("finding-3"),
        ];

        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 4);
        assert_eq!(filtered[0].id, "finding-1");
        assert_eq!(filtered[1].id, "finding-2");
        assert_eq!(filtered[2].id, "valuable");
        assert_eq!(filtered[3].id, "finding-3");
    }

    #[test]
    fn test_filter_low_value_any_rules_handles_duplicates() {
        let rules = vec![create_any_rule(
            "low-value",
            vec![trait_ref("trait-a")],
            None,
        )];
        let mapper = create_test_mapper_with_rules(rules);

        // Multiple findings with same ID (shouldn't happen in practice, but test robustness)
        let findings = vec![
            create_finding("low-value"),
            create_finding("low-value"),
            create_finding("other-finding"),
        ];

        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "other-finding");
    }

    #[test]
    fn test_is_low_value_boundary_case_needs_zero() {
        // Edge case: needs=0 should be filtered (meaningless, but check it's handled)
        let rules = vec![create_any_rule(
            "rule-needs-zero",
            vec![trait_ref("trait-a"), trait_ref("trait-b")],
            Some(0),
        )];
        let mapper = create_test_mapper_with_rules(rules);

        assert!(
            mapper.is_low_value_any_rule("rule-needs-zero"),
            "Rule with needs=0 should be low-value"
        );
    }

    #[test]
    fn test_filter_preserves_finding_properties() {
        let rules = vec![create_any_rule(
            "valuable",
            vec![trait_ref("trait-a"), trait_ref("trait-b")],
            Some(2),
        )];
        let mapper = create_test_mapper_with_rules(rules);

        let original_finding = Finding {
            precomputed_spans: None,
            src: None,
            kind: FindingKind::Indicator,
            trait_refs: vec!["ref1".to_string().into(), "ref2".to_string().into()],
            id: "valuable".to_string().into(),
            desc: "Important finding".to_string().into(),
            conf: 0.95,
            crit: Criticality::Hostile,
            mbc: Some("B0030".into()),
            attack: Some("T1505".into()),
            evidence: vec![Evidence {
                method: "test".to_string(),
                source: "test".to_string(),
                value: "test-value".to_string(),
                location: None,
                ..Default::default()
            }],
            match_count: 0,
            source_file: Some("test.yaml".to_string()),
            downgraded: false,
        };

        let findings = vec![original_finding.clone()];
        let filtered = mapper.filter_low_value_any_rules(findings);

        assert_eq!(filtered.len(), 1);
        let preserved = &filtered[0];
        assert_eq!(preserved.kind, original_finding.kind);
        assert_eq!(preserved.trait_refs, original_finding.trait_refs);
        assert_eq!(preserved.id, original_finding.id);
        assert_eq!(preserved.desc, original_finding.desc);
        assert_eq!(preserved.conf, original_finding.conf);
        assert_eq!(preserved.crit, original_finding.crit);
        assert_eq!(preserved.mbc, original_finding.mbc);
        assert_eq!(preserved.attack, original_finding.attack);
        assert_eq!(preserved.evidence.len(), original_finding.evidence.len());
        assert_eq!(preserved.source_file, original_finding.source_file);
    }

    /// A report holding `findings` at the top level.
    fn report_of(findings: Vec<Finding>) -> crate::types::AnalysisReport {
        let mut report = crate::types::AnalysisReport::new(crate::types::TargetInfo {
            path: "t".to_string(),
            file_type: "pe".to_string(),
            size_bytes: 0,
            sha256: String::new(),
            architectures: None,
        });
        report.findings = findings;
        report
    }

    fn ids(report: &crate::types::AnalysisReport) -> Vec<&str> {
        let mut ids: Vec<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
        ids.sort_unstable();
        ids
    }

    /// `outer` wraps `mid`, which wraps `leg`, all at one tier: the
    /// `child-process-execution` -> `shell-execution-comp` -> `cmd-exe-c-*`
    /// chain from the hvnc payload.
    fn chain() -> (CapabilityMapper, Vec<Finding>) {
        let mapper = create_test_mapper_with_rules(vec![
            create_any_rule("outer", vec![trait_ref("mid")], None),
            create_any_rule("mid", vec![trait_ref("leg")], None),
        ]);
        let findings = vec![
            fired("outer", Criticality::Notable, &["mid"]),
            fired("mid", Criticality::Notable, &["leg"]),
            fired("leg", Criticality::Notable, &[]),
        ];
        (mapper, findings)
    }

    #[test]
    fn filter_reaches_a_fixed_point() {
        // One pass dropped `outer` but kept `mid`, cited only by `outer`.
        let (mapper, findings) = chain();
        let mut report = report_of(findings.clone());
        assert_eq!(mapper.filter_low_value(&mut report), 2);
        assert_eq!(ids(&report), ["leg"]);
        // Context capture skips the same set the filter deletes.
        let doomed = mapper.doomed_low_value_ids(&findings);
        assert_eq!(doomed.len(), 2, "{doomed:?}");
        // Filtering again removes nothing.
        assert_eq!(mapper.filter_low_value(&mut report), 0);
    }

    /// A decoded payload's findings, already filtered by their own analysis,
    /// come through the carrier's filter unchanged.
    #[test]
    fn merged_payload_findings_survive_the_carrier_filter() {
        let (mapper, payload) = chain();
        let mut standalone = report_of(payload);
        mapper.filter_low_value(&mut standalone);

        let mut carrier = report_of(vec![fired("carrier-own", Criticality::Notable, &[])]);
        carrier.findings.extend(standalone.findings.iter().cloned());
        mapper.filter_low_value(&mut carrier);
        for id in ids(&standalone) {
            assert!(ids(&carrier).contains(&id), "{id} lost in the merge");
        }
    }

    /// The OpenX 2.8.10 archive, reduced: a backdoor carved from a bundled
    /// player as a PHP view fires a webshell composite naming the bare-OR
    /// `request-access`, which also fires in an unrelated, byte-identical
    /// member. The member's wrapper restates its leg; only a composite with the
    /// member in scope can make it worth keeping.
    mod scope {
        use super::*;
        use crate::composite_rules::FileType;
        use crate::types::{AnalysisReport, FileAnalysis, TargetInfo};

        const VIEW: &str = "pkg.zip!!player.js##php@0x696";
        const HOST: &str = "pkg.zip!!player.js";
        const MEMBER: &str = "pkg.zip!!init.php";

        fn rule(id: &str, legs: &[&str], r#for: FileType) -> CompositeTrait {
            let mut rule = create_any_rule(id, legs.iter().map(|l| trait_ref(l)).collect(), None);
            rule.r#for = vec![r#for];
            rule
        }

        fn mapper() -> CapabilityMapper {
            let mut cluster =
                create_all_rule("webshell-cluster", vec![trait_ref("request-access")]);
            cluster.r#for = vec![FileType::Php];
            let mut proximity =
                create_all_rule("container-proximity", vec![trait_ref("request-access")]);
            proximity.r#for = vec![FileType::All];
            proximity.scope = Some(crate::composite_rules::Scope::Archive);
            let mut host = create_all_rule("host-loader", vec![trait_ref("request-access")]);
            host.r#for = vec![FileType::JavaScript];
            create_test_mapper_with_rules(vec![
                rule("request-access", &["request-dup"], FileType::Php),
                cluster,
                proximity,
                host,
            ])
        }

        fn file(path: &str, findings: Vec<Finding>) -> FileAnalysis {
            let mut file =
                FileAnalysis::new(0, path.to_string(), "php".to_string(), String::new(), 0);
            file.findings = findings;
            file
        }

        /// A file's own `request-access` over its `request-dup` leg.
        fn wrapped() -> Vec<Finding> {
            vec![
                fired("request-access", Criticality::Notable, &["request-dup"]),
                fired("request-dup", Criticality::Notable, &[]),
            ]
        }

        /// The archive: the view's composite, also copied to the top level as
        /// the archive aggregate does, plus `top` and the member.
        fn archive(top: Vec<Finding>) -> AnalysisReport {
            let cluster = fired(
                "webshell-cluster",
                Criticality::Hostile,
                &["request-access"],
            );
            let mut report = AnalysisReport::new(TargetInfo {
                path: "pkg.zip".to_string(),
                file_type: "zip".to_string(),
                size_bytes: 0,
                sha256: String::new(),
                architectures: None,
            });
            report.findings = [vec![cluster.clone()], top].concat();
            report.files = vec![
                file(VIEW, [vec![cluster], wrapped()].concat()),
                file(MEMBER, wrapped()),
            ];
            report
        }

        fn kept(report: &AnalysisReport, path: &str) -> bool {
            report
                .files
                .iter()
                .find(|f| f.path == path)
                .is_some_and(|f| f.findings.iter().any(|x| x.id.as_str() == "request-access"))
        }

        #[test]
        fn a_sibling_composite_does_not_keep_a_members_wrapper() {
            let mut report = archive(vec![]);
            mapper().filter_low_value(&mut report);
            assert!(kept(&report, VIEW), "cited where it fired");
            assert!(
                !kept(&report, MEMBER),
                "the view's composite never read init.php"
            );
        }

        #[test]
        fn an_archive_scope_composite_keeps_its_members_wrappers() {
            let proximity = fired(
                "container-proximity",
                Criticality::Suspicious,
                &["request-access"],
            );
            let mut report = archive(vec![proximity]);
            mapper().filter_low_value(&mut report);
            assert!(kept(&report, MEMBER));
        }

        #[test]
        fn a_decoded_views_host_keeps_its_wrappers() {
            let mut report = archive(vec![]);
            report.files[0]
                .findings
                .retain(|f| f.id.as_str() != "webshell-cluster");
            report.files.push(file(
                HOST,
                vec![fired(
                    "host-loader",
                    Criticality::Suspicious,
                    &["request-access"],
                )],
            ));
            mapper().filter_low_value(&mut report);
            assert!(kept(&report, VIEW), "the host's composite read its layer");
            assert!(!kept(&report, MEMBER));
        }

        /// An archive with enough members to be read across the pool: each
        /// member's wrapper is judged by that member's own leg, and the top
        /// level's by the strongest leg any file lists.
        #[test]
        fn a_large_archives_wrappers_are_judged_as_a_small_ones() {
            let large = |strongest: Criticality| {
                let mut report = archive(vec![]);
                report.findings = vec![fired(
                    "request-access",
                    Criticality::Suspicious,
                    &["request-dup"],
                )];
                report.files = (0..97)
                    .map(|i| {
                        let leg = match i {
                            40 => strongest,
                            _ if i % 2 == 0 => Criticality::Notable,
                            _ => Criticality::Component,
                        };
                        file(
                            &format!("pkg.zip!!m{i}.php"),
                            vec![
                                fired("request-access", Criticality::Notable, &["request-dup"]),
                                fired("request-dup", leg, &[]),
                            ],
                        )
                    })
                    .collect();
                report
            };
            let wrapped = |report: &AnalysisReport| -> Vec<bool> {
                (0..97)
                    .map(|i| kept(report, &format!("pkg.zip!!m{i}.php")))
                    .collect()
            };
            let top = |report: &AnalysisReport| {
                report
                    .findings
                    .iter()
                    .any(|f| f.id.as_str() == "request-access")
            };

            // No leg anywhere reaches the top wrapper's tier: it says more.
            let mut report = large(Criticality::Notable);
            assert_eq!(mapper().filter_low_value(&mut report), 49);
            assert!(top(&report));
            let expected: Vec<bool> = (0..97).map(|i| i % 2 == 1).collect();
            assert_eq!(wrapped(&report), expected);

            // One member's leg does: the top wrapper restates it, and goes.
            let mut report = large(Criticality::Hostile);
            assert_eq!(mapper().filter_low_value(&mut report), 50);
            assert!(!top(&report));
            assert_eq!(wrapped(&report), expected);
        }
    }
}
