#![allow(clippy::unwrap_used, clippy::expect_used)]

/// Nested archives draw on their parent's extraction budget, so the
/// total-size and file-count limits cover the whole tree.
#[test]
fn nested_archives_share_the_extraction_budget() {
    use super::ArchiveAnalyzer;
    use std::sync::Arc;
    let outer = ArchiveAnalyzer::new();
    let nested = outer.nested_archive_analyzer("inner.zip");
    assert!(Arc::ptr_eq(&outer.budget, &nested.budget));
    let child = outer.child_archive_config().apply(ArchiveAnalyzer::new());
    assert!(Arc::ptr_eq(&outer.budget, &child.budget));
    assert!(Arc::ptr_eq(
        &outer.budget,
        &outer.clone_for_member_analysis().budget
    ));
}

#[test]
#[allow(clippy::panic)] // An empty queue must never invoke its callback.
fn priority_members_preserve_queue_order_and_visit_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let indices: Vec<_> = (0..97).rev().collect();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let visited = std::sync::Mutex::new(Vec::new());
    pool.install(|| {
        super::for_each_priority_member(&indices, indices.len(), &|_| 0, |i| {
            visited.lock().unwrap().push(i);
        })
    });
    assert_eq!(visited.into_inner().unwrap(), indices);

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .unwrap();
    let counts: Vec<_> = (0..indices.len()).map(|_| AtomicUsize::new(0)).collect();
    pool.install(|| {
        super::for_each_priority_member(&indices, indices.len(), &|_| 0, |i| {
            counts[i].fetch_add(1, Ordering::Relaxed);
            std::thread::yield_now();
        })
    });
    assert!(counts.iter().all(|n| n.load(Ordering::Relaxed) == 1));
    pool.install(|| super::for_each_priority_member(&[], 0, &|_| 0, |_| panic!("empty queue")));
}

/// Members whose working set is over the budget run one at a time, the rest
/// of the queue beside them, and every member runs once.
#[test]
fn priority_members_over_the_working_set_budget_take_turns() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let indices: Vec<usize> = (0..40).collect();
    let over_budget = |i: usize| i.is_multiple_of(4);
    let weight = |i: usize| if over_budget(i) { u64::MAX / 2 } else { 0 };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .unwrap();
    let counts: Vec<_> = indices.iter().map(|_| AtomicUsize::new(0)).collect();
    let (held, most_held) = (AtomicUsize::new(0), AtomicUsize::new(0));
    pool.install(|| {
        super::for_each_priority_member(&indices, indices.len(), &weight, |i| {
            counts[i].fetch_add(1, Ordering::Relaxed);
            if over_budget(i) {
                most_held.fetch_max(held.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(2));
                held.fetch_sub(1, Ordering::SeqCst);
            }
        })
    });
    assert!(counts.iter().all(|n| n.load(Ordering::Relaxed) == 1));
    assert_eq!(most_held.load(Ordering::SeqCst), 1);
}

/// Every light member is analysed once, off the calling thread, while the
/// caller's own work runs on it.
#[test]
fn solo_members_are_each_analysed_once_beside_the_callers_work() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let light: Vec<usize> = (0..40).collect();
    let visits: Vec<AtomicUsize> = light.iter().map(|_| AtomicUsize::new(0)).collect();
    let caller = std::thread::current().id();
    let beside = AtomicUsize::new(0);
    super::dispatch::for_each_solo(
        &light,
        0,
        4,
        &|i| {
            assert_ne!(std::thread::current().id(), caller);
            assert_eq!(rayon::current_num_threads(), 1);
            visits[i].fetch_add(1, Ordering::Relaxed);
        },
        || {
            assert_eq!(std::thread::current().id(), caller);
            beside.fetch_add(1, Ordering::Relaxed);
        },
    );
    assert!(visits.iter().all(|v| v.load(Ordering::Relaxed) == 1));
    assert_eq!(beside.load(Ordering::Relaxed), 1);
}

#[test]
#[allow(clippy::panic)] // An empty group must never invoke its callback.
fn isolated_group_starts_while_the_only_scan_worker_is_busy() {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc::sync_channel,
    };
    use std::time::Duration;
    let (started, ready) = sync_channel(2);
    let (done, release) = sync_channel(2);
    let ready = Mutex::new(ready);
    let release = Mutex::new(release);
    let visits = [
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ];
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    pool.install(|| {
        super::for_each_heavy_member(
            &[0, 1, 2, 3],
            4,
            |i| match i {
                0 => Some(super::MemberDispatch::WholeMember(2)),
                1 => Some(super::MemberDispatch::SourceAnalysis),
                _ => None,
            },
            &|_| 0,
            |i| {
                visits[i].fetch_add(1, Ordering::Relaxed);
                if i < 2 {
                    if i == 0 {
                        assert!(crate::rayon_nest::on_isolated_leaf_pool());
                        assert_eq!(rayon::current_num_threads(), 2);
                        let analyzer = super::ArchiveAnalyzer::new();
                        analyzer
                            .lane_thread
                            .store(rayon::current_thread_index().unwrap(), Ordering::Relaxed);
                        assert!(
                            !analyzer.member_may_wait(),
                            "private worker indices must not be treated as scan lanes"
                        );
                    } else {
                        assert!(
                            rayon::current_thread_index().is_none(),
                            "source admission must allow off-pool duplicate waits"
                        );
                        crate::rayon_nest::with_isolated_leaf_pool(3, || {
                            assert!(crate::rayon_nest::on_isolated_leaf_pool());
                            assert_eq!(rayon::current_num_threads(), 3);
                        });
                    }
                    started.send(()).unwrap();
                    release
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .unwrap();
                } else if i == 2 {
                    assert_eq!(rayon::current_num_threads(), 1);
                    for _ in 0..2 {
                        ready
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(5))
                            .unwrap();
                    }
                    for _ in 0..2 {
                        done.send(()).unwrap();
                    }
                }
            },
        )
    });
    assert!(
        visits
            .iter()
            .all(|count| count.load(Ordering::Relaxed) == 1)
    );
    pool.install(|| {
        super::for_each_heavy_member(
            &[],
            4,
            |_| Some(super::MemberDispatch::WholeMember(2)),
            &|_| 0,
            |_| panic!("empty group"),
        )
    });
}

#[test]
fn owned_members_release_inputs_before_ordered_fold() {
    use super::par_filter_fold_owned_members;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct Input {
        index: usize,
        dropped: Arc<Vec<AtomicUsize>>,
    }
    impl Drop for Input {
        fn drop(&mut self) {
            self.dropped[self.index].fetch_add(1, Ordering::SeqCst);
        }
    }
    for parallel in [false, true] {
        let dropped = Arc::new((0..32).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>());
        let inputs = (0..32).map(|index| Input {
            index,
            dropped: Arc::clone(&dropped),
        });
        let mut folded = Vec::new();
        par_filter_fold_owned_members(
            inputs,
            parallel,
            0,
            |input| {
                (input.index % 3 == 0).then_some(super::MemberPriority {
                    native: false,
                    bytes: input.index,
                    dispatch: None,
                    working_set: 0,
                })
            },
            |input| input.index,
            |input| {
                assert_eq!(input.dropped[input.index].load(Ordering::SeqCst), 0);
                // A skipped or failed member still releases its buffer.
                (input.index % 5 != 0).then_some(input.index)
            },
            |index| {
                assert_eq!(dropped[index].load(Ordering::SeqCst), 1);
                folded.push(index);
            },
        );
        assert_eq!(folded, (0..32).filter(|i| i % 5 != 0).collect::<Vec<_>>());
        assert!(dropped.iter().all(|n| n.load(Ordering::SeqCst) == 1));
    }
}

use super::{
    ArchiveAnalyzer, is_interesting_jar_resource, jar_class_triage_score, jar_has_inline_trait,
    jar_inline_trait_ids, jar_nest_companion_indices, jar_should_retain_class, keep_top_ranked,
    rebase_nested_archive_entry_path, rebase_nested_file_path,
};
use crate::analyzers::FileType;
use std::sync::Arc;

/// Slimming retains local spans, so releasing matcher evidence must not
/// resurrect a dominated finding as an unanchored note, live or stored.
#[test]
fn slim_member_retained_spans_preserve_rendering() {
    use crate::output::{TinyOpts, format_context};
    use crate::types::{ContextLine, Criticality, Evidence, Facts, FindingKind};
    use crate::{AnalysisReport, FileAnalysis, Finding, TargetInfo};

    let finding = |id: &str, desc: &str, crit| {
        Finding::new(id, FindingKind::Capability, desc, 0.95)
            .with_criticality(crit)
            .with_evidence(vec![
                Evidence::new("string", "fixture", "evil").with_offset(0),
            ])
    };
    let winner = finding(
        "micro-behaviors/process/execute::winner",
        "Winning behavior",
        Criticality::Hostile,
    );
    let dominated = finding(
        "micro-behaviors/fs/read::dominated",
        "Overlapping behavior",
        Criticality::Notable,
    );
    let file = FileAnalysis {
        path: "member.py".into(),
        file_type: "python".into(),
        size: 11,
        context: vec![ContextLine {
            loc: 0,
            line: Some(1),
            col: Some(1),
            data: b"evil(data)\n".to_vec(),
        }],
        findings: vec![winner, dominated],
        ..FileAnalysis::default()
    };
    let slim = super::rebuild_slim_member(file.clone(), &crate::Engine::empty());
    assert!(file.finding_has_local_offset(1));
    assert!(slim.finding_has_local_offset(1));
    assert_eq!(
        crate::types::traits_findings::finding_spans(&file.findings[1]),
        crate::types::traits_findings::finding_spans(&slim.findings[1])
    );

    let report = |file| {
        let mut report = AnalysisReport::new(TargetInfo::default());
        report.files.push(file);
        report
    };
    let full = report(file);
    let slim = report(slim);
    let terminal = |report: &AnalysisReport| format_context(report, &TinyOpts::terminal());
    assert!(!terminal(&full).contains("Overlapping behavior"));
    assert_eq!(terminal(&full), terminal(&slim));
    for report in [&full, &slim] {
        let stored = crate::types::compact_from_files(&report.files, Facts::Full);
        let decoded = crate::report_input::decode(&serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(terminal(&decoded.report), terminal(report));
    }
}

#[test]
fn jar_inline_yara_selection_requires_an_alert_definition() {
    use crate::composite_rules::{Condition, TraitDefinition};
    use crate::types::Criticality;
    let definitions: Vec<_> = [
        ("quiet", Criticality::Notable),
        ("baseline", Criticality::Baseline),
        ("exception", Criticality::Exception),
        ("review", Criticality::Suspicious),
        ("attack", Criticality::Hostile),
    ]
    .into_iter()
    .map(|(id, crit)| TraitDefinition {
        id: id.to_string(),
        crit,
        r#if: Condition::Yara {
            source: String::new(),
            compiled: None,
            namespace: None,
        },
        ..Default::default()
    })
    .collect();
    let (ids, review) = jar_inline_trait_ids(&definitions);
    assert_eq!(ids.len(), 2);
    assert_eq!(review.len(), 1);
    let notable = crate::yara_engine::YaraScan {
        inline_traits: [("inline.quiet".to_owned(), Vec::new())].into(),
        ..crate::yara_engine::YaraScan::default()
    };
    assert!(jar_has_inline_trait(&notable, &review));
    assert!(!jar_should_retain_class(&notable, &ids));
    for (namespaces, regular_match, expected) in [
        (vec!["inline.review"], false, true),
        (vec!["inline.attack"], false, true),
        (
            vec!["inline.quiet", "inline.baseline", "inline.exception"],
            false,
            false,
        ),
        (vec!["inline.unknown", "review"], false, false),
        (vec![], false, false),
        (vec![], true, true),
        (vec!["inline.quiet"], true, true),
    ] {
        let mut scan = crate::yara_engine::YaraScan {
            inline_traits: namespaces
                .into_iter()
                .map(|ns| (ns.to_string(), vec![]))
                .collect(),
            ..Default::default()
        };
        if regular_match {
            scan.matches.push(serde_json::from_value(serde_json::json!({
                "rule": "regular", "namespace": "test.regular", "crit": "notable", "desc": "Marker"
            })).unwrap());
        }
        assert_eq!(jar_should_retain_class(&scan, &ids), expected, "{scan:?}");
    }
}

#[test]
fn jar_selection_retains_low_scoring_nest_companions_only() {
    let paths: Vec<String> = [
        "p/Client.class",
        "p/Client$Trust.class",
        "p/Client$Trust$1.class",
        "p/ClientExtra.class",
        "other/Client$Trust.class",
        "p/$Proxy1.class",
        "p/$Proxy1$Handler.class",
        "p/Unrelated.class",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(
        jar_nest_companion_indices(&paths, ["p/Client.class"].into_iter()),
        [2, 1]
    );
    // Selecting an inner class restores its outer class and siblings.
    assert_eq!(
        jar_nest_companion_indices(&paths, ["p/Client$Trust.class"].into_iter()),
        [2, 0]
    );
    // Duplicate seeds do not duplicate companions; a leading '$' is legal.
    assert_eq!(
        jar_nest_companion_indices(&paths, ["p/$Proxy1.class", "p/$Proxy1.class"].into_iter()),
        [6]
    );
    assert!(jar_nest_companion_indices(&paths, std::iter::empty()).is_empty());
    assert!(jar_nest_companion_indices(&paths, ["p/ClientExtra.class"].into_iter()).is_empty());
}

#[test]
fn jar_class_triage_prioritizes_salient_apis_over_archive_padding() {
    let padding = b"ordinary/application/Padding java/lang/Object";
    let payload = b"java/lang/ProcessBuilder okhttp3/MultipartBody com/sun/jna/Pointer";

    assert_eq!(jar_class_triage_score(padding), 0);
    assert_eq!(jar_class_triage_score(payload), 3);
    assert!(jar_class_triage_score(payload) > jar_class_triage_score(padding));

    let session_stage = b"getAccessToken java/util/jar/JarInputStream java/lang/reflect/Method";
    let ordinary_io = b"java/io/FileOutputStream java/nio/file/Files";
    let raw_tls =
        b"javax/net/ssl/SSLSocket javax/net/ssl/SNIHostName /dns-query?name= Content-Length:";
    assert!(jar_class_triage_score(session_stage) > jar_class_triage_score(ordinary_io));
    assert!(jar_class_triage_score(raw_tls) > jar_class_triage_score(ordinary_io));

    let mut ranked = vec![1, 5, 2, 4, 3];
    keep_top_ranked(&mut ranked, 3, |left, right| right.cmp(left));
    assert_eq!(ranked, [5, 4, 3]);
}

#[test]
fn archive_member_yara_filetypes_use_detected_binary_type() {
    for ft in [
        FileType::Elf,
        FileType::Pe,
        FileType::Data,
        FileType::Shellcode,
    ] {
        assert_eq!(
            ArchiveAnalyzer::archive_member_yara_filetypes(&ft),
            [ft.label()]
        );
    }
    assert!(ArchiveAnalyzer::archive_member_yara_filetypes(&FileType::Unknown).is_empty());
}

#[test]
fn archive_member_yara_skip_skips_yara_rule_sources() {
    // A rule file lists the very strings the rules match on, so scanning it
    // with YARA self-detects and reports the rule's subject as a hostile hit
    // on the corpus that merely documents it.
    for path in [
        "rules/apt_cryptominer.yar",
        "rules/APT_Cryptominer.YARA",
        "third_party/elastic/Multi_Cryptominer_Xmrig.yara",
    ] {
        assert_eq!(
            ArchiveAnalyzer::archive_member_yara_skip_reason(path, &FileType::Python, 4096),
            Some("YARA rule source"),
            "{path} should skip the YARA pass",
        );
    }
    // Not a rule file: `.yarn` and a name merely containing "yara" are scanned.
    for path in ["app/.yarnrc", "docs/yara-tutorial.py"] {
        assert_eq!(
            ArchiveAnalyzer::archive_member_yara_skip_reason(path, &FileType::Python, 4096),
            None,
            "{path} should still be scanned",
        );
    }
}

#[test]
fn archive_member_yara_skip_skips_only_unidentified_members() {
    // An unidentified member has no bucket and would scan every tier, so its
    // YARA pass is skipped. Every identified type scans its own label bucket
    // plus fallback, so rules written for it (lockfiles, Clojure, ...) run.
    assert_eq!(
        ArchiveAnalyzer::archive_member_yara_skip_reason("member", &FileType::Unknown, 1024),
        Some("no targeted YARA tier for file type"),
    );
    for ft in [
        FileType::YarnLock,
        FileType::CargoLock,
        FileType::RequirementsTxt,
        FileType::Clojure,
        FileType::Shellcode,
        FileType::Python,
        FileType::Elf,
        FileType::Pe,
    ] {
        assert_eq!(
            ArchiveAnalyzer::archive_member_yara_skip_reason("member", &ft, 1024),
            None,
            "{ft:?} should be scanned",
        );
    }
}

#[test]
fn archive_member_analysis_skip_matches_all_files_policy() {
    let default_analyzer = ArchiveAnalyzer::new();
    assert_eq!(
        default_analyzer.archive_member_analysis_skip_reason(&FileType::Unknown, "member"),
        Some("non-program archive member and all_files is false")
    );
    for path in [
        "go.work",
        "package/go.work.sum",
        "package/vendor/modules.txt",
    ] {
        assert_eq!(
            default_analyzer.archive_member_analysis_skip_reason(&FileType::Unknown, path),
            None
        );
    }
    // HTML members are analyzed by default: they carry inline <script> and
    // are the whole payload of the npm-as-CDN phishing packages.
    assert_eq!(
        default_analyzer.archive_member_analysis_skip_reason(&FileType::Html, "member"),
        None
    );
    assert_eq!(
        default_analyzer.archive_member_analysis_skip_reason(&FileType::Pe, "member"),
        None
    );
    assert_eq!(
        default_analyzer
            .archive_member_analysis_skip_reason(&FileType::Data, "package/parse.ts.map"),
        None
    );

    let all_files_analyzer =
        ArchiveAnalyzer::new().with_analysis_options(Arc::new(crate::AnalysisOptions {
            all_files: true,
            ..crate::AnalysisOptions::default()
        }));
    assert_eq!(
        all_files_analyzer.archive_member_analysis_skip_reason(&FileType::Unknown, "member"),
        None
    );
    assert_eq!(
        all_files_analyzer.archive_member_analysis_skip_reason(&FileType::Html, "member"),
        None
    );
}

#[test]
fn unknown_archive_member_with_embedded_pe_is_analyzed_by_default() {
    let mut data = vec![0u8; 4106];
    data[..2].copy_from_slice(b"MZ");
    let offset = 10;
    data[offset..offset + 2].copy_from_slice(b"MZ");
    data[offset + 0x3c..offset + 0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = offset + 0x80;
    data[pe..pe + 4].copy_from_slice(b"PE\0\0");
    data[pe + 4..pe + 6].copy_from_slice(&0x14cu16.to_le_bytes());
    data[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
    data[pe + 20..pe + 22].copy_from_slice(&0xe0u16.to_le_bytes());
    data[pe + 24..pe + 26].copy_from_slice(&0x10bu16.to_le_bytes());
    let section = pe + 24 + 0xe0;
    data[section + 16..section + 20].copy_from_slice(&512u32.to_le_bytes());
    data[section + 20..section + 24].copy_from_slice(&512u32.to_le_bytes());
    let analyzer = ArchiveAnalyzer::new();
    let hash = crate::analyzers::utils::calculate_sha256(&data);
    let report = analyzer
        .analyze_extracted_member_on_current_pool(
            std::path::Path::new("wrapper.bin"),
            "wrapper.bin",
            &data,
            &FileType::Unknown,
            &hash,
            None,
        )
        .unwrap()
        .unwrap();
    assert!(report.files.iter().any(|file| file.file_type == "pe"));

    data[pe] = 0;
    let hash = crate::analyzers::utils::calculate_sha256(&data);
    assert!(
        analyzer
            .analyze_extracted_member_on_current_pool(
                std::path::Path::new("wrapper.bin"),
                "wrapper.bin",
                &data,
                &FileType::Unknown,
                &hash,
                None,
            )
            .unwrap()
            .is_none()
    );
}

#[test]
fn nested_archive_stack_preserves_owner_and_stack_headroom() {
    let counters = crate::rayon_nest::isolate_counters();
    let first = crate::rayon_nest::enter_toplevel_analysis_on(false);
    let second = crate::rayon_nest::enter_toplevel_analysis_on(false);
    assert_eq!(counters.toplevel_in_flight(), 2);
    assert!(crate::rayon_nest::inner_work_parallel());
    assert_eq!(counters.inner_owners(), 1);
    let caller = std::thread::current().id();
    super::with_nested_archive_stack(|| {
        assert_eq!(std::thread::current().id(), caller);
        assert!(crate::rayon_nest::inner_work_parallel());
        assert_eq!(counters.inner_owners(), 1, "must borrow the existing owner");
        assert!(stacker::remaining_stack().is_some_and(|bytes| bytes >= 8 * 1024 * 1024));
        Ok(())
    })
    .expect("nested stack boundary");
    assert_eq!(counters.inner_owners(), 1);
    drop(second);
    drop(first);
    assert_eq!(counters.inner_owners(), 0);
    assert_eq!(counters.toplevel_in_flight(), 0);
}

#[test]
#[allow(clippy::panic, reason = "exercise the nested analyzer panic boundary")]
fn nested_archive_stack_keeps_panic_as_an_analysis_error() {
    let error = super::with_nested_archive_stack::<()>(|| panic!("nested stack fixture"))
        .expect_err("nested panic must not escape the analysis boundary");
    assert_eq!(
        error.to_string(),
        "Nested archive analysis panicked: nested stack fixture"
    );
}

#[test]
fn jar_resource_selector_keeps_code_under_meta_inf() {
    // Webjars serve scripts from META-INF/resources/, and native libraries
    // ship under META-INF/native/: both run, so neither may be skipped.
    for (path, file_type) in [
        (
            "META-INF/resources/_static/lib/1.0/index.js",
            FileType::JavaScript,
        ),
        ("META-INF/native/libloader.so", FileType::Elf),
    ] {
        assert!(
            is_interesting_jar_resource(std::path::Path::new(path), &file_type),
            "{path}"
        );
    }
}

#[test]
fn jar_resource_selector_keeps_nested_archives_under_meta_inf() {
    let nested = std::path::Path::new("META-INF/jars/loader.jar");
    assert!(is_interesting_jar_resource(nested, &FileType::Jar));
    // A nested archive is kept by its detected type whatever its name says.
    assert!(is_interesting_jar_resource(
        std::path::Path::new("META-INF/jars/loader.bin"),
        &FileType::Zip
    ));

    let service = std::path::Path::new("META-INF/services/example.Service");
    assert!(!is_interesting_jar_resource(service, &FileType::Text));
    assert!(is_interesting_jar_resource(
        std::path::Path::new("META-INF/MANIFEST.MF"),
        &FileType::Text
    ));
}

#[test]
fn nested_file_paths_retain_the_complete_provenance_chain() {
    assert_eq!(
        rebase_nested_file_path("bundle.zip!!setup.exe", "setup.exe!!app/bin/payload.dll"),
        "bundle.zip!!setup.exe!!app/bin/payload.dll"
    );
    assert_eq!(
        rebase_nested_file_path(
            "bundle.zip!!setup.exe",
            "bundle.zip!!setup.exe!!app/bin/payload.dll"
        ),
        "bundle.zip!!setup.exe!!app/bin/payload.dll"
    );
    assert_eq!(
        rebase_nested_file_path("bundle.zip!!setup.exe", "payload.dll"),
        "bundle.zip!!setup.exe!!payload.dll"
    );
    assert_eq!(
        rebase_nested_file_path("bundle.zip!!setup.exe", "setup.exe##base64@0x7b"),
        "bundle.zip!!setup.exe##base64@0x7b"
    );
    assert_eq!(
        rebase_nested_file_path(
            "bundle.zip!!src/setup.exe",
            "src/setup.exe##unicode-escape@0x10"
        ),
        "bundle.zip!!src/setup.exe##unicode-escape@0x10"
    );
    assert_eq!(
        rebase_nested_file_path("bundle.zip!setup.exe", "setup.exe!!payload.dll"),
        "bundle.zip!!setup.exe!!payload.dll"
    );
}

#[test]
fn nested_archive_entry_paths_keep_the_inventory_separator() {
    assert_eq!(
        rebase_nested_archive_entry_path("inner.tar.gz", "inner.tar.gz!script.sh"),
        "inner.tar.gz!script.sh"
    );
    assert_eq!(
        rebase_nested_archive_entry_path("bundle.zip!setup.exe", "setup.exe!!app/bin/payload.dll"),
        "bundle.zip!setup.exe!app/bin/payload.dll"
    );
}

/// What the extracted-tree walk cannot reach is recorded, not dropped: a
/// payload buried past the depth limit shows up as a gap in the report.
#[test]
fn extracted_files_records_entries_past_the_depth_limit() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("top.js"), b"1").unwrap();
    let mut deep = root.path().to_path_buf();
    for i in 0..=crate::analyzers::archive::guards::MAX_ARCHIVE_MEMBER_DEPTH {
        deep.push(format!("d{i}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("payload.js"), b"require('child_process')").unwrap();

    let mut report = crate::types::AnalysisReport::new(crate::types::TargetInfo {
        path: "x.zip".into(),
        file_type: "zip".into(),
        size_bytes: 0,
        sha256: String::new(),
        architectures: None,
    });
    let files = super::tempdir::extracted_files(root.path(), &mut report);
    assert_eq!(files.len(), 1);
    assert!(
        report
            .metadata
            .errors
            .iter()
            .any(|e| e.contains("deeper than")),
        "{:?}",
        report.metadata.errors
    );
    assert!(!report.analysis_gaps.is_empty());
}

/// Members finish in any order, but their results fold in item order, each
/// exactly once, filtered ones skipped — however the hand-over races. Uneven
/// member costs make later items finish first, which is the case where a
/// worker hands its result in while another is folding.
#[test]
fn members_fold_in_item_order_however_they_finish() {
    let items: Vec<u32> = (0..3000).collect();
    for _ in 0..4 {
        let mut folded = Vec::new();
        super::par_filter_fold_members(
            &items,
            true,
            0,
            |_| None,
            |&i| (i % 13) as usize,
            |&i| {
                // Early items are slow, so later ones overtake them.
                let spin = u64::from((3000 - i) % 97) * 200;
                let mut x = 0u64;
                for k in 0..spin {
                    x = std::hint::black_box(x.wrapping_add(k));
                }
                std::hint::black_box(x);
                (i % 7 != 3).then_some(i)
            },
            |i| {
                // A fold that takes a while, so hand-overs overlap with it.
                let mut x = 0u64;
                for k in 0..500u64 {
                    x = std::hint::black_box(x.wrapping_add(k));
                }
                std::hint::black_box(x);
                folded.push(i);
            },
        );
        let want: Vec<u32> = items.iter().copied().filter(|i| i % 7 != 3).collect();
        assert_eq!(folded, want);
    }
}

/// Members sampled under a cap are taken in this order: the archive's own
/// manifests, entrypoints and code before vendored dependencies' manifests,
/// and media last.
#[test]
fn member_signal_rank_puts_own_code_before_vendored_and_media() {
    use std::path::Path;
    let rank = |p: &str| super::member_signal_rank(Path::new(p));
    let ordered = [
        "pkg/package.json",
        "pkg/index.js",
        "app/src/main/java/com/x/Bot.java",
        "app/src/main/smali/a/B.smali",
        "pkg/node_modules/dep/package.json",
        "app/src/main/res/values/strings.xml",
        "pkg/node_modules/dep/lib/util.js",
        "pkg/node_modules/dep/README.md",
        "app/build/res/merged/icon.png.flat",
        "pkg/assets/logo.png",
    ];
    for pair in ordered.windows(2) {
        assert!(
            rank(pair[0]) <= rank(pair[1]),
            "{} (rank {}) must sort no later than {} (rank {})",
            pair[0],
            rank(pair[0]),
            pair[1],
            rank(pair[1])
        );
    }
    assert!(rank("app/src/main/java/com/x/Bot.java") < rank("pkg/node_modules/dep/package.json"));
    assert!(rank("pkg/node_modules/dep/package.json") < rank("pkg/node_modules/dep/lib/util.js"));
    assert!(rank("pkg/node_modules/dep/README.md") < rank("pkg/assets/logo.png"));
    // A manifest's name is matched case-insensitively.
    assert_eq!(rank("META-INF/MANIFEST.MF"), rank("pkg/package.json"));
}

/// A record is a wrapper when another's path extends its own at a `!` or
/// `##` boundary, which is what asking each record against every other
/// found.
#[test]
fn wrappers_are_the_paths_another_extends_at_a_boundary() {
    use crate::FileAnalysis;
    let paths = [
        "a.zip",
        "a.zip!inner.tar",
        "a.zip!inner.tar!x.js",
        "a.zip!inner.tar.gz",
        "b.js",
        "b.js##base64@12",
        "b.js##base64@12!c.py",
        "b.jsx",
        "c#d",
        "c#d#e",
        "d!",
        "",
        "!e",
    ];
    let files: Vec<FileAnalysis> = paths
        .iter()
        .map(|path| FileAnalysis {
            path: (*path).to_string(),
            ..FileAnalysis::default()
        })
        .collect();
    let wrappers = super::wrapper_paths(&files);
    for file in &files {
        let path = &file.path;
        let extended = files.iter().any(|f| {
            f.path.len() > path.len()
                && f.path.starts_with(path.as_str())
                && (f.path.as_bytes().get(path.len()) == Some(&b'!')
                    || f.path.as_bytes()[path.len()..].starts_with(b"##"))
        });
        assert_eq!(wrappers.contains(path.as_str()), extended, "{path:?}");
    }
    assert!(wrappers.contains("a.zip") && wrappers.contains("b.js##base64@12"));
    assert!(!wrappers.contains("b.jsx") && !wrappers.contains("c#d"));
}
