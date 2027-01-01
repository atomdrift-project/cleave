//! Test module.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Tests for TraitDefinition evaluation with focus on constraints and security features.
//!
//! Comprehensive test coverage for:
//! - Size constraints (size_min, size_max)
//! - Count constraints (count_min, count_max)
//! - Density constraints (per_kb_min, per_kb_max)
//! - Timeout protection (MAX_RULE_EVAL_DURATION)
//! - Platform and file type filtering
//! - Downgrade logic

use super::condition::{
    Condition, KvQuery, NotException, NotExceptionStructured, SymbolQuery, TextQuery,
};
use super::context::EvaluationContext;
use super::traits::*;
use super::types::{Arch, FileType, Platform};
use crate::types::{AnalysisReport, Criticality, Import, TargetInfo};
use std::path::PathBuf;

/// Helper: Create minimal trait definition
fn create_test_trait(id: &str, condition: Condition) -> TraitDefinition {
    TraitDefinition {
        id: id.to_string(),
        desc: "Test trait".to_string(),
        crit: Criticality::Notable,
        conf: 1.0,
        r#for: vec![FileType::All],
        for_from_groups: false,
        platforms: vec![Platform::All],
        arch: vec![Arch::All],
        mbc: None,
        attack: None,
        r#if: condition,
        size_min: None,
        size_max: None,
        count_min: None,
        count_max: None,
        per_kb_min: None,
        per_kb_max: None,
        entropy_min: None,
        entropy_max: None,

        unless: None,
        downgrade: None,
        defined_in: PathBuf::from("test.yaml"),
        not: None,
        precision: None,
        ..Default::default()
    }
}

/// Helper: Create test report with specific size
fn create_report_with_size(size_bytes: u64) -> AnalysisReport {
    AnalysisReport::new(TargetInfo {
        path: "test.bin".to_string(),
        file_type: "executable".to_string(),
        size_bytes,
        sha256: "test".to_string(),
        architectures: None,
    })
}

/// Helper: Create test context
fn create_test_context(report: AnalysisReport, binary_data: Vec<u8>) -> EvaluationContext<'static> {
    let leaked_report = Box::leak(Box::new(report));
    let leaked_data = Box::leak(binary_data.into_boxed_slice());
    EvaluationContext::test_only_new(leaked_report, leaked_data, FileType::All)
}

// ==================== Size constraint tests ====================

#[test]
fn test_size_min_constraint_pass() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/size::min_pass", condition);
    trait_def.size_min = Some(100); // Require at least 100 bytes

    let mut report = create_report_with_size(1024); // 1KB file
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when size >= size_min");
}

#[test]
fn test_size_min_constraint_fail() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/size::min_fail", condition);
    trait_def.size_min = Some(2000); // Require at least 2000 bytes

    let mut report = create_report_with_size(1024); // 1KB file (too small)
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_none(), "Should not match when size < size_min");
}

#[test]
fn test_size_max_constraint_pass() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/size::max_pass", condition);
    trait_def.size_max = Some(5000); // Max 5000 bytes

    let mut report = create_report_with_size(1024); // 1KB file
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when size <= size_max");
}

#[test]
fn test_size_max_constraint_fail() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/size::max_fail", condition);
    trait_def.size_max = Some(500); // Max 500 bytes

    let mut report = create_report_with_size(1024); // 1KB file (too large)
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_none(), "Should not match when size > size_max");
}

#[test]
fn test_size_range_constraint() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/size::range", condition);
    trait_def.size_min = Some(500);
    trait_def.size_max = Some(2000);

    let mut report = create_report_with_size(1024); // 1KB file (within range)
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when size in range");
}

// ==================== Count constraint tests ====================

#[test]
fn test_count_min_constraint_pass() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/count::min_pass", condition);
    trait_def.count_min = Some(2); // Require at least 2 matches

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "func1".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func2".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func3".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when count >= count_min");
}

/// A `value` path ending in `[*]` counts every value that matches, not just
/// the first, which is the one the finding shows.
#[test]
fn count_min_counts_every_matching_value() {
    let evaluate = |min: usize| {
        let mut trait_def = create_test_trait(
            "test/count::values",
            Condition::Kv(KvQuery {
                path: "members[*].name".to_string(),
                regex: Some("^gen".to_string()),
                ..Default::default()
            }),
        );
        trait_def.count_min = Some(min);
        let mut report = create_report_with_size(1024);
        report.values_tree = Some(Box::new(serde_json::json!({
            "members": [{"name": "gen1"}, {"name": "main"}, {"name": "gen2"}, {"name": "gen3"}]
        })));
        trait_def
            .evaluate(&create_test_context(report, vec![]))
            .is_some()
    };
    assert!(evaluate(3));
    assert!(!evaluate(4));
}

#[test]
fn test_count_min_constraint_fail() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/count::min_fail", condition);
    trait_def.count_min = Some(5); // Require at least 5 matches

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "func1".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func2".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_none(), "Should not match when count < count_min");
}

#[test]
fn test_count_max_constraint_pass() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/count::max_pass", condition);
    trait_def.count_max = Some(5); // Max 5 matches

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "func1".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func2".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when count <= count_max");
}

#[test]
fn test_count_max_constraint_fail() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/count::max_fail", condition);
    trait_def.count_max = Some(1); // Max 1 match

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "func1".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func2".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func3".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_none(), "Should not match when count > count_max");
}

// ==================== Density constraint tests ====================

#[test]
fn test_per_kb_min_constraint_pass() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/density::min_pass", condition);
    trait_def.per_kb_min = Some(1.0); // At least 1 match per KB

    let mut report = create_report_with_size(2048); // 2KB file
    // Add 3 matches = 1.5 matches/KB
    report.imports.push(Import {
        symbol: "func1".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func2".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func3".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when density >= per_kb_min");
}

#[test]
fn test_per_kb_min_constraint_fail() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/density::min_fail", condition);
    trait_def.per_kb_min = Some(5.0); // At least 5 matches per KB

    let mut report = create_report_with_size(2048); // 2KB file
    // Add 2 matches = 1.0 matches/KB (too low)
    report.imports.push(Import {
        symbol: "func1".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func2".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(
        result.is_none(),
        "Should not match when density < per_kb_min"
    );
}

#[test]
fn test_per_kb_max_constraint_pass() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/density::max_pass", condition);
    trait_def.per_kb_max = Some(10.0); // Max 10 matches per KB

    let mut report = create_report_with_size(1024); // 1KB file
    // Add 5 matches = 5.0 matches/KB
    for i in 0..5 {
        report.imports.push(Import {
            symbol: format!("func{}", i),
            library: None,
            offset: None,
            alias: None,
        });
    }

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when density <= per_kb_max");
}

#[test]
fn test_per_kb_max_constraint_fail() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/density::max_fail", condition);
    trait_def.per_kb_max = Some(2.0); // Max 2 matches per KB

    let mut report = create_report_with_size(1024); // 1KB file
    // Add 10 matches = 10.0 matches/KB (too high)
    for i in 0..10 {
        report.imports.push(Import {
            symbol: format!("func{}", i),
            library: None,
            offset: None,
            alias: None,
        });
    }

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(
        result.is_none(),
        "Should not match when density > per_kb_max"
    );
}

#[test]
fn test_per_kb_max_zero_byte_file_with_matches_fails() {
    // A zero-byte file with any matches has infinite density — must fail a max ceiling.
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/density::max_zero_byte_fail", condition);
    trait_def.per_kb_max = Some(100.0);

    let mut report = create_report_with_size(0); // zero-byte file
    report.imports.push(Import {
        symbol: "func1".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(
        result.is_none(),
        "Zero-byte file with matches has infinite density and must fail per_kb_max"
    );
}

#[test]
fn test_per_kb_max_zero_byte_file_no_matches_passes() {
    // A zero-byte file with no matches has zero matches/KB — passes the ceiling check.
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/density::max_zero_byte_pass", condition);
    trait_def.per_kb_max = Some(100.0);
    // No count_min means zero matches is still potentially valid — the condition just won't fire,
    // so evaluate() returns None because the condition itself doesn't match.
    // Add count_min=0 explicitly so only the density gate matters.
    // (The default is None which lets zero-match results through the count gate.)

    let report = create_report_with_size(0); // zero-byte file, no matches

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    // With no matches the condition doesn't fire → result is None regardless.
    // The important thing is that we don't panic on a zero-byte file.
    assert!(
        result.is_none(),
        "Zero-byte file with no matches should produce no result (condition never fires)"
    );
}

// ==================== Platform filtering tests ====================

#[test]
fn test_platform_filter_match() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/platform::match", condition);
    trait_def.platforms = vec![Platform::Linux, Platform::MacOS];

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.platforms = &[Platform::Linux]; // Context has Linux

    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when platforms intersect");
}

#[test]
fn test_platform_filter_no_match() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/platform::no_match", condition);
    trait_def.platforms = vec![Platform::Linux, Platform::MacOS];

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.platforms = &[Platform::Windows]; // No intersection

    let result = trait_def.evaluate(&ctx);

    assert!(
        result.is_none(),
        "Should not match when platforms don't intersect"
    );
}

#[test]
fn test_platform_all_matches_everything() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/platform::all", condition);
    trait_def.platforms = vec![Platform::All];

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.platforms = &[Platform::Windows];

    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Platform::All should match any platform");
}

// ==================== Architecture filtering tests ====================

#[test]
fn test_arch_filter_match() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/arch::match", condition);
    trait_def.arch = vec![Arch::Arm, Arch::Aarch64];

    let mut report = create_report_with_size(1024);
    report.target.architectures = Some(vec!["arm".to_string()]);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.arch = vec![Arch::Arm].into();

    let result = trait_def.evaluate(&ctx);
    assert!(result.is_some(), "Should match when arch intersects");
}

#[test]
fn test_arch_filter_no_match() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/arch::no_match", condition);
    trait_def.arch = vec![Arch::X86, Arch::X86_64];

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.arch = vec![Arch::Arm].into();

    let result = trait_def.evaluate(&ctx);
    assert!(
        result.is_none(),
        "Should not match when arch doesn't intersect"
    );
}

#[test]
fn test_arch_all_matches_any_file_arch() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let trait_def = create_test_trait("test/arch::all_trait", condition);
    assert_eq!(trait_def.arch, vec![Arch::All]);

    let mut report = create_report_with_size(1024);
    report.target.architectures = Some(vec!["aarch64".to_string()]);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.arch = vec![Arch::Aarch64].into();

    let result = trait_def.evaluate(&ctx);
    assert!(
        result.is_some(),
        "Arch::All trait should match any file architecture"
    );
}

#[test]
fn test_arch_file_all_matches_any_trait_arch() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/arch::file_all", condition);
    trait_def.arch = vec![Arch::X86];

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    assert_eq!(ctx.arch, vec![Arch::All].into());

    let result = trait_def.evaluate(&ctx);
    assert!(
        result.is_some(),
        "File with unknown arch (All) should match any trait arch"
    );
}

#[test]
fn test_arch_no_default_to_runtime_arch() {
    let report = create_report_with_size(1024);
    assert!(report.target.architectures.is_none());
    let ctx = create_test_context(report, vec![]);
    assert_eq!(
        ctx.arch,
        vec![Arch::All].into(),
        "Default arch must be All when report has no architectures"
    );
}

#[test]
fn test_arch_from_report_str_parsing() {
    assert_eq!(Arch::from_report_str("x86_64"), Arch::X86_64);
    assert_eq!(Arch::from_report_str("i386"), Arch::X86);
    assert_eq!(Arch::from_report_str("aarch64"), Arch::Aarch64);
    assert_eq!(Arch::from_report_str("arm"), Arch::Arm);
    assert_eq!(Arch::from_report_str("arm64"), Arch::Aarch64);
    assert_eq!(Arch::from_report_str("arm64e"), Arch::Aarch64);
    assert_eq!(Arch::from_report_str("ARM"), Arch::Arm);
    assert_eq!(Arch::from_report_str("ARM64"), Arch::Aarch64);
    assert_eq!(Arch::from_report_str("riscv"), Arch::Riscv);
    assert_eq!(Arch::from_report_str("mips"), Arch::Mips);
    assert_eq!(Arch::from_report_str("m68k"), Arch::M68k);
}

#[test]
fn test_arch_from_str_yaml_parsing() {
    assert_eq!(Arch::parse("x86"), Some(Arch::X86));
    assert_eq!(Arch::parse("x86-64"), Some(Arch::X86_64));
    assert_eq!(Arch::parse("aarch64"), Some(Arch::Aarch64));
    assert_eq!(Arch::parse("arm"), Some(Arch::Arm));
    assert_eq!(Arch::parse("arm64"), Some(Arch::Aarch64));
    assert_eq!(Arch::parse("amd64"), Some(Arch::X86_64));
    assert_eq!(Arch::parse("ppc"), Some(Arch::Powerpc));
    assert_eq!(Arch::parse("sh"), Some(Arch::Superh));
    assert_eq!(Arch::parse("all"), Some(Arch::All));
    assert_eq!(Arch::parse("x86_46"), None);
}

#[test]
fn test_arch_multi_arch_file() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/arch::multi_arch", condition);
    trait_def.arch = vec![Arch::X86_64];

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.arch = vec![Arch::X86_64, Arch::Aarch64].into();

    let result = trait_def.evaluate(&ctx);
    assert!(
        result.is_some(),
        "Should match when file contains target architecture"
    );
}

#[test]
fn test_arch_clamp_range_fat_binary() {
    let report = create_report_with_size(200000);
    let binary_data = vec![0u8; 200000];
    let mut ctx = create_test_context(report, binary_data);
    ctx.arch_ranges = Some(&[(Arch::X86_64, 0..100000), (Arch::Aarch64, 100000..200000)]);

    // Trait targeting x86-64 should clamp to first slice
    let clamp = ctx.arch_clamp_range(&[Arch::X86_64]);
    assert_eq!(clamp, Some((0, 100000)));

    // Trait targeting aarch64 should clamp to second slice
    let clamp = ctx.arch_clamp_range(&[Arch::Aarch64]);
    assert_eq!(clamp, Some((100000, 200000)));

    // Trait targeting All should not clamp
    let clamp = ctx.arch_clamp_range(&[Arch::All]);
    assert!(clamp.is_none());

    // No arch_ranges means no clamping
    ctx.arch_ranges = None;
    let clamp = ctx.arch_clamp_range(&[Arch::X86_64]);
    assert!(clamp.is_none());
}

// ==================== File type filtering tests ====================

#[test]
fn test_file_type_filter_match() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/filetype::match", condition);
    trait_def.r#for = vec![FileType::Elf, FileType::Macho];

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.file_type = FileType::Elf;

    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some(), "Should match when file type matches");
}

#[test]
fn test_file_type_filter_no_match() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/filetype::no_match", condition);
    trait_def.r#for = vec![FileType::Python, FileType::JavaScript];

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let mut ctx = create_test_context(report, vec![]);
    ctx.file_type = FileType::Elf;

    let result = trait_def.evaluate(&ctx);

    assert!(
        result.is_none(),
        "Should not match when file type doesn't match"
    );
}

// ==================== Constraint combination tests ====================

#[test]
fn test_all_constraints_combined() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: None,
        substr: Some("func".to_string()),
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/constraints::combined", condition);
    trait_def.size_min = Some(512);
    trait_def.size_max = Some(2048);
    trait_def.count_min = Some(2);
    trait_def.count_max = Some(10);
    trait_def.per_kb_min = Some(1.0);
    trait_def.per_kb_max = Some(5.0);

    let mut report = create_report_with_size(1024); // 1KB file
    // Add 3 matches = 3.0 matches/KB
    report.imports.push(Import {
        symbol: "func1".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func2".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    report.imports.push(Import {
        symbol: "func3".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(
        result.is_some(),
        "Should match when all constraints satisfied"
    );
}

// ==================== Finding generation tests ====================

#[test]
fn test_finding_contains_evidence() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let trait_def = create_test_trait("test/finding::evidence", condition);

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some());
    let finding = result.unwrap();
    assert!(
        !finding.evidence.is_empty(),
        "Finding should contain evidence"
    );
    assert_eq!(finding.evidence[0].value, "test");
}

#[test]
fn test_finding_has_correct_criticality() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });

    let mut trait_def = create_test_trait("test/finding::crit", condition);
    trait_def.crit = Criticality::Hostile;

    let mut report = create_report_with_size(1024);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });

    let ctx = create_test_context(report, vec![]);
    let result = trait_def.evaluate(&ctx);

    assert!(result.is_some());
    let finding = result.unwrap();
    assert_eq!(finding.crit, Criticality::Hostile);
}

// ==================== Condition-level `not:` on text regex ====================

/// Build a text trait whose `if:` regex matches `powershell` in any casing and
/// carries a condition-level (`if: ... not:`) exception list excluding the
/// canonical spellings — the exact shape of `powershell-case-randomized`.
fn powershell_case_trait() -> TraitDefinition {
    let exact = |s: &str| {
        NotException::Structured(NotExceptionStructured {
            exact: Some(s.to_string()),
            substr: None,
            regex: None,
            lowered_substr: None,
        })
    };
    let condition = Condition::Text(TextQuery {
        encoding: None,
        length_min: None,
        length_max: None,
        exclude_html_comments: false,
        exclude_comments: false,
        exact: None,
        substr: None,
        regex: Some("[Pp][Oo][Ww][Ee][Rr][Ss][Hh][Ee][Ll][Ll]".to_string()),
        word: None,
        case_insensitive: false,
        is_check: None,
        section: None,
        offset: None,
        offset_range: None,
        section_offset: None,
        section_offset_range: None,
        not: Some(vec![exact("powershell"), exact("PowerShell")]),
        platforms: None,
    });
    create_test_trait("test/case::powershell-case-randomized", condition)
}

fn eval_text_against(trait_def: &TraitDefinition, content: &str) -> bool {
    let report = create_report_with_size(content.len() as u64);
    let ctx = {
        let leaked_report = Box::leak(Box::new(report));
        let leaked_data = Box::leak(content.as_bytes().to_vec().into_boxed_slice());
        EvaluationContext::test_only_new(leaked_report, leaked_data, FileType::Text)
    };
    trait_def.evaluate(&ctx).is_some()
}

/// Regression: a condition-level `not:` on a text regex must be honored (it was
/// previously dropped — only trait-level `not:` was forwarded to the evaluator),
/// and `exact` must be case-SENSITIVE. Canonical `PowerShell`/`powershell` are
/// excused; the AMSI-evasion respelling `pOwErShElL` still fires.
#[test]
fn test_condition_level_not_on_text_regex_is_honored() {
    let t = powershell_case_trait();
    assert!(
        !eval_text_against(&t, "const shell = \"PowerShell\";"),
        "canonical PowerShell must be excluded by condition-level not:"
    );
    assert!(
        !eval_text_against(&t, "spawn(\"powershell\", args);"),
        "canonical powershell must be excluded by condition-level not:"
    );
    assert!(
        eval_text_against(&t, "var c = \"pOwErShElL\";"),
        "case-randomized pOwErShElL must still fire"
    );
}

// ==================== Fragment identity tests ====================
//
// A fragment -- a decoded layer, an unescaped layer, a string literal that
// sniffed as source -- is reported under its host's path with a
// `##<codec>@<offset>` suffix, and `type: path` reads through to the host.
// That is right for a bare identity and wrong the moment the trait also
// constrains the whole file: the name would come from the host while the size
// and the `unless:` text came from the fragment.

/// `if:` shaped like a file-name identity, e.g. `basename: true, regex: \.py$`.
fn python_basename_identity() -> Condition {
    Condition::Path(super::condition::PathQuery {
        exact: None,
        substr: None,
        regex: Some(r"\.py$".to_string()),
        case_insensitive: false,
        is_check: None,
        basename: true,
        dirname: false,
    })
}

fn report_at(path: &str, size_bytes: u64) -> AnalysisReport {
    AnalysisReport::new(TargetInfo {
        path: path.to_string(),
        file_type: "python".to_string(),
        size_bytes,
        sha256: "test".to_string(),
        architectures: None,
    })
}

#[test]
fn bare_identity_still_matches_through_to_the_host_name() {
    // The ~30 rules that identify a decoded layer's language by its host's
    // extension must keep working. No size bound, no `unless:`.
    let t = create_test_trait("bare", python_basename_identity());
    let ctx = create_test_context(report_at("a/host.py##shell@0x3", 120), vec![]);
    assert!(
        t.evaluate(&ctx).is_some(),
        "a fragment of host.py is still Python"
    );
}

#[test]
fn size_bounded_identity_stands_down_on_a_fragment() {
    // The `small-no-imports` shape: the cap measures a file, so it may not be
    // spent on a piece of one.
    let mut t = create_test_trait("sized", python_basename_identity());
    t.size_max = Some(500);
    let ctx = create_test_context(report_at("a/host.py##shell@0x3", 120), vec![]);
    assert!(
        t.evaluate(&ctx).is_none(),
        "a 120-byte fragment must not satisfy a cap written about the file"
    );
}

#[test]
fn size_bounded_identity_still_evaluates_on_the_host_itself() {
    // Standing down on the fragment loses nothing only because the host is a
    // node too. Both halves of that claim are asserted.
    let mut t = create_test_trait("sized", python_basename_identity());
    t.size_max = Some(500);
    assert!(
        t.evaluate(&create_test_context(report_at("a/host.py", 120), vec![]))
            .is_some(),
        "the host is under the cap and must still match"
    );
    assert!(
        t.evaluate(&create_test_context(report_at("a/host.py", 900), vec![]))
            .is_none(),
        "the host is over the cap and must be skipped for that reason"
    );
}

#[test]
fn guarded_identity_stands_down_on_a_fragment() {
    // The `install-js-basename` shape: an `unless:` guard reads the whole file,
    // so on a fragment it would read the wrong bytes and acquit nothing.
    let mut t = create_test_trait("guarded", python_basename_identity());
    t.unless = Some(vec![Condition::Text(TextQuery {
        substr: Some("import ".to_string()),
        ..Default::default()
    })]);
    let ctx = create_test_context(report_at("a/host.py##shell@0x3", 120), vec![]);
    assert!(
        t.evaluate(&ctx).is_none(),
        "a guard written about the file must not be judged against a fragment"
    );
}

#[test]
fn a_fragments_own_content_still_gates_a_content_rule() {
    // The rule is about inherited *identity*, not about fragments in general.
    // A trait whose `if:` reads content is judged on the content it read, and
    // its size bound measures the same bytes -- one subject, so it stands.
    let mut t = create_test_trait(
        "content",
        Condition::Symbol(SymbolQuery {
            exact: Some("os".to_string()),
            ..Default::default()
        }),
    );
    t.size_max = Some(500);
    let mut report = report_at("a/host.py##shell@0x3", 120);
    report.imports.push(Import {
        symbol: "os".to_string(),
        ..Default::default()
    });
    assert!(
        t.evaluate(&create_test_context(report, vec![])).is_some(),
        "a content rule reads the fragment and is sized against the same bytes"
    );
}

#[test]
fn archive_members_are_files_not_fragments() {
    // `outer.tar!inner/x.py` is a real member with its own bytes; only the
    // `##` suffix marks a fragment.
    let mut t = create_test_trait("member", python_basename_identity());
    t.size_max = Some(500);
    let ctx = create_test_context(report_at("outer.tar!inner/x.py", 120), vec![]);
    assert!(
        t.evaluate(&ctx).is_some(),
        "an archive member is a file and answers file-shaped questions"
    );
}

/// A trait-level `not:` (sibling of `if:`) must filter a `type: value` match.
/// The value arm once passed the bare condition to the evaluator, so the
/// exclusion was accepted by the loader and never applied.
#[test]
fn test_trait_level_not_filters_value_matches() {
    let condition: Condition = crate::yaml::from_str(
        r#"
type: value
path: scripts.*
regex: '^node\s+\S+\.[a-z]+$'
"#,
    )
    .unwrap();
    let eval = |scripts: serde_json::Value, not: Option<Vec<NotException>>| {
        let mut trait_def = create_test_trait("test/value::trait-level-not", condition.clone());
        trait_def.not = not;
        assert!(trait_def.precompile_regexes().is_ok());
        let mut report = create_report_with_size(64);
        report.values_tree = Some(Box::new(serde_json::json!({ "scripts": scripts })));
        let ctx = create_test_context(report, vec![]);
        trait_def.evaluate(&ctx).is_some()
    };
    let exclude_js = || {
        Some(vec![NotException::Structured(NotExceptionStructured {
            exact: None,
            substr: None,
            regex: Some(r"\.js$".to_string()),
            lowered_substr: None,
        })])
    };

    let plain = serde_json::json!({ "start": "node server.js" });
    assert!(
        eval(plain.clone(), None),
        "control: the value matcher fires without not:"
    );
    assert!(
        !eval(plain, exclude_js()),
        "trait-level not: must filter the value match"
    );

    let disguised = serde_json::json!({ "start": "node fonts/fa-solid-300.llf" });
    assert!(
        eval(disguised, exclude_js()),
        "not: must leave non-excluded values matching"
    );
}

/// A trait-level `not:` filters an encoded match like every other matcher's.
/// The encoded arm once passed only the condition's own exceptions, so a
/// rule excusing `www.w3.org` still fired on it.
#[test]
fn test_trait_level_not_filters_encoded_matches() {
    let condition: Condition = crate::yaml::from_str(
        r#"
type: encoded
regex: 'https://[a-z0-9.-]+/'
"#,
    )
    .unwrap();
    let eval = |decoded: &str, not: Option<Vec<NotException>>| {
        let mut trait_def = create_test_trait("test/encoded::trait-level-not", condition.clone());
        trait_def.not = not;
        assert!(trait_def.precompile_regexes().is_ok());
        let mut report = create_report_with_size(64);
        report.strings = vec![crate::types::StringInfo {
            value: decoded.to_string().into(),
            offset: Some(0),
            encoding: "utf8".to_string(),
            string_type: None,
            section: None,
            encoding_chain: vec!["base64".to_string()],
            fragments: None,
        }];
        trait_def
            .evaluate(&create_test_context(report, vec![]))
            .is_some()
    };
    let exclude_w3 = || Some(vec![NotException::Shorthand("www.w3.org".to_string())]);

    assert!(
        eval("https://www.w3.org/2000/svg", None),
        "control: fires without not:"
    );
    assert!(
        !eval("https://www.w3.org/2000/svg", exclude_w3()),
        "trait-level not: must filter the encoded match"
    );
    assert!(eval("https://collector.example-c2.net/x", exclude_w3()));
}

#[test]
fn test_s390_does_not_match_x86_64_trait() {
    let condition = Condition::Symbol(SymbolQuery {
        exact: Some("test".to_string()),
        substr: None,
        regex: None,
        platforms: None,
        is_check: None,
        kind: None,
        arg: None,
        args: None,
        alias: None,
        not: None,
        module_level: false,
        receiver: None,
    });
    let mut trait_def = create_test_trait("test/arch::x86_only", condition);
    trait_def.arch = vec![Arch::X86_64];
    let mut report = create_report_with_size(1024);
    report.target.architectures = Some(vec!["s390".to_string()]);
    report.imports.push(Import {
        symbol: "test".to_string(),
        library: None,
        offset: None,
        alias: None,
    });
    let mut ctx = create_test_context(report, vec![]);
    ctx.arch = vec![Arch::from_report_str("s390")].into();
    assert_eq!(Arch::parse("s390x"), Some(Arch::S390));
    assert!(trait_def.evaluate(&ctx).is_none());
}
