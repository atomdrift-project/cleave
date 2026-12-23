//! Test module.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::len_zero
)]

//! Tests for CapabilityMapper
//!
//! Comprehensive test coverage for the core capability mapping functionality.

use super::mapper::CapabilityMapper;
use crate::composite_rules::{DEFAULT_CONFIDENCE, Platform, SectionMap};
use crate::types::{AnalysisReport, Criticality};
use tempfile::TempDir;

/// Helper: Create a minimal test YAML file
fn create_test_yaml(content: &str) -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("test.yaml");
    std::fs::write(&file_path, content).unwrap();
    (dir, file_path)
}

/// Helper: Create a test analysis report
fn create_test_report() -> AnalysisReport {
    create_test_report_with_size(1024)
}

/// Helper: Create a test analysis report with specific size
fn create_test_report_with_size(size: u64) -> AnalysisReport {
    use crate::types::TargetInfo;

    AnalysisReport::new(TargetInfo {
        path: "test.bin".to_string(),
        file_type: "elf".to_string(),
        size_bytes: size,
        sha256: "abc123".to_string(),
        architectures: None,
    })
}

/// Helper: Create a test analysis report for source files.
fn create_test_source_report(path: &str, file_type: &str, size: u64) -> AnalysisReport {
    use crate::types::TargetInfo;

    AnalysisReport::new(TargetInfo {
        path: path.to_string(),
        file_type: file_type.to_string(),
        size_bytes: size,
        sha256: "abc123".to_string(),
        architectures: None,
    })
}

#[test]
fn test_empty_mapper() {
    let mapper = CapabilityMapper::empty();
    assert_eq!(mapper.trait_definitions_count(), 0);
    assert_eq!(mapper.composite_rules_count(), 0);
}

#[test]
fn test_new_mapper() {
    // The test constructor is hermetic unless something opts into real traits;
    // mirror that condition rather than asserting an empty mapper outright, so
    // the test still holds under CLEAVE_TRAITS_DIR.
    let hermetic = crate::traits_repo::override_dir().is_none()
        && std::env::var_os("CLEAVE_TRAITS_DIR").is_none()
        && !crate::shared_resources::skip_traits_requested();
    let mapper = CapabilityMapper::new_without_validation();
    if hermetic {
        assert_eq!(mapper.trait_definitions_count(), 0);
    }
}

#[test]
fn test_with_platforms() {
    let mapper = CapabilityMapper::empty().with_platforms(vec![Platform::MacOS, Platform::Linux]);

    // Should accept the platforms (can't directly test private field, but verify construction)
    assert_eq!(mapper.trait_definitions_count(), 0);
}

#[test]
fn test_with_platforms_empty_defaults_to_all() {
    let mapper = CapabilityMapper::empty().with_platforms(vec![]);
    // Should default to Platform::All when empty vec is provided
    assert_eq!(mapper.trait_definitions_count(), 0);
}

#[test]
fn test_with_platforms_filters_index_but_keeps_definitions() {
    // One Linux-only and one Windows-only standalone trait, each with a distinct
    // raw substring pattern.
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/linux::marker"
    desc: "Linux marker"
    crit: baseline
    platforms: [linux]
    if:
      type: text
      substr: "linux_only_pattern"
  - id: "test/windows::marker"
    desc: "Windows marker"
    crit: baseline
    platforms: [windows]
    if:
      type: text
      substr: "windows_only_pattern"
"#;
    let (_dir, path) = create_test_yaml(yaml);

    let full = CapabilityMapper::from_yaml(&path).unwrap();
    let full_patterns = full.all_text_indexes().string_match_index.total_patterns;
    assert_eq!(full.trait_definitions_count(), 2);

    let linux = CapabilityMapper::from_yaml(&path)
        .unwrap()
        .with_platforms(vec![Platform::Linux]);

    // Definitions stay whole, so composites referencing either trait still resolve.
    assert_eq!(linux.trait_definitions_count(), 2);
    assert!(linux.find_trait("test/windows::marker").is_some());

    // ...but the Windows-only pattern is excluded from the match index, so a Linux
    // scan never pays to match it.
    assert!(
        linux.all_text_indexes().string_match_index.total_patterns < full_patterns,
        "expected platform filter to drop off-platform patterns: {} !< {}",
        linux.all_text_indexes().string_match_index.total_patterns,
        full_patterns
    );
    let all = linux.with_platforms(vec![Platform::All]);
    assert_eq!(
        all.all_text_indexes().string_match_index.total_patterns,
        full_patterns
    );
}

#[test]
fn test_from_yaml_with_trait() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/simple::basic"
    desc: "Basic test trait"
    crit: baseline
    if:
      type: text
      substr: "test_pattern"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    assert_eq!(mapper.trait_definitions_count(), 1);
    let trait_def = mapper.find_trait("test/simple::basic");
    assert!(trait_def.is_some());
    assert_eq!(trait_def.unwrap().desc, "Basic test trait");
}

#[test]
fn test_from_yaml_with_composite_rule() {
    let yaml = r#"
composite_rules:
  - id: "test/composite::multi"
    desc: "Composite test rule"
    crit: notable
    any:
      - id: "test/trait1::check"
      - id: "test/trait2::check"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    assert_eq!(mapper.composite_rules_count(), 1);
}

#[test]
fn test_from_yaml_invalid_yaml() {
    let yaml = "invalid: [unclosed array";
    let (_dir, path) = create_test_yaml(yaml);
    let result = CapabilityMapper::from_yaml(&path);

    assert!(result.is_err());
}

#[test]
fn test_from_yaml_empty_file() {
    let yaml = "";
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    // Empty YAML should create empty mapper
    assert_eq!(mapper.trait_definitions_count(), 0);
}

#[test]
fn test_evaluate_traits_empty_report() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/simple::basic"
    desc: "Basic test trait"
    crit: baseline
    if:
      type: text
      substr: "test_pattern"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let report = create_test_report();

    let findings = mapper.evaluate_traits(&report, b"");
    // No matches expected for empty content
    assert_eq!(findings.len(), 0);
}

#[test]
fn test_evaluate_traits_string_match() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/simple::string_check"
    desc: "String pattern match"
    crit: notable
    conf: 0.9
    if:
      type: text
      substr: "malicious_pattern"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    // Verify the trait was loaded
    assert_eq!(mapper.trait_definitions_count(), 1);

    let binary_data = b"This contains malicious_pattern in the binary";
    let mut report = create_test_report_with_size(binary_data.len() as u64);

    // Add the string to the report so it can be matched
    report.strings.push(crate::types::StringInfo {
        value: ("This contains malicious_pattern in the binary".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    let findings = mapper.evaluate_traits(&report, binary_data);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "test/simple::string_check");
    assert_eq!(findings[0].crit, Criticality::Notable);
}

#[test]
fn test_evaluate_traits_regex_match() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/regex::pattern"
    desc: "Regex pattern match"
    crit: suspicious
    if:
      type: text
      regex: "eval\\s*\\("
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let mut report = create_test_report();

    let binary_data = b"code uses eval(malicious_code)";
    report.strings.push(crate::types::StringInfo {
        value: ("code uses eval(malicious_code)".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    let findings = mapper.evaluate_traits(&report, binary_data);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "test/regex::pattern");
}

#[test]
fn test_evaluate_traits_file_type_filter() {
    let yaml = r#"
traits:
  - id: "test/python::import"
    desc: "Python import"
    crit: baseline
    for:
      - python
    if:
      type: text
      substr: "import os"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let mut report = create_test_report();
    report.target.file_type = "python".to_string();

    let binary_data = b"import os\nprint('test')";
    report.strings.push(crate::types::StringInfo {
        value: ("import os\nprint('test')".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    let findings = mapper.evaluate_traits(&report, binary_data);

    // Should match since file_type is python
    assert_eq!(findings.len(), 1);
}

#[test]
fn test_evaluate_traits_file_type_mismatch() {
    let yaml = r#"
traits:
  - id: "test/python::import"
    desc: "Python import"
    crit: baseline
    for:
      - python
    if:
      type: text
      substr: "import os"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let mut report = create_test_report();
    report.target.file_type = "javascript".to_string();

    let binary_data = b"import os\nprint('test')";
    let findings = mapper.evaluate_traits(&report, binary_data);

    // Should NOT match since file_type is javascript, not python
    assert_eq!(findings.len(), 0);
}

#[test]
fn test_symbol_lookup_respects_file_type() {
    // A `for: [dll]` symbol trait must not fire on an ELF file â€” file-type
    // filtering applies to symbol traits like every other kind.
    let yaml = r#"
defaults:
  for: [dll]
  platforms: [windows]
traits:
  - id: "test/dll-only::textdomain"
    desc: "DLL-only symbol"
    crit: notable
    conf: 0.9
    for: [dll]
    if:
      type: symbol
      exact: "textdomain"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    // Verify via full evaluation on an ELF report
    let mut report = create_test_report();
    report.target.file_type = "elf".to_string();
    report
        .imports
        .push(crate::types::Import::new("textdomain", None));

    let findings = mapper.evaluate_traits(&report, b"");
    assert!(
        !findings.iter().any(|f| f.id.contains("textdomain")),
        "DLL-only symbol trait should not fire on ELF file"
    );
}

#[test]
fn test_evaluate_composite_rules_empty() {
    let mapper = CapabilityMapper::empty();
    let report = create_test_report();

    let findings = mapper.evaluate_composite_rules(
        &report,
        &[],
        None,
        None,
        &SectionMap::default(),
        None,
        None,
        &[],
        &[],
    );
    assert_eq!(findings.len(), 0);
}

#[test]
fn test_evaluate_and_merge_findings() {
    // A symbol trait (matched against an import) and a text trait both fire
    // through the single evaluation pass â€” symbol matching flows through the
    // trait engine, not a separate lookup path.
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/mem::malloc"
    desc: "Allocate memory"
    crit: notable
    if:
      type: symbol
      exact: "malloc"
  - id: "test/string::check"
    desc: "String check"
    crit: notable
    if:
      type: text
      substr: "test_marker"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let mut report = create_test_report();
    // Add malloc as an import
    use crate::types::Import;
    report.imports.push(Import {
        symbol: "malloc".to_string(),
        library: Some("libc".to_string()),
        offset: None,
        alias: None,
    });

    let binary_data = b"some binary with test_marker inside";
    report.strings.push(crate::types::StringInfo {
        value: ("some binary with test_marker inside".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    // The symbol trait (matched on the malloc import) fires...
    assert!(report.findings.iter().any(|f| f.id == "test/mem::malloc"));
    // ...and so does the text trait.
    assert!(report.findings.iter().any(|f| f.id == "test/string::check"));
}

#[test]
fn test_find_trait() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/finder::target"
    desc: "Target trait"
    crit: baseline
    if:
      type: text
      substr: "test"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let trait_def = mapper.find_trait("test/finder::target");
    assert!(trait_def.is_some());
    assert_eq!(trait_def.unwrap().desc, "Target trait");

    let nonexistent = mapper.find_trait("nonexistent::trait");
    assert!(nonexistent.is_none());
}

#[test]
fn test_trait_definitions() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/one::first"
    desc: "First trait"
    crit: baseline
    if:
      type: text
      substr: "first"

  - id: "test/two::second"
    desc: "Second trait"
    crit: notable
    if:
      type: text
      substr: "second"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let definitions = mapper.trait_definitions();
    assert_eq!(definitions.len(), 2);

    let ids: Vec<&str> = definitions.iter().map(|t| t.id.as_str()).collect();
    assert!(ids.contains(&"test/one::first"));
    assert!(ids.contains(&"test/two::second"));
}

#[test]
fn test_from_directory_nonexistent() {
    let result = CapabilityMapper::from_directory("/nonexistent/path/to/traits");
    assert!(result.is_err());
}

#[test]
fn test_composite_rules_count() {
    let yaml = r#"
composite_rules:
  - id: "test/comp1::rule"
    desc: "Rule 1"
    crit: notable
    any:
      - id: "test::trait1"

  - id: "test/comp2::rule"
    desc: "Rule 2"
    crit: suspicious
    all:
      - id: "test::trait2"
      - id: "test::trait3"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    assert_eq!(mapper.composite_rules_count(), 2);
}

#[test]
fn test_evaluate_traits_with_count_constraint() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/count::multiple"
    desc: "Multiple occurrences"
    crit: suspicious
    count_min: 3
    if:
      type: text
      substr: "keyword"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let mut report = create_test_report();

    // Test with 2 separate strings containing keyword (should NOT match)
    let binary_data = b"keyword appears keyword here";
    report.strings.push(crate::types::StringInfo {
        value: ("keyword".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    report.strings.push(crate::types::StringInfo {
        value: ("keyword".to_string()).into(),
        offset: Some(16),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let findings = mapper.evaluate_traits(&report, binary_data);
    assert_eq!(findings.len(), 0, "Should not match with only 2 strings");

    // Test with 3 separate strings containing keyword (should match)
    let binary_data = b"keyword appears keyword here and keyword again";
    report.strings.clear();
    report.strings.push(crate::types::StringInfo {
        value: ("keyword".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    report.strings.push(crate::types::StringInfo {
        value: ("keyword".to_string()).into(),
        offset: Some(16),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    report.strings.push(crate::types::StringInfo {
        value: ("keyword".to_string()).into(),
        offset: Some(33),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let findings = mapper.evaluate_traits(&report, binary_data);
    assert_eq!(findings.len(), 1, "Should match with 3 strings");
}

#[test]
fn test_evaluate_traits_case_insensitive() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/case::insensitive"
    desc: "Case insensitive match"
    crit: baseline
    if:
      type: text
      substr: "password"
      case_insensitive: true
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let mut report = create_test_report();

    let binary_data = b"Enter your PASSWORD here";
    report.strings.push(crate::types::StringInfo {
        value: ("Enter your PASSWORD here".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    let findings = mapper.evaluate_traits(&report, binary_data);

    assert_eq!(findings.len(), 1);
}

#[test]
fn test_precision_thresholds() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/mem::malloc"
    desc: "malloc"
    crit: notable
    if:
      type: symbol
      exact: "malloc"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml_with_options(
        &path,
        crate::LoadOptions {
            min_hostile_precision: 5.0,
            min_suspicious_precision: 3.0,
            ..crate::LoadOptions::default()
        },
    )
    .unwrap();

    assert_eq!(mapper.trait_definitions_count(), 1);
}

#[test]
fn test_from_yaml_with_defaults() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]
  crit: suspicious
  attack: "T1059.001"

traits:
  - id: "test/defaults::check"
    desc: "Test trait using default configuration values"
    if:
      type: text
      substr: "test"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let trait_def = mapper.find_trait("test/defaults::check").unwrap();
    // Defaults should be applied
    assert_eq!(trait_def.crit, Criticality::Suspicious);
}

/// Certainty is a claim a rule makes for itself: one that states no confidence
/// gets a typical value, whichever kind of rule it is.
#[test]
fn an_unstated_confidence_is_not_certainty() {
    let yaml = r#"
defaults:
  for: [shell]
traits:
  - id: "test/conf::unstated"
    desc: "States no confidence"
    if: { type: text, substr: "alpha" }
  - id: "test/conf::certain"
    desc: "States certainty"
    conf: 1.0
    if: { type: text, substr: "beta" }
composite_rules:
  - id: "test/conf::both-unstated"
    desc: "Combines without a confidence"
    all: [{ id: "test/conf::unstated" }, { id: "test/conf::certain" }]
  - id: "test/conf::both-certain"
    desc: "Combines with certainty"
    conf: 1.0
    all: [{ id: "test/conf::unstated" }, { id: "test/conf::certain" }]
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let atomic = |id| mapper.find_trait(id).unwrap().conf;
    assert_eq!(atomic("test/conf::unstated"), DEFAULT_CONFIDENCE);
    assert_eq!(atomic("test/conf::certain"), 1.0);
    let composite = |id: &str| {
        let rule = mapper.composite_rules().iter().find(|rule| rule.id == id);
        rule.unwrap().conf
    };
    assert_eq!(composite("test/conf::both-unstated"), DEFAULT_CONFIDENCE);
    assert_eq!(composite("test/conf::both-certain"), 1.0);
}

#[test]
fn test_evaluate_traits_with_section_filter() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/section::text"
    desc: "Pattern in .text section"
    crit: notable
    if:
      type: text
      substr: "code_pattern"
      section: ".text"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let mut report = create_test_report();
    // Add a .text section with the pattern
    use crate::types::Section;
    report.sections.push(Section {
        name: ".text".to_string(),
        address: Some(0x1000),
        offset: None,
        size: 100,
        entropy: 5.5,
        permissions: Some("rx".to_string()),
        flags: Vec::new(),
    });

    let binary_data = b"some code_pattern in text section";
    report.strings.push(crate::types::StringInfo {
        value: ("some code_pattern in text section".to_string()).into(),
        offset: Some(0x1000), // Offset in .text section
        encoding: "ascii".to_string(),
        string_type: None,
        section: Some(".text".to_string()),
        encoding_chain: Vec::new(),
        fragments: None,
    });

    let findings = mapper.evaluate_traits(&report, binary_data);

    // Should match if section exists
    assert!(findings.len() > 0);
}

/// Test that atomic traits can depend on other atomic traits via `trait:` conditions.
/// This is a regression test for the evaluation order bug where traits evaluated in
/// parallel couldn't see each other's results.
#[test]
fn test_evaluate_traits_with_trait_dependency() {
    // Create two traits: A depends on B via `trait:` condition
    // Both are atomic traits that should be evaluated together
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  # Base trait - detects a string pattern
  - id: "test/base::string-marker"
    desc: "Base trait that matches a string"
    crit: baseline
    conf: 0.9
    if:
      type: text
      exact: "MARKER_STRING"

  # Dependent trait - depends on the base trait
  - id: "test/derived::depends-on-marker"
    desc: "Trait that depends on base trait"
    crit: notable
    conf: 0.9
    if:
      type: trait
      id: "test/base::string-marker"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    // Verify both traits were loaded
    assert_eq!(mapper.trait_definitions_count(), 2);

    let binary_data = b"MARKER_STRING";
    let mut report = create_test_report_with_size(binary_data.len() as u64);

    // Add the string to the report
    report.strings.push(crate::types::StringInfo {
        value: ("MARKER_STRING".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    // Use evaluate_and_merge_findings which is the production code path
    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    // Both traits should match:
    // 1. Base trait matches the string
    // 2. Derived trait should see the base trait's finding and also match
    let base_found = report
        .findings
        .iter()
        .any(|f| f.id == "test/base::string-marker");
    let derived_found = report
        .findings
        .iter()
        .any(|f| f.id == "test/derived::depends-on-marker");

    assert!(
        base_found,
        "Base trait should match the MARKER_STRING pattern"
    );
    assert!(
        derived_found,
        "Derived trait should match because base trait matched (trait dependency bug)"
    );
}

/// Test multi-level trait dependencies (A -> B -> C)
#[test]
fn test_evaluate_traits_with_chained_dependency() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  # Level 1: Base trait
  - id: "test/chain::level1"
    desc: "Level 1 base trait"
    crit: baseline
    conf: 0.9
    if:
      type: text
      exact: "CHAIN_START"

  # Level 2: Depends on level 1
  - id: "test/chain::level2"
    desc: "Level 2 depends on level 1"
    crit: baseline
    conf: 0.9
    if:
      type: trait
      id: "test/chain::level1"

  # Level 3: Depends on level 2
  - id: "test/chain::level3"
    desc: "Level 3 depends on level 2"
    crit: notable
    conf: 0.9
    if:
      type: trait
      id: "test/chain::level2"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    assert_eq!(mapper.trait_definitions_count(), 3);

    let binary_data = b"CHAIN_START";
    let mut report = create_test_report_with_size(binary_data.len() as u64);

    report.strings.push(crate::types::StringInfo {
        value: ("CHAIN_START".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    // All three levels should match
    let level1_found = report.findings.iter().any(|f| f.id == "test/chain::level1");
    let level2_found = report.findings.iter().any(|f| f.id == "test/chain::level2");
    let level3_found = report.findings.iter().any(|f| f.id == "test/chain::level3");

    assert!(level1_found, "Level 1 should match the string pattern");
    assert!(level2_found, "Level 2 should match because level 1 matched");
    assert!(
        level3_found,
        "Level 3 should match because level 2 matched (chained dependency)"
    );
}

/// Retroactive unless-suppression: atomic trait with `unless: [composite-id]`.
///
/// When an atomic trait's `unless:` condition references a composite rule, the
/// composite is not in `report.findings` at atomic evaluation time (Steps 1-2).
/// The engine's Step 6 retroactive pass must re-check and suppress the finding
/// after all composites have fired.
#[test]
fn test_retroactive_unless_suppression_atomic_with_composite_ref() {
    {
        let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/packer::signal-a"
    desc: "Packer signal A"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_A"

  - id: "test/packer::signal-b"
    desc: "Packer signal B"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_B"

  # This atomic fires on a common string, but should be SUPPRESSED when the
  # packer composite fires â€” i.e., when it's a legitimate packed binary.
  - id: "test/victim::generic-api"
    desc: "Generic API (suppressed when packer detected)"
    crit: suspicious
    conf: 0.9
    if:
      type: text
      substr: "GENERIC_API"
    unless:
      - id: test/packer::combined

composite_rules:
  - id: "test/packer::combined"
    desc: "Both packer signals present"
    crit: notable
    conf: 0.9
    all:
      - id: test/packer::signal-a
      - id: test/packer::signal-b
"#;
        let (_dir, path) = create_test_yaml(yaml);
        let mapper = CapabilityMapper::from_yaml(&path).unwrap();

        // All three strings present: both packer signals + the generic API string.
        // combined composite should fire; generic-api should be retroactively suppressed.
        let binary_data = b"SIGNAL_A SIGNAL_B GENERIC_API";
        let mut report = create_test_report_with_size(binary_data.len() as u64);
        for s in ["SIGNAL_A", "SIGNAL_B", "GENERIC_API"] {
            report.strings.push(crate::types::StringInfo {
                value: (s.to_string()).into(),
                offset: Some(0),
                encoding: "ascii".to_string(),
                string_type: None,
                section: None,
                encoding_chain: Vec::new(),
                fragments: None,
            });
        }

        mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id == "test/packer::signal-a"),
            "signal-a should fire"
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id == "test/packer::signal-b"),
            "signal-b should fire"
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id == "test/packer::combined"),
            "combined composite should fire"
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.id == "test/victim::generic-api"),
            "generic-api should be retroactively suppressed by unless: test/packer::combined"
        );
    }
}

/// A composite that fired on a trait the retroactive pass then suppressed must
/// not survive on it.
///
/// Ordering makes this reachable: an atomic whose `unless:` names a composite
/// cannot be checked until composites have run, so a composite evaluated in
/// between consumes the atomic and records it in `trait_refs`. Step 6 then
/// removes the atomic. Before the cascade, the consumer stayed — a finding
/// whose only stated evidence was no longer in the report, citing a trait no
/// consumer could resolve. The cascade must reach transitively: a composite
/// built on the orphaned composite goes too.
#[test]
fn test_retroactive_unless_suppression_cascades_to_composites_that_used_the_trait() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/packer::signal-a"
    desc: "Packer signal A"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_A"

  - id: "test/packer::signal-b"
    desc: "Packer signal B"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_B"

  # Retroactively suppressed once the packer composite fires — but the
  # consumer composite below has already fired on it by then.
  - id: "test/victim::generic-api"
    desc: "Generic API (suppressed when packer detected)"
    crit: component
    conf: 0.9
    if:
      type: text
      substr: "GENERIC_API"
    unless:
      - id: test/packer::combined

composite_rules:
  - id: "test/packer::combined"
    desc: "Both packer signals present"
    crit: notable
    conf: 0.9
    all:
      - id: test/packer::signal-a
      - id: test/packer::signal-b

  - id: "test/consumer::uses-victim"
    desc: "Fires only on the victim trait"
    crit: suspicious
    conf: 0.9
    any:
      - id: test/victim::generic-api

  - id: "test/consumer::uses-consumer"
    desc: "Fires only on the consumer composite"
    crit: suspicious
    conf: 0.9
    any:
      - id: test/consumer::uses-victim
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let binary_data = b"SIGNAL_A SIGNAL_B GENERIC_API";
    let mut report = create_test_report_with_size(binary_data.len() as u64);
    for s in ["SIGNAL_A", "SIGNAL_B", "GENERIC_API"] {
        report.strings.push(crate::types::StringInfo {
            value: (s.to_string()).into(),
            offset: Some(0),
            encoding: "ascii".to_string(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }

    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    let fired = |id: &str| report.findings.iter().any(|f| f.id == id);
    assert!(fired("test/packer::combined"), "the suppressor must fire");
    assert!(
        !fired("test/victim::generic-api"),
        "the victim must be retroactively suppressed",
    );
    assert!(
        !fired("test/consumer::uses-victim"),
        "a composite whose only cited evidence was suppressed must go with it",
    );
    assert!(
        !fired("test/consumer::uses-consumer"),
        "the cascade must reach transitively",
    );

    // Nothing may cite a trait that is not in the report.
    let present: std::collections::HashSet<&str> =
        report.findings.iter().map(|f| f.id.as_str()).collect();
    for finding in &report.findings {
        for r in &finding.trait_refs {
            assert!(
                present.contains(r.as_str()),
                "{} cites {r}, which is not in the report",
                finding.id,
            );
        }
    }
}

/// A composite with surviving `all:` evidence still becomes invalid when its
/// only matched `any:` leg is retroactively suppressed.
#[test]
fn test_retroactive_unless_suppression_rechecks_composite_any_quorum() {
    {
        let yaml = r#"
defaults:
  platforms: [linux, windows, macos]
  for: [binaries]

traits:
  - id: "test/late-unless::base"
    desc: "Required base signal"
    crit: baseline
    if:
      type: text
      substr: "BASE_SIGNAL"

  - id: "test/late-unless::delayed-signal"
    desc: "Signal suppressed by a later composite"
    crit: baseline
    if:
      type: text
      substr: "DELAYED_SIGNAL"
    unless:
      - id: test/late-unless::suppressor

  - id: "test/late-unless::pack-a"
    desc: "Suppressor part A"
    crit: baseline
    if:
      type: text
      substr: "PACK_A"

  - id: "test/late-unless::pack-b"
    desc: "Suppressor part B"
    crit: baseline
    if:
      type: text
      substr: "PACK_B"

composite_rules:
  - id: "test/late-unless::profile"
    desc: "Base evidence plus one auxiliary signal"
    crit: suspicious
    all:
      - id: test/late-unless::base
    any:
      - id: test/late-unless::delayed-signal

  - id: "test/late-unless::suppressor"
    desc: "Suppressor assembled after atomic evaluation"
    crit: notable
    all:
      - id: test/late-unless::pack-a
      - id: test/late-unless::pack-b
"#;
        let (_dir, path) = create_test_yaml(yaml);
        let mapper = CapabilityMapper::from_yaml(&path).unwrap();

        let binary_data = b"BASE_SIGNAL DELAYED_SIGNAL PACK_A PACK_B";
        let mut report = create_test_report_with_size(binary_data.len() as u64);
        for value in ["BASE_SIGNAL", "DELAYED_SIGNAL", "PACK_A", "PACK_B"] {
            report.strings.push(crate::types::StringInfo {
                value: value.to_string().into(),
                offset: Some(0),
                encoding: "ascii".to_string(),
                string_type: None,
                section: None,
                encoding_chain: Vec::new(),
                fragments: None,
            });
        }

        mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

        let fired = |id: &str| report.findings.iter().any(|f| f.id == id);
        assert!(fired("test/late-unless::suppressor"));
        assert!(!fired("test/late-unless::delayed-signal"));
        assert!(
            !fired("test/late-unless::profile"),
            "the profile must be removed when retroactive suppression leaves its `any:` quorum unsatisfied"
        );
    }
}

/// An `any:` composite cites only the legs of the fixed-point round it first
/// matched in. When that leg is suppressed, an alternative that matched a
/// round later still satisfies it: the composite stays and cites that leg.
#[test]
fn test_retroactive_unless_suppression_keeps_composites_satisfied_by_a_later_leg() {
    {
        let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/late::early-signal"
    desc: "Signal present from the first round"
    crit: notable
    if:
      type: text
      substr: "EARLY_SIGNAL"
    unless:
      - id: test/late::suppressor

  - id: "test/late::base"
    desc: "Atom under a two-step composite chain"
    crit: notable
    if:
      type: text
      substr: "BASE_SIGNAL"

  - id: "test/late::pack-a"
    desc: "Suppressor part A"
    crit: baseline
    if:
      type: text
      substr: "PACK_A"

  - id: "test/late::pack-b"
    desc: "Suppressor part B"
    crit: baseline
    if:
      type: text
      substr: "PACK_B"

composite_rules:
  - id: "test/late::step-one"
    desc: "First step, matches in round one"
    crit: notable
    all:
      - id: test/late::base

  - id: "test/late::step-two"
    desc: "Second step, matches in round two"
    crit: notable
    all:
      - id: test/late::step-one

  - id: "test/late::aggregate"
    desc: "Either signal"
    crit: suspicious
    any:
      - id: test/late::early-signal
      - id: test/late::step-two

  - id: "test/late::suppressor"
    desc: "Suppressor assembled after atomic evaluation"
    crit: notable
    all:
      - id: test/late::pack-a
      - id: test/late::pack-b
"#;
        let (_dir, path) = create_test_yaml(yaml);
        let mapper = CapabilityMapper::from_yaml(&path).unwrap();

        let binary_data = b"EARLY_SIGNAL BASE_SIGNAL PACK_A PACK_B";
        let mut report = create_test_report_with_size(binary_data.len() as u64);
        for value in ["EARLY_SIGNAL", "BASE_SIGNAL", "PACK_A", "PACK_B"] {
            report.strings.push(crate::types::StringInfo {
                value: value.to_string().into(),
                offset: Some(0),
                encoding: "ascii".to_string(),
                string_type: None,
                section: None,
                encoding_chain: Vec::new(),
                fragments: None,
            });
        }

        mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

        let fired = |id: &str| report.findings.iter().any(|f| f.id == id);
        assert!(
            !fired("test/late::early-signal"),
            "the early leg is suppressed"
        );
        assert!(fired("test/late::step-two"));
        let aggregate = report
            .findings
            .iter()
            .find(|f| f.id == "test/late::aggregate")
            .expect("the later `any:` leg still satisfies the aggregate");
        assert_eq!(
            aggregate
                .trait_refs
                .iter()
                .map(crate::types::Istr::as_str)
                .collect::<Vec<_>>(),
            ["test/late::step-two"],
            "the aggregate cites the leg that now holds it"
        );
    }
}

/// A COM image has no header, so a short one can be left `unknown` by
/// identification. A small `.com` like that is evaluated as `dos_com`, so the
/// DOS rules -- keyed by `for:`, not by where their YAML lives -- read it.
#[test]
fn test_unidentified_small_com_is_evaluated_as_dos_com() {
    use crate::composite_rules::FileType as RuleFileType;
    use crate::types::TargetInfo;

    let yaml = r#"
traits:
  - id: "test/dos::file-mask"
    desc: "DOS COM file search mask"
    crit: notable
    for: [dos_com]
    if:
      type: text
      substr: "*.COM"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let report_for = |path: &str, file_type: &str, size: usize| {
        AnalysisReport::new(TargetInfo {
            path: path.to_string(),
            file_type: file_type.to_string(),
            size_bytes: size as u64,
            sha256: String::new(),
            architectures: None,
        })
    };

    let small = report_for("VIRUS.COM", "unknown", 64);
    assert_eq!(
        mapper.evaluation_file_type(&small, 64),
        RuleFileType::DosCom
    );
    for (path, file_type, size) in [
        ("virus.com", "unknown", 8192),
        ("virus.exe", "unknown", 64),
        ("virus.com", "text", 64),
    ] {
        let report = report_for(path, file_type, size);
        assert_ne!(
            mapper.evaluation_file_type(&report, size),
            RuleFileType::DosCom,
            "{path} {file_type} {size}"
        );
    }

    let data = b"\xb4\x4e\xcd\x21*.COM\x00";
    let mut report = report_for("virus.com", "unknown", data.len());
    report.strings.push(crate::types::StringInfo {
        value: "*.COM".to_string().into(),
        offset: Some(4),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    mapper.evaluate_and_merge_findings(&mut report, data, None, None);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/dos::file-mask"),
        "{:?}",
        report.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
}

/// A composite that keeps some of its cited evidence survives the cascade — the
/// suppression removes the dead reference, not the finding.
#[test]
fn test_retroactive_unless_suppression_keeps_composites_with_surviving_legs() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/packer::signal-a"
    desc: "Packer signal A"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_A"

  - id: "test/packer::signal-b"
    desc: "Packer signal B"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_B"

  - id: "test/victim::generic-api"
    desc: "Generic API (suppressed when packer detected)"
    crit: component
    conf: 0.9
    if:
      type: text
      substr: "GENERIC_API"
    unless:
      - id: test/packer::combined

  - id: "test/other::survivor"
    desc: "Unsuppressed sibling signal"
    crit: component
    conf: 0.9
    if:
      type: text
      substr: "SURVIVOR"

composite_rules:
  - id: "test/packer::combined"
    desc: "Both packer signals present"
    crit: notable
    conf: 0.9
    all:
      - id: test/packer::signal-a
      - id: test/packer::signal-b

  - id: "test/consumer::any-of-two"
    desc: "Fires on either signal"
    crit: suspicious
    conf: 0.9
    any:
      - id: test/victim::generic-api
      - id: test/other::survivor
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let binary_data = b"SIGNAL_A SIGNAL_B GENERIC_API SURVIVOR";
    let mut report = create_test_report_with_size(binary_data.len() as u64);
    for s in ["SIGNAL_A", "SIGNAL_B", "GENERIC_API", "SURVIVOR"] {
        report.strings.push(crate::types::StringInfo {
            value: (s.to_string()).into(),
            offset: Some(0),
            encoding: "ascii".to_string(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }

    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    let consumer = report
        .findings
        .iter()
        .find(|f| f.id == "test/consumer::any-of-two")
        .expect("a composite with a surviving leg must be kept");
    assert_eq!(
        consumer
            .trait_refs
            .iter()
            .map(crate::types::Istr::as_str)
            .collect::<Vec<_>>(),
        vec!["test/other::survivor"],
        "the suppressed leg must be struck from trait_refs, the surviving one kept",
    );
}

/// A suppression is recorded only for a trait that would otherwise have fired.
///
/// `unless:` is checked before the positive condition, so most `unless:` hits
/// land on rules whose positive side never comes close — on one 275-byte script
/// that was 221 rules, every one of them a hostile detection that was never in
/// prospect. Reporting those as "withheld" would be false. The engine defers the
/// early-out when it is recording, so only a real withholding is reported.
#[test]
fn test_suppression_record_only_covers_traits_that_would_have_fired() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/context::benign-marker"
    desc: "Benign context marker"
    crit: notable
    conf: 0.9
    if:
      type: text
      substr: "BENIGN_CONTEXT"

  # Matches the file AND is suppressed — a real withholding.
  - id: "test/victim::withheld"
    desc: "Withheld detection"
    crit: suspicious
    conf: 0.9
    if:
      type: text
      substr: "REAL_SIGNAL"
    unless:
      - id: test/context::benign-marker

  # Suppressed, but its positive side does not match the file — it was never
  # going to fire, so it must NOT be reported as withheld.
  - id: "test/victim::never-would-have-fired"
    desc: "Absent detection"
    crit: hostile
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_THAT_IS_NOT_PRESENT"
    unless:
      - id: test/context::benign-marker

  # Below the recording floor: withheld, but not worth reporting.
  - id: "test/victim::low-tier"
    desc: "Low-tier detection"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "REAL_SIGNAL"
    unless:
      - id: test/context::benign-marker
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let binary_data = b"BENIGN_CONTEXT REAL_SIGNAL";
    let mut report = create_test_report_with_size(binary_data.len() as u64);
    for s in ["BENIGN_CONTEXT", "REAL_SIGNAL"] {
        report.strings.push(crate::types::StringInfo {
            value: (s.to_string()).into(),
            offset: Some(0),
            encoding: "ascii".to_string(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }

    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.id == "test/victim::withheld"),
        "the suppressed trait must still produce no finding",
    );

    let recorded: Vec<&str> = report.suppressions.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        recorded,
        vec!["test/victim::withheld"],
        "only a trait that would otherwise have fired, at notable or above, is recorded",
    );

    let suppression = &report.suppressions[0];
    assert_eq!(suppression.kind, crate::types::SuppressionKind::Unless);
    assert_eq!(suppression.crit, Criticality::Suspicious);
    assert_eq!(
        suppression
            .by
            .iter()
            .map(|l| l.id.as_str())
            .collect::<Vec<_>>(),
        vec!["test/context::benign-marker"],
        "the record must name the leg that did the withholding",
    );
    assert!(
        !suppression.by[0].spans.is_empty(),
        "a leg must carry the bytes it fired on: {:?}",
        suppression.by[0],
    );
}

/// A `downgrade:` is recorded too — the trait survives, demoted, and the reason
/// is exactly as reviewable as an outright withholding.
#[test]
fn test_downgrade_is_recorded_with_the_leg_that_demoted_it() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/context::test-harness"
    desc: "Test harness marker"
    crit: notable
    conf: 0.9
    if:
      type: text
      substr: "IS_TEST_FIXTURE"

  - id: "test/victim::demoted"
    desc: "Demoted detection"
    crit: suspicious
    conf: 0.9
    if:
      type: text
      substr: "REAL_SIGNAL"
    downgrade:
      any:
        - id: test/context::test-harness
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let binary_data = b"IS_TEST_FIXTURE REAL_SIGNAL";
    let mut report = create_test_report_with_size(binary_data.len() as u64);
    for s in ["IS_TEST_FIXTURE", "REAL_SIGNAL"] {
        report.strings.push(crate::types::StringInfo {
            value: (s.to_string()).into(),
            offset: Some(0),
            encoding: "ascii".to_string(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }

    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    let demoted = report
        .findings
        .iter()
        .find(|f| f.id == "test/victim::demoted")
        .expect("a downgraded trait still fires");
    assert!(
        demoted.crit < Criticality::Suspicious,
        "it must actually be demoted, got {:?}",
        demoted.crit,
    );

    let record = report
        .suppressions
        .iter()
        .find(|s| s.id == "test/victim::demoted")
        .expect("the downgrade must be recorded");
    assert_eq!(record.kind, crate::types::SuppressionKind::Downgrade);
    assert_eq!(
        record.crit,
        Criticality::Suspicious,
        "the record states the criticality the trait would have carried",
    );
    assert_eq!(
        record.by.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(),
        vec!["test/context::test-harness"],
    );
}

/// Retroactive unless-suppression: atomic fires normally when suppressor composite is absent.
#[test]
fn test_retroactive_unless_suppression_fires_when_suppressor_absent() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/packer::signal-a"
    desc: "Packer signal A"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_A"

  - id: "test/packer::signal-b"
    desc: "Packer signal B"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_B"

  - id: "test/victim::generic-api"
    desc: "Generic API (suppressed when packer detected)"
    crit: suspicious
    conf: 0.9
    if:
      type: text
      substr: "GENERIC_API"
    unless:
      - id: test/packer::combined

composite_rules:
  - id: "test/packer::combined"
    desc: "Both packer signals present"
    crit: notable
    conf: 0.9
    all:
      - id: test/packer::signal-a
      - id: test/packer::signal-b
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    // Only GENERIC_API present: combined composite does NOT fire; generic-api should fire.
    let binary_data = b"GENERIC_API";
    let mut report = create_test_report_with_size(binary_data.len() as u64);
    report.strings.push(crate::types::StringInfo {
        value: ("GENERIC_API".to_string()).into(),
        offset: Some(0),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });

    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.id == "test/packer::combined"),
        "combined composite should not fire (only one signal)"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/victim::generic-api"),
        "generic-api should fire when suppressor composite is absent"
    );
}

/// Retroactive unless-suppression: composite with `unless: [other-composite]`.
///
/// Two composites evaluated in parallel in Pass 1 of Step 4 both fire. One
/// has `unless: [other-composite]`. Because they're evaluated in parallel, the
/// `unless:` check is skipped (the other composite isn't in `all_findings` yet).
/// Step 6 must retroactively suppress it.
#[test]
fn test_retroactive_unless_suppression_composite_with_composite_ref() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/base::signal-a"
    desc: "Signal A"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_A"

  - id: "test/base::signal-b"
    desc: "Signal B"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_B"

  - id: "test/base::signal-c"
    desc: "Signal C (used by victim composite)"
    crit: baseline
    conf: 0.9
    if:
      type: text
      substr: "SIGNAL_C"

composite_rules:
  # Suppressor: fires when both A and B are present.
  - id: "test/suppressor::combined"
    desc: "Combined suppressor"
    crit: notable
    conf: 0.9
    all:
      - id: test/base::signal-a
      - id: test/base::signal-b

  # Victim: fires when C is present, but suppressed when suppressor fires.
  - id: "test/victim::composite"
    desc: "Victim composite (suppressed by combined)"
    crit: suspicious
    conf: 0.9
    unless:
      - id: test/suppressor::combined
    any:
      - id: test/base::signal-c
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    // All three signals: suppressor fires, victim should be retroactively suppressed.
    let binary_data = b"SIGNAL_A SIGNAL_B SIGNAL_C";
    let mut report = create_test_report_with_size(binary_data.len() as u64);
    for s in ["SIGNAL_A", "SIGNAL_B", "SIGNAL_C"] {
        report.strings.push(crate::types::StringInfo {
            value: (s.to_string()).into(),
            offset: Some(0),
            encoding: "ascii".to_string(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }

    mapper.evaluate_and_merge_findings(&mut report, binary_data, None, None);

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/suppressor::combined"),
        "combined suppressor should fire"
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.id == "test/victim::composite"),
        "victim composite should be retroactively suppressed by unless: test/suppressor::combined"
    );
}

#[test]
fn test_source_text_traits_do_not_use_extracted_string_prefilter() {
    let yaml = r#"
defaults:
  platforms: [unix, windows]
  for: [javascript]

traits:
  - id: "test/source::native-addon-require"
    desc: "Requires prebuilt native addon"
    crit: suspicious
    conf: 0.9
    if:
      type: text
      regex: "require\\(['\"]\\./prebuilt/[^'\"\\n]{1,120}\\.node['\"]\\)"

  - id: "test/source::version-facade"
    desc: "Exports version facade only"
    crit: suspicious
    conf: 0.9
    if:
      type: text
      substr: "module.exports = { version: require('./package.json').version }"

composite_rules:
  - id: "test/source::native-addon-loader"
    desc: "Version facade native addon loader"
    crit: hostile
    conf: 0.95
    all:
      - id: test/source::native-addon-require
      - id: test/source::version-facade
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let source = concat!(
        "try { require('./prebuilt/addon.node') } catch(e) {}\n",
        "module.exports = { version: require('./package.json').version }\n"
    );
    let mut report = create_test_source_report("index.js", "javascript", source.len() as u64);

    // Mimic source analyzer output: string literals are extracted, but the raw-text
    // source patterns should still be evaluated against the full source content.
    for value in ["./prebuilt/addon.node", "./package.json"] {
        report.strings.push(crate::types::StringInfo {
            value: (value.to_string()).into(),
            offset: Some(0),
            encoding: "utf-8".to_string(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }

    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/source::native-addon-require"),
        "source text regex trait should be emitted from raw source text"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/source::version-facade"),
        "source text substr trait should be emitted from raw source text"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/source::native-addon-loader"),
        "composite depending on raw source text traits should also fire"
    );
}

/// Regression guard: building the match indexes must not happen while the
/// `indexes` `OnceLock` is held.
///
/// `MatchIndexes::build` fans out across the global rayon pool. While the cell
/// was filled with `get_or_init(|| MatchIndexes::build(..))`, every rayon worker
/// that reached trait matching parked on the cell waiting for the winner, and the
/// winner sat waiting for a free worker to finish its parallel build â€” a cycle
/// with no way out. In production a traits reload republished an unwarmed mapper
/// mid-scan, the first build landed with the pool already saturated, and workers
/// wedged for days while still heartbeating.
///
/// This saturates the pool with callers of the cell plus one off-pool caller (the
/// shape a reload creates) and requires the whole set to finish. The timeout turns
/// a reintroduced deadlock into a failure instead of a hung CI job.
#[test]
fn match_indexes_survives_saturated_rayon_pool() {
    let mapper = std::sync::Arc::new(CapabilityMapper::new_without_validation());
    let callers = rayon::current_num_threads().max(2);

    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::sync::Arc::clone(&mapper);
    std::thread::spawn(move || {
        // `scope` blocks this off-pool thread on a rayon latch, so the pool must
        // make progress for it to return â€” exactly the production dependency.
        rayon::scope(|s| {
            for _ in 0..callers {
                let m = std::sync::Arc::clone(&spawned);
                s.spawn(move |_| {
                    let _ = m.match_indexes();
                });
            }
        });
        let _ = spawned.match_indexes();
        let _ = tx.send(());
    });

    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(120)).is_ok(),
        "match_indexes deadlocked with every rayon worker contending on the cell"
    );

    // All callers must agree on one published set of indexes.
    let ptr = std::ptr::from_ref(mapper.match_indexes());
    assert!(
        std::ptr::eq(ptr, std::ptr::from_ref(mapper.match_indexes())),
        "match_indexes must publish a single shared build"
    );
}

/// Regression guard: no lazily built index fans out across the pool while
/// its `OnceLock` is held. A worker that fills a cell with a parallel build
/// steals other jobs while it waits on its own halves; a stolen job that
/// needs the same cell then waits on the worker running it, forever. The
/// doomed-skip index was built that way, and five concurrent scan tests
/// hung in `warm` for half an hour.
///
/// More callers than workers keep stealable jobs queued while the first
/// build runs, and a few thousand rules make every build split.
#[test]
fn lazy_indexes_survive_callers_queued_behind_their_build() {
    use std::fmt::Write as _;
    let mut yaml = String::from("defaults:\n  for: [javascript]\ntraits:\n");
    for i in 0..4000 {
        let _ = write!(
            yaml,
            "  - id: \"t{i}\"\n    desc: atom\n    crit: notable\n    if: {{type: text, substr: \"needle{i}\"}}\n"
        );
    }
    yaml.push_str("composite_rules:\n");
    for i in 0..2000 {
        let (a, b) = (i * 2, i * 2 + 1);
        let _ = write!(
            yaml,
            "  - id: \"c{i}\"\n    desc: pair\n    crit: notable\n    all:\n      - id: t{a}\n      - id: t{b}\n    unless:\n      - id: t{}\n",
            (a + 7) % 4000
        );
    }
    for round in 0..8 {
        let (_dir, path) = create_test_yaml(&yaml);
        let mapper = std::sync::Arc::new(CapabilityMapper::from_yaml(&path).unwrap());
        let callers = rayon::current_num_threads().max(2) * 4;
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::sync::Arc::clone(&mapper);
        std::thread::spawn(move || {
            rayon::scope(|s| {
                for i in 0..callers {
                    let m = std::sync::Arc::clone(&spawned);
                    s.spawn(move |_| {
                        if i % 2 == 0 {
                            m.warm_for_analysis();
                        } else {
                            let _ = m.doomed_skip_index();
                            let _ = m.boolean_ast_queries();
                        }
                    });
                }
            });
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(60)).is_ok(),
            "round {round}: a lazy index deadlocked with callers queued behind its build"
        );
    }
}

fn pad_source(mut src: String) -> String {
    while src.len() < 100 {
        src.push_str("// pad\n");
    }
    src
}

#[test]
fn source_text_regex_atom_only_does_not_fire() {
    let yaml = r#"
defaults:
  for: [javascript]
traits:
  - id: "test/source-text::eval-call"
    desc: "eval call"
    crit: notable
    if:
      type: text
      regex: '\beval\s*\('
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from("let x = eval; // mention only\n"));
    let mut report = create_test_source_report("probe.js", "javascript", source.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.id == "test/source-text::eval-call"),
        "atom-only eval mention must not fire: {:?}",
        report
            .findings
            .iter()
            .map(|f| f.id.as_str())
            .collect::<Vec<_>>()
    );
}

#[test]
fn source_text_regex_unless_does_not_reuse_if_verify() {
    let yaml = r#"
defaults:
  for: [javascript]
traits:
  - id: "test/source-text::unless-reuse"
    desc: "if atom must not satisfy unless"
    crit: notable
    if:
      type: text
      regex: "GATEVERIFY_IF_ATOM_xyz123"
    unless:
      - type: text
        regex: "GATEVERIFY_UNLESS_ATOM_abc456"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from("GATEVERIFY_IF_ATOM_xyz123\n"));
    let mut report = create_test_source_report("probe.js", "javascript", source.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/source-text::unless-reuse"),
        "unless pattern is absent; if: must still fire: {:?}",
        report
            .findings
            .iter()
            .map(|f| f.id.as_str())
            .collect::<Vec<_>>()
    );

    let both = pad_source(String::from(
        "GATEVERIFY_IF_ATOM_xyz123\nGATEVERIFY_UNLESS_ATOM_abc456\n",
    ));
    let mut report_both = create_test_source_report("probe.js", "javascript", both.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report_both, both.as_bytes(), None, None);
    assert!(
        !report_both
            .findings
            .iter()
            .any(|f| f.id == "test/source-text::unless-reuse"),
        "unless pattern present must suppress: {:?}",
        report_both
            .findings
            .iter()
            .map(|f| f.id.as_str())
            .collect::<Vec<_>>()
    );
}

#[test]
fn text_encoding_none_is_honoured_past_the_prefilter_fast_path() {
    // Regression: `analyze` synthesizes findings for simple exact/substr
    // traits straight from the string prefilter's evidence, without calling
    // `eval_text`. That cache does not record which layer a hit came from, so
    // an `encoding: none` condition took the fast path and matched decoded
    // content -- while `test-rules` and `test match`, which have no such
    // cache, correctly reported no match. A disagreement between the three is
    // worse than either answer, so the fast path now declines these traits.
    let yaml = r#"
defaults:
  for: [javascript]
traits:
  - id: "test/source-text::substr-opted-out"
    desc: "simple substr with encoding none"
    crit: notable
    if:
      type: text
      encoding: none
      substr: "ZXQ_PREFILTER_NEEDLE_3f8c"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from("const x = 1;\n"));
    assert!(!source.contains("ZXQ_PREFILTER_NEEDLE_3f8c"));
    let mut report = create_test_source_report("index.js", "javascript", source.len() as u64);
    report.strings.push(crate::types::StringInfo {
        value: "ZXQ_PREFILTER_NEEDLE_3f8c".to_string().into(),
        offset: Some(0),
        encoding: "utf-8".to_string(),
        string_type: None,
        section: Some("decoded".to_string()),
        encoding_chain: vec!["hex".to_string()],
        fragments: None,
    });
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.id == "test/source-text::substr-opted-out"),
        "a simple substr trait with `encoding: none` must not be answered from \
         the prefilter cache, which cannot tell a decoded hit from a literal one"
    );
}

#[test]
fn text_encoding_none_skips_the_decoded_layer() {
    // `type: text` unions the raw bytes with the decoded string layers, so a
    // matcher describing a file's own markup can fire on content that only
    // looks like markup after decoding -- an RTF's embedded hex picture
    // holding a run of `7b` decodes to a brace run. `encoding: none` opts out.
    let yaml = r#"
defaults:
  for: [javascript]
traits:
  - id: "test/source-text::decoded-default"
    desc: "matches the decoded layer by default"
    crit: notable
    if:
      type: text
      regex: "ZXQ_ENCODING_SCOPE_NEEDLE_7b1d"
  - id: "test/source-text::decoded-opted-out"
    desc: "encoding none skips the decoded layer"
    crit: notable
    if:
      type: text
      encoding: none
      regex: "ZXQ_ENCODING_SCOPE_NEEDLE_7b1d"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from("const x = 1;\n"));
    assert!(!source.contains("ZXQ_ENCODING_SCOPE_NEEDLE_7b1d"));
    let mut report = create_test_source_report("index.js", "javascript", source.len() as u64);
    report.strings.push(crate::types::StringInfo {
        value: "ZXQ_ENCODING_SCOPE_NEEDLE_7b1d".to_string().into(),
        offset: Some(0),
        encoding: "utf-8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: vec!["base64".to_string()],
        fragments: None,
    });
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    let fired = |id: &str| report.findings.iter().any(|f| f.id == id);
    assert!(
        fired("test/source-text::decoded-default"),
        "plain `type: text` must still reach the decoded layer"
    );
    assert!(
        !fired("test/source-text::decoded-opted-out"),
        "`encoding: none` must not match content that exists only after decoding"
    );
}

#[test]
fn source_text_decoded_only_still_fires() {
    let yaml = r#"
defaults:
  for: [javascript]
traits:
  - id: "test/source-text::decoded-regex"
    desc: "needle only after decode"
    crit: notable
    if:
      type: text
      regex: "ZXQ_DECODED_REGEX_NEEDLE_9c4a"
  - id: "test/source-text::decoded-substr"
    desc: "substring only after decode"
    crit: notable
    if:
      type: text
      substr: "ZXQ_DECODED_REGEX_NEEDLE_9c4a"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from("const x = 1;\n"));
    assert!(!source.contains("ZXQ_DECODED_REGEX_NEEDLE_9c4a"));
    let mut report = create_test_source_report("index.js", "javascript", source.len() as u64);
    report.strings.push(crate::types::StringInfo {
        value: "ZXQ_DECODED_REGEX_NEEDLE_9c4a".to_string().into(),
        offset: Some(0),
        encoding: "utf-8".to_string(),
        string_type: None,
        section: None,
        encoding_chain: vec!["base64".to_string()],
        fragments: None,
    });
    let direct = mapper.evaluate_traits(&report, source.as_bytes());
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    for id in [
        "test/source-text::decoded-regex",
        "test/source-text::decoded-substr",
    ] {
        assert!(
            direct.iter().any(|f| f.id == id),
            "direct evaluation missed {id}"
        );
        assert!(
            report.findings.iter().any(|f| f.id == id),
            "merged evaluation missed {id}"
        );
    }
}

#[test]
fn source_text_regex_length_min_still_filters() {
    let yaml = r#"
defaults:
  for: [javascript]
traits:
  - id: "test/source-text::len-min"
    desc: "span too short"
    crit: notable
    if:
      type: text
      regex: "GATEVERIFY_LEN_[A-Z]+"
      length_min: 40
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from("GATEVERIFY_LEN_SHORT\n"));
    let mut report = create_test_source_report("probe.js", "javascript", source.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.id == "test/source-text::len-min"),
        "gate is_match must not bypass length_min: {:?}",
        report
            .findings
            .iter()
            .map(|f| f.id.as_str())
            .collect::<Vec<_>>()
    );

    let long = pad_source(String::from("GATEVERIFY_LEN_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"));
    let mut report_ok = create_test_source_report("probe.js", "javascript", long.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report_ok, long.as_bytes(), None, None);
    assert!(
        report_ok
            .findings
            .iter()
            .any(|f| f.id == "test/source-text::len-min"),
        "span meeting length_min must fire"
    );
}

/// Specimen from dscodegpt `extension/toggle-main.js` (571 B). Official scan
/// JSON omits `path-join-dirname` / `useragent-variable-branch-call` even
/// though the bytes match those YAML regexes. This locks whether `evaluate`
/// itself matches before `strip_unmatched_traits`.
const TOGGLE_MAIN_JS: &str = r#"#!/usr/bin/env node

const fs = require('fs')
const path = require('path')

const target = process.argv[2]

if (!target || !['src', 'dist'].includes(target)) {
  console.error('Usage: node toggle-main.js <src|dist>')
  process.exit(1)
}

const packageJsonPath = path.join(__dirname, 'package.json')
const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf-8'))

packageJson.main = `./${target}/extension.js`

fs.writeFileSync(packageJsonPath, JSON.stringify(packageJson, null, 2) + '\n')

console.log(`Updated package.json main to: ./${target}/extension.js`)
"#;

fn finding_ids(report: &AnalysisReport) -> Vec<String> {
    let mut ids: Vec<String> = report
        .findings
        .iter()
        .map(|f| format!("{}#{}", f.id, f.crit.rank()))
        .collect();
    ids.sort();
    ids
}

#[test]
fn toggle_main_isolated_text_regexes_match_bytes() {
    let yaml = r#"
defaults:
  platforms: [windows, unix]
  for: [javascript, typescript]
traits:
  - id: path-join-dirname
    desc: path.join with __dirname
    crit: baseline
    conf: 0.5
    if:
      type: text
      regex: 'path\.join\s*\(\s*__dirname'
  - id: useragent-variable-branch-call
    desc: Calls a matcher in a conditional expression
    crit: component
    conf: 0.88
    if:
      type: text
      regex: '(?i)\b(if|while)\s*\([^;\r\n]{0,120}\b(test|includes|match|indexOf)\s*\('
composite_rules:
  - id: javascript-local-path
    desc: JavaScript constructs a local script path
    crit: baseline
    conf: 0.7
    any:
      - id: path-join-dirname
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let mut report =
        create_test_source_report("toggle-main.js", "javascript", TOGGLE_MAIN_JS.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, TOGGLE_MAIN_JS.as_bytes(), None, None);
    let before = finding_ids(&report);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id.ends_with("path-join-dirname")),
        "eval must match path.join(__dirname): {before:?}"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id.ends_with("useragent-variable-branch-call")),
        "eval must match if (...includes(: {before:?}"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id.ends_with("javascript-local-path")),
        "composite any: path-join-dirname must fire: {before:?}"
    );

    report.strip_unmatched_traits();
    let after = finding_ids(&report);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id.ends_with("path-join-dirname")),
        "referenced baseline must survive strip when no notable+ signal: {after:?}"
    );
}

#[test]
#[ignore = "loads the production traits tree; diagnostic for strip vs evaluate"]
fn toggle_main_production_traits_before_and_after_strip() {
    let traits_dir = dirs::data_dir()
        .unwrap()
        .join("atomdrift")
        .join("cleave")
        .join("traits");
    if !traits_dir.join("micro-behaviors").is_dir() {
        eprintln!(
            "skip: production traits missing at {}",
            traits_dir.display()
        );
        return;
    }
    let mapper =
        CapabilityMapper::from_directory_with_options(&traits_dir, crate::LoadOptions::default())
            .expect("load production traits");
    let mut report =
        create_test_source_report("toggle-main.js", "javascript", TOGGLE_MAIN_JS.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, TOGGLE_MAIN_JS.as_bytes(), None, None);
    let before: Vec<String> = report.findings.iter().map(|f| f.id.to_string()).collect();
    let had_path = before.iter().any(|id| id.ends_with("path-join-dirname"));
    let had_ua = before
        .iter()
        .any(|id| id.ends_with("useragent-variable-branch-call"));
    let had_local = before
        .iter()
        .any(|id| id.ends_with("javascript-local-path"));
    eprintln!(
        "toggle-main production before strip ({}): path-join={} ua={} local={}\n{:#?}",
        before.len(),
        had_path,
        had_ua,
        had_local,
        before
    );
    report.strip_unmatched_traits();
    let after: Vec<String> = report.findings.iter().map(|f| f.id.to_string()).collect();
    eprintln!(
        "toggle-main production after strip ({}): {:#?}",
        after.len(),
        after
    );
    assert!(
        had_path,
        "production evaluate() should match path-join-dirname on these bytes: {before:?}"
    );
}

#[test]
#[ignore = "loads the production traits tree; diagnostic for AST+strip"]
fn toggle_main_source_analyzer_production_before_strip() {
    let traits_dir = dirs::data_dir()
        .unwrap()
        .join("atomdrift")
        .join("cleave")
        .join("traits");
    if !traits_dir.join("micro-behaviors").is_dir() {
        eprintln!(
            "skip: production traits missing at {}",
            traits_dir.display()
        );
        return;
    }
    let mapper =
        CapabilityMapper::from_directory_with_options(&traits_dir, crate::LoadOptions::default())
            .expect("load production traits");
    let analyzer = crate::analyzers::unified::UnifiedSourceAnalyzer::for_file_type(
        &crate::analyzers::FileType::JavaScript,
    )
    .unwrap()
    .with_capability_mapper(mapper);
    let mut report =
        analyzer.analyze_source(std::path::Path::new("toggle-main.js"), TOGGLE_MAIN_JS);
    let before: Vec<String> = report.findings.iter().map(|f| f.id.to_string()).collect();
    eprintln!(
        "source-analyzer before strip ({}): path-join={} ua={} local={}\n{:#?}",
        before.len(),
        before.iter().any(|id| id.ends_with("path-join-dirname")),
        before
            .iter()
            .any(|id| id.ends_with("useragent-variable-branch-call")),
        before
            .iter()
            .any(|id| id.ends_with("javascript-local-path")),
        before
    );
    report.strip_unmatched_traits();
    let after: Vec<String> = report.findings.iter().map(|f| f.id.to_string()).collect();
    eprintln!(
        "source-analyzer after strip ({}): {:#?}",
        after.len(),
        after
    );
}

const DOOMED_SKIP_YAML: &str = r#"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: "test/doomed::assigned"
    desc: assigned partner
    crit: component
    if:
      type: text
      regex: 'DOOMED_ASSIGNED_ATOM_xyz123'
  - id: "test/doomed::branch"
    desc: weak branch
    crit: component
    if:
      type: text
      regex: '(?i)\b(if|while)\s*\([^;\r\n]{0,120}\b(test|includes|match|indexOf)\s*\('
  - id: "test/doomed::notable"
    desc: notable pad
    crit: notable
    if:
      type: text
      regex: 'DOOMED_NOTABLE_ATOM_abc456'
composite_rules:
  - id: "test/doomed::both"
    desc: requires assigned and branch
    crit: notable
    all:
      - id: "test/doomed::assigned"
      - id: "test/doomed::branch"
"#;

fn doomed_ids(report: &AnalysisReport) -> Vec<String> {
    let mut ids: Vec<String> = report.findings.iter().map(|f| f.id.to_string()).collect();
    ids.sort();
    ids
}

#[test]
fn doomed_skip_drops_branch_when_partner_atom_misses_and_notable_present() {
    let (_dir, path) = create_test_yaml(DOOMED_SKIP_YAML);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from(
        "if (x.includes(y)) {}\nDOOMED_NOTABLE_ATOM_abc456\n",
    ));
    let mut report = create_test_source_report("probe.js", "javascript", source.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    let ids = doomed_ids(&report);
    assert!(
        ids.iter().any(|id| id.ends_with("::notable")),
        "notable must fire: {ids:?}"
    );
    assert!(
        !ids.iter().any(|id| id.ends_with("::branch")),
        "branch eval_raw must be skipped when assigned atom misses: {ids:?}"
    );
    assert!(
        !ids.iter().any(|id| id.ends_with("::both")),
        "all: composite cannot fire without assigned: {ids:?}"
    );
}

#[test]
fn doomed_skip_still_evaluates_when_both_partners_hit() {
    let (_dir, path) = create_test_yaml(DOOMED_SKIP_YAML);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from(
        "DOOMED_ASSIGNED_ATOM_xyz123\nif (x.includes(y)) {}\nDOOMED_NOTABLE_ATOM_abc456\n",
    ));
    let mut report = create_test_source_report("probe.js", "javascript", source.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    let ids = doomed_ids(&report);
    assert!(
        ids.iter().any(|id| id.ends_with("::branch")),
        "branch must evaluate when assigned can match: {ids:?}"
    );
    assert!(
        ids.iter().any(|id| id.ends_with("::both")),
        "all: composite must fire: {ids:?}"
    );
}

#[test]
fn doomed_skip_rescues_branch_when_file_has_no_notable() {
    let (_dir, path) = create_test_yaml(DOOMED_SKIP_YAML);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from("if (x.includes(y)) {}\n"));
    let mut report = create_test_source_report("probe.js", "javascript", source.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    let ids = doomed_ids(&report);
    assert!(
        ids.iter().any(|id| id.ends_with("::branch")),
        "rescue path must still evaluate doomed branch: {ids:?}"
    );
    let (file, _, _) = report.into_file_analysis(0, &crate::Engine::empty());
    let mut wrapped = create_test_source_report("probe.js", "javascript", source.len() as u64);
    wrapped.files = vec![file];
    wrapped.strip_unmatched_traits();
    let after: Vec<String> = wrapped.files[0]
        .findings
        .iter()
        .map(|f| f.id.to_string())
        .collect();
    assert!(
        after.iter().any(|id| id.ends_with("::branch")),
        "rescued branch must survive strip when no notable+: {after:?}"
    );
}

#[test]
fn doomed_skip_does_not_skip_any_satisfier() {
    let yaml = r#"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: "test/doomed-any::assigned"
    desc: assigned partner
    crit: component
    if:
      type: text
      regex: 'DOOMED_ANY_ASSIGNED_ATOM_xyz123'
  - id: "test/doomed-any::branch"
    desc: weak branch
    crit: component
    if:
      type: text
      regex: '(?i)\b(if|while)\s*\([^;\r\n]{0,120}\b(test|includes|match|indexOf)\s*\('
  - id: "test/doomed-any::notable"
    desc: notable pad
    crit: notable
    if:
      type: text
      regex: 'DOOMED_ANY_NOTABLE_ATOM_abc456'
composite_rules:
  - id: "test/doomed-any::either"
    desc: any of assigned or branch
    crit: notable
    any:
      - id: "test/doomed-any::assigned"
      - id: "test/doomed-any::branch"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from(
        "if (x.includes(y)) {}\nDOOMED_ANY_NOTABLE_ATOM_abc456\n",
    ));
    let mut report = create_test_source_report("probe.js", "javascript", source.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    let ids = doomed_ids(&report);
    assert!(
        ids.iter().any(|id| id.ends_with("::branch")),
        "any: satisfier must still evaluate when the other leg misses: {ids:?}"
    );
    assert!(
        ids.iter().any(|id| id.ends_with("::either")),
        "any: composite must fire from branch alone: {ids:?}"
    );
}

#[test]
fn doomed_skip_never_skips_unless_target() {
    let yaml = r#"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: "test/doomed-unless::partner"
    desc: partner that will miss
    crit: component
    if:
      type: text
      regex: 'DOOMED_UNLESS_PARTNER_ATOM_xyz'
  - id: "test/doomed-unless::target"
    desc: unless suppressor
    crit: component
    if:
      type: text
      regex: '(?i)\b(if|while)\s*\([^;\r\n]{0,120}\b(test|includes|match|indexOf)\s*\('
  - id: "test/doomed-unless::notable"
    desc: notable gated by unless
    crit: notable
    if:
      type: text
      regex: 'DOOMED_UNLESS_NOTABLE_ATOM_abc'
    unless:
      - id: "test/doomed-unless::target"
composite_rules:
  - id: "test/doomed-unless::comp"
    desc: would doom target if unless did not protect it
    crit: notable
    all:
      - id: "test/doomed-unless::partner"
      - id: "test/doomed-unless::target"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = pad_source(String::from(
        "if (x.includes(y)) {}\nDOOMED_UNLESS_NOTABLE_ATOM_abc\n",
    ));
    let mut report = create_test_source_report("probe.js", "javascript", source.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, source.as_bytes(), None, None);
    let ids = doomed_ids(&report);
    assert!(
        ids.iter().any(|id| id.ends_with("::target")),
        "unless target must still evaluate: {ids:?}"
    );
    assert!(
        !ids.iter().any(|id| id.ends_with("::notable")),
        "skipping the unless target would FP the notable: {ids:?}"
    );
}

/// A sibling member firing the composite must not force us to evaluate the
/// weak leg on a file whose partner atom missed. Official report-wide strip
/// would have kept that extra copy; the skip treats it as not local evidence.
#[test]
fn doomed_skip_does_not_create_sibling_rescued_copy() {
    let (_dir, path) = create_test_yaml(DOOMED_SKIP_YAML);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let both = pad_source(String::from(
        "DOOMED_ASSIGNED_ATOM_xyz123\nif (x.includes(y)) {}\nDOOMED_NOTABLE_ATOM_abc456\n",
    ));
    let mut report_a = create_test_source_report("a.js", "javascript", both.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report_a, both.as_bytes(), None, None);
    assert!(
        doomed_ids(&report_a)
            .iter()
            .any(|id| id.ends_with("::both")),
        "file A must fire the composite: {:?}",
        doomed_ids(&report_a)
    );

    let weak = pad_source(String::from(
        "if (x.includes(y)) {}\nDOOMED_NOTABLE_ATOM_abc456\n",
    ));
    let mut report_b = create_test_source_report("b.js", "javascript", weak.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report_b, weak.as_bytes(), None, None);
    assert!(
        !doomed_ids(&report_b)
            .iter()
            .any(|id| id.ends_with("::branch")),
        "file B must not create the doomed branch: {:?}",
        doomed_ids(&report_b)
    );

    let (file_a, _, _) = report_a.into_file_analysis(0, &crate::Engine::empty());
    let (mut file_b, _, _) = report_b.into_file_analysis(1, &crate::Engine::empty());
    file_b.parent_id = Some(0);
    let mut wrapped = create_test_source_report("bundle.js", "javascript", 0);
    wrapped.files = vec![file_a, file_b];
    wrapped.strip_unmatched_traits();
    let b_ids: Vec<String> = wrapped.files[1]
        .findings
        .iter()
        .map(|f| f.id.to_string())
        .collect();
    assert!(
        !b_ids.iter().any(|id| id.ends_with("::branch")),
        "sibling composite must not resurrect a skipped branch: {b_ids:?}"
    );
    let a_ids: Vec<String> = wrapped.files[0]
        .findings
        .iter()
        .map(|f| f.id.to_string())
        .collect();
    assert!(
        a_ids.iter().any(|id| id.ends_with("::both")),
        "file A composite must survive: {a_ids:?}"
    );
}

// ==================== decoded-layer composites ====================

/// A JS-only composite whose only leg is found in a decoded layer, and a
/// composite the layer can fire itself.
const LAYER_RULES: &str = r#"
traits:
  - id: "test/layer::fetch-call"
    desc: "fetch() call"
    crit: notable
    for: [all]
    if:
      type: text
      substr: "marker_never_in_the_parent"
composite_rules:
  - id: "test/layer::js-fetch"
    desc: "JavaScript calls fetch()"
    crit: notable
    for: [javascript]
    any:
      - id: "test/layer::fetch-call"
"#;

/// A decoded layer: it carries an encoding chain, as the decoders set.
fn layer_record(path: &str, ids: &[&str]) -> crate::types::FileAnalysis {
    let mut layer = view_record(path, ids);
    layer.encoding = Some(vec!["unicode-escape".to_string()]);
    layer
}

/// A plaintext view of the file's own text: no encoding chain.
fn view_record(path: &str, ids: &[&str]) -> crate::types::FileAnalysis {
    let mut layer =
        crate::types::FileAnalysis::new(1, path.to_string(), "text".into(), "def456".into(), 64);
    layer.findings = ids
        .iter()
        .map(|id| crate::types::Finding {
            precomputed_spans: None,
            src: None,
            id: (*id).to_string().into(),
            kind: crate::types::FindingKind::Capability,
            desc: format!("layer finding {id}").into(),
            conf: 0.9,
            crit: Criticality::Notable,
            mbc: None,
            attack: None,
            trait_refs: vec![],
            evidence: vec![],
            match_count: 0,
            source_file: None,
            downgraded: false,
        })
        .collect();
    layer
}

fn evaluate_with_layer(layer: crate::types::FileAnalysis) -> Vec<String> {
    let (_dir, path) = create_test_yaml(LAYER_RULES);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = b"function boot() { return new Function(s)(); }";
    let mut report = create_test_source_report("app.js", "javascript", source.len() as u64);
    report.files.push(layer);
    mapper.evaluate_and_merge_findings(&mut report, source, None, None);
    report.findings.iter().map(|f| f.id.to_string()).collect()
}

/// A decoded layer is part of the file that carries it: a composite gated on
/// the file's type fires from a leg found only in the layer, which analyzed on
/// its own is not of that type. The leg itself stays the layer's finding.
#[test]
fn file_composites_take_legs_from_its_decoded_layers() {
    let ids = evaluate_with_layer(layer_record(
        "app.js##unicode-escape@0x3e",
        &["test/layer::fetch-call"],
    ));
    assert!(ids.iter().any(|id| id == "test/layer::js-fetch"), "{ids:?}");
    assert!(
        !ids.iter().any(|id| id == "test/layer::fetch-call"),
        "the layer's own finding is not re-emitted on the parent: {ids:?}"
    );
}

/// Only the file's own `##` records count: another file's layer, or a record
/// that merely shares a name prefix, is not part of it.
#[test]
fn file_composites_ignore_other_files_layers() {
    for path in [
        "other.js##unicode-escape@0x3e",
        "app.json##base64@0x0",
        "app.js!!inner.js",
    ] {
        let ids = evaluate_with_layer(layer_record(path, &["test/layer::fetch-call"]));
        assert!(
            !ids.iter().any(|id| id == "test/layer::js-fetch"),
            "{path} leaked into app.js: {ids:?}"
        );
    }
}

/// A composite the layer already fired is not fired again on the parent:
/// inheritance brings the layer's copy up in finalize.
#[test]
fn file_composites_do_not_repeat_a_layers_own() {
    let ids = evaluate_with_layer(layer_record(
        "app.js##unicode-escape@0x3e",
        &["test/layer::fetch-call", "test/layer::js-fetch"],
    ));
    assert!(
        !ids.iter().any(|id| id == "test/layer::js-fetch"),
        "{ids:?}"
    );
}

/// A plaintext view is the file's own text, so a composite the view fired is
/// still the file's to evaluate: the file may hold closer or different
/// evidence for it (a page's markup, not only its inline script).
#[test]
fn file_composites_still_judge_what_a_view_fired() {
    let ids = evaluate_with_layer(view_record(
        "app.js##html-scripts-0",
        &["test/layer::fetch-call", "test/layer::js-fetch"],
    ));
    assert!(ids.iter().any(|id| id == "test/layer::js-fetch"), "{ids:?}");
    assert!(
        !ids.iter().any(|id| id == "test/layer::fetch-call"),
        "the view's own atom is not re-emitted on the parent: {ids:?}"
    );
}

/// Layer findings are context for the parent's composites, not the parent's
/// own: a layer composite the parent's evidence would demote is not
/// re-judged there, so the parent records no suppression of it.
#[test]
fn file_composites_do_not_rejudge_a_layers_downgrades() {
    let yaml = r#"
traits:
  - id: "test/layer::harness"
    desc: "Test harness marker"
    crit: notable
    for: [all]
    if:
      type: text
      substr: "IS_TEST_FIXTURE"
  - id: "test/layer::signal"
    desc: "Signal"
    crit: notable
    for: [all]
    if:
      type: text
      substr: "marker_never_in_the_parent"
composite_rules:
  - id: "test/layer::demotable"
    desc: "Demotable composite"
    crit: suspicious
    for: [all]
    any:
      - id: "test/layer::signal"
    downgrade:
      any:
        - id: "test/layer::harness"
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    let source = b"// IS_TEST_FIXTURE\nfunction boot() {}";
    let mut report = create_test_source_report("app.js", "javascript", source.len() as u64);
    report.strings.push(crate::types::StringInfo {
        value: "IS_TEST_FIXTURE".to_string().into(),
        offset: Some(3),
        encoding: "ascii".to_string(),
        string_type: None,
        section: None,
        encoding_chain: Vec::new(),
        fragments: None,
    });
    let mut layer = layer_record(
        "app.js##unicode-escape@0x3e",
        &["test/layer::signal", "test/layer::demotable"],
    );
    layer.findings[1].crit = Criticality::Suspicious;
    report.files.push(layer);

    mapper.evaluate_and_merge_findings(&mut report, source, None, None);

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/layer::harness"),
        "the parent's own evidence fired"
    );
    assert!(
        !report
            .suppressions
            .iter()
            .any(|s| s.id == "test/layer::demotable"),
        "{:?}",
        report.suppressions
    );
    assert_eq!(
        report.files[0].findings[1].crit,
        Criticality::Suspicious,
        "the layer's own record is untouched"
    );
}

/// Large bundles must retain support findings until their consumers evaluate.
/// The 500-finding presentation bound used to discard low-tier evidence first,
/// losing hostile composites and negative gates while isolated rules still hit.
#[test]
fn atomic_finding_cap_retains_composite_support_and_exclusions() {
    for (support_crit, excluded) in [("component", false), ("baseline", true), ("notable", false)] {
        let mut yaml =
            String::from("defaults:\n  platforms: [unix, windows]\n  for: [javascript]\ntraits:\n");
        for i in 0..550 {
            yaml.push_str(&format!(
                "  - id: test/cap::noise-{i:03}\n    desc: Ordinary bundle observation\n    crit: notable\n    conf: 1.0\n    if: {{type: text, substr: CAP_NOISE}}\n"
            ));
        }
        yaml.push_str(&format!(
            "  - id: test/cap::zz-support\n    desc: Required low-priority evidence\n    crit: {support_crit}\n    conf: 0.8\n    if: {{type: text, substr: CAP_SUPPORT}}\ncomposite_rules:\n  - id: test/cap::verdict\n    desc: Composite requiring preserved evidence\n    crit: hostile\n    all:\n      - id: test/cap::noise-000\n"
        ));
        if excluded {
            yaml.push_str("    unless:\n      - id: test/cap::zz-support\n");
        } else {
            yaml.push_str("      - id: test/cap::zz-support\n");
        }
        let (_dir, path) = create_test_yaml(&yaml);
        let mapper = CapabilityMapper::from_yaml(&path).unwrap();
        let source = pad_source("const a='CAP_NOISE'; const b='CAP_SUPPORT';".to_string());
        let source = source.as_bytes();
        let mut report = create_test_source_report("bundle.js", "javascript", source.len() as u64);
        let atomic = mapper.evaluate_traits(&report, source);
        assert!(
            atomic.iter().any(|f| f.id == "test/cap::zz-support"),
            "support must survive the atomic cap"
        );
        assert_eq!(
            atomic.len(),
            500,
            "unreferenced observations remain bounded"
        );
        mapper.evaluate_and_merge_findings(&mut report, source, None, None);
        let has_verdict = report.findings.iter().any(|f| f.id == "test/cap::verdict");
        assert_eq!(
            has_verdict, !excluded,
            "support={support_crit}, excluded={excluded}"
        );
    }
}

// ---------------------------------------------------------------------------
// `unless:` on engine-emitted findings
//
// A finding the engine emits (an analyzer pushes it onto the report before
// rules run) has no YAML definition of its own. A rule written at its id
// without an `if:` is its override: the override's `unless:` and `downgrade:`
// apply to the finding exactly as a YAML trait's apply to that trait. These
// tests hold the two paths to identical behavior.
// ---------------------------------------------------------------------------

const ENGINE_FINDING_ID: &str = "test/engine::emitted-victim";

/// A context trait both victims name in `unless:`, a YAML victim, and the
/// override for [`ENGINE_FINDING_ID`].
fn hook_rules() -> (TempDir, CapabilityMapper) {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/context::marker"
    desc: "Benign context marker"
    crit: notable
    conf: 0.9
    if:
      type: text
      substr: "CONTEXT_MARKER"

  - id: "test/victim::yaml-victim"
    desc: "YAML-emitted victim"
    crit: suspicious
    conf: 0.9
    if:
      type: text
      substr: "VICTIM_TOKEN"
    unless:
      - id: test/context::marker

  # Override: no `if:`, so it never fires; only its `unless:` is used.
  - id: "test/engine::emitted-victim"
    desc: "Override of an engine-emitted finding"
    unless:
      - id: test/context::marker
"#;
    let (dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();
    (dir, mapper)
}

/// Evaluate a report holding `text` as strings, with the engine-emitted
/// finding already on it, as an analyzer leaves it before rules run.
fn evaluate_with_engine_finding(mapper: &CapabilityMapper, text: &[&str]) -> AnalysisReport {
    let data = text.join(" ");
    let mut report = create_test_report_with_size(data.len() as u64);
    for s in text {
        report.strings.push(crate::types::StringInfo {
            value: (s.to_string()).into(),
            offset: Some(0),
            encoding: "ascii".to_string(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    report.findings.push(
        crate::types::Finding::structural(
            ENGINE_FINDING_ID.to_string(),
            "Engine-emitted victim".to_string(),
            1.0,
        )
        .with_criticality(Criticality::Suspicious),
    );
    mapper.evaluate_and_merge_findings(&mut report, data.as_bytes(), None, None);
    report
}

fn has(report: &AnalysisReport, id: &str) -> bool {
    report.findings.iter().any(|f| f.id == id)
}

/// The suppressors recorded against `id`, or `None` if it was not suppressed.
fn suppressed_by(report: &AnalysisReport, id: &str) -> Option<Vec<String>> {
    report
        .suppressions
        .iter()
        .find(|s| s.id == id)
        .map(|s| s.by.iter().map(|leg| leg.id.to_string()).collect())
}

/// With the context present, the `unless:` on an engine-emitted finding
/// suppresses it, just as it suppresses the YAML-emitted victim.
#[test]
fn unless_suppresses_an_engine_emitted_finding_like_a_yaml_one() {
    let (_dir, mapper) = hook_rules();
    let report = evaluate_with_engine_finding(&mapper, &["VICTIM_TOKEN", "CONTEXT_MARKER"]);

    assert!(has(&report, "test/context::marker"), "context fires");
    assert!(
        !has(&report, "test/victim::yaml-victim"),
        "YAML victim is suppressed"
    );
    assert!(
        !has(&report, ENGINE_FINDING_ID),
        "engine-emitted finding is suppressed through its override"
    );
}

/// Without the context neither is suppressed: the hook does not change a
/// finding it was not asked to.
#[test]
fn unless_leaves_an_engine_emitted_finding_alone_without_its_context() {
    let (_dir, mapper) = hook_rules();
    let report = evaluate_with_engine_finding(&mapper, &["VICTIM_TOKEN"]);

    assert!(has(&report, "test/victim::yaml-victim"));
    assert!(has(&report, ENGINE_FINDING_ID));
}

/// An override exists only to tune the engine's finding; with no engine
/// finding on the report it must never be reported itself.
#[test]
fn override_never_appears_as_a_finding() {
    let (_dir, mapper) = hook_rules();
    for text in [&["VICTIM_TOKEN"][..], &["VICTIM_TOKEN", "CONTEXT_MARKER"]] {
        let data = text.join(" ");
        let mut report = create_test_report_with_size(data.len() as u64);
        for s in text {
            report.strings.push(crate::types::StringInfo {
                value: (s.to_string()).into(),
                offset: Some(0),
                encoding: "ascii".to_string(),
                string_type: None,
                section: None,
                encoding_chain: Vec::new(),
                fragments: None,
            });
        }
        mapper.evaluate_and_merge_findings(&mut report, data.as_bytes(), None, None);
        assert!(!has(&report, ENGINE_FINDING_ID));
    }
}

/// Both paths record the suppression the same way: same kind, and the same
/// suppressor named, so a reader cannot tell which path withheld a finding.
#[test]
fn engine_and_yaml_suppressions_are_recorded_identically() {
    let (_dir, mapper) = hook_rules();
    let report = evaluate_with_engine_finding(&mapper, &["VICTIM_TOKEN", "CONTEXT_MARKER"]);

    let yaml = suppressed_by(&report, "test/victim::yaml-victim");
    let engine = suppressed_by(&report, ENGINE_FINDING_ID);
    assert_eq!(
        yaml,
        Some(vec!["test/context::marker".to_string()]),
        "the YAML victim records its suppressor"
    );
    assert_eq!(engine, yaml, "the engine-emitted finding records the same");

    for id in ["test/victim::yaml-victim", ENGINE_FINDING_ID] {
        let kind = report
            .suppressions
            .iter()
            .find(|s| s.id == id)
            .unwrap()
            .kind;
        assert_eq!(kind, crate::types::SuppressionKind::Unless, "{id}");
    }
}

/// A YAML trait with `downgrade:` and the override of an engine-emitted
/// finding with the same `downgrade:` must demote their findings the same way.
#[test]
fn downgrade_demotes_an_engine_emitted_finding_like_a_yaml_one() {
    let yaml = r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/context::harness"
    desc: "Test harness marker"
    crit: notable
    conf: 0.9
    if:
      type: text
      substr: "HARNESS_MARKER"

  - id: "test/victim::yaml-victim"
    desc: "YAML-emitted victim"
    crit: suspicious
    conf: 0.9
    if:
      type: text
      substr: "VICTIM_TOKEN"
    downgrade:
      any:
        - id: test/context::harness

  - id: "test/engine::emitted-victim"
    desc: "Override of an engine-emitted finding"
    downgrade:
      any:
        - id: test/context::harness
"#;
    let (_dir, path) = create_test_yaml(yaml);
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let crit_of = |report: &AnalysisReport, id: &str| {
        report
            .findings
            .iter()
            .find(|f| f.id == id)
            .map(|f| (f.crit, f.downgraded))
    };

    let with = evaluate_with_engine_finding(&mapper, &["VICTIM_TOKEN", "HARNESS_MARKER"]);
    let yaml_with = crit_of(&with, "test/victim::yaml-victim").unwrap();
    let engine_with = crit_of(&with, ENGINE_FINDING_ID).unwrap();
    assert!(yaml_with.0 < Criticality::Suspicious, "YAML victim demoted");
    assert_eq!(
        engine_with, yaml_with,
        "engine-emitted demoted the same way"
    );

    let without = evaluate_with_engine_finding(&mapper, &["VICTIM_TOKEN"]);
    assert_eq!(
        crit_of(&without, ENGINE_FINDING_ID),
        Some((Criticality::Suspicious, false)),
        "no context, no demotion"
    );
    assert_eq!(
        suppressed_by(&with, ENGINE_FINDING_ID),
        suppressed_by(&with, "test/victim::yaml-victim"),
        "the demotion is recorded identically"
    );
}

/// A trait that names a text and `key: repeating-8` matches the text where a
/// file keeps it under any eight-byte XOR key, and the report gains the whole
/// decoded string; a load refuses a text too short to find that way.
#[test]
fn a_text_under_a_repeating_key_is_decoded_and_matched() {
    let rules = |text: &str| {
        format!(
            r#"
traits:
  - id: "test/keyed::firewall-flush"
    desc: "firewall flush command under a key"
    crit: notable
    conf: 0.9
    if:
      type: encoded
      key: repeating-8
      substr: "{text}"
"#
        )
    };
    let (_dir, path) = create_test_yaml(&rules("iptables -F; iptables -X"));
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let key = [0x91_u8, 0x02, 0xfe, 0x47, 0x33, 0xa0, 0x5c, 0x0d];
    let whole = "sh -c 'iptables -F; iptables -X' >/dev/null";
    let mut data = vec![0_u8; 37];
    data.extend(whole.bytes().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
    data.extend([0_u8; 16]);
    let mut report = create_test_report_with_size(data.len() as u64);
    mapper.evaluate_and_merge_findings(&mut report, &data, None, None);

    let decoded: Vec<_> = report
        .strings
        .iter()
        .filter(|s| s.encoding_chain == ["xor"])
        .map(|s| (s.offset, s.value.as_str()))
        .collect();
    assert_eq!(decoded, [(Some(37), whole)]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "test/keyed::firewall-flush"),
        "{:?}",
        report.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );

    // Evaluating again decodes nothing twice.
    mapper.evaluate_and_merge_findings(&mut report, &data, None, None);
    assert_eq!(report.strings.len(), 1);

    // The loader refuses a text too short to tell from ordinary data.
    let sought = |text: &str| {
        crate::composite_rules::Condition::Encoded(crate::composite_rules::EncodedQuery {
            key: Some(crate::capabilities::keyed_text::KeySchedule::Repeating8),
            substr: Some(text.to_string()),
            ..Default::default()
        })
    };
    assert!(sought("iptables -F; iptables -X").validate().is_ok());
    assert!(sought("iptables -F").validate().is_err());
}
