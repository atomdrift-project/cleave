use std::path::Path;

#[test]
#[allow(clippy::expect_used)]
fn full_validation_rejects_unparseable_yaml_as_a_hard_error() {
    let mut warnings = crate::validation_controls::ValidationIssues::new();
    let error = super::report_validation(
        &mut warnings,
        &[crate::compiled_rules::SkippedFile {
            dir: String::new(),
            error: "Failed to parse YAML in traits.yaml: found a tab".into(),
            unknown: false,
        }],
        true,
    )
    .expect_err("unparseable rules must fail full validation");
    let message = format!("{error:#}");
    assert!(
        message.contains("YAML parsing error") || message.contains("parse error"),
        "unexpected validation error: {message}"
    );
    assert!(
        message.contains("traits.yaml"),
        "parse failure should identify its source file: {message}"
    );
}

#[test]
fn registry_policy_is_identified_before_parsing_local_rule_id() {
    let yaml = r#"defaults:
  for: [registry]
  platforms: [all]
composite_rules:
  - id: registry-security-held-package
    desc: Registry reports security hold
    crit: hostile
    scope: file
    any:
      - id: metadata/registry::registry-security-hold
      - id: metadata/registry::registry-security-hold-record
"#;
    let mappings = crate::yaml::from_str(yaml).unwrap();
    let root = Path::new("traits");
    let path = root.join("objectives/supply-chain/security-hold/withdrawn.yaml");
    let file = super::prepare_trait_file(&path, mappings, Vec::new(), root, false, false);
    assert!(
        file.rule_parsing_warnings.is_empty(),
        "{:?}",
        file.rule_parsing_warnings
    );
    assert_eq!(file.rules[0].rule.crit, crate::types::Criticality::Hostile);
}

#[test]
#[allow(clippy::expect_used)]
fn full_validation_rejects_new_metadata_file_string_definition() {
    let dir = tempfile::tempdir().expect("create temporary trait tree");
    let string_dir = dir.path().join("metadata/file/string");
    std::fs::create_dir_all(&string_dir).expect("create string directory");
    std::fs::write(
        string_dir.join("new.yaml"),
        r#"defaults:
  for: [pe]
  platforms: [windows]
traits:
- id: new-string
  desc: New generic file string
  crit: baseline
  conf: 0.5
  if: {type: text, exact: a new generic file string}
"#,
    )
    .expect("write temporary string rule");

    let error = super::super::CapabilityMapper::from_directory_exact(
        dir.path(),
        crate::LoadOptions {
            full_validation: true,
            ..crate::LoadOptions::default()
        },
    )
    .expect_err("new metadata/file/string definitions must fail validation");
    let message = format!("{error:#}");
    assert!(
        message.contains("new rule IDs under legacy metadata/file/string/"),
        "unexpected validation error: {message}"
    );
}

#[test]
#[allow(clippy::expect_used)]
fn full_validation_rejects_new_metadata_file_literal_definition() {
    let dir = tempfile::tempdir().expect("create temporary trait tree");
    let literal_dir = dir.path().join("metadata/file/literal");
    std::fs::create_dir_all(&literal_dir).expect("create literal directory");
    std::fs::write(
        literal_dir.join("new.yaml"),
        r#"defaults:
  for: [pe]
  platforms: [windows]
traits:
- id: new-literal
  desc: New context literal
  crit: baseline
  conf: 0.5
  if: {type: text, exact: a new context literal}
"#,
    )
    .expect("write temporary literal rule");

    let error = super::super::CapabilityMapper::from_directory_exact(
        dir.path(),
        crate::LoadOptions {
            full_validation: true,
            ..crate::LoadOptions::default()
        },
    )
    .expect_err("new metadata/file/literal definitions must fail validation");
    let message = format!("{error:#}");
    assert!(
        message.contains("new rule IDs under legacy metadata/file/literal/"),
        "unexpected validation error: {message}"
    );
}

/// Issues `prepare_trait_file` + `push_parsing_warning` raise for one file.
#[allow(clippy::expect_used)]
fn file_type_issues(yaml: &str) -> Vec<(&'static str, String)> {
    let mappings: crate::capabilities::models::TraitMappings =
        crate::yaml::from_str(yaml).expect("valid trait YAML");
    let dir = Path::new("traits");
    let path = dir.join("x/y.yaml");
    let file = super::prepare_trait_file(&path, mappings, Vec::new(), dir, false, false);
    let mut issues = crate::validation_controls::ValidationIssues::new();
    for w in file
        .trait_parsing_warnings
        .into_iter()
        .chain(file.rule_parsing_warnings)
    {
        super::push_parsing_warning(&mut issues, "traits/x/y.yaml", w);
    }
    issues
        .iter()
        .filter(|i| i.validator_id.ends_with("file-type"))
        .map(|i| (i.validator_id, i.message.clone()))
        .collect()
}

/// A mapper-cache hit must restore each rule's `defined_in`: the field is
/// `#[serde(skip)]` on the rule types, yet evaluation filters on it, so a
/// warm run would otherwise drop rules a cold run keeps.
/// An unknown name in `defaults: for:` is reported once for the file, under
/// the same validator as a rule's own `for:`, even when every rule
/// overrides `for:` and nothing inherits the default.
#[test]
fn unknown_default_for_is_reported_once_per_file() {
    let issues = file_type_issues(
        "defaults:\n  for: [archive-typo, zip]\n  platforms: [linux]\n\
             traits:\n\
             - {id: a, desc: first trait here, for: [zip], if: {type: text, substr: aaaa}}\n\
             - {id: b, desc: second trait here, for: [zip], if: {type: text, substr: bbbb}}\n",
    );
    assert_eq!(issues.len(), 1, "{issues:?}");
    let (id, message) = &issues[0];
    assert_eq!(*id, "unknown-file-type");
    assert!(message.contains("'archive-typo'"), "{message}");
    assert!(message.contains("defaults: for:"), "{message}");
    assert!(message.contains("traits/x/y.yaml"), "{message}");
}

/// Inheriting the bad default does not repeat the unknown-type issue per
/// rule; a rule left with no file type at all is its own hard issue.
#[test]
fn default_for_resolving_to_nothing_is_empty_file_type() {
    let issues = file_type_issues(
        "defaults:\n  for: [archive-typo]\n  platforms: [linux]\n\
             traits:\n\
             - {id: a, desc: first trait here, if: {type: text, substr: aaaa}}\n\
             - {id: b, desc: second trait here, if: {type: text, substr: bbbb}}\n\
             composite_rules:\n\
             - {id: c, desc: composite rule here, all: [{id: a}, {id: b}]}\n",
    );
    let unknown = issues
        .iter()
        .filter(|(id, _)| *id == "unknown-file-type")
        .count();
    assert_eq!(unknown, 1, "{issues:?}");
    let empty: Vec<&String> = issues
        .iter()
        .filter(|(id, _)| *id == "empty-file-type")
        .map(|(_, m)| m)
        .collect();
    assert_eq!(empty.len(), 3, "{issues:?}");
    // Composites are named by their canonical id: they are qualified
    // before parsing so policy checks see it.
    assert!(
        empty.iter().any(|m| m.contains("composite rule 'x::c'")),
        "{empty:?}"
    );
    assert_eq!(
        crate::validation_controls::validator_severity("empty-file-type"),
        crate::validation_controls::Severity::Hard
    );
}

/// A load of one file type's rules holds exactly the rules that type can
/// use, each at its load-order index and equal to a full load's, with the
/// full set's counts and trait ids; work for another type marks it
/// incomplete.
#[test]
#[allow(clippy::expect_used)]
fn a_one_type_load_holds_that_types_rules_at_their_indices() {
    use crate::capabilities::CapabilityMapper;
    use crate::composite_rules::FileType;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compiled_rules");
    let set = CapabilityMapper::compile(&root).expect("fixture compiles");
    let tables =
        crate::capabilities::RuleTables::of(&CapabilityMapper::from_rule_set(set.clone(), &root))
            .expect("tables")
            .encode()
            .expect("encode");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rules.compiled");
    crate::compiled_rules::write(
        &path,
        &root,
        &set,
        "abc123",
        None,
        Some(&tables),
        None,
        crate::source_pack::LOCAL_LEVEL,
    )
    .expect("write");
    let compiled = crate::compiled_rules::CompiledRules::open(&path).expect("open");
    // Compared with every rule loaded from the same file.
    let full = CapabilityMapper::from_compiled(&compiled, &root).expect("every rule loads");

    for file_type in [FileType::Python, FileType::Elf, FileType::JavaScript] {
        let one = CapabilityMapper::from_compiled_subset(
            &compiled,
            &root,
            &[file_type],
            std::sync::Arc::default(),
        )
        .expect("one type's rules load");
        assert!(one.is_subset());
        assert_eq!(one.rules.trait_count(), full.rules.trait_count());
        assert_eq!(one.rules.composite_count(), full.rules.composite_count());
        assert_eq!(one.trait_id_map, full.trait_id_map);
        let applies = |r#for: &[FileType]| FileType::rule_applies_to(r#for, file_type);
        let held: Vec<usize> = one.rules.loaded_traits().map(|(idx, _)| idx).collect();
        let wanted: Vec<usize> = (0..full.rules.trait_count())
            .filter(|&idx| applies(&full.rules.trait_def(idx).r#for))
            .collect();
        assert!(!wanted.is_empty(), "{file_type:?} has rules in the fixture");
        assert_eq!(held, wanted, "{file_type:?} traits");
        for idx in held {
            assert_eq!(
                format!("{:?}", one.rules.trait_def(idx)),
                format!("{:?}", full.rules.trait_def(idx))
            );
        }
        let held: Vec<usize> = one.rules.loaded_composites().map(|(idx, _)| idx).collect();
        let wanted: Vec<usize> = (0..full.rules.composite_count())
            .filter(|&idx| applies(&full.rules.composite(idx).r#for))
            .collect();
        assert_eq!(held, wanted, "{file_type:?} composites");
        for idx in held {
            assert_eq!(
                format!("{:?}", one.rules.composite(idx)),
                format!("{:?}", full.rules.composite(idx))
            );
        }
        assert!(!one.subset_incomplete());
        one.warm_for_file(FileType::Macho);
        assert!(one.subset_incomplete(), "another type needs every rule");
    }
}
