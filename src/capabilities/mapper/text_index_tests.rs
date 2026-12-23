//! Per-file-type string and symbol indexes must match exactly what the index
//! over every trait matches, for every trait that can apply to the type.

use super::*;
use crate::types::{AnalysisReport, StringInfo, TargetInfo};
use rustc_hash::FxHashSet;

fn mapper() -> CapabilityMapper {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mixed.yaml");
    std::fs::write(
        &path,
        r#"
traits:
  - id: test/mixed::pe-exact
    desc: PE exact
    crit: notable
    for: [pe]
    if: {type: text, exact: "VirtualAllocEx"}
  - id: test/mixed::pe-substr
    desc: PE substr
    crit: notable
    for: [pe]
    if: {type: text, substr: "Alloc"}
  - id: test/mixed::elf-substr
    desc: ELF substr, same needle
    crit: notable
    for: [elf]
    if: {type: text, substr: "Alloc"}
  - id: test/mixed::both-regex
    desc: Both regex
    crit: notable
    for: [pe, elf]
    if: {type: text, regex: 'Virtual\w+Ex'}
  - id: test/mixed::all-substr
    desc: Every type
    crit: notable
    for: [all]
    if: {type: text, substr: "Virtual"}
  - id: test/mixed::elf-symbol
    desc: ELF symbol
    crit: notable
    for: [elf]
    if: {type: symbol, exact: "mmap"}
  - id: test/mixed::pe-symbol
    desc: PE symbol
    crit: notable
    for: [pe]
    if: {type: symbol, substr: "Alloc"}
"#,
    )
    .unwrap();
    CapabilityMapper::from_yaml(&path).unwrap()
}

fn report() -> AnalysisReport {
    let mut report = AnalysisReport::new(TargetInfo::default());
    report.strings = ["VirtualAllocEx", "mmap"]
        .iter()
        .enumerate()
        .map(|(i, value)| StringInfo {
            value: (*value).into(),
            offset: Some(i as u64 * 16),
            encoding: "ascii".into(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        })
        .collect();
    report
}

fn ids(mapper: &CapabilityMapper, indices: impl IntoIterator<Item = usize>) -> Vec<String> {
    let mut ids: Vec<String> = indices
        .into_iter()
        .map(|i| mapper.rules.trait_def(i).id.clone())
        .collect();
    ids.sort();
    ids
}

#[test]
fn a_file_types_index_matches_what_the_full_one_does_for_its_traits() {
    let report = report();
    for file_type in [RuleFileType::Pe, RuleFileType::Elf] {
        let per_type = mapper();
        let full = mapper();
        let applicable: FxHashSet<usize> = full
            .match_indexes()
            .trait_index
            .applicable(&file_type)
            .into_indices_static()
            .collect();
        let narrow = per_type.text_indexes(file_type);
        let wide = full.all_text_indexes();
        let matched = |text: &TextIndexes| {
            let strings =
                build_string_prefilter(&text.string_match_index, &file_type, b"", &report);
            let symbols = text
                .symbol_match_index
                .find_matches(&super::build_all_symbols(&report));
            let mut all: FxHashSet<usize> = strings.matched;
            all.extend(symbols);
            all.retain(|i| applicable.contains(i));
            all
        };
        assert_eq!(
            ids(&per_type, matched(&narrow)),
            ids(&full, matched(&wide)),
            "{file_type:?}"
        );
        // A trait for another type is not indexed at all.
        let other = if file_type == RuleFileType::Pe {
            "test/mixed::elf-substr"
        } else {
            "test/mixed::pe-substr"
        };
        let other = per_type
            .rules
            .all_traits()
            .iter()
            .position(|t| t.id == other)
            .unwrap();
        let strings = build_string_prefilter(&narrow.string_match_index, &file_type, b"", &report);
        assert!(!strings.matched.contains(&other));
    }
}

#[test]
fn the_classification_covers_every_trait_whatever_was_indexed() {
    let mapper = mapper();
    let kinds = &mapper.match_indexes().kinds;
    let position = |id: &str| {
        mapper
            .rules
            .all_traits()
            .iter()
            .position(|t| t.id == id)
            .unwrap()
    };
    assert!(
        kinds
            .string_match_index
            .is_exact_trait(position("test/mixed::pe-exact"))
    );
    assert!(
        kinds
            .string_match_index
            .is_substr_trait(position("test/mixed::elf-substr"))
    );
    assert!(
        kinds
            .string_match_index
            .is_regex_trait(position("test/mixed::both-regex"))
    );
    assert!(
        kinds
            .symbol_match_index
            .is_symbol_trait(position("test/mixed::elf-symbol"))
    );
    assert_eq!(kinds.string_match_index.total_patterns, 0, "no automaton");
}

/// The types met past the limit share the index over every trait, and a
/// type indexed before it keeps its own.
#[test]
fn file_types_past_the_limit_share_the_index_over_every_trait() {
    let mapper = mapper();
    let types = [
        RuleFileType::Pe,
        RuleFileType::Elf,
        RuleFileType::Python,
        RuleFileType::Shell,
        RuleFileType::JavaScript,
        RuleFileType::Java,
        RuleFileType::Ruby,
        RuleFileType::Php,
        RuleFileType::Perl,
    ];
    for file_type in &types[..MAX_TYPE_TEXT_INDEXES] {
        mapper.text_indexes(*file_type);
    }
    assert!(mapper.text_indexes.all.get().is_none());
    let next = mapper.text_indexes(types[MAX_TYPE_TEXT_INDEXES]);
    let all = mapper.text_indexes.all.get().expect("built past the limit");
    assert!(Arc::ptr_eq(&next, all));
    let own = mapper.text_indexes(RuleFileType::Pe);
    assert!(!Arc::ptr_eq(&own, all));
    assert!(Arc::ptr_eq(&own, &mapper.text_indexes(RuleFileType::Pe)));
}
