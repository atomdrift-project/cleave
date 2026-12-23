//! A text trait whose needle no extracted string holds is not evaluated,
//! whatever else the trait says: an `unless:` naming another trait, a
//! `word:` instead of a regex, a `section:`. Each of these once swept every
//! string of every binary to find nothing.

use super::*;
use crate::types::{AnalysisReport, StringInfo, TargetInfo};

const GATED: [&str; 5] = [
    "test/absent::guarded-regex",
    "test/absent::guarded-word",
    "test/absent::guarded-substr",
    "test/absent::plain-word",
    "test/absent::located-substr",
];

fn mapper() -> CapabilityMapper {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent.yaml");
    std::fs::write(
        &path,
        r#"
defaults:
  for: [elf]
traits:
  - id: test/absent::carve-out
    desc: What the guarded traits stand down for
    crit: notable
    if: {type: text, exact: "carve-out-marker"}
  - id: test/absent::guarded-regex
    desc: Regex with a carve-out
    crit: notable
    if: {type: text, regex: 'tunnel\.pinggy\.(io|link)'}
    unless:
      - id: test/absent::carve-out
  - id: test/absent::guarded-word
    desc: Word with a carve-out
    crit: notable
    if: {type: text, word: "norton", case_insensitive: true}
    unless:
      - id: test/absent::carve-out
  - id: test/absent::guarded-substr
    desc: Substr with a carve-out
    crit: notable
    if: {type: text, substr: "RemoveSelfExecutable"}
    unless:
      - id: test/absent::carve-out
  - id: test/absent::plain-word
    desc: Word alone
    crit: notable
    if: {type: text, word: "Solflare", case_insensitive: true}
  - id: test/absent::located-substr
    desc: Substr in one section
    crit: notable
    if: {type: text, substr: "NSt3__1", section: ".rodata"}
"#,
    )
    .unwrap();
    CapabilityMapper::from_yaml(&path).unwrap()
}

fn findings(mapper: &CapabilityMapper, strings: &[&str]) -> Vec<String> {
    let bytes = vec![0u8; 4096];
    let mut report = AnalysisReport::new(TargetInfo {
        path: "fixture".into(),
        file_type: "elf".into(),
        size_bytes: bytes.len() as u64,
        sha256: String::new(),
        architectures: None,
    });
    report.strings = strings
        .iter()
        .enumerate()
        .map(|(i, value)| StringInfo {
            value: (*value).into(),
            offset: Some(i as u64 * 64),
            encoding: "ascii".into(),
            string_type: None,
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        })
        .collect();
    mapper.evaluate_and_merge_findings(&mut report, &bytes, None, None);
    report
        .findings
        .into_iter()
        .map(|f| f.id.to_string())
        .collect()
}

fn evaluated(id: &str) -> bool {
    crate::composite_rules::trait_timing::totals()
        .iter()
        .any(|(recorded, _)| recorded == id)
}

#[test]
fn a_needle_no_string_holds_is_not_looked_for() {
    crate::composite_rules::trait_timing::enable();
    let mapper = mapper();

    // Nothing these traits look for: none of them runs.
    let found = findings(
        &mapper,
        &["GCC: (GNU) 13.2.0", "libc.so.6", "an ordinary message"],
    );
    assert_eq!(found, Vec::<String>::new());
    for id in GATED {
        assert!(!evaluated(id), "{id} swept a file that cannot match it");
    }

    // The needles are there: each runs, and each still answers for itself.
    let present = [
        "ssh -R0:localhost:80 tunnel.pinggy.io",
        "Norton AntiVirus",
        "RemoveSelfExecutable",
        "open the Solflare wallet",
        "NSt3__112basic_stringE",
    ];
    let found = findings(&mapper, &present);
    for id in GATED {
        assert!(evaluated(id), "{id} was not evaluated");
    }
    for id in &GATED[..4] {
        assert!(found.iter().any(|f| f == id), "{id} missing from {found:?}");
    }
    // No section map in this report: the located trait runs and declines.
    assert!(!found.iter().any(|f| f == GATED[4]));

    // The carve-out still stands the guarded traits down, and only them.
    let mut carved = present.to_vec();
    carved.push("carve-out-marker");
    let found = findings(&mapper, &carved);
    for id in &GATED[..3] {
        assert!(!found.iter().any(|f| f == id), "{id} ignored its unless");
    }
    assert!(found.iter().any(|f| f == GATED[3]));
}

/// A trait read after the others, for its carve-out, asks the strings the
/// first pass indexed: an `exact:` of either pass is answered from them.
#[test]
fn an_exact_needle_is_found_by_a_trait_of_either_pass() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("exact.yaml");
    std::fs::write(
        &path,
        r#"
defaults:
  for: [elf]
traits:
  - id: test/exact::first
    desc: Read in the first pass
    crit: notable
    if: {type: text, exact: "alpha-marker"}
  - id: test/exact::second
    desc: Read after it, for its carve-out
    crit: notable
    if: {type: text, exact: "beta-marker"}
    unless:
      - id: test/exact::first
"#,
    )
    .unwrap();
    let mapper = CapabilityMapper::from_yaml(&path).unwrap();

    let found = findings(&mapper, &["beta-marker", "an ordinary message"]);
    assert_eq!(found, ["test/exact::second"]);
    let found = findings(&mapper, &["alpha-marker", "beta-marker"]);
    assert_eq!(found, ["test/exact::first"]);
    // Each needle within a longer string: both traits ask, neither matches.
    let found = findings(&mapper, &["alpha-marker-2", "a beta-marker within"]);
    assert_eq!(found, Vec::<String>::new());
}
