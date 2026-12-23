//! The passes of an evaluation that read nothing but the bytes give the same
//! findings taken ahead of it as taken within it.

use super::*;
use crate::capabilities::indexes::RawGateHits;
use crate::types::{AnalysisReport, TargetInfo};

fn mapper() -> CapabilityMapper {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sweeps.yaml");
    std::fs::write(
        &path,
        r#"
defaults:
  for: [zip, elf]
traits:
  - id: test/sweeps::substr
    desc: Raw substr
    crit: notable
    if: {type: raw, substr: "sweep-substr-marker"}
  - id: test/sweeps::regex
    desc: Raw regex with a literal
    crit: notable
    if: {type: raw, regex: 'sweep-regex-[0-9]{4}-marker'}
  - id: test/sweeps::classes
    desc: Raw regex with no literal
    crit: notable
    if: {type: raw, regex: '[QX]{12}[0-9]{6}'}
  - id: test/sweeps::hex
    desc: Hex pattern
    crit: notable
    if: {type: hex, pattern: "DE AD BE EF 13 37 ?? 42"}
  - id: test/sweeps::absent
    desc: Nothing in the file
    crit: notable
    if: {type: raw, substr: "never-written-anywhere"}
"#,
    )
    .unwrap();
    CapabilityMapper::from_yaml(&path).unwrap()
}

/// What an evaluation found, with its evidence, in a comparable form.
fn found(findings: &[crate::types::Finding]) -> Vec<String> {
    let mut found: Vec<String> = findings
        .iter()
        .map(|finding| format!("{} {:?}", finding.id, finding.evidence))
        .collect();
    found.sort();
    found
}

/// A megabyte past the size files are gated at within their evaluation, with
/// one match for each trait but `absent`. The bytes are not ASCII, so the
/// raw signature takes its other path too.
fn marked() -> Vec<u8> {
    let size = super::evaluate_merged::RAW_GATE_MAX_BYTES + (1 << 20);
    let mut marked = vec![0xC3u8; size];
    for (at, marker) in [
        (4096, b"sweep-substr-marker".as_slice()),
        (1 << 20, b"sweep-regex-2026-marker".as_slice()),
        (2 << 20, b"QXQXQXQXQXQX123456".as_slice()),
        (size - 64, b"\xDE\xAD\xBE\xEF\x13\x37\x00\x42".as_slice()),
    ] {
        marked[at..at + marker.len()].copy_from_slice(marker);
    }
    marked
}

#[test]
fn sweeps_taken_ahead_give_the_findings_of_sweeps_taken_within() {
    let marked = marked();
    let size = marked.len();
    let plain = vec![b'a'; size];
    let mut report = AnalysisReport::new(TargetInfo::default());
    report.target.file_type = "zip".into();
    for (bytes, expected) in [(&marked, 4), (&plain, 0)] {
        let mapper = mapper();
        let within = mapper.evaluate_traits_with_ast(&report, bytes, None, None, None);
        let ahead = mapper.sweep_bytes(bytes, "zip");
        assert!(ahead.is_some(), "a file this large is swept ahead");
        let ahead = mapper.evaluate_traits_with_ast(&report, bytes, None, None, ahead);
        assert_eq!(found(&ahead), found(&within));
        assert_eq!(within.len(), expected, "{:?}", found(&within));
    }
}

/// From the size at which each trait is a job of its own, the raw-content
/// sweeps are cut out of the order and started beside the rest. The findings
/// come back in the traits' order all the same: the order a file small
/// enough to be evaluated in runs of traits gives.
#[test]
fn sweeps_started_first_keep_the_traits_order() {
    let ordered = |bytes: &[u8]| -> Vec<String> {
        let mut report = AnalysisReport::new(TargetInfo::default());
        report.target.file_type = "zip".into();
        mapper()
            .evaluate_traits_with_ast(&report, bytes, None, None, None)
            .iter()
            .map(|finding| finding.id.to_string())
            .collect()
    };
    let small = marked();
    let mut large = vec![0xC3u8; super::evaluate_traits::SWEEP_BYTES_PER_JOB / 2 + (1 << 20)];
    large[..small.len()].copy_from_slice(&small);
    let expected = ordered(&small);
    assert_eq!(
        expected,
        [
            "test/sweeps::substr",
            "test/sweeps::regex",
            "test/sweeps::classes",
            "test/sweeps::hex",
        ]
    );
    assert_eq!(ordered(&large), expected);
}

#[test]
fn a_small_file_is_not_swept_ahead() {
    let bytes = vec![b'a'; super::evaluate_merged::RAW_GATE_MAX_BYTES];
    assert!(mapper().sweep_bytes(&bytes, "zip").is_none());
}

/// The ids a large library's evaluation finds, with `gate` held by its
/// context as a sweep made beside its parse is.
fn library_findings(
    bytes: &[u8],
    gate: impl FnOnce(&CapabilityMapper) -> Option<RawGateHits>,
) -> Vec<String> {
    let mapper = mapper();
    let file_type = mapper.detect_file_type("elf");
    let ctx = crate::analysis_context::AnalysisContext::open(std::path::Path::new("lib.so"), bytes);
    if let Some(hits) = gate(&mapper) {
        ctx.hold_raw_gate(file_type, hits);
    }
    let mut report = AnalysisReport::new(TargetInfo::default());
    report.target.file_type = "elf".into();
    mapper.evaluate_and_merge_findings_with_precomputed(
        &mut report,
        bytes,
        crate::capabilities::AnalysisBorrow::with_filefacts(None, Some(&ctx)),
        None,
        None,
        None,
        None,
    );
    assert!(ctx.take_raw_gate(bytes, &file_type).is_none(), "taken once");
    let mut ids: Vec<String> = report
        .findings
        .iter()
        .map(|finding| finding.id.to_string())
        .filter(|id| id.starts_with("test/sweeps::"))
        .collect();
    ids.sort();
    ids
}

#[test]
fn a_gate_swept_beside_the_parse_gives_the_findings_of_none() {
    let mut bytes = marked();
    bytes[..4].copy_from_slice(b"\x7fELF");
    let ungated = library_findings(&bytes, |_| None);
    let swept = library_findings(&bytes, |mapper| {
        mapper.sweep_raw_gate(&bytes, &mapper.detect_file_type("elf"))
    });
    assert_eq!(swept, ungated);
    assert_eq!(ungated.len(), 4, "{ungated:?}");
    // The gate held is the one read: an empty one stands down every raw
    // trait, and leaves the hex pattern, which it does not index.
    let empty = library_findings(&bytes, |_| Some(RawGateHits::default()));
    assert_eq!(empty, ["test/sweeps::hex"]);
}

#[test]
fn a_gate_is_held_for_its_own_bytes_and_type() {
    let mapper = mapper();
    let (elf, zip) = (
        mapper.detect_file_type("elf"),
        mapper.detect_file_type("zip"),
    );
    let (bytes, other) = (vec![b'a'; 64], vec![b'a'; 64]);
    let ctx =
        crate::analysis_context::AnalysisContext::open(std::path::Path::new("lib.so"), &bytes);
    ctx.hold_raw_gate(elf, RawGateHits::default());
    assert!(ctx.take_raw_gate(&other, &elf).is_none(), "other bytes");
    assert!(ctx.take_raw_gate(&bytes, &zip).is_none(), "another type");
    assert!(ctx.take_raw_gate(&bytes, &elf).is_some());
    assert!(ctx.take_raw_gate(&bytes, &elf).is_none(), "taken once");
}
