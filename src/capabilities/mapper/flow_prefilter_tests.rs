//! The symbols the flow prefilter reads from a report.

#[test]
fn includes_canonical_targets_without_changing_raw_symbols() {
    use crate::types::{AnalysisReport, FilefactsView, TargetInfo};
    let source = b"package p\nimport client \"net/http\"\nfunc run(){client.Post(\"url\",\"text/plain\",nil)}";
    let parsed = filefacts::OpenOptions::new()
        .path(std::path::Path::new("a.go"))
        .open(source);
    let mut report = AnalysisReport::new(TargetInfo {
        path: "a.go".into(),
        file_type: "go".into(),
        size_bytes: source.len() as u64,
        sha256: String::new(),
        architectures: None,
    });
    report.filefacts = Some(FilefactsView {
        flow: parsed.flow().cloned(),
        symbols: parsed.symbols().into_iter().cloned().collect(),
        ..Default::default()
    });
    let names = super::build_all_symbols(&report);
    assert!(names.contains(&"net/http.Post"));
    assert!(names.contains(&"client.Post"));
}
