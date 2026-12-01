//! Untrusted samples live only in the test corpus, and only encoded (see
//! testdata/README.md).

use std::path::Path;

/// Files under `dir` whose names `keep` rejects, relative to `dir`.
fn files_rejected_by(dir: &Path, keep: impl Fn(&str) -> bool) -> Vec<String> {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file() && !keep(&e.file_name().to_string_lossy()))
        .map(|e| {
            let rel = e.path().strip_prefix(dir).unwrap_or(e.path());
            rel.to_string_lossy().replace('\\', "/")
        })
        .collect()
}

#[test]
fn no_samples_in_the_repository() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for dir in ["testdata", "tests"] {
        found.extend(files_rejected_by(&root.join(dir), |name| {
            !name.ends_with("_xor_0x42_encoded")
        }));
    }
    assert!(
        found.is_empty(),
        "samples belong in the test corpus, not the repository: {found:?}"
    );
}

#[test]
fn corpus_samples_are_stored_encoded() {
    let corpus = crate::support::corpus_dir();
    if !corpus.is_dir() {
        crate::support::skip_missing(&format!(
            "test corpus {} not found; set HOSTILE_CORPUS",
            corpus.display()
        ));
        return;
    }
    let raw = files_rejected_by(&corpus, |name| {
        name.ends_with("_xor_0x42_encoded") || name.ends_with(".md")
    });
    assert!(
        raw.is_empty(),
        "raw samples in {}: {raw:?}",
        corpus.display()
    );
}
