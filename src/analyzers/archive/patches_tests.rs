//! Archives whose patches do and do not fit the files around them.
#![allow(clippy::unwrap_used)]
use super::ArchiveAnalyzer;
use crate::analyzers::patched_files::tests::{diff_rules, finding_ids, old_and_new_rules};
use crate::leaves::digest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const X: &str = "int a;\nint z;\n";
const DIFF: &str = "--- a/src/x.c\n+++ b/src/x.c\n@@ -1 +1,2 @@\n int a;\n+int b;\n";
const PATCHED: &str = "int a;\nint b;\nint z;\n";
const FRAGMENT: &str = "int a;\nint b;\n";

fn tar_gz(members: &[(&str, &[u8])]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = ::tar::Builder::new(gz);
    for (name, body) in members {
        let mut header = ::tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, name, *body).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

/// The digest of every file under a patch, by path.
fn patched(members: &[(&str, &[u8])], originals: Vec<PathBuf>) -> BTreeMap<String, String> {
    ArchiveAnalyzer::new()
        .with_originals(originals)
        .analyze_archive_with_data(&tar_gz(members), Path::new("pkg.tar.gz"))
        .unwrap()
        .files
        .into_iter()
        .filter(|file| file.path.contains(".patch!!"))
        .map(|file| (file.path, file.sha256))
        .collect()
}

fn expect(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, text)| ((*path).to_owned(), digest(text.as_bytes())))
        .collect()
}

#[test]
fn a_patch_is_applied_to_the_file_in_its_archive() {
    let got = patched(
        &[
            ("pkg/fix.patch", DIFF.as_bytes()),
            ("pkg/src/x.c", X.as_bytes()),
        ],
        vec![],
    );
    assert_eq!(got, expect(&[("pkg/fix.patch!!src/x.c", PATCHED)]));
}

#[test]
fn a_patch_is_applied_to_the_file_in_a_nested_archive() {
    let upstream = tar_gz(&[("pkg-1.0/src/x.c", X.as_bytes())]);
    let got = patched(
        &[
            ("fix.patch", DIFF.as_bytes()),
            ("pkg-1.0.tar.gz", &upstream),
        ],
        vec![],
    );
    assert_eq!(got, expect(&[("fix.patch!!src/x.c", PATCHED)]));
}

#[test]
fn a_patch_is_applied_to_the_file_in_a_neighboring_archive() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = dir.path().join("pkg_1.0.orig.tar.gz");
    std::fs::write(&upstream, tar_gz(&[("pkg-1.0/src/x.c", X.as_bytes())])).unwrap();
    let members: &[(&str, &[u8])] = &[("debian/patches/fix.patch", DIFF.as_bytes())];
    let path = "debian/patches/fix.patch!!src/x.c";
    assert_eq!(patched(members, vec![upstream]), expect(&[(path, PATCHED)]));
    assert_eq!(patched(members, vec![]), expect(&[(path, FRAGMENT)]));
}

#[test]
fn a_file_of_the_same_name_that_does_not_fit_leaves_the_fragment() {
    let got = patched(
        &[
            ("fix.patch", DIFF.as_bytes()),
            ("other/src/x.c", b"int c;\n"),
            ("mysrc/x.c", X.as_bytes()),
        ],
        vec![],
    );
    assert_eq!(got, expect(&[("fix.patch!!src/x.c", FRAGMENT)]));
}

#[test]
fn a_series_builds_on_the_patches_before_it() {
    let next = "--- a/src/x.c\n+++ b/src/x.c\n@@ -2 +2 @@\n-int b;\n+int B;\n";
    let got = patched(
        &[
            // Named against their order, which only `series` gives.
            ("p/a.patch", next.as_bytes()),
            ("p/b.patch", DIFF.as_bytes()),
            ("p/series", b"# order\nb.patch\na.patch -p1\n"),
            ("src/x.c", X.as_bytes()),
        ],
        vec![],
    );
    assert_eq!(
        got,
        expect(&[
            ("p/a.patch!!src/x.c", "int a;\nint B;\nint z;\n"),
            ("p/b.patch!!src/x.c", PATCHED),
        ])
    );
}

#[test]
fn a_patch_does_not_answer_for_the_code_it_was_applied_to() {
    let ids = |added: &str| {
        let diff = format!("--- a/x.c\n+++ b/x.c\n@@ -2 +2,2 @@\n int a;\n+int {added};\n");
        let report = ArchiveAnalyzer::new()
            .with_engine(old_and_new_rules())
            .analyze_archive_with_data(
                &tar_gz(&[
                    ("fix.patch", diff.as_bytes()),
                    ("x.c", b"int old;\nint a;\nint z;\n"),
                ]),
                Path::new("pkg.tar.gz"),
            )
            .unwrap();
        let of = |path: &str| {
            let file = report.files.iter().find(|file| file.path == path);
            finding_ids(file.unwrap())
        };
        assert_eq!(of("x.c"), ["test/patched::old"], "still the original's");
        of("fix.patch!!x.c")
    };
    assert_eq!(ids("b"), [""; 0]);
    assert_eq!(ids("new"), ["test/patched::both", "test/patched::new"]);
}

/// Each patch of a series is held against the file as those before left it.
#[test]
fn a_series_gains_a_thing_once() {
    let first = "--- a/x.c\n+++ b/x.c\n@@ -1 +1,2 @@\n int a;\n+int new;\n";
    let again = "--- a/x.c\n+++ b/x.c\n@@ -3 +3,2 @@\n int z;\n+int new2;\n";
    let report = ArchiveAnalyzer::new()
        .with_engine(diff_rules())
        .analyze_archive_with_data(
            &tar_gz(&[
                ("x.c", X.as_bytes()),
                ("p/a.patch", first.as_bytes()),
                ("p/b.patch", again.as_bytes()),
                ("p/series", b"a.patch\nb.patch\n"),
            ]),
            Path::new("pkg.tar.gz"),
        )
        .unwrap();
    let gains: Vec<&str> = report
        .files
        .iter()
        .filter(|file| finding_ids(file).contains(&"objectives/patched::gains".to_owned()))
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(gains, ["p/a.patch!!x.c"]);
}
