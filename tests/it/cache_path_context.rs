//! What content-equal files share.
//!
//! Members of an archive keep path-dependent verdicts: `pkg/build.rs` and
//! `pkg/lib.rs` hold the same bytes and are different files of one package.
//! Files named for analysis share an analysis only under paths every rule
//! reads the same way; without rules to check, only under the same path.

use std::collections::BTreeSet;
use std::process::Command;

fn fixture() -> (tempfile::TempDir, Vec<std::path::PathBuf>) {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules/metadata/build/entrypoint");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("traits.yaml"),
        r#"defaults:
  for: [rust]
  crit: notable
  conf: 1.0
traits:
  - id: build-script-name
    desc: Rust build script filename
    if:
      type: basename
      exact: build.rs
  - id: ready-function
    desc: Ready function outside test directories
    if:
      type: text
      substr: pub fn ready
    unless:
      - type: path
        substr: /tests/
"#,
    )
    .unwrap();
    let names = [
        "ordinary/lib.rs",
        "ordinary/build.rs",
        "tests/lib.rs",
        "other/build.rs",
    ];
    let paths: Vec<_> = names.iter().map(|name| dir.path().join(name)).collect();
    for path in &paths {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "pub fn ready() {}\n").unwrap();
    }
    (dir, paths)
}

#[test]
fn cache_preserves_filename_and_negative_path_conditions() {
    let (dir, paths) = fixture();
    for order in [[0, 1, 2, 3], [2, 1, 0, 3], [1, 0, 3, 2]] {
        for memo in ["0", "64"] {
            let output = Command::new(env!("CARGO_BIN_EXE_cleave"))
                .env("RAYON_NUM_THREADS", "1")
                .env("CLEAVE_SKIP_CACHE", "1")
                .env("CLEAVE_ANALYSIS_MEMO_MB", memo)
                .env("FILEFACTS_CACHE", "0")
                .env("STNG_STRING_CACHE", "0")
                .env("CLEAVE_TRAITS_DIR", dir.path().join("rules"))
                .env("CLEAVE_NO_UPDATE_CHECK", "1")
                .args(["--disable", "yara,upx", "--json"])
                .args(order.iter().map(|i| &paths[*i]))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            let reports: Vec<serde_json::Value> = serde_json::Deserializer::from_str(&stdout)
                .into_iter()
                .collect::<Result<_, _>>()
                .expect(&stdout);
            assert_eq!(reports.len(), paths.len(), "{stdout}");
            for report in reports {
                let root = &report["files"][0];
                let path = root["path"].as_str().unwrap();
                let mut expected = BTreeSet::new();
                if path.ends_with("/build.rs") {
                    expected.insert("metadata/build/entrypoint::build-script-name");
                }
                if !path.contains("/tests/") {
                    expected.insert("metadata/build/entrypoint::ready-function");
                }
                let actual: BTreeSet<_> = root["traits"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t["id"].as_str())
                    .filter(|id| id.starts_with("metadata/build/entrypoint::"))
                    .collect();
                assert_eq!(
                    actual, expected,
                    "memo={memo}, order={order:?}, path={path}"
                );
            }
        }
    }
}

#[test]
fn cache_preserves_archive_and_memory_api_context() {
    if let Ok(root) = std::env::var("CLEAVE_CACHE_CONTEXT_CHILD") {
        let root = std::path::Path::new(&root);
        cleave::traits_repo::set_override_dir(Some(root.join("rules")));
        let options = cleave::AnalysisOptions {
            yara: false,
            upx: false,
            ..Default::default()
        };
        // Only harmless source text is packaged; nothing is compiled or run.
        // Start with members to exercise the compact FileAnalysis cache too.
        let archive_path = root.join("package.tar");
        let mut archive = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
        const SOURCE: &[u8] = b"pub fn ready() {}\n";
        for name in [
            "pkg/lib.rs",
            "pkg/build.rs",
            "pkg/tests/lib.rs",
            "other/build.rs",
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(SOURCE.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, name, SOURCE).unwrap();
        }
        archive.finish().unwrap();
        drop(archive);
        let report = cleave::analyze_file(&archive_path, &options).unwrap();
        assert_eq!(report.files.len(), 4);
        for member in &report.files {
            assert_context(&member.path, member.findings.iter().map(|f| f.id.as_str()));
        }

        // Without rules to check a new path against, the free functions reuse
        // a named file's analysis only under the path it was made for: every
        // other name is analyzed afresh, through every way in.
        let path_of = |name: &str| root.join(name).to_str().unwrap().to_string();
        for (index, name) in [
            "ordinary/lib.rs",
            "ordinary/build.rs",
            "tests/lib.rs",
            "other/build.rs",
        ]
        .iter()
        .enumerate()
        {
            let path = path_of(name);
            let report = match index {
                0 => cleave::analyze_bytes_owned(SOURCE.to_vec(), &path, &options),
                1 => {
                    cleave::analyze_bytes_shared(bytes::Bytes::from_static(SOURCE), &path, &options)
                }
                2 => cleave::analyze_bytes(SOURCE, &path, &options),
                _ => cleave::analyze_file(&path, &options),
            }
            .unwrap();
            assert!(!report.cache_hit, "{path}");
            assert_eq!(report.target.path, path);
            assert_context(&path, report.findings.iter().map(|f| f.id.as_str()));

            let again = cleave::analyze_bytes(SOURCE, &path, &options).unwrap();
            assert!(again.cache_hit, "the same bytes at the same path: {path}");
            assert_eq!(again.target.path, path);
            assert_context(&path, again.findings.iter().map(|f| f.id.as_str()));
        }

        // An engine carries the rules: it reuses an analysis under any path
        // every rule reads the same way, but not under a name a rule reads
        // (`build.rs`) or a directory one excludes (`/tests/`).
        let engine = cleave::Engine::for_options(&options).unwrap();
        let warm = path_of("warm/lib.rs");
        let report = engine
            .analyze_bytes(SOURCE.to_vec(), &warm, &options)
            .unwrap();
        assert!(
            !report.cache_hit,
            "other/build.rs does not answer for lib.rs"
        );
        assert_context(&warm, report.findings.iter().map(|f| f.id.as_str()));
        let equivalent = path_of("equivalent/lib.rs");
        let report = engine
            .analyze_bytes_shared(bytes::Bytes::from_static(SOURCE), &equivalent, &options)
            .unwrap();
        assert!(report.cache_hit, "equivalent paths share an analysis");
        assert_eq!(report.target.path, equivalent);
        assert_context(&equivalent, report.findings.iter().map(|f| f.id.as_str()));
        for name in ["ordinary/build.rs", "tests/lib.rs"] {
            let path = path_of(name);
            let report = engine.analyze_file(&path, &options).unwrap();
            assert!(!report.cache_hit, "{path}");
            assert_eq!(report.target.path, path);
            assert_context(&path, report.findings.iter().map(|f| f.id.as_str()));
        }
        return;
    }
    // Process isolation keeps the environment and global mapper independent
    // of the other tests, while allowing a real warm in-process cache.
    let (dir, _) = fixture();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cache_path_context::cache_preserves_archive_and_memory_api_context",
            "--nocapture",
        ])
        .env("CLEAVE_CACHE_CONTEXT_CHILD", dir.path())
        .env("CLEAVE_SKIP_CACHE", "1")
        .env("CLEAVE_ANALYSIS_MEMO_MB", "64")
        .env("RAYON_NUM_THREADS", "1")
        .env("FILEFACTS_CACHE", "0")
        .env("STNG_STRING_CACHE", "0")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_context<'a>(path: &str, ids: impl Iterator<Item = &'a str>) {
    let actual: BTreeSet<_> = ids
        .filter(|id| id.starts_with("metadata/build/entrypoint::"))
        .collect();
    let mut expected = BTreeSet::new();
    if path.ends_with("/build.rs") {
        expected.insert("metadata/build/entrypoint::build-script-name");
    }
    if !path.contains("/tests/") {
        expected.insert("metadata/build/entrypoint::ready-function");
    }
    assert_eq!(actual, expected, "{path}");
}

/// A cached report renders as a fresh one does. Finalizing keeps a member's
/// baseline trait that an archive-scope composite cites; the citation's reach
/// is the composite's scope, which only the rules know. A cache hit once
/// rendered without them, and stripped the member's trait.
#[test]
fn cache_hit_keeps_archive_composite_citations() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules/metadata/build/pooled");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("traits.yaml"),
        r#"defaults:
  for: [rust]
  conf: 1.0
traits:
  - id: setup-marker
    desc: Setup marker
    crit: baseline
    if:
      type: text
      substr: fn setup_marker
  - id: ready-marker
    desc: Ready marker
    crit: notable
    if:
      type: text
      substr: fn ready_marker
  # Survives in the setup member, so it needs no last-resort rescue.
  - id: unrelated-marker
    desc: Unrelated marker
    crit: notable
    if:
      type: text
      substr: fn unrelated_marker
composite_rules:
  - id: pooled-markers
    desc: Setup and ready markers in one package
    crit: notable
    for: [rust, tar]
    scope: archive
    all:
      - id: setup-marker
      - id: ready-marker
"#,
    )
    .unwrap();
    // Only harmless source text is packaged; nothing is compiled or run.
    let archive_path = dir.path().join("package.tar");
    let mut archive = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
    for (name, source) in [
        (
            "pkg/setup.rs",
            &b"pub fn setup_marker() {}\npub fn unrelated_marker() {}\n"[..],
        ),
        ("pkg/ready.rs", &b"pub fn ready_marker() {}\n"[..]),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(source.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive.append_data(&mut header, name, source).unwrap();
    }
    archive.finish().unwrap();
    drop(archive);

    let member_traits = || -> BTreeSet<(String, String)> {
        let output = Command::new(env!("CARGO_BIN_EXE_cleave"))
            .env("CLEAVE_CACHE_DIR", dir.path().join("cache"))
            .env("CLEAVE_TRAITS_DIR", dir.path().join("rules"))
            .env("CLEAVE_NO_UPDATE_CHECK", "1")
            .env("FILEFACTS_CACHE", "0")
            .env("STNG_STRING_CACHE", "0")
            .args(["--disable", "yara,upx", "--json"])
            .arg(&archive_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        report["files"]
            .as_array()
            .into_iter()
            .flatten()
            .skip(1)
            .flat_map(|file| {
                let path = file["path"].as_str().unwrap_or_default();
                let member = path.rsplit("!!").next().unwrap_or(path).to_owned();
                file["traits"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t["id"].as_str())
                    .filter_map(|id| id.strip_prefix("metadata/build/pooled::"))
                    .map(move |id| (member.clone(), id.to_owned()))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let fresh = member_traits();
    assert!(
        fresh.contains(&("pkg/setup.rs".to_owned(), "setup-marker".to_owned())),
        "{fresh:?}"
    );
    assert_eq!(
        member_traits(),
        fresh,
        "cache hit differs from fresh analysis"
    );
}
