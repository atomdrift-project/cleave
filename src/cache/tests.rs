#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::io::Write;
use std::time::Duration;

/// An override reads back exactly as it was stored, unset included, so
/// [`skip_cache_override`] hands a caller the value to restore. A local atom:
/// unit tests share one process and must not touch the global override.
#[test]
fn an_override_reads_back_as_stored() {
    let atom = AtomicI8::new(0);
    for value in [Some(false), Some(true), None] {
        store_override(&atom, value);
        assert_eq!(decode_override(&atom), value);
    }
}

#[cfg(unix)]
#[test]
fn a_cache_dir_other_users_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let shared = tmp.path().join("shared");
    create_private_dir(&shared).unwrap();
    assert_eq!(
        fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
        0o700
    );
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(create_private_dir(&shared).is_err());
}

#[test]
fn cached_values_round_trip_through_the_bounded_decoder() {
    let small = zstd::encode_all(&b"ok"[..], 1).unwrap();
    assert_eq!(decode_cached_zstd(small.as_slice()).unwrap(), b"ok");
}

/// A traits tree with one YARA rule file and one plain trait file.
fn traits_tree(dir: &Path) -> (PathBuf, PathBuf) {
    let rule = dir.join("third-party/vendor/rules.yar");
    fs::create_dir_all(rule.parent().unwrap()).unwrap();
    fs::write(&rule, b"rule a { strings: $s = \"abc\" condition: $s }\n").unwrap();
    let trait_file = dir.join("micro-behaviors/net/socket.yaml");
    fs::create_dir_all(trait_file.parent().unwrap()).unwrap();
    fs::write(
        &trait_file,
        b"traits:\n  - id: net/socket\n    if: {type: string, value: connect}\n",
    )
    .unwrap();
    (rule, trait_file)
}

/// The stored scan serves until the tree changes, and only for the build,
/// version and directory that stored it.
#[cfg(unix)]
#[test]
fn traits_index_serves_the_scan_until_the_tree_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let traits = tmp.path().join("traits");
    let (rule, _) = traits_tree(&traits);
    // A checkout: rules are edited in place there, so every file is checked
    // (see `TreeCheck::for_tree`).
    fs::create_dir(traits.join(".git")).unwrap();
    let canonical = fs::canonicalize(&traits).unwrap();
    let index = tmp.path().join("index");
    // As if the tree's last change were long past (see `RuleSources::read`).
    let later = SystemTime::now() + Duration::from_secs(10);
    let sources = crate::rule_sources::RuleSources::read(&traits, later).unwrap();
    let scan = scan_traits_dir_with_sources(&traits, Some(&sources));
    write_tree_index(&index, &traits, sources.tree_stamp().unwrap(), &scan);
    // Later changes get timestamps of their own (Linux ticks every few ms).
    std::thread::sleep(Duration::from_millis(30));

    let served = read_tree_index(&index, &traits, &canonical).expect("an untouched tree is served");
    assert_eq!(served.content, scan.content);
    assert_eq!(served.rule_revision, scan.rule_revision);
    assert!(read_tree_index(&index, &tmp.path().join("other"), &canonical).is_none());

    rewrite_keeping_mtime(&rule, "rule a { strings: $s = \"abd\" condition: $s }\n");
    assert!(read_tree_index(&index, &traits, &canonical).is_none());
    fs::write(&index, b"\xff\xff\xff\xff").unwrap();
    assert!(read_tree_index(&index, &traits, &canonical).is_none());
}

/// Hash the rule sources under `traits_dir` as they stand on disk.
fn compute_rules_source_tag(traits_dir: &Path) -> Option<u64> {
    let sources = crate::rule_sources::RuleSources::fresh(traits_dir).ok()?;
    source_tag_from_snapshot(traits_dir, &sources)
}

/// The failure this tag exists to catch: a rule edit that leaves the file's
/// length untouched, which a path+length fingerprint cannot see.
#[test]
fn test_source_tag_catches_same_length_rule_edit() {
    let tmp = tempfile::tempdir().unwrap();
    let (rule, _) = traits_tree(tmp.path());
    let before = compute_rules_source_tag(tmp.path()).expect("tag");

    fs::write(&rule, b"rule a { strings: $s = \"abd\" condition: $s }\n").unwrap();
    let after = compute_rules_source_tag(tmp.path()).expect("tag");

    assert_ne!(before, after, "same-length rule edit must change the tag");
}

/// The churn this tag exists to avoid: trait YAML with no inline rule
/// cannot change a compiled `.yrc`, so editing it must not condemn one.
#[test]
fn test_source_tag_ignores_trait_yaml_without_inline_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, trait_file) = traits_tree(tmp.path());
    let before = compute_rules_source_tag(tmp.path()).expect("tag");

    fs::write(
        &trait_file,
        b"traits:\n  - id: net/socket\n    if: {type: string, value: connect}\n    description: a much longer file now\n",
    )
    .unwrap();
    fs::create_dir_all(tmp.path().join("well-known")).unwrap();
    fs::write(tmp.path().join("well-known/added.yaml"), b"traits: []\n").unwrap();

    assert_eq!(
        before,
        compute_rules_source_tag(tmp.path()).expect("tag"),
        "trait YAML with no inline YARA must not move the tag"
    );
}

/// Inline `type: yara` rules do reach the compiler, so their file is
/// fingerprinted by content like any `.yar`.
#[test]
fn test_source_tag_tracks_inline_yara_yaml() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, trait_file) = traits_tree(tmp.path());
    let inline = tmp.path().join("objectives/impact/wiper.yaml");
    fs::create_dir_all(inline.parent().unwrap()).unwrap();
    let rule_of = |marker: &str| {
        format!(
            "traits:\n  - id: impact/wiper\n    if:\n      type: yara\n      source: |\n        rule w {{ strings: $s = \"{marker}\" condition: $s }}\n"
        )
    };
    fs::write(&inline, rule_of("wipe")).unwrap();
    let before = compute_rules_source_tag(tmp.path()).expect("tag");

    fs::write(&inline, rule_of("nuke")).unwrap();
    let after = compute_rules_source_tag(tmp.path()).expect("tag");
    assert_ne!(before, after, "inline YARA edit must change the tag");

    // The plain trait file next to it still contributes nothing.
    fs::write(&trait_file, b"traits: []\n").unwrap();
    assert_eq!(after, compute_rules_source_tag(tmp.path()).expect("tag"));
}

/// The tag travels with a bundle, so it must depend on the tree's contents
/// and layout — never on where that tree happens to sit.
/// A memo an engine with another tag definition wrote is not read back: the
/// rules would otherwise keep that engine's tag, and its compiled rules,
/// for as long as they stayed unchanged.
#[test]
fn a_source_tag_memo_answers_only_the_engine_version_that_wrote_it() {
    let tmp = tempfile::tempdir().unwrap();
    let revision = RuleFilesRevision {
        newest_mtime: SystemTime::UNIX_EPOCH,
        fingerprint: 0x51,
    };
    store_source_tag(tmp.path(), revision, 7);
    assert_eq!(memoized_source_tag(tmp.path(), revision), Some(7));

    let path = source_tag_memo_path(tmp.path()).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    let (unversioned, version) = written.trim_end().rsplit_once(' ').unwrap();
    assert_eq!(version, SOURCE_TAG_VERSION.to_string());
    for older in [
        unversioned.to_string(),
        format!("{unversioned} {}", SOURCE_TAG_VERSION - 1),
    ] {
        fs::write(&path, format!("{older}\n")).unwrap();
        assert_eq!(memoized_source_tag(tmp.path(), revision), None, "{older}");
    }
}

#[test]
fn test_source_tag_is_independent_of_traits_dir_location() {
    let one = tempfile::tempdir().unwrap();
    let two = tempfile::tempdir().unwrap();
    traits_tree(one.path());
    traits_tree(two.path());

    assert_eq!(
        compute_rules_source_tag(one.path()).expect("tag"),
        compute_rules_source_tag(two.path()).expect("tag"),
    );
}

#[test]
fn test_yara_cache_key_format() {
    // Test that cache key has expected format
    let key = yara_cache_key(false);
    assert!(key.starts_with("yara-rules-v5-"));
    assert!(key.ends_with("-builtin"));

    let key = yara_cache_key(true);
    assert!(key.starts_with("yara-rules-v5-"));
    assert!(key.ends_with("-with-3p"));
}

fn set_mtime(path: &Path, mtime: SystemTime) {
    fs::File::options()
        .write(true)
        .open(path)
        .expect("open for mtime")
        .set_modified(mtime)
        .expect("set mtime");
}

#[test]
fn test_rule_files_revision_changes_for_same_second_edits() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let traits_dir = tmp.path();
    let rule = traits_dir.join("traits.yaml");
    fs::write(&rule, b"traits: []\n").expect("write rule");

    let fixed = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    set_mtime(&rule, fixed);

    // Walk the directory directly (not the memoized `traits_scan`) so both
    // reads reflect the file as it stands, exercising the same-second
    // fingerprint change.
    let first = scan_traits_dir(traits_dir)
        .rule_revision
        .expect("first revision");

    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(&rule)
        .expect("open rule");
    file.write_all(b"# edit in same second\n").expect("append");
    set_mtime(&rule, fixed);
    let second = scan_traits_dir(traits_dir)
        .rule_revision
        .expect("second revision");

    assert_eq!(first.newest_mtime, second.newest_mtime);
    assert_ne!(first.fingerprint, second.fingerprint);
}

/// Rewrite `path` with `contents` and put its mtime back, so only the bytes
/// differ from what a stat key would see.
fn rewrite_keeping_mtime(path: &Path, contents: &str) {
    let mtime = fs::metadata(path).unwrap().modified().unwrap();
    let len = fs::metadata(path).unwrap().len();
    fs::write(path, contents).unwrap();
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), mtime);
    assert_eq!(fs::metadata(path).unwrap().len(), len);
}

// The edit a stat key cannot see: same path, same length, same mtime.
#[test]
fn same_length_edit_with_mtime_restored_changes_every_revision() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, trait_file) = traits_tree(tmp.path());
    let before = scan_traits_dir(tmp.path());

    rewrite_keeping_mtime(
        &trait_file,
        "traits:\n  - id: net/socket\n    if: {type: string, value: cOnnect}\n",
    );
    let after = scan_traits_dir(tmp.path());

    assert_ne!(
        after.rule_revision.unwrap().fingerprint,
        before.rule_revision.unwrap().fingerprint,
        "analysis-cache revision"
    );
    assert_ne!(
        after.yaml_revision.unwrap().fingerprint,
        before.yaml_revision.unwrap().fingerprint,
        "mapper-cache revision"
    );
    assert_ne!(after.content.rules, before.content.rules);
    assert_eq!(after.content.layout, before.content.layout);
}

// Content keys neither trust mtimes nor depend on them: a checkout that
// restamps every file must keep every cache entry.
#[test]
fn touching_files_changes_no_revision() {
    let tmp = tempfile::tempdir().unwrap();
    let (rule, trait_file) = traits_tree(tmp.path());
    let before = scan_traits_dir(tmp.path());
    let later = SystemTime::UNIX_EPOCH + Duration::from_secs(1_900_000_000);
    for path in [&rule, &trait_file] {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(later)
            .unwrap();
    }
    let after = scan_traits_dir(tmp.path());
    assert_eq!(
        after.rule_revision.unwrap().fingerprint,
        before.rule_revision.unwrap().fingerprint
    );
    assert_eq!(
        after.yaml_revision.unwrap().fingerprint,
        before.yaml_revision.unwrap().fingerprint
    );
    assert_eq!(after.content, before.content);
    assert_ne!(
        after.rule_revision.unwrap().newest_mtime,
        before.rule_revision.unwrap().newest_mtime
    );
}

/// A one-trait tree whose trait description is `desc`.
fn probe_tree(desc: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let yaml = dir.path().join("objectives/probe/memo.yaml");
    fs::create_dir_all(yaml.parent().unwrap()).unwrap();
    fs::write(&yaml, probe_yaml(desc)).unwrap();
    dir
}

fn probe_yaml(desc: &str) -> String {
    format!(
        "traits:\n  - id: memo-probe\n    desc: {desc}\n    crit: notable\n    \
             conf: 0.8\n    for: [python]\n    if:\n      type: text\n      \
             exact: memo-probe-needle\n"
    )
}

fn load_probe_desc(dir: &Path, full_validation: bool) -> Option<String> {
    let mapper = crate::capabilities::CapabilityMapper::from_directory_with_options(
        dir,
        crate::LoadOptions {
            full_validation,
            ..crate::LoadOptions::default()
        },
    )
    .unwrap();
    mapper
        .trait_definitions()
        .iter()
        .find(|t| t.id.ends_with("memo-probe"))
        .map(|t| t.desc.clone())
}

// The mapper cache written for a checkout must not be served after a
// same-length edit under a restored mtime, whether the load
// validates nothing or skips validation on a clean mark. Invalidating the
// scan stands in for the next process, which reads the tree afresh.
#[test]
fn mapper_cache_misses_on_a_same_length_edit() {
    let dir = probe_tree("probe aaa");
    // In-place edits need the file-level index check used for checkouts.
    fs::create_dir(dir.path().join(".git")).unwrap();
    let yaml = dir.path().join("objectives/probe/memo.yaml");
    assert_eq!(
        load_probe_desc(dir.path(), false).as_deref(),
        Some("probe aaa")
    );
    assert!(mapper_cache_path_for(dir.path()).unwrap().exists());

    rewrite_keeping_mtime(&yaml, &probe_yaml("probe bbb"));
    invalidate_traits_scan();
    assert_eq!(
        load_probe_desc(dir.path(), false).as_deref(),
        Some("probe bbb")
    );

    // Full validation requested, skipped on a mark for the edited tree.
    rewrite_keeping_mtime(&yaml, &probe_yaml("probe ccc"));
    invalidate_traits_scan();
    // Marks are off under `make test` (CLEAVE_SKIP_CACHE=1), and this probe
    // tree fails full validation, so there is no skip to exercise.
    let Some(mark) = crate::traits_fingerprint::CleanMark::for_traits(dir.path(), None) else {
        return;
    };
    mark.set_if_unchanged(dir.path());
    assert_eq!(
        load_probe_desc(dir.path(), true).as_deref(),
        Some("probe ccc")
    );
}

#[test]
fn test_cache_dir_returns_path() {
    let result = cache_dir();
    // Should either succeed or fail, but not panic
    match result {
        Ok(path) => {
            assert!(path.to_string_lossy().contains("cleave"));
        }
        Err(_) => {
            // Some environments may not have cache dir
        }
    }
}

#[test]
fn test_yara_cache_path_includes_cache_key() {
    if let Ok(path) = yara_cache_path(false) {
        let path_str = path.to_string_lossy();
        assert!(path_str.contains("yara-rules-v5-"));
    }
}

#[test]
fn test_yara_cache_path_different_for_third_party() {
    if let (Ok(path1), Ok(path2)) = (yara_cache_path(false), yara_cache_path(true)) {
        // Paths should be different based on third_party flag
        assert_ne!(path1, path2);
        assert!(path1.to_string_lossy().contains("builtin"));
        assert!(path2.to_string_lossy().contains("with-3p"));
    }
}

#[test]
fn test_most_recent_yara_mtime_no_files() {
    // This test verifies the function handles missing directories gracefully.
    // Note: We don't change the working directory as that would affect parallel tests.
    // The actual behavior depends on whether yara/ exists in the project root.
    // If yara/ exists with files, it returns Ok; if not, it returns Err.
    let result = most_recent_yara_mtime();
    // Just verify it doesn't panic - result depends on project structure
    let _ = result;
}

#[test]
fn test_cleanup_old_caches_handles_nonexistent_dir() {
    let temp_path = PathBuf::from("/nonexistent/cache/file.bin");
    // Should not panic with nonexistent path
    let _ = cleanup_old_caches(&temp_path);
}

/// Processes scanning from different traits trees run side by side, each
/// with a YARA cache directory of its own. A cold load in one tree must not
/// delete another tree's cache, or each evicts the rest and every scan starts
/// cold. Only other layouts and long-unused directories go.
#[test]
fn prune_yara_caches_spares_other_trees_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let current = dir.path().join("yara-rules-v5-aaaaaaaa-with-3p");
    let other = dir.path().join("yara-rules-v5-bbbbbbbb-with-3p");
    let unused = dir.path().join("yara-rules-v5-cccccccc-with-3p");
    let refreshed = dir.path().join("yara-rules-v5-dddddddd-with-3p");
    let old_layout_dir = dir.path().join("yara-rules-v4-eeeeeeee-with-3p");
    let old_layout_blob = dir.path().join("yara-rules-ffffffff.bin");
    let unrelated = dir
        .path()
        .join("capability-mapper-v17-3.0.0-aaaaaaaa-1-a.compiled");
    for d in [&current, &other, &unused, &refreshed, &old_layout_dir] {
        std::fs::create_dir(d).unwrap();
        std::fs::write(d.join("manifest.json"), b"{}").unwrap();
    }
    std::fs::write(&old_layout_blob, b"x").unwrap();
    std::fs::write(&unrelated, b"x").unwrap();
    let long_ago =
        std::time::SystemTime::now() - UNUSED_YARA_CACHE_TTL - std::time::Duration::from_secs(60);
    for d in [&unused, &refreshed] {
        std::fs::File::options()
            .write(true)
            .open(d.join("manifest.json"))
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
    }
    mark_used(&refreshed.join("manifest.json"));

    prune_yara_caches(dir.path(), &current);

    assert!(current.exists(), "the current cache is kept");
    assert!(other.exists(), "another tree's cache in use is kept");
    assert!(refreshed.exists(), "a load refreshes a cache's age");
    assert!(!unused.exists(), "a cache unused past the TTL is pruned");
    assert!(!old_layout_dir.exists(), "a superseded layout is pruned");
    assert!(!old_layout_blob.exists(), "a superseded blob is pruned");
    assert!(unrelated.exists(), "other cache files are not touched");
}

#[test]
fn mapper_family_strips_timestamp_and_fingerprint() {
    assert_eq!(
        mapper_family("capability-mapper-v17-2.3.0-aaaaaaaa-100-000000000000000a.compiled"),
        "capability-mapper-v17-2.3.0-aaaaaaaa"
    );
    // A pre-release version keeps its internal dash inside the family.
    assert_eq!(
        mapper_family("capability-mapper-v17-2.3.0-rc1-bbbbbbbb-200-000000000000000b.compiled"),
        "capability-mapper-v17-2.3.0-rc1-bbbbbbbb"
    );
}

#[test]
fn prune_superseded_mappers_keeps_newest_per_family() {
    let dir = std::env::temp_dir().join(format!("cleave-mapper-prune-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Family A (dir_tag aaaaaaaa): an old and a new version. Family B
    // (dir_tag bbbbbbbb): a single, still-valid mapper for another
    // traits-dir — it must survive even though it is older than A's newest.
    let a_old = "capability-mapper-v17-2.3.0-aaaaaaaa-100-000000000000000a.compiled";
    let a_new = "capability-mapper-v17-2.3.0-aaaaaaaa-300-000000000000000b.compiled";
    let b_one = "capability-mapper-v17-2.3.0-bbbbbbbb-200-000000000000000c.compiled";
    for (name, hours_old) in [(a_old, 3u64), (b_one, 2), (a_new, 1)] {
        let f = fs::File::create(dir.join(name)).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(hours_old * 3600))
            .unwrap();
    }
    fs::write(dir.join("yara-rules-v4-x-builtin"), b"keep").unwrap();
    let old_layout = "capability-mapper-v14-2.3.0-aaaaaaaa-400-000000000000000d.bin";
    fs::write(dir.join(old_layout), b"json lines").unwrap();

    prune_superseded_mappers(&dir);

    assert!(
        !dir.join(old_layout).exists(),
        "a layout this build no longer reads is pruned, however new"
    );

    assert!(
        !dir.join(a_old).exists(),
        "superseded family-A version pruned"
    );
    assert!(dir.join(a_new).exists(), "current family-A mapper retained");
    assert!(
        dir.join(b_one).exists(),
        "another traits-dir's mapper is never pruned across families"
    );
    assert!(
        dir.join("yara-rules-v4-x-builtin").exists(),
        "non-mapper files are untouched"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_format_age() {
    assert_eq!(format_age(0), "0s");
    assert_eq!(format_age(45), "45s");
    assert_eq!(format_age(60), "1m 0s");
    assert_eq!(format_age(90), "1m 30s");
    assert_eq!(format_age(3600), "1h 0m");
    assert_eq!(format_age(3661), "1h 1m");
    assert_eq!(format_age(86400), "1d 0h");
    assert_eq!(format_age(90061), "1d 1h");
}

/// A family whose newest mapper went unused past the TTL is dropped whole,
/// so caches for removed checkouts and temporary trees do not pile up; a
/// family used recently keeps its newest mapper.
#[test]
fn prune_drops_mapper_families_unused_past_the_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let stale = dir
        .path()
        .join("capability-mapper-v17-3.0.0-deadbeef-0000000000000001-aaaaaaaaaaaaaaaa.compiled");
    let fresh = dir
        .path()
        .join("capability-mapper-v17-3.0.0-cafef00d-0000000000000001-bbbbbbbbbbbbbbbb.compiled");
    std::fs::write(&stale, b"x").unwrap();
    std::fs::write(&fresh, b"x").unwrap();
    let long_ago =
        std::time::SystemTime::now() - UNUSED_MAPPER_TTL - std::time::Duration::from_secs(60);
    std::fs::File::options()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(long_ago)
        .unwrap();
    prune_superseded_mappers(dir.path());
    assert!(!stale.exists(), "an unused family is pruned");
    assert!(fresh.exists(), "a recently used family is kept");
    // Use refreshes the age.
    std::fs::File::options()
        .write(true)
        .open(&fresh)
        .unwrap()
        .set_modified(long_ago)
        .unwrap();
    mark_used(&fresh);
    prune_superseded_mappers(dir.path());
    assert!(fresh.exists(), "marking a mapper used keeps it");
}

/// One family per traits directory: a service that analyzes from a fresh
/// worktree per job makes a family per job. Past the cap the least recently
/// used families go, whatever their age.
#[test]
fn prune_caps_mapper_families_by_last_use() {
    let dir = tempfile::tempdir().unwrap();
    let base = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    let families = MAX_MAPPER_FAMILIES + 6;
    let paths: Vec<_> = (0..families)
        .map(|i| {
            let path = dir.path().join(format!(
                "capability-mapper-v17-3.0.0-{i:08x}-0000000000000001-aaaaaaaaaaaaaaaa.compiled"
            ));
            std::fs::write(&path, b"x").unwrap();
            // Family i was last used i seconds after `base`: higher is newer.
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(base + std::time::Duration::from_secs(i as u64))
                .unwrap();
            path
        })
        .collect();
    prune_superseded_mappers(dir.path());
    for (i, path) in paths.iter().enumerate() {
        assert_eq!(
            path.exists(),
            i >= families - MAX_MAPPER_FAMILIES,
            "family {i}: only the {MAX_MAPPER_FAMILIES} most recently used survive"
        );
    }
}

/// A thread that holds the mapper build lock and asks for it again builds
/// unlocked instead of waiting for itself: a load that must first update its
/// rules compiles them with a load of its own. The lock is its to take again
/// once it lets go.
#[test]
fn the_holder_of_the_mapper_build_lock_does_not_wait_for_itself() {
    let (done, waited) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let dir = tempfile::tempdir().expect("tempdir");
        let held = mapper_build_lock(dir.path());
        let again = mapper_build_lock(dir.path());
        let nested = (held.is_some(), again.is_some());
        drop((held, again));
        let after = mapper_build_lock(dir.path()).is_some();
        let _ = done.send((nested, after));
    });
    let ((held, again), after) = waited
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the second request waited for the first");
    assert!(held, "the test cache directory takes locks");
    assert!(!again, "a build inside the holder's runs unlocked");
    assert!(after, "released with the first");
}

/// Workers of a dedicated private rule-loader pool must still acquire the
/// cross-process mapper build lock (so overlapped CLI and test loads serialize
/// cold builds instead of compiling N copies in parallel), while workers on a
/// shared rayon pool still skip the lock to avoid starving the holder.
#[test]
fn mapper_build_lock_acquired_on_private_loader_pool_and_skipped_on_shared_pool() {
    let dir = tempfile::tempdir().expect("tempdir");

    let private_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .start_handler(|_| mark_private_loader_thread())
        .build()
        .expect("build private pool");
    let acquired_on_private = private_pool.install(|| mapper_build_lock(dir.path()).is_some());
    assert!(
        acquired_on_private,
        "a private rule-loader pool worker must take the cross-process build lock"
    );

    let shared_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .expect("build shared pool");
    let acquired_on_shared = shared_pool.install(|| mapper_build_lock(dir.path()).is_some());
    assert!(
        !acquired_on_shared,
        "an unmarked rayon pool worker must skip the build lock to avoid pool starvation"
    );
}
