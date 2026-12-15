use super::*;

fn bundle(entries: &[(&str, &[u8], u64)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, bytes, mtime) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(*mtime);
        header.set_cksum();
        builder.append_data(&mut header, path, *bytes).unwrap();
    }
    zstd::encode_all(&builder.into_inner().unwrap()[..], 3).unwrap()
}

/// A legacy bundle installs as a pack of its rule sources only: no testdata
/// (malware fixtures), no compiled YARA (native code), no plain rule files.
#[test]
fn a_legacy_bundle_installs_as_a_pack_of_its_rule_sources() {
    let archive = bundle(&[
        ("metadata/probe/traits.yaml", b"name: probe", 1),
        ("third-party/rule.yar", b"rule probe { condition: true }", 1),
        ("third-party/compiled/php.yrc", b"compiled probe", 1),
        ("third-party/config.yaml", b"config: probe", 1),
        ("testdata/expectations.yaml", b"test: probe", 1),
        (".git/config", b"[core]", 1),
    ]);
    let pack = pack_from_bundle(&archive).unwrap().bytes;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(crate::source_pack::SOURCE_FILE), &pack).unwrap();
    let sources = crate::rule_sources::RuleSources::fresh(tmp.path()).unwrap();
    let paths: Vec<_> = sources
        .files()
        .iter()
        .map(|f| f.relative_path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        paths,
        [
            "metadata/probe/traits.yaml",
            "third-party/config.yaml",
            "third-party/rule.yar"
        ]
    );
    assert_eq!(
        &*sources
            .file(Path::new("third-party/rule.yar"))
            .unwrap()
            .bytes,
        b"rule probe { condition: true }"
    );
    assert!(!pack.windows(9).any(|w| w == b"condition"));
}

/// The commit time is the newest entry mtime, as `git archive` stamps every
/// entry with it; compiled rules, which are never installed, do not count.
#[test]
fn a_bundle_reports_when_its_commit_was_made() {
    let archive = bundle(&[
        ("metadata/a.yaml", b"x", 1_763_500_000),
        ("metadata/b.yaml", b"x", 1_763_456_789),
        ("third-party/compiled/php.yrc", b"x", 1_999_999_999),
    ]);
    let committed = pack_from_bundle(&archive).unwrap().committed;
    assert_eq!(committed, Some(1_763_500_000));
}

/// An older sidecar, with only a date, answers with that day's last second.
#[test]
fn a_dated_sidecar_is_committed_by_the_end_of_its_day() {
    assert_eq!(end_of_day("1970-01-01"), Some(86_399));
    assert_eq!(end_of_day("2026-11-18"), Some(1_795_046_399));
    assert_eq!(end_of_day("2024-02-29"), Some(1_709_251_199));
    assert_eq!(end_of_day("2026-13-01"), None);
    assert_eq!(end_of_day("soon"), None);

    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(committed_at(tmp.path()), None, "no sidecar, no time");
    let mut meta = Installed {
        commit: "deed861c72b71abcd1803ad685496e377ca52c2e".into(),
        date: "2026-11-18".into(),
        ..Installed::default()
    };
    std::fs::write(tmp.path().join(SIDECAR), toml::to_string(&meta).unwrap()).unwrap();
    assert_eq!(committed_at(tmp.path()), Some(1_795_046_399));
    meta.committed = Some(1_795_000_000);
    std::fs::write(tmp.path().join(SIDECAR), toml::to_string(&meta).unwrap()).unwrap();
    assert_eq!(committed_at(tmp.path()), Some(1_795_000_000));
}

#[test]
fn a_bundle_with_a_link_is_refused() {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::symlink());
    header.set_size(0);
    header.set_mode(0o777);
    header.set_link_name("/etc/passwd").unwrap();
    header.set_cksum();
    builder
        .append_data(&mut header, SIDECAR, std::io::empty())
        .unwrap();
    let archive = zstd::encode_all(&builder.into_inner().unwrap()[..], 3).unwrap();
    let error = pack_from_bundle(&archive).unwrap_err();
    assert!(
        error.contains("unsupported tar entry type Symlink"),
        "{error}"
    );
}

#[test]
fn a_refusal_says_what_was_wrong_and_what_to_do() {
    use crate::feed::{Feed, Source};
    let tid = "8f2d0497b4e2c5a7";
    let refused = |opened: &[Feed], tier: Option<&str>| Answer::Refused {
        opened: opened.to_vec(),
        tier: tier.map(str::to_owned),
    };

    // A supporter plan asking for zero-day is pointed at the feed it has.
    let supporter = refusal(
        tid,
        Source::File,
        Feed::ZeroDay,
        refused(&[Feed::Supporter, Feed::Oss], Some("supporter")),
    );
    let message = &supporter.message;
    assert!(
        message.contains("Supporter plan includes the supporter feed (up to 48 hours after QA)")
            && message.contains("not the zero-day feed (up to 15 minutes)")
            && message.contains("`--feed=supporter`")
            && message.contains("https://console.atomdrift.com/teams#new"),
        "{message}"
    );
    assert_eq!(supporter.opened, [Feed::Supporter, Feed::Oss]);
    assert!(supporter.recognised);

    // Community opens only the open-source feed: upgrade, nothing to switch to.
    let community = refusal(
        tid,
        Source::File,
        Feed::Supporter,
        refused(&[Feed::Oss], Some("free")),
    );
    assert!(
        community.message.contains("Community plan")
            && community.message.contains("includes only the oss feed")
            && community
                .message
                .contains("https://console.atomdrift.org/me/plan"),
        "{}",
        community.message
    );
    assert!(community.recognised);

    let env = refusal(tid, Source::Env, Feed::ZeroDay, refused(&[Feed::Oss], None));
    assert!(
        env.message.contains(crate::feed::token_env()) && env.message.contains("whole token"),
        "{}",
        env.message
    );
    assert!(
        !env.recognised,
        "an unknown token says nothing about a plan"
    );
    let saved = refusal(tid, Source::File, Feed::ZeroDay, refused(&[], None));
    assert!(
        saved.message.contains("expired or was revoked") && saved.message.contains(" login`"),
        "{}",
        saved.message
    );
    let issued = refusal(tid, Source::Device, Feed::ZeroDay, refused(&[], None));
    assert!(issued.message.contains("just issued"), "{}", issued.message);
    // Where the token itself is the problem, it is named as the console
    // names it.
    for refusal in [&env, &saved, &issued] {
        assert!(refusal.message.contains(tid), "{}", refusal.message);
    }
    // Plain words, under Atomdrift's name: no vendor host, no file path. The
    // variable a CI job sets is named as it is spelled.
    for refusal in [&supporter, &community, &env, &saved, &issued] {
        let message = refusal
            .message
            .replace(crate::feed::token_env(), "")
            .to_lowercase();
        for word in ["uplink", "isotope13", ".json"] {
            assert!(!message.contains(word), "{message}");
        }
    }

    let status = refusal(
        tid,
        Source::Env,
        Feed::ZeroDay,
        Answer::Status("HTTP 401".into()),
    );
    assert!(
        status.message.contains("HTTP 401)") && status.message.contains("zero-day feed"),
        "{}",
        status.message
    );
    assert!(status.opened.is_empty() && !status.recognised);
}

#[test]
fn only_paid_feeds_send_a_token_and_each_has_its_own_base() {
    use crate::feed::Feed;
    let public = Channel::Public;
    assert_eq!(public.base(), BASE_URL);
    assert_eq!(public.token(), None);
    assert_eq!(public.feed(), Feed::Oss);

    let token = crate::feed::Token::parse("i13_krypton85_abc").unwrap();
    let zero_day = Channel::Paid(Feed::ZeroDay, token.clone());
    assert_eq!(
        zero_day.base(),
        "https://updates.isotope13.ai/v1/rules/cleave/zero-day"
    );
    assert_eq!(zero_day.token(), Some(&token));
    let supporter = Channel::Paid(Feed::Supporter, token);
    assert_eq!(
        supporter.base(),
        "https://updates.isotope13.ai/v1/rules/cleave/supporter"
    );
    assert_eq!(supporter.feed(), Feed::Supporter);
}

#[test]
fn only_failures_that_could_answer_differently_are_retried() {
    let at = |status| FetchError {
        status: Some(status),
        ..FetchError::default()
    };
    // A dropped connection is the commonest thing worth asking again about.
    assert!(FetchError::default().retryable());
    assert!(at(500).retryable());
    assert!(at(503).retryable());
    assert!(at(429).retryable());
    assert!(at(408).retryable());
    // A bundle that is not published stays unpublished however many times
    // we ask, and a refused token is answered with another, not by asking.
    assert!(!at(404).retryable());
    assert!(!at(401).retryable());
    assert!(!at(400).retryable());
}

#[test]
fn backoff_jitter_never_exceeds_its_step() {
    // Full jitter: the wait is somewhere in [0, step), so a fleet that
    // starts together does not come back together.
    for step in [RETRY_BASE, Duration::from_secs(1), RETRY_MAX] {
        let wait = jitter(step);
        assert!(wait < step, "{wait:?} must be under {step:?}");
    }
    // A zero step must not divide by zero.
    assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
}

#[test]
fn a_refused_token_is_told_apart_from_an_outage() {
    let refused = |status| FetchError {
        status: Some(status),
        ..FetchError::default()
    };
    // A refused token asks for another...
    assert!(refused(401).unauthorized());
    assert!(refused(403).unauthorized());
    // ...but a bucket that is down is an error the operator must see, not
    // a reason to prompt anyone for a token.
    assert!(!refused(404).unauthorized());
    assert!(!refused(500).unauthorized());
    assert!(!FetchError::default().unauthorized());
    assert_eq!(refused(401).status_text(), "HTTP 401");
}

fn staged(root: &Path) -> PathBuf {
    let staging = root.join(".traits-staging");
    std::fs::create_dir_all(staging.join("objectives")).unwrap();
    std::fs::write(staging.join("marker"), "new").unwrap();
    staging
}

#[test]
fn swap_replaces_existing_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("traits");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("stale"), "old").unwrap();

    let staging = staged(tmp.path());
    swap_into_place(&staging, &dir, &tmp.path().join(".traits-backup")).unwrap();

    assert!(dir.join("marker").is_file());
    assert!(!dir.join("stale").exists(), "old tree should be gone");
    assert!(!staging.exists(), "staging should have been moved");
}

#[cfg(unix)]
#[test]
fn swap_replaces_dangling_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("traits");
    std::os::unix::fs::symlink(tmp.path().join("gone"), &dir).unwrap();
    assert!(!dir.exists(), "precondition: the link resolves to nothing");

    let staging = staged(tmp.path());
    swap_into_place(&staging, &dir, &tmp.path().join(".traits-backup")).unwrap();

    assert!(std::fs::symlink_metadata(&dir).unwrap().is_dir());
    assert!(dir.join("marker").is_file());
}

#[test]
fn swap_leaves_no_backup_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("traits");
    let backup = tmp.path().join(".traits-backup");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(backup.join("leftover")).unwrap();

    swap_into_place(&staged(tmp.path()), &dir, &backup).unwrap();

    assert!(
        !backup.exists(),
        "backup should be dropped after a good swap"
    );
}

/// An install from before packs is repacked offline into the new directory,
/// keeping its sidecar and only its rule sources, and is itself left alone.
#[test]
fn an_old_install_is_repacked_beside_itself() {
    let tmp = tempfile::tempdir().unwrap();
    let legacy = tmp.path().join("traits-oss");
    let dir = tmp.path().join("rules-oss");
    for (path, text) in [
        ("metadata/a/traits.yaml", "traits: []\n"),
        ("third-party/config.yaml", "default_crit: notable\n"),
        ("testdata/hostile/sample.yaml", "not a rule\n"),
        ("LICENSE", "Apache License 2.0\n"),
        ("README.md", "readme\n"),
    ] {
        let path = legacy.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let meta = Installed {
        commit: "deed861c72b71abcd1803ad685496e377ca52c2e".into(),
        date: "2026-11-18".into(),
        committed: Some(1_795_000_000),
        source: "latest".into(),
        version: "3.2.0".into(),
    };
    std::fs::write(legacy.join(SIDECAR), toml::to_string(&meta).unwrap()).unwrap();
    assert!(!holds(&legacy, "deed861"), "an old layout is not held");

    repack_legacy(&legacy, &dir).unwrap();

    assert!(holds(&dir, "deed861"));
    assert_eq!(installed(&dir).unwrap().committed, Some(1_795_000_000));
    assert_eq!(
        std::fs::read_to_string(dir.join("LICENSE")).unwrap(),
        "Apache License 2.0\n"
    );
    assert!(!dir.join("testdata").exists() && !dir.join("metadata").exists());
    assert!(
        legacy.join("testdata/hostile/sample.yaml").exists(),
        "the old tree is left to older builds"
    );
    let entries =
        crate::source_pack::read_path(&dir.join(crate::source_pack::SOURCE_FILE)).unwrap();
    let paths: Vec<_> = entries.entries.iter().map(|e| e.path.clone()).collect();
    assert_eq!(
        paths,
        [
            PathBuf::from("third-party/config.yaml"),
            PathBuf::from("LICENSE"),
            PathBuf::from("metadata/a/traits.yaml")
        ]
    );
    // A second call finds the pack and does nothing.
    repack_legacy(&legacy, &dir).unwrap();
}

/// The manifest pulsar's manifest-gen renders with `--packs`, verbatim.
#[test]
fn a_manifest_with_source_and_compiled_rules_parses() {
    let manifest: Manifest = toml::from_str(
        r#"manifest_version = 1
valid_until      = 2026-12-06T21:44:44Z
latest           = "19cb33978e7"

[artifacts.19cb33978e7]
file   = "traits/2026-11-29-19cb33978e7.tar.zst"
sha256 = "2afa28abe376c1bfd4640392befb744e98cd0abab2baa5721ee068846356345e"
commit = "19cb33978e75199e9fb497889938ee32867d09ed"
date   = "2026-11-29"
source        = "traits/2026-11-29-19cb33978e7.source"
source_sha256 = "86c7007b39349bcf7270fbf15b243feb3333584335ccf8d83907debb177b32ae"

[[artifacts.19cb33978e7.compiled]]
version = 1
file    = "traits/2026-11-29-19cb33978e7-c1.compiled"
sha256  = "410e46dd0998c17cb4244ee5a25beed3c82a47051a38b1bb38582e282a9e3972"

[stable]
"3.2.0" = "19cb33978e7"
"#,
    )
    .unwrap();
    let artifact = artifact_for(&manifest, "19cb33978e7").unwrap();
    assert_eq!(
        artifact.source.as_deref(),
        Some("traits/2026-11-29-19cb33978e7.source")
    );
    assert_eq!(artifact.compiled.len(), 1);
    assert_eq!(artifact.compiled[0].version, 1);
    assert!(artifact.compiled[0].file.ends_with("-c1.compiled"));
}

/// Downloaded compiled rules are checked as a load would check them before
/// they replace anything: version, commit, and embedded sources that read.
#[test]
fn downloaded_compiled_rules_are_checked_before_install() {
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compiled_rules");
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("rules.compiled");
    crate::commands::rules::pack(&tree, None, Some(&path), "abc123").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let dir = tmp.path().join("rules-oss");
    assert!(check_compiled(&bytes, "abc123", &dir).is_ok());
    let error = check_compiled(&bytes, "def456", &dir).unwrap_err();
    assert!(error.to_string().contains("not def456"), "{error}");
    assert!(check_compiled(&bytes[..bytes.len() / 2], "abc123", &dir).is_err());
    assert!(check_compiled(&bytes[..bytes.len() - 1], "abc123", &dir).is_err());
}

/// Both `check_compiled` and `pack_from_bundle` extract the bundled `LICENSE`
/// so `put_in_place` can write it beside the installed pack, while a bundle
/// holding only `LICENSE` and no rules is still rejected.
#[test]
fn license_is_extracted_from_compiled_and_legacy_bundles() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compiled_rules");
    let tree = tempfile::tempdir().unwrap();
    for rel in [
        "micro-behaviors/test/net.yaml",
        "objectives/test/probe.yaml",
        "third-party/config.yaml",
        "third-party/vendor/probe.yar",
    ] {
        let dst = tree.path().join(rel);
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::copy(fixture.join(rel), dst).unwrap();
    }
    const LICENSE: &str = "Atomdrift Commercial Rules License\n";
    std::fs::write(tree.path().join("LICENSE"), LICENSE).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let compiled_path = tmp.path().join("rules.compiled");
    crate::commands::rules::pack(tree.path(), None, Some(&compiled_path), "abc123").unwrap();
    let compiled_bytes = std::fs::read(&compiled_path).unwrap();
    let dir = tmp.path().join("rules-zero-day");
    let (_, license) = check_compiled(&compiled_bytes, "abc123", &dir).unwrap();
    assert_eq!(license.as_deref(), Some(LICENSE.as_bytes()));

    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(LICENSE.len() as u64);
    header.set_mode(0o644);
    tar.append_data(&mut header, "LICENSE", LICENSE.as_bytes())
        .unwrap();
    let license_only = zstd::bulk::compress(&tar.into_inner().unwrap(), 1).unwrap();
    assert!(
        pack_from_bundle(&license_only).is_err(),
        "a bundle with only LICENSE and no rules must be refused"
    );

    let mut tar = tar::Builder::new(Vec::new());
    let mut h1 = tar::Header::new_gnu();
    h1.set_size(LICENSE.len() as u64);
    h1.set_mode(0o644);
    tar.append_data(&mut h1, "LICENSE", LICENSE.as_bytes())
        .unwrap();
    let rule = b"traits: []\n";
    let mut h2 = tar::Header::new_gnu();
    h2.set_size(rule.len() as u64);
    h2.set_mode(0o644);
    tar.append_data(&mut h2, "metadata/a/traits.yaml", &rule[..])
        .unwrap();
    let bundle = zstd::bulk::compress(&tar.into_inner().unwrap(), 1).unwrap();
    let verified = pack_from_bundle(&bundle).unwrap();
    assert_eq!(verified.license.as_deref(), Some(LICENSE.as_bytes()));
    let meta = Installed {
        commit: "abc123".into(),
        date: "2026-12-15".into(),
        committed: verified.committed,
        source: "latest".into(),
        version: "3.2.0".into(),
    };
    put_in_place(
        &dir,
        &Rules::Source(verified.bytes),
        &meta,
        verified.license.as_deref(),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("LICENSE")).unwrap(),
        LICENSE
    );
}

/// A host's status line reads `preparing()` while an install compiles, and
/// it falls back even when the compile unwinds.
#[test]
fn preparing_counts_installs_until_they_end_even_by_panic() {
    assert!(!preparing());
    let outer = Preparing::begin();
    assert!(preparing());
    let unwound = std::panic::catch_unwind(|| {
        let _inner = Preparing::begin();
        std::panic::resume_unwind(Box::new("compile failed"));
    });
    assert!(unwound.is_err());
    assert!(preparing(), "the outer install is still compiling");
    drop(outer);
    assert!(!preparing());
}
