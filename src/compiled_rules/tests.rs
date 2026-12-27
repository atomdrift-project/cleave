use super::*;

fn trait_def(id: &str, for_types: &[FileType], defined_in: &str) -> TraitDefinition {
    TraitDefinition {
        id: id.into(),
        r#for: for_types.to_vec(),
        defined_in: PathBuf::from(defined_in),
        ..Default::default()
    }
}

fn write_tmp(set: &RuleSet, root: &Path) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.compiled");
    write(
        &path,
        root,
        set,
        "abc123",
        None,
        None,
        None,
        crate::source_pack::LOCAL_LEVEL,
    )
    .unwrap();
    (dir, path)
}

/// Shipped derivations read back only at the version that wrote them, and
/// leave the content digest alone: they are a cache, not compiled output.
#[test]
fn derivations_read_back_at_their_version_only() {
    let set = RuleSet {
        traits: vec![trait_def("a::x", &[FileType::All], "/t/a.yaml")],
        ..Default::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.compiled");
    let derivations = b"derived bytes".to_vec();
    let digest = write(
        &path,
        Path::new("/t"),
        &set,
        "",
        None,
        None,
        Some(("memo-v9", &derivations)),
        1,
    )
    .unwrap();
    assert_eq!(
        digest,
        encode(Path::new("/t"), set.parts(), "", None, None, None, 1)
            .unwrap()
            .1
    );
    let compiled = CompiledRules::open(&path).unwrap();
    assert_eq!(compiled.derivations("memo-v9").unwrap(), Some(derivations));
    assert_eq!(compiled.derivations("memo-v10").unwrap(), None);
    let (_tmp, plain) = write_tmp(&set, Path::new("/t"));
    assert_eq!(
        CompiledRules::open(&plain)
            .unwrap()
            .derivations("memo-v9")
            .unwrap(),
        None
    );
}

#[test]
fn defined_in_is_stored_relative_and_joined_to_the_readers_root() {
    let set = RuleSet {
        traits: vec![trait_def(
            "metadata/binary/layout::msdos",
            &[FileType::All],
            "/traits/metadata/binary/layout/msdos.yaml",
        )],
        composites: vec![CompositeTrait {
            id: "objectives/impact::msdos".into(),
            defined_in: "/traits/objectives/impact/msdos.yaml".into(),
            ..Default::default()
        }],
        diff_rules: Default::default(),
        skipped: vec![
            SkippedFile {
                dir: "objectives".into(),
                error: "objectives/broken.yaml: bad".into(),
                unknown: false,
            },
            SkippedFile {
                dir: "objectives".into(),
                error: "objectives/newer.yaml: unknown field".into(),
                unknown: true,
            },
        ],
    };
    let (_dir, path) = write_tmp(&set, Path::new("/traits"));
    let compiled = CompiledRules::open(&path).unwrap();
    assert_eq!(compiled.version(), COMPILED_VERSION);
    assert_eq!(compiled.commit(), "abc123");
    let loaded = compiled.load(Path::new("/elsewhere"), |_| true).unwrap();
    assert_eq!(
        loaded.traits[0].defined_in,
        Path::new("/elsewhere/metadata/binary/layout/msdos.yaml")
    );
    assert_eq!(
        loaded.composites[0].defined_in,
        Path::new("/elsewhere/objectives/impact/msdos.yaml")
    );
    assert_eq!(loaded.skipped, set.skipped);
}

/// Loaded rules must regain the runtime YARA state serde omits; otherwise
/// inline support traits and YARA composite legs silently stop matching.
#[test]
fn loading_restores_yara_runtime_state() {
    let source = "rule cache_probe { strings: $a = \"QACACHE\" condition: $a }";
    let mut atomic = TraitDefinition {
        id: "objectives/test::inline-yara".into(),
        r#if: Condition::Yara {
            source: source.into(),
            compiled: None,
            namespace: None,
        },
        ..Default::default()
    };
    atomic.set_yara_if_namespace();
    let mut composite = CompositeTrait {
        id: "objectives/test::composite-yara".into(),
        all: Some(vec![Condition::Yara {
            source: source.into(),
            compiled: None,
            namespace: None,
        }]),
        ..Default::default()
    };
    composite.compile_yara();
    let set = RuleSet {
        traits: vec![atomic],
        composites: vec![composite],
        diff_rules: Default::default(),
        skipped: Vec::new(),
    };
    let (_dir, path) = write_tmp(&set, Path::new("/traits"));
    let loaded = CompiledRules::open(&path)
        .unwrap()
        .load(Path::new("/traits"), |_| true)
        .unwrap();
    assert!(
        matches!(
            &loaded.traits[0].r#if,
            Condition::Yara { namespace, .. }
                if namespace.as_deref() == Some("inline.objectives/test::inline-yara")
        ),
        "atomic YARA namespace must be restored"
    );
    let conditions = loaded.composites[0].all.as_ref().expect("all conditions");
    assert!(
        matches!(
            &conditions[0],
            Condition::Yara {
                compiled: Some(_),
                ..
            }
        ),
        "composite YARA must be compiled again"
    );
}

#[test]
fn a_selection_reads_only_its_sections_and_keeps_load_order() {
    let set = RuleSet {
        traits: vec![
            trait_def("a::pe", &[FileType::Pe], "/t/a.yaml"),
            trait_def("a::elf", &[FileType::Elf], "/t/a.yaml"),
            trait_def("a::all", &[FileType::All], "/t/a.yaml"),
            trait_def("a::pe-elf", &[FileType::Elf, FileType::Pe], "/t/a.yaml"),
            trait_def("a::pe2", &[FileType::Pe], "/t/b.yaml"),
        ],
        ..Default::default()
    };
    let (_dir, path) = write_tmp(&set, Path::new("/t"));
    let compiled = CompiledRules::open(&path).unwrap();

    let all = compiled.load(Path::new("/t"), |_| true).unwrap();
    let ids: Vec<_> = all.traits.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["a::pe", "a::elf", "a::all", "a::pe-elf", "a::pe2"]);

    let pe = compiled
        .load(Path::new("/t"), |types| {
            FileType::rule_applies_to(types, FileType::Pe)
        })
        .unwrap();
    let ids: Vec<_> = pe.traits.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["a::pe", "a::all", "a::pe-elf", "a::pe2"]);
}

#[test]
fn compiled_rules_show_no_rule_text() {
    let mut t = trait_def("a::marker", &[FileType::All], "/t/a.yaml");
    t.desc = "QAPLAINTEXTMARKER".into();
    let set = RuleSet {
        traits: vec![t],
        ..Default::default()
    };
    let (bytes, _) = encode(Path::new("/t"), set.parts(), "", None, None, None, 1).unwrap();
    assert!(bytes.starts_with(MAGIC));
    assert!(!bytes.windows(8).any(|w| w == b"QAPLAINT"));
    assert!(!bytes.windows(4).any(|w| w == b"\"ir\""));
}

#[test]
fn a_truncated_or_foreign_file_is_refused() {
    let set = RuleSet {
        traits: vec![trait_def("a::x", &[FileType::All], "/t/a.yaml")],
        ..Default::default()
    };
    let (dir, path) = write_tmp(&set, Path::new("/t"));
    let bytes = std::fs::read(&path).unwrap();
    let cut = dir.path().join("cut.compiled");
    std::fs::write(&cut, &bytes[..bytes.len() - 3]).unwrap();
    assert!(
        CompiledRules::open(&cut)
            .and_then(|compiled| compiled.load(Path::new("/t"), |_| true))
            .is_err()
    );
    let foreign = dir.path().join("foreign.compiled");
    std::fs::write(&foreign, b"CLVSRC01 not compiled rules").unwrap();
    assert!(CompiledRules::open(&foreign).is_err());
}

/// The golden test behind [`COMPILED_VERSION`]: compiling the fixture tree must give
/// the content digest recorded for the current version. A change to what the
/// loader produces, or to how rules serialize, fails here until the version is
/// bumped and the fixture's line updated, so published compiled rules are never
/// read by a build
/// that would have compiled the same rules differently.
#[test]
fn compiled_output_matches_the_recorded_version() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.join("tests/fixtures/compiled_rules");
    let set = crate::capabilities::CapabilityMapper::compile(&root).unwrap();
    assert!(set.skipped.is_empty(), "{:?}", set.skipped);
    assert!(!set.traits.is_empty() && !set.composites.is_empty());
    let tables = crate::capabilities::RuleTables::of(
        &crate::capabilities::CapabilityMapper::from_rule_set(set.clone(), &root),
    )
    .unwrap()
    .encode()
    .unwrap();
    let (_, digest) = encode(&root, set.parts(), "", None, Some(&tables), None, 1).unwrap();
    let recorded = std::fs::read_to_string(manifest.join("tests/fixtures/compiled_rules.sha256"))
        .unwrap_or_default();
    let expected = format!("COMPILED_VERSION {COMPILED_VERSION} {digest}");
    assert_eq!(
        recorded.trim(),
        expected,
        "the compiled rules changed. If that is intended, bump COMPILED_VERSION in \
         src/compiled_rules.rs and write `COMPILED_VERSION <new> <digest>` to \
         tests/fixtures/compiled_rules.sha256; published compiled rules of the old \
         version then stop loading in this build, which compiles rules.source instead"
    );
}

/// Rule names, `defined_in` and fingerprints come from paths inside the pack,
/// so a packed root must compile to exactly what its source tree does.
#[test]
fn a_packed_root_compiles_exactly_like_the_tree_it_was_packed_from() {
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compiled_rules");
    let packed = tempfile::tempdir().unwrap();
    crate::commands::rules::pack(
        &tree,
        Some(&packed.path().join(crate::source_pack::SOURCE_FILE)),
        None,
        "",
    )
    .unwrap();
    assert!(crate::traits_repo::has_traits(packed.path()));
    let from_tree = crate::capabilities::CapabilityMapper::compile(&tree).unwrap();
    let from_pack = crate::capabilities::CapabilityMapper::compile(packed.path()).unwrap();
    assert_eq!(
        encode(&tree, from_tree.parts(), "", None, None, None, 1)
            .unwrap()
            .1,
        encode(packed.path(), from_pack.parts(), "", None, None, None, 1)
            .unwrap()
            .1
    );
    // The one file read outside the loader comes straight from the pack.
    assert_eq!(
        crate::source_pack::read_file(packed.path(), Path::new("third-party/config.yaml")).unwrap(),
        std::fs::read(tree.join("third-party/config.yaml")).unwrap()
    );
}

/// A root holding only `rules.compiled` scans with the sources embedded in it:
/// every YARA file, YAML with inline YARA, and the third-party config. It
/// never holds enough to compile from.
#[test]
fn compiled_rules_carry_what_a_scan_reads_without_compiling() {
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compiled_rules");
    let root = tempfile::tempdir().unwrap();
    crate::commands::rules::pack(
        &tree,
        None,
        Some(&root.path().join(COMPILED_FILE)),
        "abc123",
    )
    .unwrap();
    assert!(crate::source_pack::is_packed_root(root.path()));
    assert!(!crate::source_pack::has_source(root.path()));
    assert_eq!(
        crate::source_pack::read_file(root.path(), Path::new("third-party/config.yaml")).unwrap(),
        std::fs::read(tree.join("third-party/config.yaml")).unwrap()
    );
    let sources = crate::rule_sources::RuleSources::fresh(root.path()).unwrap();
    let paths: Vec<_> = sources
        .files()
        .iter()
        .map(|f| f.relative_path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        paths,
        [
            "micro-behaviors/test/net.yaml",
            "third-party/config.yaml",
            "third-party/vendor/probe.yar"
        ],
        "YAML without YARA (objectives/test/probe.yaml) is compiled, not carried"
    );
}

/// Top-level `LICENSE` travels in both `rules.source` and `rules.compiled`,
/// without entering `RuleSources` (which carries only rule files).
#[test]
fn license_is_carried_in_source_and_compiled_packs_without_entering_rule_sources() {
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

    let source_root = tempfile::tempdir().unwrap();
    let compiled_root = tempfile::tempdir().unwrap();
    crate::commands::rules::pack(
        tree.path(),
        Some(&source_root.path().join(crate::source_pack::SOURCE_FILE)),
        Some(&compiled_root.path().join(COMPILED_FILE)),
        "abc123",
    )
    .unwrap();

    for root in [source_root.path(), compiled_root.path()] {
        assert_eq!(
            crate::source_pack::read_file(root, Path::new("LICENSE")).unwrap(),
            LICENSE.as_bytes()
        );
        let sources = crate::rule_sources::RuleSources::fresh(root).unwrap();
        assert!(
            sources
                .files()
                .iter()
                .all(|f| f.relative_path != Path::new("LICENSE")),
            "LICENSE must not appear as a rule source"
        );
    }
}
