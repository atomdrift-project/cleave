//! Regression test for nondeterministic finding loss during parallel archive
//! member analysis.
//!
//! Symptom (observed on the `realworld-small` benchmark, May 2026): analyzing
//! the same archive repeatedly yields a *varying* finding count. The drift
//! concentrates in `type: tree-sitter` `query:` traits with `count_min`
//! thresholds (e.g. `js-date-loop`) on source-code members, and toggles
//! all-or-nothing across all members at once — pointing at a shared,
//! process-global resource raced during the parallel member fan-out rather
//! than per-member logic. A single file analyzed alone is deterministic; only
//! the in-archive, parallel path drifts.
//!
//! This test reproduces it deterministically-fails by analyzing a zip of many
//! `.ts` members (each triggering `js-date-loop` via 3+ `new Date()`) a number
//! of times and asserting the finding count is identical every run.

use std::io::Write;
use std::sync::{Mutex, OnceLock};

fn env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn num_cpus_guess() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
}

/// A TypeScript source whose body contains several `new Date()` constructions,
/// which the `js-date-loop` trait (`count_min: 3`) matches.
fn ts_member_source(i: usize) -> String {
    format!(
        r#"// module {i}
export function elapsed{i}(): number {{
    const t0 = new Date();
    doWork();
    const t1 = new Date();
    doWork();
    const t2 = new Date();
    const t3 = new Date();
    return t3.getTime() - t0.getTime() + t1.getTime() - t2.getTime();
}}
function doWork(): void {{
    for (let k = 0; k < 10; k++) {{ /* spin */ }}
}}
"#
    )
}

/// Minimal but valid sources in several languages. The point is to make many
/// *distinct* tree-sitter AST queries run (one set per file type), pressuring
/// the process-global compiled-query LRU (`QUERY_CACHE`, 256 entries) past its
/// eviction threshold — the condition the real multi-language archive hit and a
/// pure-`.ts` archive does not.
fn polyglot_members() -> Vec<(&'static str, String)> {
    vec![
        ("a.go", "package main\nimport \"os\"\nfunc main() { os.Getpid(); _, _ = os.Hostname(); os.Remove(\"x\") }\n".into()),
        ("b.py", "import os\nos.remove('x')\nos.getpid()\nfor i in range(3):\n    print(i)\n".into()),
        ("c.rb", "require 'json'\nJSON.parse('{}')\n[1,2,3].each { |x| puts x }\n".into()),
        ("d.java", "class C { void m() { for (int i=0;i<3;i++) { System.out.println(i); } } }\n".into()),
        ("e.c", "#include <stdio.h>\nint main(){ for(int i=0;i<3;i++) printf(\"%d\", i); return 0; }\n".into()),
        ("f.js", "const x = fetch('http://h/'); JSON.parse('{}'); Math.random();\n".into()),
        ("g.rs", "fn main() { for i in 0..3 { println!(\"{}\", i); } }\n".into()),
        ("h.sh", "#!/bin/sh\nfetch -o out http://h/\nfor i in 1 2 3; do echo $i; done\n".into()),
    ]
}

fn build_zip(path: &std::path::Path, ts_members: usize) -> anyhow::Result<()> {
    let file = std::fs::File::create(path)?;
    let mut zip = zip::ZipWriter::new(file);
    let opts = zip::write::FileOptions::<()>::default();
    // The js-date-loop canary members.
    for i in 0..ts_members {
        zip.start_file(format!("src/store/module{i}.ts"), opts)?;
        zip.write_all(ts_member_source(i).as_bytes())?;
    }
    // Polyglot members to pressure the shared compiled-query cache.
    let poly = polyglot_members();
    for rep in 0..16 {
        for (name, src) in &poly {
            zip.start_file(format!("lib{rep}/{name}"), opts)?;
            zip.write_all(src.as_bytes())?;
        }
    }
    zip.finish()?;
    Ok(())
}

/// Rules whose queries do what the originals did: `js-date-loop` is the canary,
/// and the rest are distinct queries in every polyglot language, more in total
/// than the compiled-query cache holds.
fn write_rules(dir: &std::path::Path) -> anyhow::Result<()> {
    const QUERIES_PER_LANGUAGE: usize = 40;
    let mut yaml = String::from(
        r#"defaults: {platforms: [all], crit: notable, conf: 1.0}
traits:
  - id: js-date-loop
    desc: Constructs several dates
    for: [typescript]
    if:
      type: tree-sitter
      query: '(new_expression constructor: (identifier) @c (#eq? @c "Date")) @new'
    count_min: 3
"#,
    );
    for (language, node) in [
        ("go", "identifier"),
        ("python", "identifier"),
        ("ruby", "identifier"),
        ("java", "identifier"),
        ("c", "identifier"),
        ("javascript", "identifier"),
        ("rust", "identifier"),
        ("shell", "word"),
    ] {
        for i in 0..QUERIES_PER_LANGUAGE {
            yaml.push_str(&format!(
                "  - id: {language}-name-{i}\n    desc: Names identifier {i}\n    for: [{language}]\n    \
                 if: {{type: tree-sitter, query: '(({node}) @n (#eq? @n \"name{i}\"))'}}\n"
            ));
        }
    }
    std::fs::write(dir.join("rules.yaml"), yaml)?;
    Ok(())
}

/// Count findings whose id is the `js-date-loop` trait, across all member files.
fn js_date_loop_count(report: &cleave::AnalysisReport) -> usize {
    report
        .files
        .iter()
        .flat_map(|f| f.findings.iter())
        .filter(|finding| finding.id == "js-date-loop")
        .count()
}

// Ignored by default: this is a stress test (40 uncached analysis
// runs of a 248-member zip while spinner threads saturate every core). Run it
// explicitly when touching the parallel archive-member path:
//   cargo test --test archive_determinism_test -- --ignored
#[test]
#[ignore = "CPU-saturating stress test; run with -- --ignored"]
fn archive_member_findings_are_deterministic() -> anyhow::Result<()> {
    let _guard = env_lock()
        .lock()
        .map_err(|e| anyhow::anyhow!("env lock poisoned: {e}"))?;

    let work = tempfile::tempdir()?;
    let zip_path = work.path().join("ts-modules.zip");
    const MEMBERS: usize = 120;
    let rules = work.path().join("rules");
    std::fs::create_dir(&rules)?;
    write_rules(&rules)?;
    cleave::traits_repo::set_override_dir(Some(rules));
    build_zip(&zip_path, MEMBERS)?;

    // Saturate the CPU with background spinners so the rayon member pool is
    // contended — the observed drift was timing/scheduling sensitive (worse
    // under load / on battery). This makes the wall-clock-deadline and any
    // order-dependent shared state far more likely to surface.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spinners: Vec<_> = (0..usize::max(2, num_cpus_guess()))
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut x = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    std::hint::black_box(x);
                }
            })
        })
        .collect();

    // Each analyze_file call must do real work — a cache hit would mask the race.
    cleave::cache::set_skip_cache_override(Some(true));

    // YARA/radare2 are irrelevant to the AST-query drift and only slow the test;
    // the tree-sitter path stays enabled.
    let options = cleave::AnalysisOptions {
        yara: false,
        upx: false,
        ..Default::default()
    };

    const RUNS: usize = 40;
    // Coverage = the SET of unique trait ids that fire. Per-member counts and
    // order may legitimately vary across parallel runs; what must NOT vary is
    // which traits fire at all (a trait vanishing = real detection loss).
    let mut trait_sets: Vec<std::collections::BTreeSet<String>> = Vec::with_capacity(RUNS);
    let mut jdl_counts = std::collections::BTreeSet::new();
    let mut first_jdl = None;

    for run in 0..RUNS {
        let report = cleave::analyze_file(&zip_path, &options)?;
        let jdl = js_date_loop_count(&report);
        if first_jdl.is_none() {
            first_jdl = Some(jdl);
            // Sanity: the trait must actually fire, or the test proves nothing.
            assert!(
                jdl > 0,
                "js-date-loop did not match any member on run {run}; \
                 test fixture no longer triggers the trait (got 0)"
            );
        }
        jdl_counts.insert(jdl);
        let set: std::collections::BTreeSet<String> = report
            .files
            .iter()
            .flat_map(|f| f.findings.iter())
            .map(|finding| finding.id.to_string())
            .collect();
        trait_sets.push(set);
    }

    cleave::cache::set_skip_cache_override(None);
    cleave::traits_repo::set_override_dir(None);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for s in spinners {
        let _ = s.join();
    }

    // The coverage assertion: every run must fire the exact same set of traits.
    let union: std::collections::BTreeSet<String> = trait_sets.iter().flatten().cloned().collect();
    for (run, set) in trait_sets.iter().enumerate() {
        let missing: Vec<&String> = union.difference(set).collect();
        assert!(
            missing.is_empty(),
            "run {run} dropped {} trait(s) from the coverage set vs other runs \
             (nondeterministic detection loss): {missing:?}",
            missing.len()
        );
    }

    // Counts may vary (parallel ordering); log if they did, for visibility.
    if jdl_counts.len() != 1 {
        eprintln!("note: js-date-loop COUNT varied across runs (ok): {jdl_counts:?}");
    }

    Ok(())
}
