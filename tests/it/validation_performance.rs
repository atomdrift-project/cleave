//! Regression from the VSIX investigation: the original table query enumerated
//! unrelated sibling pairs. Compare its real query with the fixed definition.
use serde_json::{Value, json};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// Validators these miniature bundles do not satisfy and do not test: the
/// repository-wide allowlist's rules are absent, and `fixed-alias` is the
/// real fixed query, longer than `long-query` admits for a new rule.
const EXCLUDED: &str = "stale-ft-cap,long-query";

fn write_fixture(path: &std::path::Path, source: &str) {
    use std::io::Write;
    let compressed = std::path::PathBuf::from(format!("{}.xz", path.display()));
    if source.len() > 20 * 1024 {
        let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
        encoder.write_all(source.as_bytes()).unwrap();
        std::fs::write(&compressed, encoder.finish().unwrap()).unwrap();
        if path.exists() {
            std::fs::remove_file(path).unwrap();
        }
    } else {
        std::fs::write(path, source).unwrap();
        if compressed.exists() {
            std::fs::remove_file(compressed).unwrap();
        }
    }
}

/// Exercise the CLI, disk cache and real query work together. Comparing runs
/// on the same fixture avoids a machine-specific elapsed-time threshold.
#[test]
fn unchanged_validation_is_ten_times_faster_after_a_yaml_addition() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let rules = root.join("rules");
    for sub in [
        "testdata/hostile",
        "testdata/suspicious",
        "testdata/notable",
        "testdata/baseline/performance",
        "metadata/lang/source/shape",
    ] {
        std::fs::create_dir_all(rules.join(sub)).unwrap();
    }
    let traits: Vec<_> = (0..24).map(|i| json!({
        "id": format!("numeric-expression-{i}"),
        "desc": format!("Numeric expression cost probe {i}"),
        "count_min": 2,
        "if": {"type": "tree-sitter", "language": "javascript", "query": format!(
            "((binary_expression left: (number) @left right: (number) @right) (#eq? @left \"1\") (#match? @right \"^([0-9]+|probe{i})$\"))")}
    })).collect();
    let bundle = json!({"defaults": {
        "for": ["javascript"], "platforms": ["unix", "windows"], "crit": "baseline", "conf": 0.9
    }, "traits": traits});
    std::fs::write(
        rules.join("metadata/lang/source/shape/cost.yaml"),
        serde_json::to_vec(&bundle).unwrap(),
    )
    .unwrap();
    for fixture in 0..32 {
        let source: String = (0..4000)
            .map(|i| format!("const v{i}=1+{};\n", i + fixture))
            .collect();
        write_fixture(
            &rules.join(format!("testdata/baseline/performance/cost-{fixture}.js")),
            &source,
        );
    }
    let measured = |threshold: &str| -> (Output, Duration) {
        let started = Instant::now();
        let output = run(root, threshold, &["--exclude", EXCLUDED]);
        (output, started.elapsed())
    };
    let (initial, _) = measured("60000");
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    std::fs::write(
        rules.join("metadata/lang/source/shape/added.yaml"),
        r#"
defaults:
  for: [javascript]
  platforms: [unix, windows]
  crit: baseline
traits:
  - id: added-marker
    desc: Added JavaScript marker
    if: {type: text, substr: added_validation_marker}
"#,
    )
    .unwrap();

    // Cover a passing result and a performance rejection. Replaying a failure
    // must preserve its diagnostics and exit status, never turn it into a pass.
    for threshold in ["60000", "0"] {
        let (changed, changed_time) = measured(threshold);
        assert_eq!(
            changed.status.success(),
            threshold != "0",
            "{}",
            String::from_utf8_lossy(&changed.stderr)
        );
        let mut times = Vec::new();
        for _ in 0..3 {
            let (unchanged, elapsed) = measured(threshold);
            assert_eq!(unchanged.status.code(), changed.status.code());
            assert_eq!(unchanged.stdout, changed.stdout);
            let diagnostics = |output: &Output| {
                let stderr = String::from_utf8_lossy(&output.stderr);
                stderr
                    .find("validation failed:")
                    .map(|start| stderr[start..].to_owned())
            };
            assert_eq!(diagnostics(&unchanged), diagnostics(&changed));
            times.push(elapsed);
        }
        times.sort();
        let unchanged_time = times[1];
        eprintln!(
            "threshold={threshold}: changed={changed_time:?}, unchanged median={unchanged_time:?}"
        );
        assert!(
            unchanged_time * 10 <= changed_time,
            "unchanged validation must be at least 10x faster: changed={changed_time:?}, unchanged={unchanged_time:?}\n{}",
            String::from_utf8_lossy(&changed.stderr)
        );
    }
    // A changed rule must invalidate even a cached rejection; surface its
    // new YAML error instead of replaying the previous performance diagnosis.
    std::fs::write(
        rules.join("metadata/lang/source/shape/added.yaml"),
        "traits: [}",
    )
    .unwrap();
    let invalid = measured("0").0;
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("Failed to load traits"));
}

fn run(root: &std::path::Path, threshold: &str, extra: &[&str]) -> Output {
    static INVOCATION: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let invocation = INVOCATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Command::new(env!("CARGO_BIN_EXE_cleave"))
        .env(
            "CODEX_TOOL_CALL_ID",
            format!("validation-test-{invocation}"),
        )
        .env_remove("CLEAVE_SKIP_CACHE")
        .env_remove("CLEAVE_SKIP_MAPPER_CACHE")
        .env_remove("CLEAVE_SKIP_CLEAN_MARK")
        .env_remove("CLEAVE_TRAIT_TIMING")
        .env_remove("CLEAVE_PHASE_STATS")
        .env("CLEAVE_CACHE_DIR", root.join("cache"))
        .env("CLEAVE_RAYON_THREADS", "4")
        .env("CLEAVE_VALIDATE_SOFT", "0")
        .env("RUST_LOG", "error")
        .env("CLEAVE_NO_UPDATE_CHECK", "1")
        .args(["--slow-rule-ms", threshold, "--traits-dir"])
        .arg(root.join("rules"))
        .arg("validate")
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn original_slow_query_is_a_soft_outlier_and_fixed_queries_pass() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let rules = root.join("rules");
    for sub in [
        "testdata/hostile",
        "testdata/suspicious",
        "testdata/notable",
        "testdata/notable/performance",
        "objectives/impact/dos/resource",
    ] {
        std::fs::create_dir_all(rules.join(sub)).unwrap();
    }
    let queries: std::collections::BTreeMap<String, String> =
        serde_json::from_str(include_str!("../fixtures/rule-performance/queries.json")).unwrap();
    let traits: Vec<Value> = queries
        .into_iter()
        .map(|(id, query)| {
            json!({
                "id": id, "desc": format!("Cost regression for {id}"), "count_min": 3,
                "if": {"type":"tree-sitter", "language":"javascript", "query":query}
            })
        })
        .collect();
    let mut bundle = json!({"defaults":{
        "for":["javascript"], "platforms":["unix","windows"], "crit":"notable", "conf":0.95
    }, "traits":traits});
    let rule_file = rules.join("objectives/impact/dos/resource/queries.yaml");
    std::fs::write(&rule_file, serde_json::to_vec(&bundle).unwrap()).unwrap();
    let properties = (0..150)
        .map(|i| format!("p{i}:{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let source = format!(
        "var alias=String.fromCharCode; const table={{{properties}}};\nfor(var i=0;i<1;i++){{output+=String(bytes[i]^1);}}\n/*{}*/\n",
        "fixture ".repeat(600)
    );
    write_fixture(
        &rules.join("testdata/notable/performance/wide-object.js"),
        &source,
    );

    // The miniature bundle omits the repository-wide allowlist's rules.
    let strict = run(root, "60000", &["--exclude", EXCLUDED]);
    let errors = String::from_utf8_lossy(&strict.stderr);
    assert!(!strict.status.success(), "{errors}");
    assert!(
        errors.contains("::old-tables'") && errors.contains("extreme outlier"),
        "{errors}"
    );
    assert!(
        !errors.contains("rule 'objectives/impact/dos/resource::fixed-"),
        "{errors}"
    );
    assert!(
        !errors.contains("exhausted its CPU budget"),
        "must fail by relative cost before the safety deadline: {errors}"
    );

    // Confirmation samples cannot waive the original whole-rule deadline.
    let absolute = run(root, "1", &["--exclude", EXCLUDED]);
    let absolute_errors = String::from_utf8_lossy(&absolute.stderr);
    assert!(
        !absolute.status.success() && absolute_errors.contains("slow-rule threshold 1ms"),
        "{absolute_errors}"
    );

    let soft = run(root, "60000", &["--exclude", EXCLUDED, "--soft"]);
    let errors = String::from_utf8_lossy(&soft.stderr);
    assert!(soft.status.success(), "{errors}");
    assert!(
        errors.contains("extreme outlier") && errors.contains("::old-tables'"),
        "{errors}"
    );

    let excluded = run(
        root,
        "60000",
        &["--exclude", "stale-ft-cap,long-query,rule-performance"],
    );
    assert!(
        excluded.status.success(),
        "{}",
        String::from_utf8_lossy(&excluded.stderr)
    );

    // A safety cutoff is still a soft performance issue, even if the caller
    // raises the ordinary slow-rule ceiling above the query's CPU budget.
    #[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
    {
        let wide = (0..1500)
            .map(|i| format!("p{i}:{i}"))
            .collect::<Vec<_>>()
            .join(",");
        write_fixture(
            &rules.join("testdata/notable/performance/wide-object.js"),
            &format!(
                "var alias=String.fromCharCode; const table={{{wide}}}; for(var i=0;i<1;i++){{output+=String(bytes[i]^1);}}"
            ),
        );
        let bounded = run(root, "60000", &["--exclude", EXCLUDED]);
        let errors = String::from_utf8_lossy(&bounded.stderr);
        assert!(
            !bounded.status.success() && errors.contains("AST query exhausted its"),
            "{errors}"
        );
        let bounded_soft = run(root, "60000", &["--exclude", EXCLUDED, "--soft"]);
        let errors = String::from_utf8_lossy(&bounded_soft.stderr);
        assert!(
            bounded_soft.status.success() && errors.contains("AST query exhausted its"),
            "budget exhaustion must remain advisory in soft mode: {errors}"
        );
        write_fixture(
            &rules.join("testdata/notable/performance/wide-object.js"),
            &source,
        );
    }

    // Keep the fixed queries and all peers. They must pass, and a cached pass
    // at this threshold must not mask a subsequent stricter threshold.
    bundle["traits"]
        .as_array_mut()
        .unwrap()
        .retain(|t| !t["id"].as_str().unwrap().starts_with("old-"));
    std::fs::write(&rule_file, serde_json::to_vec(&bundle).unwrap()).unwrap();
    let fixed = run(root, "60000", &["--exclude", EXCLUDED]);
    assert!(
        fixed.status.success(),
        "{}",
        String::from_utf8_lossy(&fixed.stderr)
    );
    let tighter = run(root, "0", &["--exclude", EXCLUDED]);
    let errors = String::from_utf8_lossy(&tighter.stderr);
    assert!(
        !tighter.status.success() && errors.contains("slow-rule threshold 0ms"),
        "{errors}"
    );
    let tighter_soft = run(root, "0", &["--exclude", EXCLUDED, "--soft"]);
    let errors = String::from_utf8_lossy(&tighter_soft.stderr);
    assert!(
        tighter_soft.status.success() && errors.contains("slow-rule threshold 0ms"),
        "the whole-rule deadline must remain advisory in soft mode: {errors}"
    );
}

/// Sharing a compiled query's mutable regex cache pool made identical tiny
/// queries appear hundreds of times slower at random under parallel validation.
#[test]
fn parallel_identical_queries_do_not_become_relative_cost_outliers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let rules = root.join("rules");
    let shape = rules.join("metadata/lang/source/shape");
    std::fs::create_dir_all(&shape).unwrap();
    let fixtures = rules.join("testdata/notable/performance");
    std::fs::create_dir_all(&fixtures).unwrap();
    let traits: Vec<_> = (0..12).map(|i| json!({
        "id":format!("identical-{i}"), "desc":format!("Identical shell query {i}"),
        "if":{"type":"tree-sitter", "language":"shell", "query":format!(
            "((command_name (word) @word) (#match? @word \"^(printf|echo|cat)$\")) ; instance {i}\n")}
    })).collect();
    std::fs::write(
        shape.join("queries.yaml"),
        serde_json::to_vec(&json!({
            "defaults":{"for":["shell"],"platforms":["unix"],"crit":"notable","conf":1.0},
            "traits":traits
        }))
        .unwrap(),
    )
    .unwrap();
    for i in 0..32 {
        std::fs::write(
            fixtures.join(format!("input-{i:02}.sh")),
            "echo ready | cat\n",
        )
        .unwrap();
    }
    for _ in 0..3 {
        let result = run(root, "4000", &["--exclude", EXCLUDED]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("notable 32/32"));
    }
}
