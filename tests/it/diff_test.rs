//! End-to-end tests for `cleave diff`. Exercises the full pipeline
//! (analyze cache → scope diffs → envelope) against on-disk fixtures.
//!
//! All assertions are bundled into two `#[test]` functions so the heavy
//! analysis work — analyzing ELF and Mach-O fixtures — runs once per
//! test binary instead of being repeated across separate test processes.
#![allow(clippy::expect_used)]

use std::path::Path;

use cleave::AnalysisOptions;
use cleave::diff::{DEFAULT_LIMIT_CHANGES, ScopeMask, diff_paths};
use cleave::types::FileStatus;

const ELF: &str = "tests/fixtures/test.elf";
const MACHO: &str = "tests/fixtures/test.macho";

fn options() -> AnalysisOptions {
    AnalysisOptions {
        // Speed up the test: skip YARA and r2 — the diff cares about traits,
        // metrics, kv, symbols, strings, sections, none of which require YARA.
        yara: false,
        ..AnalysisOptions::default()
    }
}

#[test]
fn diff_same_file_has_zero_roc() {
    // ── benign self-diff hides ordinary unchanged files ──
    let benign = tempfile::Builder::new()
        .suffix(".json")
        .tempfile()
        .expect("create benign probe file");
    std::fs::write(benign.path(), br#"{"name":"probe","version":"1.0.0"}"#)
        .expect("write benign probe file");
    let benign_report = diff_paths(
        benign.path(),
        benign.path(),
        &options(),
        ScopeMask::all(),
        DEFAULT_LIMIT_CHANGES,
    )
    .expect("benign self-diff should succeed");

    let benign_diff = benign_report.diff.expect("diff should be present");
    assert_eq!(benign_diff.summary.files_added, 0);
    assert_eq!(benign_diff.summary.files_removed, 0);
    assert_eq!(benign_diff.summary.files_changed, 0);
    assert_eq!(benign_diff.summary.files_unchanged, 1);
    assert_eq!(benign_diff.summary.overall_roc, 0.0);
    // Ordinary unchanged files carry no hostile formula and are filtered out
    // of the visible files list.
    assert!(benign_diff.files.is_empty());

    // ── ELF fixture self-diff has zero ROC; hostile fixtures stay visible ──
    if !Path::new(ELF).exists() {
        crate::support::skip_missing(&format!("diff_same_file_has_zero_roc: {ELF}"));
        return;
    }
    let report = diff_paths(
        Path::new(ELF),
        Path::new(ELF),
        &options(),
        ScopeMask::all(),
        DEFAULT_LIMIT_CHANGES,
    )
    .expect("diff should succeed");

    let diff = report.diff.expect("diff should be present");
    assert_eq!(diff.summary.files_added, 0);
    assert_eq!(diff.summary.files_removed, 0);
    assert_eq!(diff.summary.files_changed, 0);
    assert!(diff.summary.files_unchanged >= 1);
    assert_eq!(diff.summary.overall_roc, 0.0);
    // `test.elf` is a real LD_PRELOAD rootkit; `visible_diff_file` preserves
    // unchanged files that carry a hostile behavioral formula, so any visible
    // entry here must be unchanged with identical old/new formulas.
    for entry in &diff.files {
        assert_eq!(entry.status, FileStatus::Unchanged);
        assert!(entry.old_formula.is_some());
        assert_eq!(entry.old_formula, entry.new_formula);
    }
}

/// Combined assertions for ELF-vs-Mach-O diff behavior.
///
/// Bundled into one test so the underlying file analyses (which dominate
/// runtime) happen once per test process instead of three times.
#[test]
fn diff_elf_vs_macho_behavior() {
    if !Path::new(ELF).exists() || !Path::new(MACHO).exists() {
        crate::support::skip_missing(&format!("diff_elf_vs_macho_behavior: {ELF} / {MACHO}"));
        return;
    }
    // ── changes are detected at top level ──
    let full = diff_paths(
        Path::new(ELF),
        Path::new(MACHO),
        &options(),
        ScopeMask::all(),
        DEFAULT_LIMIT_CHANGES,
    )
    .expect("full-scope diff should succeed");
    let full_diff = full.diff.expect("diff should be present");
    // Two single-file inputs canonicalize their root path so they pair —
    // even when the filenames differ. ELF vs Mach-O thus shows up as a
    // single CHANGED entry with substantial scope churn, not add+remove.
    assert_eq!(full_diff.summary.files_changed, 1);
    assert_eq!(full_diff.summary.files_added, 0);
    assert_eq!(full_diff.summary.files_removed, 0);
    assert!(full_diff.summary.overall_roc > 0.0);
    assert_eq!(full_diff.files.len(), 1);
    assert_eq!(full_diff.files[0].status, FileStatus::Changed);

    // ── scope filter excludes other scopes ──
    let strings_mask = ScopeMask::parse("strings").expect("parse");
    let scoped = diff_paths(
        Path::new(ELF),
        Path::new(MACHO),
        &options(),
        strings_mask,
        DEFAULT_LIMIT_CHANGES,
    )
    .expect("strings-scope diff should succeed");
    let scoped_diff = scoped.diff.expect("diff should be present");
    assert!(
        scoped_diff.scopes.strings.is_some(),
        "strings scope should be included"
    );
    assert!(
        scoped_diff.scopes.traits.is_none(),
        "traits should be excluded"
    );
    assert!(
        scoped_diff.scopes.metrics.is_none(),
        "metrics should be excluded"
    );
    assert!(scoped_diff.scopes.kv.is_none(), "value should be excluded");
    assert!(
        scoped_diff.scopes.symbols.is_none(),
        "symbols should be excluded"
    );
    assert!(
        scoped_diff.scopes.sections.is_none(),
        "sections should be excluded"
    );
    for entry in &scoped_diff.files {
        assert!(
            entry.scopes.traits.is_none() && entry.scopes.metrics.is_none(),
            "per-file scopes outside the mask should be absent"
        );
    }

    // ── limit caps visible change lists ──
    let limit = 3;
    let limited = diff_paths(
        Path::new(ELF),
        Path::new(MACHO),
        &options(),
        ScopeMask::parse("strings").expect("parse"),
        limit,
    )
    .expect("limited diff should succeed");
    let limited_diff = limited.diff.expect("diff should be present");
    if let Some(strings) = limited_diff.scopes.strings {
        assert!(strings.added.len() <= limit);
        assert!(strings.removed.len() <= limit);
        if strings.truncated {
            assert!(strings.old_count > 0 || strings.new_count > 0);
        }
    }
}
