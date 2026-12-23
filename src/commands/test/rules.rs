//! Test and debug composite rules against sample files.
//!
//! This module provides the `test-rules` command implementation, which evaluates
//! specified rules against a target file and shows detailed evaluation traces.
//!
//! This command uses the exact same evaluation path as production: YARA pre-scan
//! followed by trait/composite evaluation with inline YARA results. The only
//! difference is the addition of debug tracing via `DebugCollector`.

use crate::analysis_context::AnalysisContext;
use crate::analyzers::{FileTypeExt, detect_file_type};
use crate::commands::shared::{dev_engine, find_rules_in_directory, find_similar_rules};
use crate::commands::test::{build_test_capability_mapper, evaluation_data, prepare_test_analysis};
use crate::yara_engine::YaraEngine;
use crate::{cli, composite_rules, process_yara_result, test_rules};
use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

/// Test and debug composite rules against a sample file.
///
/// This function evaluates specified rules against a target file and provides
/// detailed diagnostics about why rules matched or didn't match.
///
/// # Arguments
///
/// * `target` - Path to the file to analyze
/// * `rules` - Comma-separated list of rule IDs to test
/// * `disabled` - Components `--disable` turned off (UPX unpacking applies here)
/// * `platforms` - Platform filters for rule evaluation
/// * `min_hostile_precision` - Minimum precision for hostile rules
/// * `min_suspicious_precision` - Minimum precision for suspicious rules
///
/// # Returns
///
/// A formatted string containing the debug output showing rule evaluation results,
/// condition traces, and evidence.
pub fn run(
    target: &str,
    rules: &str,
    disabled: &cli::DisabledComponents,
    platforms: Vec<composite_rules::Platform>,
    min_hostile_precision: f32,
    min_suspicious_precision: f32,
) -> Result<String> {
    let path = Path::new(target);
    if !path.exists() {
        anyhow::bail!("File does not exist: {}", target);
    }

    eprintln!("Analyzing: {}", target);

    // Parse rule IDs, stripping trailing slashes
    let rule_ids: Vec<String> = rules
        .split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .collect();
    eprintln!("Debugging {} rule(s): {:?}", rule_ids.len(), rule_ids);

    // Detect file type
    let file_type = detect_file_type(path)?;
    eprintln!("Detected file type: {:?}", file_type);

    // Load capability mapper with full validation (test-rules is a developer command).
    // Honor CLEAVE_SKIP_TRAITS the same way test-match does for faster focused runs.
    let engine = dev_engine(
        build_test_capability_mapper(
            platforms.clone(),
            min_hostile_precision,
            min_suspicious_precision,
        )?,
        disabled,
    );
    let capability_mapper = engine.rules();

    // Load YARA engine to match production path exactly
    let mut yara_engine = YaraEngine::new();
    let (builtin_count, _third_party_count) = yara_engine.load_all_rules(false);
    let yara_loaded = builtin_count > 0 && yara_engine.is_loaded();

    let mut prepared = prepare_test_analysis(path, file_type, &engine)?;
    if prepared.is_fat_macho {
        eprintln!(
            "Note: FAT binary with {} architectures, evaluating full file",
            prepared.arch_count.unwrap_or(0)
        );
    }

    // Run YARA scan on preferred arch slice (matching production behavior)
    // This gives us inline YARA results for traits with `type: yara` conditions
    // Same buckets a production scan of this type loads.
    let file_type_filter = prepared.file_type.yara_filetypes();

    let inline_yara: HashMap<String, Vec<crate::types::Evidence>> = if yara_loaded {
        let yara_result = yara_engine.scan_bytes(
            &prepared.preferred_binary_data,
            Some(file_type_filter.as_slice()),
        );
        process_yara_result(&mut prepared.report, Some(yara_result), Some(&yara_engine))
    } else {
        HashMap::new()
    };

    // Evaluate traits against the binary data.
    // For FAT binaries, we use the full file so string offsets are file-relative.
    let inline_yara_ref = if inline_yara.is_empty() {
        None
    } else {
        Some(&inline_yara)
    };
    let eval_data = evaluation_data(
        &prepared.full_data,
        &prepared.preferred_binary_data,
        prepared.is_fat_macho,
    );
    // One parse of the evaluated bytes serves the evaluation and the debugger.
    let ctx = AnalysisContext::open_with(engine.filefacts_options(), path, eval_data);
    capability_mapper.evaluate_and_merge_findings_with_precomputed(
        &mut prepared.report,
        eval_data,
        crate::capabilities::AnalysisBorrow::with_filefacts(None, Some(&ctx)),
        inline_yara_ref,
        None,
        None,
        None,
    );

    // Create debugger and debug each rule
    // Pass platforms from CLI for consistency with production evaluation
    // Pass inline_yara so debug evaluation uses the exact same context as production
    // For FAT binaries, use full file so string offsets are file-relative
    let debugger = test_rules::RuleDebugger::with_parsed(
        capability_mapper,
        &prepared.report,
        eval_data,
        platforms.clone(),
        inline_yara_ref,
        ctx.parsed,
    );

    let mut results = Vec::new();
    for rule_id in &rule_ids {
        // First try exact match
        if let Some(result) = debugger.debug_rule(rule_id) {
            results.push(result);
        } else {
            // Check if this is a directory prefix - find all rules under it
            let rules_in_dir = find_rules_in_directory(capability_mapper, rule_id);
            if !rules_in_dir.is_empty() {
                eprintln!(
                    "Warning: Rule '{}' not found, but found {} rules in directory:",
                    rule_id,
                    rules_in_dir.len()
                );
                for r in &rules_in_dir {
                    eprintln!("    - {}", r);
                }
                // Debug each rule in the directory
                for sub_rule_id in &rules_in_dir {
                    if let Some(result) = debugger.debug_rule(sub_rule_id) {
                        results.push(result);
                    }
                }
            } else {
                eprintln!("Warning: Rule '{}' not found", rule_id);
                // Search for similar rules
                let similar = find_similar_rules(capability_mapper, rule_id);
                if !similar.is_empty() {
                    eprintln!("  Did you mean one of:");
                    for s in similar.iter().take(5) {
                        eprintln!("    - {}", s);
                    }
                }
            }
        }
    }

    // The verdict is what a production analysis of the target emits; the
    // trace above only explains it. A scan analyzes each decoded payload
    // (a string table, a base64 blob, an overlay) and each archive member as
    // its own file, and runs container passes the trace re-creates from the
    // same code, but only the scan decides. Deriving the verdict from the
    // scan is what keeps test-rules from ever disagreeing with it. That scan
    // needs the YARA rules too: without them no `type: yara` rule ever fires,
    // and each one reads NOT MATCHED on a file it matches.
    let options = crate::AnalysisOptions {
        platforms,
        ..Default::default()
    };
    let engine = crate::Engine::new(
        capability_mapper.clone(),
        yara_loaded.then(|| Arc::new(yara_engine)),
        engine.settings().clone(),
    );
    match crate::pipeline::analyze_file_with_engine(path, &options, &engine, None, None) {
        Ok(full) => {
            for result in &mut results {
                result.production = Some(production(&full, &result.rule_id));
            }
        }
        Err(error) => eprintln!("Warning: production analysis failed: {error:#}"),
    }

    // Format and return output
    Ok(test_rules::format_debug_output(&results))
}

/// What `report`, a production analysis, emitted for `rule_id`: whether the
/// top-level file did, and each nested file that did, with the criticality it
/// got there.
fn production(report: &crate::types::AnalysisReport, rule_id: &str) -> test_rules::Production {
    test_rules::Production {
        root: report.findings.iter().any(|f| f.id.as_str() == rule_id),
        leaves: report
            .files
            .iter()
            .filter(|file| file.path != report.target.path)
            .filter_map(|file| {
                let finding = file.findings.iter().find(|f| f.id.as_str() == rule_id)?;
                Some(format!(
                    "{} ({})",
                    file.path,
                    format!("{:?}", finding.crit).to_lowercase()
                ))
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::production;
    use crate::types::{AnalysisReport, Criticality, FileAnalysis, Finding, TargetInfo};

    fn finding(id: &str, crit: Criticality) -> Finding {
        Finding {
            id: id.to_string().into(),
            crit,
            ..Default::default()
        }
    }

    /// Only nested files that emitted the rule are listed, with their
    /// criticality; the root's own record is not a leaf, and a rule only a
    /// leaf emits is not the root's.
    #[test]
    fn production_lists_only_emitting_leaves() {
        let mut report = AnalysisReport::new(TargetInfo {
            path: "a.js".into(),
            file_type: "javascript".into(),
            size_bytes: 1,
            sha256: String::new(),
            architectures: None,
        });
        let rule = "fixture/leaf::rule";
        report.files = vec![
            FileAnalysis {
                path: "a.js".into(),
                findings: vec![finding(rule, Criticality::Hostile)],
                ..Default::default()
            },
            FileAnalysis {
                path: "a.js##js-constant-string-table@0x0".into(),
                findings: vec![finding(rule, Criticality::Hostile)],
                ..Default::default()
            },
            FileAnalysis {
                path: "a.js##base64@0x40".into(),
                findings: vec![finding("fixture/leaf::other", Criticality::Notable)],
                ..Default::default()
            },
        ];
        let found = production(&report, rule);
        assert!(!found.root);
        assert_eq!(
            found.leaves,
            vec!["a.js##js-constant-string-table@0x0 (hostile)".to_string()]
        );
        report.findings.push(finding(rule, Criticality::Hostile));
        assert!(production(&report, rule).root);
        assert_eq!(
            production(&report, "fixture/leaf::absent"),
            Default::default()
        );
    }
}
