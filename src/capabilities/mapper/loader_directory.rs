//! Directory-based YAML file loading for capability mapper.
//!
//! This module handles loading capability definitions from a directory of YAML files,
//! performing comprehensive validation and building optimized indexes for fast evaluation.
//! This is the primary loading method used in production.
//!
//! The trait-rule linter that full validation runs lives in `load_validators`.

use crate::capabilities::error_formatting::enhance_yaml_error;
use crate::capabilities::models::TraitMappings;
use crate::capabilities::parsing::{
    apply_composite_defaults, apply_trait_defaults, autoprefix_trait_refs,
};
use crate::capabilities::precision::{
    precalculate_all_composite_precisions, validate_hostile_composite_precision,
    validate_hostile_trait_precision,
};
#[cfg(feature = "lint")]
use crate::capabilities::validation::{find_redundant_explicit_defaults, find_should_use_defaults};
use crate::compiled_rules::SkippedFile;
use crate::composite_rules::{CompositeTrait, Condition, Platform, TraitDefinition};
use crate::validation_controls::ValidationIssues;
use anyhow::{Context, Result};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The validator an unknown field or type is reported under.
pub(super) const UNKNOWN_FEATURE: &str = "unknown-rule-feature";

/// Whether a trait file failed to parse only because it uses a field or type
/// this build does not know. A condition is an untagged enum, for which serde
/// says no more than that no variant matched.
fn names_unknown_feature(error: &str) -> bool {
    [
        "unknown field",
        "unknown variant",
        "did not match any variant",
    ]
    .iter()
    .any(|message| error.contains(message))
}

/// Say at analysis time which trait files were left out. The rest still load
/// and run.
///
/// A malformed file is a fault in the rules, and is printed. One that uses a
/// feature this build does not know is what every rule pack becomes once the
/// language moves on; the user can do nothing about it on each run, so it is
/// only logged, and `cleave validate` reports it.
fn report_skipped(skipped: &[SkippedFile]) {
    let (unknown, malformed): (Vec<_>, Vec<_>) = skipped.iter().partition(|file| file.unknown);
    if !unknown.is_empty() {
        tracing::info!(
            skipped_files = unknown.len(),
            "skipped trait files: they use rule features this build does not know"
        );
        for file in unknown {
            tracing::debug!(error = %file.error, "skipped trait file");
        }
    }
    if malformed.is_empty() {
        return;
    }
    tracing::warn!(
        skipped_files = malformed.len(),
        "skipped trait files: they are malformed"
    );
    eprintln!(
        "\n\u{26a0}\u{fe0f}  WARNING: skipped {} trait file(s) that could not be parsed; \
         their rules will not run.\n",
        malformed.len()
    );
    for file in malformed {
        eprintln!("   {}", file.error);
    }
    eprintln!();
}

fn push_parsing_warning(
    warnings: &mut crate::validation_controls::ValidationIssues,
    path_str: &str,
    warning: String,
) {
    if warning.starts_with("Unknown file type") {
        warnings.push_id("unknown-file-type", format!("{path_str}: {warning}"));
    } else if warning.starts_with(crate::capabilities::parsing::EMPTY_RESOLVED_FOR) {
        warnings.push_id("empty-file-type", format!("{path_str}: {warning}"));
    } else if warning.contains("for: [all] is not allowed") {
        warnings.push_id("for-all", format!("{path_str}: {warning}"));
    } else if warning.contains("Invalid criticality") {
        warnings.push_id("invalid-criticality", format!("{path_str}: {warning}"));
    } else if warning.starts_with("Invalid file type") {
        warnings.push_id("invalid-file-type", format!("{path_str}: {warning}"));
    } else if warning.contains("regex pattern exceeds") {
        let message = if warning.contains(" (in ") {
            warning
        } else {
            format!("{warning} (in {path_str})")
        };
        warnings.push_id("regex-length", message);
    } else if warning.contains("count_min with regex alternation") {
        let message = if warning.contains(" (in ") {
            warning
        } else {
            format!("{warning} (in {path_str})")
        };
        warnings.push_id("count-min-regex-alternation", message);
    } else if warning.contains("too many '|' symbols")
        || warning.contains("simple alphanumeric alternation chain")
    {
        let message = if warning.contains(" (in ") {
            warning
        } else {
            format!("{warning} (in {path_str})")
        };
        warnings.push_id("simple-alternation-chain", message);
    } else {
        warnings.push_legacy(warning);
    }
}

/// The merged trait set: every trait and composite, sorted by id, and the
/// file each was defined in.
pub(super) struct MergedRules {
    pub(super) trait_definitions: Vec<TraitDefinition>,
    pub(super) composite_rules: Vec<CompositeTrait>,
    /// Trait id to the file that defines it.
    #[cfg_attr(not(feature = "lint"), allow(dead_code))]
    pub(super) trait_source_files: HashMap<String, String>,
    /// Rule id to the file that defines it, for traits and composites alike.
    #[cfg_attr(not(feature = "lint"), allow(dead_code))]
    pub(super) rule_source_files: HashMap<String, String>,
}

/// The directory that prefixes the ids of the rules in `path`, or `None` at
/// the root: `traits/credential/java/traits.yaml` gives `credential/java`.
fn id_prefix(path: &Path, dir_path: &Path) -> Option<String> {
    let dir = path.strip_prefix(dir_path).ok()?.parent()?;
    Some(dir.to_string_lossy().replace('\\', "/")).filter(|dir| !dir.is_empty())
}

/// One parsed trait file, with its position in load order and the warnings
/// found in its text before parsing.
type ParsedFile = (usize, PathBuf, TraitMappings, Vec<String>);

/// Decide whether this load runs full validation, and the clean mark that
/// records a tree this build already validated clean.
fn resolve_full_validation(
    dir_path: &Path,
    enable_full_validation: bool,
    precision: Option<(f32, f32)>,
) -> (bool, Option<crate::traits_fingerprint::CleanMark>) {
    // A tree this build already validated clean skips the checks. The mark
    // is keyed on the tree's content, so an edited tree validates in full;
    // see `traits_fingerprint::CleanMark`.
    let clean_mark = enable_full_validation
        .then(|| crate::traits_fingerprint::CleanMark::for_traits(dir_path, precision))
        .flatten();
    let validated_clean = clean_mark
        .as_ref()
        .is_some_and(crate::traits_fingerprint::CleanMark::is_set);
    let enable_full_validation = enable_full_validation && !validated_clean;
    // Full validation is the linter; a build without it loads in fast mode.
    #[cfg(not(feature = "lint"))]
    let enable_full_validation = {
        if enable_full_validation {
            tracing::warn!(
                "full trait validation requested, but cleave was built without the `lint` feature; loading in fast mode"
            );
        }
        false
    };
    (enable_full_validation, clean_mark)
}

/// Every trait YAML file under `dir_path`, sorted by path.
fn find_trait_files(
    sources: &crate::rule_sources::RuleSources,
    dir_path: &Path,
) -> Result<Vec<PathBuf>> {
    // First, collect all YAML file paths
    tracing::trace!("Scanning directory for YAML files");
    let mut yaml_files: Vec<_> = sources
        .files()
        .iter()
        .filter(|file| crate::rule_sources::is_trait_file(&file.relative_path))
        .map(|file| dir_path.join(&file.relative_path))
        .collect();

    // Sort files deterministically by path string to ensure consistent loading order across OSes
    // Using string comparison instead of PathBuf comparison for true cross-platform consistency
    yaml_files.sort_unstable_by(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()));

    if yaml_files.is_empty() {
        anyhow::bail!("No YAML files found in {}", dir_path.display());
    }

    tracing::info!("Found {} YAML files to parse", yaml_files.len());
    Ok(yaml_files)
}

/// Parse every trait file in parallel. The results keep load order, with
/// files that failed to parse after all the rest.
fn parse_trait_files(
    sources: &crate::rule_sources::RuleSources,
    yaml_files: &[PathBuf],
    dir_path: &Path,
) -> Vec<Result<ParsedFile, SkippedFile>> {
    // Load all YAML files in parallel, preserving path for prefix calculation
    // Use indexed_map to preserve sorted order
    tracing::trace!("Parsing YAML files in parallel");
    let results: Vec<_> = yaml_files
        .par_iter()
        .enumerate()
        .map(|(idx, path)| {
            let skipped = |error: String, unknown: bool| SkippedFile {
                dir: id_prefix(path, dir_path).unwrap_or_default(),
                error,
                unknown,
            };
            let bytes = &path
                .strip_prefix(dir_path)
                .ok()
                .and_then(|relative| sources.file(relative))
                .ok_or_else(|| {
                    skipped(
                        format!("Missing snapshotted trait {}", path.display()),
                        false,
                    )
                })?
                .bytes;
            let content = String::from_utf8_lossy(bytes);

            // Check for meaningless YAML patterns before parsing
            let yaml_warnings = super::helpers::check_yaml_patterns(&content, path);

            let mappings: TraitMappings = crate::yaml::from_str(&content).map_err(|e| {
                let unknown = names_unknown_feature(&e.to_string());
                skipped(enhance_yaml_error(&e.into(), path, &content), unknown)
            })?;

            Ok::<_, SkippedFile>((idx, path.clone(), mappings, yaml_warnings))
        })
        .collect();

    // Sort results back to original order since par_iter doesn't preserve order
    let mut sorted_results: Vec<_> = results;
    sorted_results.sort_by_key(|r| match r {
        Ok((idx, _, _, _)) => *idx,
        Err(_) => usize::MAX,
    });
    tracing::trace!("Parsing complete");
    sorted_results
}

/// Merge the parsed files in load order into one trait set, collecting every
/// warning the files raise along the way.
///
/// Returns the merged rules, the warnings, and the files that failed to
/// parse.
fn merge_trait_files(
    parsed: Vec<Result<ParsedFile, SkippedFile>>,
    dir_path: &Path,
    enable_full_validation: bool,
    enable_precision_scoring: bool,
) -> Result<(MergedRules, ValidationIssues, Vec<SkippedFile>)> {
    // Merge all results, collecting errors to report all at once
    tracing::trace!("Merging trait definitions and composite rules");

    // Everything a file contributes that does not depend on the files
    // before it -- defaults, id prefixes, condition checks, per-trait
    // warnings, regex precompilation -- is prepared for all files at
    // once. The ordered pass below then does only what does: id conflicts
    // and the maps, replaying each file's warnings and first error at the
    // point the serial merge produced them.
    let prepared: Vec<Result<PreparedFile, SkippedFile>> = parsed
        .into_par_iter()
        .map(|result| {
            result.map(|(_idx, path, mappings, yaml_warnings)| {
                prepare_trait_file(
                    &path,
                    mappings,
                    yaml_warnings,
                    dir_path,
                    enable_full_validation,
                    enable_precision_scoring,
                )
            })
        })
        .collect();

    // Keep definitions in dense arrays during loading. The temporary ID maps
    // only need a slot number for duplicate detection and replacement.
    let (n_traits, n_rules) = prepared.iter().flatten().fold((0, 0), |(t, r), file| {
        (t + file.traits.len(), r + file.rules.len())
    });
    let mut trait_definitions: Vec<TraitDefinition> = Vec::with_capacity(n_traits);
    let mut composite_rules: Vec<CompositeTrait> = Vec::with_capacity(n_rules);
    let mut trait_slots = FxHashMap::with_capacity_and_hasher(n_traits, Default::default());
    let mut composite_slots = FxHashMap::with_capacity_and_hasher(n_rules, Default::default());
    let mut trait_source_files: HashMap<String, String> = HashMap::with_capacity(n_traits); // trait_id -> file_path
    let mut rule_source_files: HashMap<String, String> = HashMap::with_capacity(n_traits + n_rules); // rule_id -> file_path
    let mut warnings = crate::validation_controls::ValidationIssues::new();
    let mut skipped: Vec<SkippedFile> = Vec::new();

    for result in prepared {
        let file = match result {
            Ok(file) => file,
            Err(file) => {
                if file.unknown {
                    warnings.push_id(UNKNOWN_FEATURE, file.error.clone());
                }
                skipped.push(file);
                continue;
            }
        };
        let path = file.path;
        let path_str = path.display().to_string();
        // Collect YAML pattern warnings
        warnings.extend_legacy(file.yaml_warnings);
        for message in file.hoist {
            warnings.push_id("defaults-hoist", message);
        }

        for prepared_trait in file.traits {
            let PreparedTrait {
                def: trait_def,
                issues,
                precompiled,
            } = prepared_trait;
            issues.replay(&mut warnings);

            // Check for ID conflicts with previously loaded traits (cross-file duplicates)
            // Duplicate trait id — two atomic traits resolving to the same
            // `directory::id`. The second overwrites the first and every
            // reference resolves to whichever loaded last. This is never
            // acceptable: report it as an ungated hard error (cannot be
            // silenced via a validator override) so the tree is forced to
            // keep every id unique.
            let previous = trait_slots.get(&trait_def.id).copied();
            if previous.is_some() {
                let prior = trait_source_files
                    .get(&trait_def.id)
                    .map(std::string::String::as_str)
                    .unwrap_or("(already loaded)");
                warnings.push_id(
                        "duplicate-trait-id",
                        format!(
                            "Duplicate trait id '{}' — defined in both {} and {}; each directory::id must be unique",
                            trait_def.id,
                            prior,
                            path.display()
                        ),
                    );
            }

            // Check for ID conflicts with composite rules
            if let Some(slot) = composite_slots.remove(&trait_def.id) {
                warnings.push_legacy(format!(
                    "Rule ID '{}' defined as both trait and composite rule - trait will be used",
                    trait_def.id
                ));
                if let Some(comp_file) = rule_source_files.get(&trait_def.id) {
                    warnings.push_legacy(format!("  Trait: {}", path.display()));
                    warnings.push_legacy(format!("  Composite (will be replaced): {}", comp_file));
                }
                composite_rules.swap_remove(slot);
                if let Some(moved) = composite_rules.get(slot) {
                    composite_slots.insert(moved.id.clone(), slot);
                }
            }

            // Pre-compile regexes for this trait
            if let Err(e) = precompiled {
                return Err(anyhow::anyhow!(
                    "Failed to compile regex for trait '{}' in {:?}: {:#}",
                    trait_def.id,
                    path,
                    e
                ));
            }

            // Track source file for error reporting
            trait_source_files.insert(trait_def.id.clone(), path_str.clone());
            rule_source_files.insert(trait_def.id.clone(), path_str.clone());
            if let Some(slot) = previous {
                trait_definitions[slot] = trait_def;
            } else {
                trait_slots.insert(trait_def.id.clone(), trait_definitions.len());
                trait_definitions.push(trait_def);
            }
        }

        if let Some(error) = file.trait_failure {
            return Err(error);
        }

        // Add file path to file-type warnings, append others as-is
        for warning in file.trait_parsing_warnings {
            push_parsing_warning(&mut warnings, &path_str, warning);
        }

        for prepared_rule in file.rules {
            let PreparedRule { rule, precompiled } = prepared_rule;

            // Duplicate composite id — two composites resolving to the same
            // `directory::id`. Same hazard as duplicate atomic ids: the
            // second silently overwrites the first. Ungated hard error.
            let previous = composite_slots.get(&rule.id).copied();
            if previous.is_some() {
                let prior = rule_source_files
                    .get(&rule.id)
                    .map(std::string::String::as_str)
                    .unwrap_or("(already loaded)");
                warnings.push_id(
                        "duplicate-trait-id",
                        format!(
                            "Duplicate composite id '{}' — defined in both {} and {}; each directory::id must be unique",
                            rule.id,
                            prior,
                            path.display()
                        ),
                    );
            }

            // Check for ID conflicts with trait definitions
            if let Some(slot) = trait_slots.remove(&rule.id) {
                warnings.push_legacy(format!(
                        "Rule ID '{}' defined as both trait and composite rule - composite will be used",
                        rule.id
                    ));
                warnings.push_legacy("  Trait (will be replaced): (already loaded)".to_string());
                warnings.push_legacy(format!("  Composite: {}", path.display()));
                trait_definitions.swap_remove(slot);
                if let Some(moved) = trait_definitions.get(slot) {
                    trait_slots.insert(moved.id.clone(), slot);
                }
            }

            // Pre-compile regexes for this composite rule
            if let Err(e) = precompiled {
                return Err(anyhow::anyhow!(
                    "Failed to compile regex for composite '{}' in {:?}: {}",
                    rule.id,
                    path,
                    e
                ));
            }

            // Track source file for error reporting
            rule_source_files.insert(rule.id.clone(), path_str.clone());
            if let Some(slot) = previous {
                composite_rules[slot] = rule;
            } else {
                composite_slots.insert(rule.id.clone(), composite_rules.len());
                composite_rules.push(rule);
            }
        }

        // Add file path to file-type warnings, append others as-is
        for warning in file.rule_parsing_warnings {
            push_parsing_warning(&mut warnings, &path_str, warning);
        }
    }

    // Canonical order keeps on-disk mapper snapshots and evaluation on large
    // members independent of load order (including composite crediting and
    // interactions with `unless`).
    trait_definitions.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    composite_rules.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    Ok((
        MergedRules {
            trait_definitions,
            composite_rules,
            trait_source_files,
            rule_source_files,
        },
        warnings,
        skipped,
    ))
}

/// Fail the load on file types no rule may name: an empty `for:` always, and
/// one this build does not recognise when validating.
fn check_file_types(warnings: &ValidationIssues, enable_full_validation: bool) -> Result<()> {
    // Check for structurally invalid file types (empty for:) — always fatal.
    // Trait-level for: [none] is intentionally allowed to unset inherited defaults.
    let invalid_ft_errors: Vec<&crate::validation_controls::ValidationIssue> = warnings
        .iter()
        .filter(|w| w.validator_id == "invalid-file-type")
        .collect();
    if !invalid_ft_errors.is_empty() {
        let mut sorted_errors: Vec<&str> = invalid_ft_errors
            .iter()
            .map(|e| e.message.as_str())
            .collect();
        sorted_errors.sort();

        return Err(anyhow::anyhow!(
            "Invalid file types found in trait files:\n  {}\n\nPlease fix these file type names in the YAML files.",
            sorted_errors.join("\n  ")
        ));
    }

    // Check for unrecognized file types (forward-compat: newer traits, older binary)
    // In validation mode these are errors; otherwise just log at info and continue
    let unknown_ft_warnings: Vec<&crate::validation_controls::ValidationIssue> = warnings
        .iter()
        .filter(|w| w.validator_id == "unknown-file-type")
        .collect();
    if !unknown_ft_warnings.is_empty() {
        // `unknown-file-type` is a Soft problem: a trait targeting a type this
        // (older) engine doesn't recognise is forward-compat degradation. It is
        // fatal for `validate` but not for `validate --soft`, where the rule is
        // skipped rather than failing the whole bundle load — decided on the same
        // severity axis as everything else.
        let fatal = crate::validation_controls::validator_severity("unknown-file-type")
            >= crate::validation_controls::fatal_severity_threshold();
        if enable_full_validation
            && fatal
            && !crate::validation_controls::is_validator_disabled("unknown-file-type")
        {
            let mut sorted_errors: Vec<&str> = unknown_ft_warnings
                .iter()
                .map(|e| e.message.as_str())
                .collect();
            sorted_errors.sort();

            return Err(anyhow::anyhow!(
                "Unknown file types found in trait files:\n  {}\n\nUpdate cleave or fix these 'for:' values.",
                sorted_errors.join("\n  ")
            ));
        }
        for w in &unknown_ft_warnings {
            tracing::info!("{} — skipping rule (update cleave for support)", w.message);
        }
    }
    Ok(())
}

/// Register the YARA conditions of the merged rules with their engines.
fn register_yara(rules: &mut MergedRules) {
    // Register the combined-engine namespace for atomic traits whose top-level `if`
    // condition is `type: yara`.  These rules are compiled into the shared YaraEngine
    // (see `yara_engine::load_inline_trait_rules`), so we only need to record the
    // namespace here — actual compilation and scanning happen in the engine.
    rules.trait_definitions.par_iter_mut().for_each(|t| {
        if matches!(t.r#if, Condition::Yara { .. }) {
            // Set namespace for the combined engine; also compiles any `unless` YARA conditions.
            t.set_yara_if_namespace();
        }
    });

    // Composite rules still use per-condition compilation (they are rare and have
    // complex condition trees that are not currently in the combined engine).
    rules.composite_rules.par_iter_mut().for_each(|r| {
        r.compile_yara();
    });
}

/// Score every rule's precision and report hostile or suspicious rules below
/// their thresholds. Outside full validation the issues are printed and
/// dropped rather than failing the load.
fn score_precision(
    rules: &mut MergedRules,
    warnings: &mut ValidationIssues,
    min_hostile_precision: f32,
    min_suspicious_precision: f32,
    enable_full_validation: bool,
) {
    let MergedRules {
        trait_definitions,
        composite_rules,
        ..
    } = rules;
    let precision_warning_start = warnings.len();

    warnings.collect_as("precision", |warnings| {
        validate_hostile_trait_precision(
            trait_definitions,
            warnings,
            min_hostile_precision,
            min_suspicious_precision,
        );
    });
    precalculate_all_composite_precisions(composite_rules, trait_definitions);
    warnings.collect_as("precision", |warnings| {
        validate_hostile_composite_precision(
            composite_rules,
            trait_definitions,
            warnings,
            min_hostile_precision,
            min_suspicious_precision,
        );
    });

    if !enable_full_validation {
        for warning in &warnings.as_slice()[precision_warning_start..] {
            eprintln!("Warning: {}", warning.compact_message());
        }
        warnings.truncate(precision_warning_start);
    }
}

/// Print what the load found and fail it on any problem at or above the
/// fatal severity, or on any malformed file. A file that uses a feature this
/// build does not know is among `warnings`, as [`UNKNOWN_FEATURE`].
fn report_validation(
    warnings: &mut ValidationIssues,
    skipped: &[SkippedFile],
    enable_full_validation: bool,
) -> Result<()> {
    let malformed: Vec<&str> = skipped
        .iter()
        .filter(|file| !file.unknown)
        .map(|file| file.error.as_str())
        .collect();
    if !enable_full_validation {
        report_skipped(skipped);
    } else if !malformed.is_empty() {
        // Authoring/validation: a malformed file is a hard error so that it
        // never ships.
        eprintln!(
            "\n❌ ERROR: {} YAML parsing error(s) found:\n",
            malformed.len()
        );
        for error in &malformed {
            eprintln!("   {error}");
        }
        eprintln!("\n   Fix these issues in the YAML files before continuing.\n");
    }

    // `--exclude` is the only switch that silences a validator; drop those
    // issues before deciding anything. No validator is disabled by default.
    warnings.retain(|w| !crate::validation_controls::is_validator_disabled(w.validator_id));

    // One axis decides pass/fail: severity. `validate` rejects any problem;
    // `validate --soft` rejects only Hard ones — those mean a rule won't load
    // or won't fire (detection lost or wrong). Soft problems are still
    // reported, just not fatal under --soft. Malformed YAML is always Hard
    // (printed above); invalid/unknown file types and uncompilable regex are
    // handled earlier and bail before reaching here.
    let threshold = crate::validation_controls::fatal_severity_threshold();
    let fatal_warnings = warnings.iter().filter(|w| w.severity >= threshold).count();

    if enable_full_validation && !warnings.is_empty() {
        use crate::validation_controls::ValidationOutputFormat;
        let rendered = match crate::validation_controls::validation_output_format() {
            Some(ValidationOutputFormat::Json) => {
                crate::validation_controls::format_validation_issues_json(warnings.as_slice())
            }
            Some(ValidationOutputFormat::Terminal) | None => {
                crate::validation_controls::format_validation_issues_terminal(warnings.as_slice())
            }
        };
        eprintln!("{rendered}");
    }

    // Bail only on problems that meet the threshold. Parse errors are Hard, so
    // they fail in both `validate` and `validate --soft`.
    if enable_full_validation && (fatal_warnings > 0 || !malformed.is_empty()) {
        eprintln!("\n==> Fix all validation errors before continuing.\n");
        let mut details = Vec::new();
        for e in &malformed {
            details.push(format!("parse error: {e}"));
        }
        for issue in warnings.iter().filter(|w| w.severity >= threshold) {
            details.push(format!("validation: {}", issue.compact_message()));
        }
        anyhow::bail!(
            "Trait loading failed due to {} validation error(s):\n{}",
            details.len(),
            details.join("\n")
        );
    }
    Ok(())
}

/// Save the loaded rules, compiled, for the next process that loads this
/// tree, with the whole-set tables, so that a one-file analysis can load its
/// file type's rules alone (see `from_compiled_subset`). The tables are the
/// structures this mapper builds anyway on its first analysis, now built
/// here and kept.
fn save_mapper_cache(
    cache_path: &Path,
    dir_path: &Path,
    mapper: &super::CapabilityMapper,
    skipped: &[SkippedFile],
) {
    let started = std::time::Instant::now();
    let tables = super::tables::Tables::of(mapper)
        .and_then(|tables| tables.encode())
        .inspect_err(
            |error| tracing::warn!(%error, "rule tables not built; caching rules without them"),
        )
        .ok();
    let tables_ms = started.elapsed().as_millis();
    let (traits, composites) = (mapper.rules.all_traits(), mapper.rules.all_composites());
    // Atomic write: another thread or process may read this exact path at any
    // time, and must never see a partial file (see `cache::atomic_write`).
    match crate::compiled_rules::write_parts(
        cache_path,
        dir_path,
        crate::compiled_rules::RuleParts {
            traits,
            composites,
            diff_rules: mapper.rules.diff_rules(),
            skipped,
        },
        "",
        None,
        tables.as_deref(),
        None,
        crate::source_pack::LOCAL_LEVEL,
    ) {
        Ok(_) => {
            tracing::info!(cache = %cache_path.display(), tables_ms, "saved mapper cache");
            crate::cache::prune_mapper_caches();
            // Also save rule stats for fast banner display
            if let Err(e) = crate::cache::save_rule_stats(traits.len(), composites.len()) {
                tracing::warn!("Failed to save rule stats: {}", e);
            }
        }
        Err(e) => {
            tracing::warn!(cache = %cache_path.display(), error = %e, "failed to write mapper cache")
        }
    }
}

/// Warnings recorded while a file is prepared, replayed in order by the merge.
/// Mirrors the two `ValidationIssues` pushes the per-trait checks make, so the
/// checks read the same wherever they run.
#[derive(Default)]
struct PendingIssues(Vec<(Option<&'static str>, String)>);

impl PendingIssues {
    fn push_legacy(&mut self, message: String) {
        self.0.push((None, message));
    }

    fn push_id(&mut self, validator_id: &'static str, message: String) {
        self.0.push((Some(validator_id), message));
    }

    fn replay(self, warnings: &mut crate::validation_controls::ValidationIssues) {
        for (validator_id, message) in self.0 {
            match validator_id {
                Some(id) => warnings.push_id(id, message),
                None => warnings.push_legacy(message),
            }
        }
    }
}

/// A trait ready to merge: its per-trait warnings and precompilation outcome
/// travel with it so the ordered pass reports them in place.
struct PreparedTrait {
    def: TraitDefinition,
    issues: PendingIssues,
    precompiled: Result<()>,
}

/// A composite ready to merge, with its precompilation outcome.
struct PreparedRule {
    rule: CompositeTrait,
    precompiled: Result<()>,
}

/// Everything one trait file contributes that does not depend on any other
/// file. `trait_failure` is the first trait whose condition does not validate:
/// the serial merge stopped there, so `traits` holds only those before it and
/// no composites were prepared.
struct PreparedFile {
    path: std::path::PathBuf,
    yaml_warnings: Vec<String>,
    hoist: Vec<String>,
    traits: Vec<PreparedTrait>,
    trait_failure: Option<anyhow::Error>,
    trait_parsing_warnings: Vec<String>,
    rules: Vec<PreparedRule>,
    rule_parsing_warnings: Vec<String>,
}

/// Prepare one parsed trait file for the merge: apply its defaults and id
/// prefixes, validate conditions, run the per-trait checks and precompile
/// regexes. It depends on no other file, so files are prepared in parallel.
fn prepare_trait_file(
    path: &Path,
    mappings: TraitMappings,
    yaml_warnings: Vec<String>,
    dir_path: &Path,
    enable_full_validation: bool,
    enable_precision_scoring: bool,
) -> PreparedFile {
    let mut file = PreparedFile {
        path: path.to_path_buf(),
        yaml_warnings,
        hoist: Vec::new(),
        traits: Vec::with_capacity(mappings.traits.len()),
        trait_failure: None,
        trait_parsing_warnings: Vec::new(),
        rules: Vec::with_capacity(mappings.composite_rules.len()),
        rule_parsing_warnings: Vec::new(),
    };
    let trait_prefix = id_prefix(path, dir_path);

    // Per-file: check for values that should use defaults, and values redundant with defaults
    #[cfg(feature = "lint")]
    if enable_full_validation
        && !crate::validation_controls::is_validator_disabled("defaults-hoist")
    {
        let path_str = path.display().to_string();
        for (field, value) in find_should_use_defaults(
            &mappings.traits,
            &mappings.composite_rules,
            &mappings.defaults,
        ) {
            file.hoist.push(format!(
                "{path_str}: all {} items set '{field}' to {value} — move to 'defaults: {field}: {value}'",
                mappings.traits.len() + mappings.composite_rules.len(),
            ));
        }
        for (id, field) in find_redundant_explicit_defaults(
            &mappings.traits,
            &mappings.composite_rules,
            &mappings.defaults,
        ) {
            file.hoist.push(format!(
                "'{id}' in {path_str}: '{field}' matches the file default — remove the explicit '{field}:' from this item",
            ));
        }
    }

    // Unknown names in `defaults: for:` are reported once for the file, even
    // when no rule inherits the default.
    file.trait_parsing_warnings
        .extend(crate::capabilities::parsing::default_file_type_warnings(
            &mappings.defaults,
            path,
        ));

    for raw_trait in mappings.traits {
        // Convert raw trait to final trait, applying file-level defaults
        let mut trait_def = apply_trait_defaults(
            raw_trait,
            &mappings.defaults,
            &mut file.trait_parsing_warnings,
            path,
            enable_precision_scoring,
        );

        compact_condition_lists([&mut trait_def.unless], trait_def.downgrade.as_mut());
        // Auto-prefix trait ID if it doesn't already have the path prefix
        // Uses :: as delimiter between directory path and trait name
        trait_def.id = crate::traits_repo::qualify_trait_id(&trait_def.id, trait_prefix.as_deref());
        // Validate YARA/AST conditions at load time
        let validated = trait_def
            .r#if
            .validate()
            .map_err(|e| anyhow::anyhow!("{}", e))
            .with_context(|| {
                format!(
                    "invalid condition in trait '{}' from {:?}",
                    trait_def.id, path
                )
            });
        if let Err(error) = validated {
            file.trait_failure = Some(error);
            return file;
        }
        let issues = if enable_full_validation {
            trait_issues(&trait_def, path)
        } else {
            PendingIssues::default()
        };
        let precompiled = trait_def.precompile_regexes();
        file.traits.push(PreparedTrait {
            def: trait_def,
            issues,
            precompiled,
        });
    }

    for mut raw_rule in mappings.composite_rules {
        // Parsing-time policy checks need the canonical ID, not the local YAML ID.
        if let Some(ref prefix) = trait_prefix
            && !raw_rule.id.starts_with(prefix)
            && !raw_rule.id.contains("::")
            && !raw_rule.id.contains('/')
        {
            raw_rule.id = format!("{}::{}", prefix, raw_rule.id);
        }
        // Convert raw rule to final rule, applying file-level defaults
        let mut rule = apply_composite_defaults(
            raw_rule,
            &mappings.defaults,
            &mut file.rule_parsing_warnings,
            path,
        );

        // Auto-prefix composite rule ID if it doesn't already have the path prefix
        if let Some(ref prefix) = trait_prefix {
            // Auto-prefix composite rule ID using :: delimiter
            if !rule.id.starts_with(prefix) && !rule.id.contains("::") && !rule.id.contains('/') {
                rule.id = format!("{}::{}", prefix, rule.id);
            }
            // Also auto-prefix trait references within the rule's conditions
            autoprefix_trait_refs(&mut rule, prefix);
        }

        compact_condition_lists(
            [&mut rule.all, &mut rule.any, &mut rule.unless],
            rule.downgrade.as_mut(),
        );
        let precompiled = rule.precompile_regexes();
        file.rules.push(PreparedRule { rule, precompiled });
    }
    file
}

/// YAML sequences grow as they are read. These lists are now final, and each
/// spare slot costs a full condition for the lifetime of the mapper.
fn compact_condition_lists<const N: usize>(
    lists: [&mut Option<Vec<crate::composite_rules::Condition>>; N],
    downgrade: Option<&mut crate::composite_rules::DowngradeConditions>,
) {
    let downgrade = downgrade.into_iter().flat_map(|d| [&mut d.all, &mut d.any]);
    for conditions in lists.into_iter().chain(downgrade).flatten() {
        conditions.shrink_to_fit();
    }
}

/// The per-trait checks the merge reports for one trait, in report order.
fn trait_issues(trait_def: &TraitDefinition, path: &Path) -> PendingIssues {
    let mut warnings = PendingIssues::default();
    // Check for word boundary regex patterns that should use type: word
    if !crate::validation_controls::is_validator_disabled("simple-word-boundary-regex")
        && let Some(warning) = trait_def.r#if.check_word_boundary_regex()
    {
        warnings.push_id(
            "simple-word-boundary-regex",
            format!("trait '{}' in {:?}: {}", trait_def.id, path, warning),
        );
    }

    // Check for short case-insensitive patterns (high collision risk)
    if let Some(warning) = trait_def
        .r#if
        .check_short_case_insensitive(trait_def.r#for.len())
    {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for improper use of not: field
    if let Some(warning) = trait_def.check_not_field_usage() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for invalid criticality level
    if let Some(warning) = trait_def.check_criticality() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for invalid confidence value
    if let Some(warning) = trait_def.check_confidence() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for invalid size constraints
    if let Some(warning) = trait_def.check_size_constraints() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for invalid entropy constraints
    if let Some(warning) = trait_def.check_entropy_constraints() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for invalid count constraints
    if let Some(warning) = trait_def.check_count_constraints() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for invalid density constraints
    if let Some(warning) = trait_def.check_density_constraints() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for mutually exclusive match types in condition
    if let Some(warning) = trait_def.r#if.check_match_exclusivity() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for empty patterns
    if let Some(warning) = trait_def.r#if.check_empty_patterns() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for overly short patterns
    if let Some(warning) = trait_def.r#if.check_short_patterns() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for symbol regex patterns with whitespace or word boundaries
    if let Some(warning) = trait_def.r#if.check_symbol_regex_whitespace() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for literal strings used as regex
    if let Some(warning) = trait_def.r#if.check_literal_regex() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for useless case_insensitive
    if !crate::validation_controls::is_validator_disabled("case-insensitive-no-effect")
        && let Some(warning) = trait_def.r#if.check_case_insensitive_on_non_alpha()
    {
        warnings.push_id(
            "case-insensitive-no-effect",
            format!("trait '{}' in {:?}: {}", trait_def.id, path, warning),
        );
    }

    // Check for count_min: 0
    if let Some(warning) = trait_def.check_count_min_value() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for description quality
    if let Some(warning) = trait_def.check_description_quality() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for empty not: array
    if let Some(warning) = trait_def.check_empty_not_array() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }

    // Check for empty unless: array
    if let Some(warning) = trait_def.check_empty_unless_array() {
        warnings.push_legacy(format!(
            "trait '{}' in {:?}: {}",
            trait_def.id, path, warning
        ));
    }
    warnings
}

impl super::CapabilityMapper {
    /// Load capability mappings from directory of YAML files (recursively)
    #[cfg(test)]
    pub(crate) fn from_directory<P: AsRef<Path>>(dir_path: P) -> Result<Self> {
        Self::from_directory_with_options(
            dir_path,
            crate::LoadOptions {
                full_validation: true,
                ..crate::LoadOptions::default()
            },
        )
    }

    /// Load capability mappings from a directory of YAML files with explicit load options.
    ///
    /// `CLEAVE_VALIDATE=1` turns full validation on; it never turns off
    /// validation a caller asked for.
    pub(crate) fn from_directory_with_options<P: AsRef<Path>>(
        dir_path: P,
        options: super::LoadOptions,
    ) -> Result<Self> {
        Self::from_directory_exact(
            dir_path,
            super::LoadOptions {
                full_validation: options.full_validation || crate::env::flag("CLEAVE_VALIDATE"),
                ..options
            },
        )
    }

    /// [`Self::from_directory_with_options`] with `full_validation` taken
    /// exactly as given: `CLEAVE_VALIDATE` is not consulted.
    ///
    /// Tests that need validation on or off call this rather than setting the
    /// env var. The environment is process-wide, so a test that set
    /// `CLEAVE_VALIDATE=1` turned full validation on for every mapper any other
    /// test thread loaded meanwhile -- `test_for_all_is_soft_and_does_not_fail_load`
    /// then failed on the very soft issue it asserts is not fatal.
    pub(crate) fn from_directory_exact<P: AsRef<Path>>(
        dir_path: P,
        options: super::LoadOptions,
    ) -> Result<Self> {
        let super::LoadOptions {
            min_hostile_precision,
            min_suspicious_precision,
            full_validation: enable_full_validation,
            precision_scoring: enable_precision_scoring,
        } = options;
        let _span = tracing::info_span!("load_capabilities").entered();
        let dir_path = dir_path.as_ref();
        let (enable_full_validation, clean_mark) = resolve_full_validation(
            dir_path,
            enable_full_validation,
            enable_precision_scoring.then_some((min_hostile_precision, min_suspicious_precision)),
        );
        // Facts this validation derives from patterns are kept for the next
        // one (see `facts_cache`). The last run's are read on their own thread
        // while the files below are found and parsed; the session saves them
        // when the load ends. When facts are unavailable, keep an in-memory
        // cache of regex compile checks for the same scope.
        #[cfg(feature = "lint")]
        let _validation_sessions = if enable_full_validation {
            let facts = crate::capabilities::validation::facts_cache::begin();
            let compile_checks = facts
                .is_none()
                .then(crate::composite_rules::condition::begin_regex_compile_checks);
            (compile_checks, facts)
        } else {
            (None, None)
        };

        let load_started = std::time::Instant::now();
        tracing::info!("Loading trait definitions from {}", dir_path.display());
        if enable_full_validation {
            tracing::info!("Full trait validation enabled");
        } else {
            tracing::info!("Fast validation mode (run 'cleave validate' for full validation)");
        }

        // Try the installed compiled rules, then the local cache (skip validation when
        // loading either). Both are pure functions of the rules tree, safe to
        // share across test invocations that set CLEAVE_SKIP_CACHE=1.
        let skip_cache = crate::cache::skip_mapper_cache();
        let use_cache = !enable_full_validation && !skip_cache;
        if use_cache && let Some(mapper) = Self::from_installed_compiled(dir_path) {
            return Ok(mapper);
        }
        if use_cache && let Some(mapper) = Self::from_mapper_cache(dir_path) {
            return Ok(mapper);
        }
        // A cache miss compiles every rule, a second or more that a run would
        // otherwise spend in silence; once per rules or cleave change.
        let _progress =
            use_cache.then(|| crate::progress::Progress::start("Preparing rules (one-time)…"));
        // A miss builds once across processes: held until this load returns,
        // so whoever waited loads the cache the holder saved below.
        let _build_lock = if use_cache {
            let lock = crate::cache::mapper_build_lock(dir_path);
            if lock.is_some()
                && let Some(mapper) = Self::from_mapper_cache(dir_path)
            {
                return Ok(mapper);
            }
            lock
        } else {
            None
        };

        let set = Self::load_yaml(
            dir_path,
            &super::LoadOptions {
                min_hostile_precision,
                min_suspicious_precision,
                full_validation: enable_full_validation,
                precision_scoring: enable_precision_scoring,
            },
            clean_mark.as_ref(),
            load_started,
        )?;

        let skipped = set.skipped;
        let mapper = Self::from_loaded_rules(set.traits, set.composites, set.diff_rules, dir_path);
        // Save to cache for future runs (only if not in validation mode)
        if use_cache && let Ok(cache_path) = crate::cache::mapper_cache_path_for(dir_path) {
            save_mapper_cache(&cache_path, dir_path, &mapper, &skipped);
        }
        Ok(mapper)
    }

    /// The rules a fast-mode load of `dir_path` produces from its YAML, with
    /// no cache in the way: what a compiled rules file holds.
    pub(crate) fn compile(dir_path: &Path) -> Result<crate::compiled_rules::RuleSet> {
        Self::load_yaml(
            dir_path,
            &super::LoadOptions::default(),
            None,
            std::time::Instant::now(),
        )
    }

    /// Read, merge and check every trait file under `dir_path`.
    fn load_yaml(
        dir_path: &Path,
        options: &super::LoadOptions,
        clean_mark: Option<&crate::traits_fingerprint::CleanMark>,
        load_started: std::time::Instant,
    ) -> Result<crate::compiled_rules::RuleSet> {
        let super::LoadOptions {
            min_hostile_precision,
            min_suspicious_precision,
            full_validation: enable_full_validation,
            precision_scoring: enable_precision_scoring,
        } = *options;
        // Installed compiled rules this build cannot use carry only what is
        // read without compiling, never enough to compile from: fetch rules
        // this build can load before reading any YAML.
        if crate::source_pack::is_packed_root(dir_path) && !crate::source_pack::has_source(dir_path)
        {
            crate::rule_update::make_loadable(dir_path).map_err(|e| {
                anyhow::anyhow!(
                    "{}: cannot load the compiled rules or fetch their sources ({e}). \
                     Run `{} rules update` when online",
                    dir_path.display(),
                    crate::feed::tool()
                )
            })?;
            if !crate::source_pack::has_source(dir_path) {
                let compiled = crate::compiled_rules::shipped(dir_path).with_context(|| {
                    format!("{}: no rules this build can load", dir_path.display())
                })?;
                return compiled.load(dir_path, |_| true);
            }
        }
        // Read only on a miss: a cache hit needs no rule text, and reading
        // all of it costs more than the rest of a warm load.
        let sources = crate::rule_sources::shared(dir_path)?;
        let yaml_files = find_trait_files(&sources, dir_path)?;
        let discovery_ms = load_started.elapsed().as_millis();
        let parse_started = std::time::Instant::now();
        let parsed = parse_trait_files(&sources, &yaml_files, dir_path);
        let parse_ms = parse_started.elapsed().as_millis();
        let prepare_started = std::time::Instant::now();

        let (mut rules, mut warnings, skipped) = merge_trait_files(
            parsed,
            dir_path,
            enable_full_validation,
            enable_precision_scoring,
        )?;
        check_file_types(&warnings, enable_full_validation)?;
        register_yara(&mut rules);
        if enable_precision_scoring {
            score_precision(
                &mut rules,
                &mut warnings,
                min_hostile_precision,
                min_suspicious_precision,
                enable_full_validation,
            );
        }

        tracing::trace!("Validating trait definitions and composite rules");
        tracing::info!(
            discovery_ms,
            parse_ms,
            prepare_ms = prepare_started.elapsed().as_millis(),
            load_ms = load_started.elapsed().as_millis(),
            "trait loading phase timings"
        );
        let lint_started = std::time::Instant::now();
        #[cfg(feature = "lint")]
        {
            super::load_validators::run(
                dir_path,
                &yaml_files,
                &rules,
                &skipped,
                enable_full_validation,
                &mut warnings,
            );
            crate::capabilities::validation::facts_cache::completed();
        }
        tracing::info!(
            lint_ms = lint_started.elapsed().as_millis(),
            "trait lint complete"
        );

        report_validation(&mut warnings, &skipped, enable_full_validation)?;
        if enable_full_validation
            && warnings.is_empty()
            && skipped.is_empty()
            && let Some(mark) = clean_mark
        {
            mark.set_if_unchanged(dir_path);
        }

        let MergedRules {
            mut trait_definitions,
            mut composite_rules,
            ..
        } = rules;
        // Pruned before the snapshot is saved, so a cache hit need not prune.
        super::drop_unreferenced_support_rules(&mut trait_definitions, &composite_rules);
        let diff_rules = crate::capabilities::diff_rules::DiffRules::take(
            &mut trait_definitions,
            &mut composite_rules,
        );

        Ok(crate::compiled_rules::RuleSet {
            traits: trait_definitions,
            composites: composite_rules,
            diff_rules,
            skipped,
        })
    }

    /// The mapper from the installed compiled rules, when they apply to this
    /// build (see [`crate::compiled_rules::shipped`]).
    fn from_installed_compiled(dir_path: &Path) -> Option<Self> {
        let compiled = crate::compiled_rules::shipped(dir_path)?;
        match Self::from_compiled(&compiled, dir_path) {
            Ok(mapper) => Some(mapper),
            Err(error) => {
                tracing::warn!(dir = %dir_path.display(), %error, "installed compiled rules failed to load; compiling rules.source");
                None
            }
        }
    }

    /// The mapper the last load of `dir_path` saved, or `None` when there is
    /// none or it no longer reads.
    fn from_mapper_cache(dir_path: &Path) -> Option<Self> {
        let cache_path = crate::cache::mapper_cache_path_for(dir_path).ok()?;
        if !cache_path.exists() {
            tracing::info!(expected = %cache_path.display(), "trait mapper cache miss");
            return None;
        }
        let loaded = crate::compiled_rules::CompiledRules::open(&cache_path)
            .and_then(|compiled| Self::from_compiled(&compiled, dir_path));
        match loaded {
            Ok(mapper) => {
                crate::cache::mark_used(&cache_path);
                Some(mapper)
            }
            Err(error) => {
                eprintln!("⏳ Trait cache is out of date, regenerating...");
                tracing::debug!(cache = %cache_path.display(), %error, "mapper cache unreadable");
                if let Err(rm_err) = std::fs::remove_file(&cache_path) {
                    tracing::debug!(cache = %cache_path.display(), error = %rm_err, "failed to remove stale mapper cache");
                }
                None
            }
        }
    }

    /// The mapper over every rule in `compiled`.
    fn from_compiled(
        compiled: &crate::compiled_rules::CompiledRules,
        dir_path: &Path,
    ) -> Result<Self> {
        let started = std::time::Instant::now();
        // The whole-set structures this file's compiler computed, decoded
        // beside the rules: they depend on none of them.
        let (set, tables) = rayon::join(
            || compiled.load(dir_path, |_| true),
            || {
                compiled
                    .tables()
                    .and_then(|bytes| bytes.map(|b| super::tables::Tables::decode(&b)).transpose())
            },
        );
        let mut set = set?;
        tracing::info!(
            traits = set.traits.len(),
            composites = set.composites.len(),
            compiled_version = compiled.version(),
            commit = compiled.commit(),
            load_ms = started.elapsed().as_millis(),
            "loaded compiled rules"
        );
        // `precompile_regexes` is deliberately NOT re-run here: every pattern
        // passed it when the rules were compiled, and its compiles are
        // validation-only (eval resolves regexes lazily through the shared
        // caches). Re-validating 58k+ traits cost ~2.6 s per process start.
        // The one piece of real state it rebuilt is the `not:` exceptions'
        // pre-lowered memo (#[serde(skip)]), which is cheap string work.
        // The rule set is missing whatever the producing load could not
        // parse, so say what that load said.
        report_skipped(&set.skipped);
        for trait_def in &mut set.traits {
            if let Some(ref mut exceptions) = trait_def.not {
                for exc in exceptions.iter_mut() {
                    exc.precompile();
                }
            }
        }
        let _ = crate::cache::save_rule_stats(set.traits.len(), set.composites.len());
        let assembled = std::time::Instant::now();
        let mapper = Self::from_loaded_rules(set.traits, set.composites, set.diff_rules, dir_path);
        match tables {
            Ok(Some(tables)) => {
                let seeding = std::time::Instant::now();
                if let Err(error) = tables.seed(&mapper) {
                    tracing::warn!(%error, "compiled rule tables unusable; building them");
                }
                tracing::debug!(
                    seed_ms = seeding.elapsed().as_millis(),
                    "seeded rule tables"
                );
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "compiled rule tables unreadable; building them"),
        }
        tracing::debug!(
            assemble_ms = assembled.elapsed().as_millis(),
            total_ms = started.elapsed().as_millis(),
            "mapper assembled from compiled rules"
        );
        Ok(mapper)
    }

    /// A mapper over `set`, as a load of compiled rules builds it.
    pub(crate) fn from_rule_set(set: crate::compiled_rules::RuleSet, dir_path: &Path) -> Self {
        Self::from_loaded_rules(set.traits, set.composites, set.diff_rules, dir_path)
    }

    /// Build the mapper over a finished rule set. The match indexes build
    /// lazily on the first analysis (see `match_indexes`), so a scan that only
    /// evaluates composites or reads counts never pays for them.
    fn from_loaded_rules(
        trait_definitions: Vec<TraitDefinition>,
        mut composite_rules: Vec<CompositeTrait>,
        diff_rules: crate::capabilities::diff_rules::DiffRules,
        dir_path: &Path,
    ) -> Self {
        let trait_id_map: super::TraitIdMap = trait_definitions
            .iter()
            .enumerate()
            .map(|(idx, trait_def)| (trait_def.id.clone(), idx))
            .collect();
        link_composites(&mut composite_rules, &trait_id_map);
        Self::from_store(
            super::store::RuleStore::new(trait_definitions, composite_rules)
                .with_diff_rules(diff_rules),
            trait_id_map,
            dir_path,
        )
    }

    /// The mapper over `compiled`'s rules for `file_types` alone, each at its
    /// load-order index: the groups whose `for:` admits one of them (the
    /// exact gate traits and composites evaluate under), with every whole-set
    /// structure from the compiled tables, which a subset cannot build. A run
    /// that needs more marks the store incomplete (see `store`).
    pub(crate) fn from_compiled_subset(
        compiled: &crate::compiled_rules::CompiledRules,
        dir_path: &Path,
        file_types: &[crate::composite_rules::FileType],
        incomplete: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<Self> {
        let started = std::time::Instant::now();
        let (selected, (tables, diff_rules)) = rayon::join(
            || {
                compiled.load_selected(dir_path, |types| {
                    file_types.iter().any(|&file_type| {
                        crate::composite_rules::FileType::rule_applies_to(types, file_type)
                    })
                })
            },
            || {
                let tables = compiled
                    .tables()
                    .and_then(|bytes| bytes.map(|b| super::tables::Tables::decode(&b)).transpose());
                (tables, compiled.diff_rules(dir_path))
            },
        );
        let selected = selected?;
        let tables = tables?.context("compiled rules carry no tables")?;
        let trait_id_map = tables.trait_id_map()?;
        anyhow::ensure!(
            trait_id_map.len() <= selected.trait_count,
            "compiled rule tables name more traits than the rules hold"
        );
        let crate::compiled_rules::Selected {
            set,
            trait_index,
            trait_count,
            composite_index,
            composite_count,
        } = selected;
        report_skipped(&set.skipped);
        let mut traits = set.traits;
        let mut composites = set.composites;
        for trait_def in &mut traits {
            if let Some(ref mut exceptions) = trait_def.not {
                for exc in exceptions.iter_mut() {
                    exc.precompile();
                }
            }
        }
        link_composites(&mut composites, &trait_id_map);
        let (held_traits, held_composites) = (traits.len(), composites.len());
        let mapper = Self::from_store(
            super::store::RuleStore::subset(
                file_types.to_vec(),
                (traits, trait_index, trait_count),
                (composites, composite_index, composite_count),
                incomplete,
            )
            .with_diff_references(&diff_rules?),
            trait_id_map,
            dir_path,
        );
        tables.seed(&mapper)?;
        tracing::info!(
            ?file_types,
            traits = held_traits,
            of_traits = trait_count,
            composites = held_composites,
            of_composites = composite_count,
            load_ms = started.elapsed().as_millis(),
            "loaded one file type's compiled rules"
        );
        Ok(mapper)
    }

    fn from_store(
        rules: super::store::RuleStore,
        trait_id_map: super::TraitIdMap,
        dir_path: &Path,
    ) -> Self {
        Self {
            rules,
            indexes: std::sync::Arc::new(std::sync::OnceLock::new()),
            unless_index: std::sync::Arc::new(std::sync::OnceLock::new()),
            text_indexes: std::sync::Arc::default(),
            kv_sibling_basenames: std::sync::Arc::default(),
            keyed_texts: std::sync::Arc::default(),
            trait_ref_index: std::sync::Arc::default(),
            path_inputs: std::sync::Arc::default(),
            container_ref_index: std::sync::Arc::default(),
            doomed_skip: std::sync::Arc::default(),
            composite_ref_gate: Default::default(),
            composite_worklists: std::sync::Arc::default(),
            path_trait_index: std::sync::Arc::default(),
            trait_worklists: std::sync::Arc::default(),
            trait_eval_flags: std::sync::Arc::default(),
            proximity_refs: std::sync::Arc::default(),
            boolean_ast_queries: std::sync::Arc::default(),
            trait_ref_ids_memo: std::sync::Arc::default(),
            composite_id_index: std::sync::Arc::default(),
            trait_id_map,
            platforms: vec![Platform::All],
            slow_rule_ms: Self::DEFAULT_SLOW_RULE_MS,
            // Pinned at load: every result this mapper produces is stored
            // under this revision, even if a concurrent reload has already
            // replaced the process-global traits scan.
            traits_revision: crate::cache::traits_revision_fingerprint_for(dir_path),
            measured_ast_queries: None,
        }
    }
}

/// Resolve each composite's trait references against `trait_id_map`: ~50k
/// independent lookups into the finished map, ~15 ms of every warm load done
/// serially.
fn link_composites(composites: &mut [CompositeTrait], trait_id_map: &super::TraitIdMap) {
    composites
        .par_iter_mut()
        .for_each(|rule| rule.populate_required_traits(trait_id_map));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
