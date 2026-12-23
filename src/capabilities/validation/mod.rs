//! Rule validation and precision analysis for trait definitions.
//!
//! This module validates trait and composite rule definitions, calculates
//! precision scores, and detects various quality issues including:
//!
//! - Precision calculation for atomic traits and composite rules
//! - Duplicate trait and pattern detection
//! - Pattern quality analysis (short patterns, slow regex)
//! - Composite rule validation (trait-only, redundancy)
//! - Taxonomy validation (directory structure, naming)
//! - Logic constraint validation (impossible conditions)
//!
//! ## Module Structure
//!
//! - [`precision`]: Precision scoring and calculation
//! - [`duplicates`]: Duplicate trait and pattern detection
//! - [`composite`]: Composite rule specific validation
//! - [`patterns`]: Pattern quality and performance checks
//! - [`taxonomy`]: Directory structure and naming validation
//! - [`constraints`]: Logic constraint validation
//! - [`helpers`]: Utility functions (regex, line numbers, conversions)
//!
//! ## Example
//!
//! ```ignore
//! use crate::capabilities::validation::{calculate_trait_precision, validate_composite_trait_only};
//!
//! let precision = calculate_trait_precision(&trait_def);
//! validate_composite_trait_only(&composite_rule, &mut warnings);
//! ```

mod composite;
mod constraints;
mod decode_in_condition;
mod directory_whitelist;
mod duplicates;
pub(crate) mod emitted;
pub(crate) mod facts_cache;
mod helpers;
mod patterns;
mod query_length;
pub(crate) mod regex_cost;
mod rule_regexes;
mod taxonomy;
mod whole_file_hash;

// Shared types used across validation modules
pub(super) mod shared {
    use crate::composite_rules::{FileType, TypeMask};

    pub(super) const SHORT_PATTERN_SCOPE_BYTES: i64 = 8 * 1024;

    pub(super) fn is_limited_byte_range(range: Option<(i64, Option<i64>)>) -> bool {
        let Some((start, Some(end))) = range else {
            return false;
        };

        end >= start && end - start <= SHORT_PATTERN_SCOPE_BYTES
    }

    /// Declared file types of a lint pattern. Diagnostics display the declared
    /// labels, while overlap checks treat empty scopes and `all` as unrestricted.
    #[derive(Debug, Clone, Copy)]
    pub(super) struct PatternScope(TypeMask);

    impl PatternScope {
        pub(super) fn new(types: &[FileType]) -> Self {
            Self(
                types
                    .iter()
                    .fold(TypeMask::EMPTY, |mask, ty| mask | ty.type_bit()),
            )
        }

        pub(super) fn is_empty(self) -> bool {
            self.0 == TypeMask::EMPTY
        }

        pub(super) fn overlap_mask(self) -> TypeMask {
            if self.is_empty() || self.0.intersects(FileType::All.type_bit()) {
                TypeMask::ALL
            } else {
                self.0
            }
        }

        pub(super) fn labels(self) -> String {
            let mut labels: Vec<_> = FileType::all_variants()
                .into_iter()
                .filter(|ty| self.0.intersects(ty.type_bit()))
                .map(FileType::label)
                .collect();
            labels.sort_unstable();
            labels.join(", ")
        }
    }

    /// Information about where a pattern was found
    #[derive(Debug, Clone)]
    pub(super) struct PatternLocation {
        pub(super) trait_id: String,
        pub(super) file_path: String,
        pub(super) condition_type: String, // "text", "symbol", "raw"
        pub(super) match_type: String,     // "exact", "substr", "word", "regex"
        pub(super) encoding: Option<Vec<String>>,
        pub(super) original_value: String, // Original pattern before normalization
        /// Matcher predicates appended to the display/comparison key. These
        /// are structured data, never part of the regex being canonicalized.
        pub(super) discriminator: String,
        /// The literal alone, normalized, with any symbol discriminator
        /// (`#kind:`/`#arg:`/`#alias:`) removed. `normalized` keeps the
        /// discriminator so a call and a definition stay distinct atoms; this
        /// field lets a check ask the narrower question "is the same string
        /// being searched here?" across matcher surfaces, where the symbol-only
        /// discriminator has no counterpart to compare against.
        pub(super) bare_normalized: String,
        /// Trait ids this trait suppresses itself on (`unless:`). Two matchers
        /// that coincide are not duplicates when one stands down wherever the
        /// other fires — they partition the surface rather than share it.
        pub(super) suppressed_by: Vec<String>,
        pub(super) for_types: PatternScope,
        pub(super) section: Option<String>,
        pub(super) count_min: Option<usize>,
        pub(super) count_max: Option<usize>,
        pub(super) per_kb_min: Option<f64>,
        pub(super) per_kb_max: Option<f64>,
        pub(super) confidence: f32,
        pub(super) criticality: crate::types::Criticality,
    }

    use crate::composite_rules::condition::StringValidator;

    /// Signature for string/raw matching conditions (for collision detection)
    /// Note: count/density fields excluded - they're at trait level now and don't affect matching logic
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub(super) struct MatchSignature {
        pub(super) exact: Option<String>,
        pub(super) substr: Option<String>,
        pub(super) regex: Option<String>,
        pub(super) word: Option<String>,
        pub(super) case_insensitive: bool,
        pub(super) is_check: Option<StringValidator>,
        pub(super) section: Option<String>,
        pub(super) offset: Option<i64>,
        pub(super) offset_range: Option<(i64, Option<i64>)>,
        pub(super) section_offset: Option<i64>,
        pub(super) section_offset_range: Option<(i64, Option<i64>)>,
    }
}

// Re-export public API (pub(crate) - accessible to capabilities module)

// Duplicate detection
pub(crate) use duplicates::{
    ExtractedPatterns, check_basename_pattern_duplicates, check_exact_contained_by_substr,
    check_overlapping_regex_patterns, check_regex_alternative_subsets,
    check_regex_or_overlapping_exact, check_regex_should_be_exact,
    check_same_string_different_types, find_alternation_merge_candidates,
    find_atomic_logic_duplicates, find_case_insensitive_overlap_issues,
    find_duplicate_atomic_traits, find_duplicate_composite_rules, find_duplicate_inline_exclusions,
    find_duplicate_traits_and_composites, find_for_only_duplicates, find_inline_content_duplicates,
    find_literals_covered_by_regexes, find_overlapping_scope_duplicates,
    find_regex_literal_overlap_issues, find_string_content_collisions,
    find_string_pattern_duplicates, find_structural_regex_duplicates,
};

// Composite rule validation
pub(crate) use composite::{
    collect_trait_refs_from_rule, collect_trait_refs_from_trait_def, find_bare_or_crit_escalations,
    find_leg_suppressing_composites, find_many_directory_refs, find_overlapping_conditions,
    find_pure_directory_alias_composites, find_redundant_any_refs,
    find_self_referencing_composites, find_self_referencing_traits, find_self_suppressing_traits,
    find_single_item_clauses, validate_composite_trait_only,
};

// Pattern quality checks
pub(crate) use decode_in_condition::find_decoders_in_conditions;
pub(crate) use patterns::{
    find_ast_function_call_should_use_symbol, find_backtracking_regex_patterns,
    find_brittle_path_patterns, find_incompatible_regex_features, find_literal_regex_patterns,
    find_memory_hungry_regex_patterns, find_non_capturing_groups, find_raw_should_use_text,
    find_short_pattern_warnings, find_slow_regex_patterns, find_string_literal_should_use_text,
    find_uncompilable_ast_queries,
};
pub(crate) use query_length::find_long_queries;
pub(crate) use regex_cost::find_pathological_regex_patterns;
pub(crate) use whole_file_hash::find_whole_file_hashes;

// Taxonomy validation
pub(crate) use directory_whitelist::validate_directory_structure;
pub(crate) use taxonomy::{
    MAX_SUBDIRECTORIES_PER_DIRECTORY, MAX_TRAITS_PER_DIRECTORY, ObjectivesWellknownViolation,
    TAXONOMY_DEPTH_REVIEW_THRESHOLD, find_all_platform_rules_outside_allowlist,
    find_banned_directory_segments, find_benign_misplaced, find_broad_filetype_traits,
    find_broad_platform_traits, find_cap_obj_violations, find_cap_wellknown_violations,
    find_composite_only_wellknown_files, find_deep_taxonomy_directories,
    find_duplicate_second_level_directories, find_exception_atomic_traits,
    find_exception_inline_conditions, find_exception_non_notable_members,
    find_exception_positive_refs, find_fragmented_sibling_cohorts,
    find_generic_wellknown_leaf_dirs, find_hostile_cap_rules, find_hostile_meta_rules,
    find_invalid_trait_ids, find_malware_subcategory_violations, find_meta_missing_section_filter,
    find_metadata_content_dirs, find_metadata_cross_tier_refs, find_metadata_path_content_rules,
    find_new_metadata_file_literal_ids, find_new_metadata_file_string_ids,
    find_objectives_wellknown_violations, find_oversized_source_directories,
    find_oversized_trait_directories, find_parent_duplicate_segments,
    find_permuted_directory_paths, find_platform_named_directories, find_redundant_unix_platforms,
    find_sibling_name_restatement, find_stale_filetype_allowlist_entries,
    find_suppression_only_building_blocks, find_unanchored_wellknown_composites,
    find_unreferenced_exceptions, find_wellknown_baseline_rules,
    find_wellknown_category_violations, find_wellknown_high_criticality_basenames,
    find_wellknown_missing_section_filter, find_wellknown_missing_size_filter,
    find_wellknown_version_path_traits, find_wide_trait_directories,
};

// Logic constraint validation
pub(crate) use constraints::{
    LegRole, MAX_AGGREGATE_SUPPRESSIONS, MAX_NOTABLE_DOWNGRADE_DIRECT,
    MAX_NOTABLE_DOWNGRADE_EXPANDED, MAX_OWN_SUPPRESSIONS, MISFILED_SIGNATURE_CLAIM,
    MISSING_CONDITIONS, UNPROVEN_SIGNER_SUPPRESSOR, UNVERIFIED_SIGNATURE_SUPPRESSOR,
    find_ambiguous_is_subjects, find_broad_notable_downgrades, find_container_name_convictions,
    find_convictions_without_content, find_dangling_directory_refs, find_dead_any_alternatives,
    find_dead_composites, find_dead_downgrades, find_dead_regex_exceptions,
    find_directory_shadowed_refs, find_empty_condition_clauses, find_excessive_file_types,
    find_excessive_skip_conditions, find_exhaustive_suppressors, find_hex_binary_missing_section,
    find_hostile_composites_with_too_few_notable_legs, find_impossible_composite_filetypes,
    find_impossible_count_constraints, find_impossible_length_bounds, find_impossible_needs,
    find_impossible_size_constraints, find_invalid_hex_patterns, find_invalid_not_usage,
    find_kv_exists_with_matcher, find_legs_outside_for, find_length_bounds_without_regex,
    find_misfiled_signature_claims, find_missing_search_patterns,
    find_mixed_archive_filetype_traits, find_needs_without_any, find_needs_zero,
    find_none_only_with_proximity, find_one_fact_convictions, find_orphaned_components,
    find_pooling_scope_without_container, find_pure_alias_traits, find_redundant_explicit_defaults,
    find_redundant_needs_one, find_scope_without_valid_container, find_should_use_defaults,
    find_subsumed_required_legs, find_too_short_patterns, find_uncallable_symbol_matchers,
    find_unproven_signer_suppressors, find_unverified_signature_suppressors,
    is_runtime_synthesized_namespace,
};

// Utility functions
pub(crate) use helpers::find_line_number;

#[cfg(test)]
mod tests;
