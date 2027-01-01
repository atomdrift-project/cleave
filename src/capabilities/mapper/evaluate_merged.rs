//! Unified evaluation API combining atomic traits and composite rules.
//!
//! This module provides the high-level API for evaluating all capability rules
//! and merging results into analysis reports. It ensures proper ordering:
//! 1. Independent atomic traits (no trait: dependencies) are evaluated first
//! 2. Dependent atomic traits (with trait: conditions) are evaluated iteratively
//! 3. Import metadata findings are generated
//! 4. Composite rules are evaluated (can reference both traits and imports)
//! 5. All findings are deduplicated and merged
//! 6. Retroactive unless-suppression: atomic findings whose `unless:` conditions
//!    referenced composites (not yet evaluated in Steps 1-2) are re-checked and
//!    removed if their conditions are now satisfied.

use crate::composite_rules::context::AstKindCache;

use crate::composite_rules::{Arch, Condition, FileType as RuleFileType, SectionMap};
use crate::types::{AnalysisReport, Criticality, Evidence, Finding};
use rustc_hash::FxHashSet;
use std::collections::HashMap;
/// Borrowed analysis products shared with the rule engine.
#[derive(Clone, Copy, Debug, Default)]
// Two lifetimes: `'a` is how long we borrow the AST/context, `'b` is the file
// bytes the context itself borrows. They are kept separate because
// `AnalysisContext` is invariant over its byte lifetime, so a context opened
// once and threaded in (long `'b`) can still be lent for a short `'a` — which a
// single shared lifetime would forbid.
pub(crate) struct AnalysisBorrow<'a, 'b> {
    pub(crate) cached_ast: Option<&'a tree_sitter::Tree>,
    pub(crate) filefacts: Option<&'a crate::analysis_context::AnalysisContext<'b>>,
    /// Kind-cache filled during the source analyzer's AST fact walk so
    /// evaluation does not walk the same tree again.
    pub(crate) ast_kind_cache: Option<&'a AstKindCache>,
    pub(crate) ast_node_text: Option<&'a crate::composite_rules::evaluators::NodeTextIndex<'a>>,
    pub(crate) ast_nodes_by_kind: Option<&'a crate::composite_rules::context::AstNodesByKind<'a>>,
}

impl<'a, 'b> AnalysisBorrow<'a, 'b> {
    pub(crate) fn new(cached_ast: Option<&'a tree_sitter::Tree>) -> Self {
        Self {
            cached_ast,
            filefacts: None,
            ast_kind_cache: None,
            ast_node_text: None,
            ast_nodes_by_kind: None,
        }
    }

    pub(crate) fn with_filefacts(
        cached_ast: Option<&'a tree_sitter::Tree>,
        filefacts: Option<&'a crate::analysis_context::AnalysisContext<'b>>,
    ) -> Self {
        Self {
            cached_ast,
            filefacts,
            ast_kind_cache: None,
            ast_node_text: None,
            ast_nodes_by_kind: None,
        }
    }

    pub(crate) fn with_ast_node_text(
        mut self,
        index: &'a crate::composite_rules::evaluators::NodeTextIndex<'a>,
    ) -> Self {
        self.ast_node_text = Some(index);
        self
    }

    pub(crate) fn with_ast_kind_cache(mut self, ast_kind_cache: Option<&'a AstKindCache>) -> Self {
        self.ast_kind_cache = ast_kind_cache;
        self
    }

    pub(crate) fn with_ast_nodes_by_kind(
        mut self,
        ast_nodes_by_kind: Option<&'a crate::composite_rules::context::AstNodesByKind<'a>>,
    ) -> Self {
        self.ast_nodes_by_kind = ast_nodes_by_kind;
        self
    }
}

/// Merge a filefacts `AnalysisContext`'s structured values and metrics into the
/// report (`values_tree` namespaces + `filefacts_metrics`). Shared by the
/// per-file evaluation path and the archive-container path.
pub(crate) fn merge_filefacts_context(
    report: &mut AnalysisReport,
    ctx: &crate::analysis_context::AnalysisContext<'_>,
) {
    super::CapabilityMapper::generate_import_findings(report, &ctx.parsed);
    if ctx.parsed.source_parse_incomplete() {
        report
            .analysis_gaps
            .record(crate::types::AnalysisGap::SourceParseIncomplete);
    }
    if let serde_json::Value::Object(map) = ctx.values_tree() {
        for (namespace, subtree) in map {
            report.merge_kv_subtree(&namespace, subtree);
        }
    }
    // The digest already taken of this file's bytes, so a rule can name one
    // exact file. Synthetic reports carry none.
    if !report.target.sha256.is_empty() {
        let digest = serde_json::json!({ "sha256": report.target.sha256 });
        report.merge_kv_subtree("file", digest);
    }
    let metrics = ctx.parsed.metrics();
    if !metrics.is_empty() {
        let dest = report
            .filefacts_metrics
            .get_or_insert_with(Default::default);
        for (k, v) in metrics.iter() {
            dest.insert(k.to_string(), v);
        }
        // Split each located fact's spans into the sidecar at this single
        // bridge, keyed identically. A metrics matcher then attaches the byte
        // range to its finding so a report viewer can point at the concealed payload.
        for (k, fact) in metrics.iter_facts() {
            if !fact.spans.is_empty() {
                report
                    .filefacts_metric_spans
                    .get_or_insert_with(Default::default)
                    .insert(k.to_string(), fact.spans.clone());
            }
        }
    }
}

/// Merge a finding the file produced from its own content into `report`,
/// returning whether its id is new to the report.
///
/// A container's report already lists its members' findings, each carrying an
/// `archive:<member>` location (an installer's extracted payload is merged in
/// before the installer's own rules run). When the file itself matches the
/// same trait, its own finding replaces such a member-only copy unless the
/// copy is more severe: an unsigned installer stub is unsigned in its own
/// right, and listing that as a fact about one of its payloads misattributes
/// it.
fn merge_own_finding(
    report: &mut AnalysisReport,
    seen: &mut FxHashSet<crate::types::Istr>,
    finding: Finding,
) -> bool {
    if seen.insert(finding.id.clone()) {
        report.push_finding_capped(finding);
        return true;
    }
    let member_only = |existing: &Finding| {
        !existing.evidence.is_empty()
            && existing.evidence.iter().all(|e| {
                e.location
                    .as_deref()
                    .is_some_and(|loc| loc.starts_with("archive:"))
            })
    };
    if let Some(existing) = report
        .findings
        .iter_mut()
        .find(|existing| existing.id == finding.id)
        && member_only(existing)
        && finding.crit >= existing.crit
    {
        *existing = finding;
    }
    false
}

/// Full raw-content gate with offset recording (windowed `eval_raw`) for
/// binaries. PE/ELF stay at this cap: windowing multi-hundred-MiB installers
/// costs more than it saves.
pub(crate) const RAW_GATE_MAX_BYTES: usize = 3 << 20;
/// Full gate for source/text (`CLEAVE_RAW_GATE_SOURCE_MAX_KB` overrides, never
/// below the binary band). Above it, a large JavaScript bundle gets the
/// presence-only sweep, so every text trait whose atom occurs anywhere
/// full-scans it: at the old 16 MiB a 22.8 MB bundle spent 15.4 s of a 30 s
/// analysis in that matching, and 4.0 s with offsets, for the same findings
/// and the same peak RSS. So the band now reaches the presence-only ceiling.
pub(crate) const RAW_GATE_SOURCE_MAX_BYTES: usize = 80 << 20;
/// Presence-only source sweep above [`RAW_GATE_SOURCE_MAX_BYTES`] (when
/// `CLEAVE_RAW_GATE_SOURCE_MAX_KB` lowers that): no offsets, no windowing.
/// PE/ELF never use this band.
pub(crate) const RAW_GATE_THIN_SOURCE_MAX_BYTES: usize = 1024 << 20;

/// `None` = do not run the raw-content gate. `Some(record_offsets)` runs it.
pub(crate) fn raw_gate_plan(file_len: usize, is_source: bool) -> Option<bool> {
    static SOURCE_FULL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let source_full = *SOURCE_FULL.get_or_init(|| {
        crate::env::parse::<usize>("CLEAVE_RAW_GATE_SOURCE_MAX_KB")
            .map_or(RAW_GATE_SOURCE_MAX_BYTES, |kb| kb << 10)
    });
    raw_gate_plan_with_source_cap(
        file_len,
        is_source,
        RAW_GATE_MAX_BYTES,
        source_full,
        RAW_GATE_THIN_SOURCE_MAX_BYTES,
    )
}

#[cfg(test)]
pub(crate) fn raw_gate_plan_with_caps(
    file_len: usize,
    is_source: bool,
    full: usize,
    thin: usize,
) -> Option<bool> {
    raw_gate_plan_with_source_cap(file_len, is_source, full, full, thin)
}

/// `full` bounds offset recording for binaries, `source_full` for
/// source/text, `thin` the presence-only sweep for source above that.
pub(crate) fn raw_gate_plan_with_source_cap(
    file_len: usize,
    is_source: bool,
    full: usize,
    source_full: usize,
    thin: usize,
) -> Option<bool> {
    if is_source {
        let source_full = source_full.max(full);
        if file_len > thin.max(source_full) {
            return None;
        }
        Some(file_len <= source_full)
    } else {
        if file_len > full {
            return None;
        }
        Some(false)
    }
}

impl super::CapabilityMapper {
    /// The raw-content gate of a binary too large for [`raw_gate_plan`],
    /// by presence alone, for a caller with a core idle while the binary is
    /// parsed. Swept there it costs the evaluation nothing and spares it
    /// every content regex whose atom is absent: on a 43 MB library that
    /// halved the evaluation's work, where the same sweep made within the
    /// evaluation costs what it saves.
    pub(crate) fn sweep_raw_gate(
        &self,
        binary_data: &[u8],
        file_type: &RuleFileType,
    ) -> Option<crate::capabilities::indexes::RawGateHits> {
        let index = &self.match_indexes().raw_content_regex_index;
        index
            .has_patterns()
            .then(|| index.find_matches_detailed(binary_data, file_type, false))
    }

    /// Pre-compute raw content regex matches once for the binary.
    /// This is expensive (converts entire binary to string and runs regex set)
    /// so we do it once and pass to all trait evaluation calls.
    ///
    /// Returns `Some(matches)` if prefilter was run (even if empty - means nothing matched).
    /// Returns `None` if prefilter was skipped (e.g., file too large).
    ///
    /// For files > 1MB, skip this optimization as the cost of running 2500+ regexes
    /// against a multi-MB string exceeds the benefit.
    /// Pre-compute raw content regex matches once for the binary.
    ///
    /// Run the raw-content atom prefilter over `binary_data`, so trait
    /// evaluation can skip every content-regex trait whose mandatory atom is
    /// absent.
    ///
    /// This was disabled for a while ("~400ms/MB, only 2249 indexed traits,
    /// individual evaluation is consistently cheaper") — a benchmark from a
    /// warm, long-running process where every trait regex was already
    /// compiled. In the per-invocation model a skipped trait avoids a
    /// multi-ms engine *compile*, not just a scan: a 1 KB shell script
    /// evaluated ~4,900 content regexes (~37 CPU-s) with the prefilter off.
    /// The atom paths added since (mandatory-atom words, candidate-only
    /// substrings for `type: text`) also index far more traits than the 2249
    /// that benchmark could skip.
    pub(crate) fn precompute_raw_regex_matches(
        &self,
        binary_data: &[u8],
        file_type: &RuleFileType,
        raw_text: bool,
    ) -> Option<crate::capabilities::indexes::RawGateHits> {
        // Full gate (source offset recording / windowed `eval_raw`) is
        // profitable up to ~3 MiB; PE/ELF stay ungated above that. Source
        // 3–80 MiB gets a *presence-only* sweep: skip `eval_raw` when the
        // mandatory atom is absent, but do not record offsets or window,
        // which costs more than it saves at that size.
        let record_offsets = raw_gate_plan(binary_data.len(), raw_text)?;
        // Also record atom offsets on <= 3 MiB non-source files so
        // `Condition::Raw` regexes window around atom hits instead of scanning
        // entire PE/ELF/MachO binaries.
        let record_offsets = record_offsets || binary_data.len() <= RAW_GATE_MAX_BYTES;
        let index = &self.match_indexes().raw_content_regex_index;
        if !index.has_patterns() {
            return None;
        }
        Some(index.find_matches_detailed(binary_data, file_type, record_offsets))
    }
    /// Evaluate all rules (atomic traits + composite rules) against `binary_data`
    /// and merge the findings into `report`, so evidence propagates from atomic
    /// traits to the composite rules built on them.
    ///
    /// This is the standalone entry point for a mapper used without an
    /// [`crate::Engine`]: it parses `binary_data` itself with filefacts'
    /// default options, whatever any engine's settings say. Analyses run through an engine pass the
    /// engine's parse instead.
    ///
    /// Platform filtering is controlled by the `platform` field set via `with_platform()`.
    /// Default is `Platform::All` which matches all rules regardless of platform.
    ///
    /// # Arguments
    /// * `report` - Mutable reference to the analysis report to merge findings into
    /// * `binary_data` - Raw file data for content-based matching
    /// * `cached_ast` - Optional cached tree-sitter AST for performance
    /// * `inline_yara` - Pre-scanned results from the combined YARA engine (keyed by
    ///   `"inline.{trait_id}"`); `None` when YARA is disabled
    pub fn evaluate_and_merge_findings(
        &self,
        report: &mut AnalysisReport,
        binary_data: &[u8],
        cached_ast: Option<&tree_sitter::Tree>,
        inline_yara: Option<&HashMap<String, Vec<Evidence>>>,
    ) {
        self.evaluate_and_merge_findings_with_precomputed(
            report,
            binary_data,
            AnalysisBorrow::new(cached_ast),
            inline_yara,
            None,
            None,
            None,
        )
    }

    /// Like `evaluate_and_merge_findings`, but accepts precomputed raw regex matches
    /// and optional architecture byte ranges for fat/universal binary arch clamping.
    pub(crate) fn evaluate_and_merge_findings_with_precomputed(
        &self,
        report: &mut AnalysisReport,
        binary_data: &[u8],
        analysis: AnalysisBorrow<'_, '_>,
        inline_yara: Option<&HashMap<String, Vec<Evidence>>>,
        precomputed_raw_regex: Option<Option<crate::capabilities::indexes::RawGateHits>>,
        arch_ranges: Option<&[(Arch, std::ops::Range<usize>)]>,
        cancellation: Option<&std::sync::atomic::AtomicBool>,
    ) {
        let cached_ast = analysis.cached_ast;
        let t_total = std::time::Instant::now();
        // Detect file type once
        let file_type = self.evaluation_file_type(report, binary_data.len());

        // Text the rules seek under a key is decoded before anything reads
        // the file's strings, so that every rule matches it as it reads.
        let keyed = self.keyed_texts();
        if !keyed.is_empty() {
            for found in keyed.decode(binary_data, file_type) {
                let known = |known: &crate::types::StringInfo| {
                    known.offset == Some(found.offset) && !known.encoding_chain.is_empty()
                };
                if !report.strings.iter().any(known) {
                    report.strings.push(crate::types::StringInfo {
                        value: found.text.into(),
                        offset: Some(found.offset),
                        encoding: "utf8".into(),
                        string_type: None,
                        section: None,
                        encoding_chain: vec!["xor".into()],
                        fragments: None,
                    });
                }
            }
        }

        // Build section map ONCE for location-constrained matching.
        // Skip parsing for files that don't have sections (saves ~100ms per file).
        let file_size = binary_data.len() as u64;
        let section_map = if !file_type.has_sections() {
            SectionMap::empty(file_size)
        } else if let Some(ctx) = analysis.filefacts {
            SectionMap::from_filefacts(&ctx.parsed, file_size)
        } else if !report.sections.is_empty() {
            SectionMap::from_report_sections(&report.sections, file_size)
        } else {
            SectionMap::empty(file_size)
        };

        // Merge filefacts's structured view into `report.values_tree` and
        // `report.filefacts_metrics` for the trait engine. Hot analyzers pass
        // their existing `AnalysisContext`; legacy callers still get the same
        // behavior through the fallback open.
        // A file inside another sees that file's type as `parent.type`; a
        // decoded leaf sees the form it was found in as `file.encoding`, and
        // a named member that it is one as `file.member`.
        if let Some(parent) = report.parent_type {
            tracing::debug!(leaf = %report.target.path, parent = parent.label(), "leaf records its parent type");
            report.merge_kv_subtree("parent", serde_json::json!({ "type": parent.label() }));
        }
        if let Some(chain) = &report.encoding {
            let encoding = chain.join("+");
            report.merge_kv_subtree("file", serde_json::json!({ "encoding": encoding }));
        }
        if report.member {
            report.merge_kv_subtree("file", serde_json::json!({ "member": true }));
        }
        if let Some(ctx) = analysis.filefacts {
            merge_filefacts_context(report, ctx);
        } else {
            let target_path = std::path::PathBuf::from(&report.target.path);
            {
                let ctx = crate::analysis_context::AnalysisContext::open(&target_path, binary_data);
                merge_filefacts_context(report, &ctx);
            }
        }

        // Use precomputed regex matches if provided, then a sweep made
        // beside the parse, otherwise compute now
        let mut raw_regex_hits = precomputed_raw_regex.unwrap_or_else(|| {
            let ahead = analysis
                .filefacts
                .and_then(|ctx| ctx.take_raw_gate(binary_data, &file_type));
            ahead.map(Some).unwrap_or_else(|| {
                self.precompute_raw_regex_matches(
                    binary_data,
                    &file_type,
                    file_type.uses_raw_text_search_in(report),
                )
            })
        });
        // The gate scanned raw bytes, but `type: text` also matches decoded
        // string layers (base64/xor chains — `eval_text`'s second pass). A
        // trait whose only match lives inside a decoded layer (English words
        // in an inline base64 sourcemap) must not be gated out by raw-atom
        // absence, so candidates from the decoded values are unioned in.
        // Decoded layers are rare and small, so this pass is ~free — and it
        // keeps the gate active on such files (bypassing it instead measured
        // +50% wall on data-URI-dense bundles like browser extensions).
        //
        // Do not record decoded-layer offsets: they are not positions in
        // `binary_data`. Windowing uses only raw-file hits collected above.
        if let Some(hits) = raw_regex_hits.as_mut() {
            let decoded: Vec<&str> = report
                .strings
                .iter()
                .filter(|s| !s.encoding_chain.is_empty())
                .map(|s| s.value.as_str())
                .collect();
            let mut decoded_candidates = FxHashSet::default();
            let mut decoded_only = FxHashSet::default();
            if !decoded.is_empty() {
                // Newline joins keep word-boundary checks from bridging two
                // layers; an atom spanning the seam can only over-fire the
                // gate, never suppress it. Candidate-only sweep: full
                // verification here measured as a wall regression on
                // decode-heavy members (browser-extension bundles).
                let joined = decoded.join("\n");
                decoded_candidates = self
                    .match_indexes()
                    .raw_content_regex_index
                    .find_candidates(joined.as_bytes(), &file_type);
                for &idx in &decoded_candidates {
                    if hits.traits.insert(idx) {
                        decoded_only.insert(idx);
                    }
                }
            }
            // Kept for `eval_text`'s decoded-layer pass: an indexed trait
            // whose atoms are absent from every decoded value cannot match
            // there, so that per-string sweep is skipped for it. Symmetrically,
            // `decoded_only_traits` records traits absent from `binary_data`
            // so `eval_text` skips the unwindowed full-file `eval_raw` scan.
            hits.decoded_candidates = Some(decoded_candidates);
            if !decoded_only.is_empty() {
                hits.decoded_only_traits = Some(decoded_only);
            }
        }
        let raw_regex_matches_ref = raw_regex_hits.as_ref().map(|h| &h.traits);
        let raw_atom_offsets_ref = raw_regex_hits.as_ref().map(|h| &h.atom_offsets);

        // Idea 9: Batch AST node collection. Unified source already filled
        // this during `extract_ast_facts`; do not walk the tree a second time.
        let owned_kind_cache = if analysis.ast_kind_cache.is_some() {
            None
        } else {
            self.build_ast_kind_cache(cached_ast, binary_data, file_type)
        };
        let ast_kind_cache = analysis.ast_kind_cache.or(owned_kind_cache.as_ref());
        let ast_query_cache = self.build_ast_query_batch(
            cached_ast,
            binary_data,
            file_type,
            cancellation,
            analysis.ast_node_text,
        );
        let owned_nodes_by_kind =
            if ast_query_cache.is_none() && analysis.ast_nodes_by_kind.is_none() {
                cached_ast.map(|tree| {
                    crate::composite_rules::EvaluationContext::index_ast_nodes_by_kind(
                        tree,
                        binary_data
                            .len()
                            .min(crate::composite_rules::evaluators::AST_QUERY_BYTE_LIMIT),
                    )
                })
            } else {
                None
            };
        let ast_nodes_by_kind = if ast_query_cache.is_none() {
            analysis.ast_nodes_by_kind.or(owned_nodes_by_kind.as_ref())
        } else {
            None
        };

        // Build all_strings ONCE — combines report strings, imports, and exports.
        // Source files use the raw file as the haystack (see `build_string_prefilter`).
        let t_strings = std::time::Instant::now();

        let text = self.text_indexes(file_type);
        let shared: &AnalysisReport = report;
        let prefilter_strings = || {
            super::build_string_prefilter(&text.string_match_index, &file_type, binary_data, shared)
        };
        // Run symbol matching ONCE. The haystack spans import/export symbol
        // tables and every source-AST projection (calls, members, binds,
        // identifiers) so `kind: member`/`bind`/`identifier` traits become
        // candidates on pure-source files that carry no imports/exports.
        let prefilter_symbols = || {
            let all_symbols = super::build_all_symbols(shared);
            let symbol_matched_traits = if all_symbols.is_empty() {
                FxHashSet::default()
            } else {
                text.symbol_match_index.find_matches(&all_symbols)
            };
            (
                symbol_matched_traits,
                text.literal_match_index.find_candidates(shared),
            )
        };
        let prefilter_hex = || {
            (!text.hex_match_index.is_empty() && self.has_hex_traits(file_type))
                .then(|| text.hex_match_index.find_matches(binary_data))
        };
        // Each reads the report and the bytes and writes a set of its own. On
        // a large file the string sweeps and the hex sweep are the longest,
        // so all of them run side by side: the strings' two inside
        // `build_string_prefilter`.
        let (string_prefilter, ((symbol_matched_traits, literal_candidates), hex_matched_traits)) =
            if super::prefilters_side_by_side(binary_data) {
                rayon::join(prefilter_strings, || {
                    rayon::join(prefilter_symbols, prefilter_hex)
                })
            } else {
                (prefilter_strings(), (prefilter_symbols(), prefilter_hex()))
            };
        let string_matched_traits = string_prefilter.matched;
        let cached_evidence = string_prefilter.evidence;
        let regex_candidates = string_prefilter.regex_candidates;
        let regex_candidate_strings = string_prefilter.regex_candidate_strings;
        let source_text_prefiltered = string_prefilter.source_text_prefiltered;
        let file_signatures = std::sync::OnceLock::new();
        let eval_bits = std::sync::OnceLock::new();
        let file_caches = crate::composite_rules::context::FileEvalCaches::default();

        let _d_strings = t_strings.elapsed();

        // Build a seen-IDs set once from existing report findings, then keep it up-to-date
        // as we merge — O(1) per lookup instead of O(n) linear scan.
        let mut seen: FxHashSet<crate::types::Istr> =
            report.findings.iter().map(|f| f.id.clone()).collect();

        // Collects the `unless:`/`downgrade:` legs that withhold or demote a
        // notable-or-above trait during every phase below, so the finished
        // report can say what it decided not to report and a reader can judge
        // that call on the same evidence.
        let sink = crate::types::SuppressionSink::default();

        // Step 1: Evaluate independent atomic traits (no trait: dependencies)
        // These can be evaluated in parallel without worrying about order
        let t_eval1 = std::time::Instant::now();
        let cache = super::evaluate_traits::TraitEvalCache {
            raw_regex_matches: raw_regex_matches_ref,
            raw_atom_offsets: raw_atom_offsets_ref,
            decoded_candidates: raw_regex_hits
                .as_ref()
                .and_then(|h| h.decoded_candidates.as_ref()),
            decoded_only_traits: raw_regex_hits
                .as_ref()
                .and_then(|h| h.decoded_only_traits.as_ref()),
            section_map: &section_map,
            string_matched_traits: &string_matched_traits,
            symbol_matched_traits: &symbol_matched_traits,
            cached_evidence: &cached_evidence,
            regex_candidates: &regex_candidates,
            regex_candidate_strings: Some(&regex_candidate_strings),
            literal_candidates: Some(&literal_candidates),
            hex_matched_traits: hex_matched_traits.as_ref(),
            file_signatures: &file_signatures,
            raw_signature: None,
            eval_bits: &eval_bits,
            file_caches: &file_caches,
            arch_ranges,
            ast_kind_cache,
            source_text_prefiltered,
            ast_query_cache: ast_query_cache.as_ref(),
            ast_nodes_by_kind,
            ast_node_text: analysis.ast_node_text,
            // Decoded layers (`\uXXXX` escapes, base64, xor) can carry non-ASCII
            // text that the raw bytes do not: a `\u30xx`-escaped JS bundle is
            // pure ASCII yet its unicode-escape strings are Japanese, and the
            // script traits match there. Gate only when the decoded strings are
            // ASCII too (they are already extracted, so this is one pass over
            // them, not a decode).
            content_is_ascii: binary_data.is_ascii()
                && report.strings.iter().all(|s| s.value.as_ref().is_ascii()),
        };

        if cancellation.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            tracing::debug!(
                path = %report.target.path,
                "skipping trait evaluation: analysis cancelled"
            );
            return;
        }

        let independent_findings = self.evaluate_traits_filtered_with_cache(
            report,
            binary_data,
            cached_ast,
            inline_yara,
            crate::capabilities::mapper::evaluate_traits::TraitPass::independent()
                .recording(Some(&sink)),
            &cache,
            cancellation,
        );

        // Merge independent findings into report
        for finding in independent_findings {
            merge_own_finding(report, &mut seen, finding);
        }
        let _d_eval1 = t_eval1.elapsed();

        // Step 2: Evaluate dependent atomic traits (with trait: conditions)
        // These need to see the independent traits' results, so evaluate iteratively
        // until no new findings are produced (handles chained dependencies: A -> B -> C)
        let t_eval2 = std::time::Instant::now();
        const MAX_ITERATIONS: usize = 10; // Prevent infinite loops
        let mut changed: Vec<crate::types::Istr> = Vec::new();
        for iteration in 0..MAX_ITERATIONS {
            if cancellation.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                break;
            }
            let pass = if iteration == 0 {
                // The merged path pushes each pass's findings straight into
                // `report`, so the report itself is already the full scope.
                crate::capabilities::mapper::evaluate_traits::TraitPass::dependent(None)
                    .recording(Some(&sink))
            } else {
                // Re-iterations only re-run traits the previous round's new
                // findings could affect (`seen` is the settled set: a settled
                // trait's re-evaluation would be deduped away below anyway).
                crate::capabilities::mapper::evaluate_traits::TraitPass::dependent_rescan(
                    None, &changed, &seen,
                )
                .recording(Some(&sink))
            };
            let dependent_findings = self.evaluate_traits_filtered_with_cache(
                report,
                binary_data,
                cached_ast,
                inline_yara,
                pass,
                &cache,
                cancellation,
            );

            if dependent_findings.is_empty() {
                break;
            }

            let mut new_ids = Vec::new();
            for finding in dependent_findings {
                let id = finding.id.clone();
                if merge_own_finding(report, &mut seen, finding) {
                    new_ids.push(id);
                }
            }

            // If no new findings were added, we've reached a fixed point
            if new_ids.is_empty() {
                break;
            }
            changed = new_ids;
        }
        let _d_eval2 = t_eval2.elapsed();

        // Step 4: Evaluate composite rules (which can now access atomic traits),
        // over this file's anonymous embedded leaves too: quoted code, a carved
        // binary or a decoded blob was analyzed as its own `##` record, but it
        // is part of this file, so this file's composites must see what it
        // holds (`embedded_scope`).
        let t_comp = std::time::Instant::now();
        let files: Vec<&crate::types::FileAnalysis> = report.files.iter().collect();
        let (layer_findings, view_findings) =
            super::embedded_scope::anonymous_leaf_findings(&report.target.path, &files);
        tracing::debug!(
            host = %report.target.path,
            files = files.len(),
            decoded = layer_findings.len(),
            views = view_findings.len(),
            "pooled anonymous leaf findings into host"
        );
        let composite_findings = self.evaluate_composite_rules(
            report,
            binary_data,
            cached_ast,
            inline_yara,
            &section_map,
            arch_ranges,
            Some(&sink),
            &layer_findings,
            &view_findings,
        );

        // The file's anonymous leaves stay part of it after the composite
        // pass: when Step 6 withdraws a finding, a composite built on a leaf's
        // leg still has that leg.
        let leaf_ids: Vec<String> = layer_findings
            .iter()
            .chain(&view_findings)
            .map(|f| f.id.to_string())
            .collect();
        // Merge composite findings into report
        for finding in composite_findings {
            merge_own_finding(report, &mut seen, finding);
        }
        let _d_comp = t_comp.elapsed();
        let _d_total = t_total.elapsed();

        // Step 5: re-check atomic traits' downgrades against the complete
        // file. An atom is matched in Step 2 alongside its siblings, so a
        // downgrade naming another atom (a test filename, an assertion call)
        // or a composite saw an incomplete context then. The composite pass
        // does the same for composites (its Pass 3).
        self.reeval_atomic_downgrades(
            report,
            binary_data,
            cached_ast,
            file_type,
            &section_map,
            &sink,
        );

        // Step 6: Retroactive unless-suppression.
        //
        // Atomic traits (Steps 1-2) can declare `unless: [{id: some-composite}]`, but
        // composite rules only fire in Step 4. When an atomic is evaluated in Step 2,
        // the composite isn't in `report.findings` yet, so the `unless:` check always
        // returns false — the trait fires even though it should be suppressed.
        //
        // After all findings are merged, re-check `unless:` Condition::Trait references
        // for every atomic finding and remove any that are now satisfied. The loop runs
        // until no further suppressions occur (handles chained unless: dependencies).
        let leaf_context: FxHashSet<&str> = leaf_ids.iter().map(String::as_str).collect();
        self.apply_retroactive_unless_suppression_with_targets(
            &mut report.findings,
            crate::composite_rules::ReportLayout {
                archive_contents: &report.archive_contents,
                file_type: &report.target.file_type,
            },
            Some(&sink),
            None,
            None,
            Some(&leaf_context),
        );

        // Validation measured each of this file's AST queries once above.
        // Confirm the outliers while the file can still run them, on a
        // context shaped like the trait pass's so the second measurement is
        // of the same work.
        if crate::validation_performance::active() {
            let mut ctx = crate::composite_rules::context::EvaluationContext::new(
                report,
                binary_data,
                file_type,
                &self.platforms,
                None,
                cached_ast,
            )
            .with_section_map(&section_map)
            .with_deadline(std::time::Instant::now() + std::time::Duration::from_secs(180))
            .with_slow_rule_ms(self.slow_rule_ms);
            if let Some(kind_cache) = ast_kind_cache {
                ctx = ctx.with_ast_kind_cache(kind_cache);
            }
            ctx.ast_node_text = analysis.ast_node_text;
            ctx = ctx.with_ast_nodes_by_kind(ast_nodes_by_kind);
            if let Some(flag) = cancellation {
                ctx = ctx.with_cancellation(flag);
            }
            crate::validation_performance::confirm_outliers(
                &report.target.path,
                &report.target.sha256,
                |query, full_count| {
                    let _mode =
                        crate::composite_rules::evaluators::symbol_string::MatchCountGuard::set(
                            full_count,
                        );
                    crate::composite_rules::evaluators::ast::remeasure_ast_query(query, &ctx)
                },
            );
        }

        // The suppressions this file's evaluation withheld, so the report can
        // state what it decided not to say. Ordered strongest-first and
        // deduplicated by trait id — a trait re-evaluated across dependent
        // rounds records the same suppression each time.
        report.suppressions = sink.drain();
    }

    /// Re-evaluate atomic traits' file-context downgrades once every atom and
    /// composite of the file is in `report.findings`. Starts from the declared
    /// crit, so a downgrade that already fired at match time is not applied
    /// twice; `scope: parent` belongs to the file-tree pass.
    fn reeval_atomic_downgrades(
        &self,
        report: &mut AnalysisReport,
        binary_data: &[u8],
        cached_ast: Option<&tree_sitter::Tree>,
        file_type: RuleFileType,
        section_map: &SectionMap,
        sink: &crate::types::SuppressionSink,
    ) {
        // The trait whose `downgrade:` governs `finding`: its own definition,
        // or, for an engine-emitted finding, the override written at its id.
        // An override demotes from the finding's own criticality, since it
        // declares none.
        let candidate = |finding: &Finding| {
            let &idx = self.trait_id_map.get(finding.id.as_str())?;
            let rule = self.rules.trait_def(idx);
            rule.downgrade
                .as_ref()
                .is_some_and(|d| d.scope != Some(crate::composite_rules::Scope::Parent))
                .then_some((rule, rule.is_override()))
        };
        if !report.findings.iter().any(|f| candidate(f).is_some()) {
            return;
        }
        let updates: Vec<(usize, Criticality)> = {
            let ctx = crate::composite_rules::context::EvaluationContext::new(
                report,
                binary_data,
                file_type,
                &self.platforms,
                None,
                cached_ast,
            )
            .with_suppressions(Some(sink))
            .with_section_map(section_map);
            report
                .findings
                .iter()
                .enumerate()
                .filter_map(|(i, finding)| {
                    let (rule, is_hook) = candidate(finding)?;
                    let downgrade = rule.downgrade.as_ref()?;
                    let new_crit = if is_hook {
                        rule.evaluate_downgrade_of(&finding.id, downgrade, &finding.crit, &ctx)
                    } else {
                        rule.evaluate_downgrade(downgrade, &rule.crit, &ctx)
                    };
                    (new_crit < finding.crit).then_some((i, new_crit))
                })
                .collect()
        };
        for (idx, crit) in updates {
            report.findings[idx].crit = crit;
            report.findings[idx].downgraded = true;
        }
    }

    pub(crate) fn apply_retroactive_unless_suppression_to_findings(
        &self,
        findings: &mut Vec<Finding>,
        layout: crate::composite_rules::ReportLayout<'_>,
        sink: Option<&crate::types::SuppressionSink>,
    ) {
        self.apply_retroactive_unless_suppression_with_targets(
            findings, layout, sink, None, None, None,
        );
    }

    /// Recheck findings produced at container scope without reinterpreting
    /// member-local decisions against unrelated members' suppressors.
    pub(crate) fn apply_retroactive_unless_suppression_to_selected_findings(
        &self,
        findings: &mut Vec<Finding>,
        layout: crate::composite_rules::ReportLayout<'_>,
        targets: &FxHashSet<String>,
    ) {
        self.apply_retroactive_unless_suppression_with_targets(
            findings,
            layout,
            None,
            Some(targets),
            None,
            None,
        );
    }

    /// Re-evaluate `unless:` Trait conditions for all findings after the full evaluation
    /// pipeline (Steps 1-5) has completed.
    ///
    /// Two ordering constraints prevent `unless:` from working correctly at eval time:
    ///
    /// 1. **Atomic → composite**: Atomic traits (Steps 1-2) cannot check `unless:` conditions
    ///    that reference composites, because composites fire in Step 4.
    ///
    /// 2. **Composite → composite**: Composites evaluated in Pass 1 of Step 4 are run in
    ///    parallel and deduplicated by ID, so a composite with `unless: [other-composite]`
    ///    may fire before the referenced composite is in `all_findings`. Subsequent
    ///    iterations see the deduplication guard and skip re-evaluation.
    ///
    /// This method corrects both cases: after all findings are merged, it re-checks every
    /// finding's `unless:` Trait conditions against the complete finding set and removes
    /// any that should have been suppressed. It loops to a fixed point so cascading
    /// suppressions (A suppresses B which suppresses C) are fully resolved.
    ///
    /// Two sets hold findings of the same file kept elsewhere. A
    /// file-scoped `unless:` also sees `unless_context` (a leaf's parent);
    /// rules scoped to the leaf ignore it. The re-check of a withdrawn
    /// finding's dependents also counts `leg_context` (a host's anonymous
    /// leaves), so a composite keeps the legs it drew from them.
    pub(super) fn apply_retroactive_unless_suppression_with_targets(
        &self,
        findings: &mut Vec<Finding>,
        layout: crate::composite_rules::ReportLayout<'_>,
        sink: Option<&crate::types::SuppressionSink>,
        targets: Option<&FxHashSet<String>>,
        unless_context: Option<&FxHashSet<&str>>,
        leg_context: Option<&FxHashSet<&str>>,
    ) {
        // Third-party YARA findings are emitted by the scanner before the YAML
        // trait pass, so they cannot carry a normal `unless:` condition. Their
        // per-rule config may name a YAML context finding; apply that guard now,
        // once all same-file traits and composites are available.
        let has_third_party = findings.iter().any(|finding| {
            finding.id.as_str().starts_with("third_party/")
                && targets.is_none_or(|selected| selected.contains(finding.id.as_str()))
        });
        if has_third_party {
            let finding_id_refs: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
            let mut suppressed_third_party = FxHashSet::default();
            for finding in findings.iter() {
                if !finding.id.as_str().starts_with("third_party/")
                    || targets.is_some_and(|selected| !selected.contains(finding.id.as_str()))
                {
                    continue;
                }
                if let Some(context_id) = crate::third_party_config::third_party_unless_match(
                    finding.id.as_str(),
                    &finding_id_refs,
                ) {
                    tracing::debug!(
                        trait_id = %finding.id,
                        context_id,
                        "suppressed third-party YARA finding by configured unless context"
                    );
                    suppressed_third_party.insert(finding.id.to_string());
                }
            }
            if !suppressed_third_party.is_empty() {
                findings.retain(|finding| !suppressed_third_party.contains(finding.id.as_str()));
            }
        }

        let index = self.unless_index();
        if index.is_empty() {
            return;
        }

        // Archive assembly normally rechecks only findings produced at the
        // container level; a sibling's marker must not erase a member-local
        // decision. A rule that explicitly declares a parent-aware downgrade
        // opts into that parent context, though. Its inherited container copy
        // must also be eligible for the same parent `unless:` after member
        // downgrades have been applied, or the stale hostile copy survives on
        // the package while its source member is already downgraded.
        let parent_scoped_unless: Option<&FxHashSet<String>> = targets.map(|_| {
            index.parent_scoped_unless.get_or_init(|| {
                let has_parent_scope =
                    |downgrade: Option<&crate::composite_rules::DowngradeConditions>| {
                        downgrade.is_some_and(|downgrade| {
                            matches!(
                                downgrade.scope,
                                Some(
                                    crate::composite_rules::Scope::Parent
                                        | crate::composite_rules::Scope::FileOrParent
                                )
                            )
                        })
                    };
                index
                    .by_id
                    .iter()
                    .filter(|(_, source)| match **source {
                        super::UnlessSource::Trait(i) => {
                            has_parent_scope(self.rules.trait_def(i).downgrade.as_ref())
                        }
                        super::UnlessSource::Composite(i) => {
                            has_parent_scope(self.rules.composite(i).downgrade.as_ref())
                        }
                    })
                    .map(|(id, _)| id.clone())
                    .collect()
            })
        });

        // Iterate to fixed point: removing a finding can expose further suppressions
        // in rules whose `unless:` referenced the just-removed finding.
        loop {
            let own_ids: FxHashSet<&str> = findings.iter().map(|f| f.id.as_str()).collect();
            let file_ids: Option<FxHashSet<&str>> =
                unless_context.filter(|ctx| !ctx.is_empty()).map(|ctx| {
                    let mut merged = own_ids.clone();
                    merged.extend(ctx.iter().copied());
                    merged
                });

            let suppressed: FxHashSet<crate::types::Istr> = findings
                .iter()
                .filter(|finding| {
                    targets.is_none_or(|ids| {
                        ids.contains(finding.id.as_str())
                            || parent_scoped_unless
                                .is_some_and(|set| set.contains(finding.id.as_str()))
                    })
                })
                .filter_map(|finding| {
                    let source = index.by_id.get(finding.id.as_str())?;
                    let leaf_scoped = matches!(
                        *source,
                        super::UnlessSource::Composite(i)
                            if self.rules.composite(i).scope == Some(crate::composite_rules::Scope::Leaf)
                    );
                    let visible = if leaf_scoped {
                        &own_ids
                    } else {
                        file_ids.as_ref().unwrap_or(&own_ids)
                    };
                    let unless_conds = self.unless_conditions(*source);
                    let should_suppress = unless_conds.iter().any(|cond| {
                        cond.trait_references()
                            .iter()
                            .any(|id| self.unless_trait_id_matches(id, visible))
                    });
                    if !should_suppress {
                        return None;
                    }
                    // A parent-aware `downgrade:` opts its rule into the
                    // parent's exceptions, wherever its evidence lies.
                    let parent_aware = parent_scoped_unless
                        .is_some_and(|set| set.contains(finding.id.as_str()));
                    (parent_aware
                        || self.exception_covers(
                            finding,
                            *source,
                            findings,
                            unless_context.filter(|_| !leaf_scoped),
                            layout,
                        ))
                    .then(|| finding.id.clone())
                })
                .collect();

            if suppressed.is_empty() {
                break;
            }

            tracing::debug!(
                ?suppressed,
                "Retroactive unless-suppression: removing {} findings suppressed by post-eval conditions",
                suppressed.len()
            );

            // Record before removing: this is a suppression like any other,
            // and the only one an eval-time reader never sees — the trait fired
            // and lived in the report until the suppressor composite existed.
            if let Some(sink) = sink {
                for finding in findings
                    .iter()
                    .filter(|f| suppressed.contains(f.id.as_str()))
                    .filter(|f| f.crit >= crate::types::MIN_RECORDED_SUPPRESSION)
                {
                    sink.push(crate::types::Suppression {
                        id: finding.id.clone(),
                        crit: finding.crit,
                        kind: crate::types::SuppressionKind::Unless,
                        by: self.retroactive_suppressor_legs(finding, findings),
                    });
                }
            }

            let mut legs = unless_context.cloned().unwrap_or_default();
            legs.extend(leg_context.into_iter().flatten().copied());
            self.remove_findings_and_orphaned_dependents(findings, suppressed, &legs);
        }
    }

    /// Whether an `unless:` of `finding`'s rule holds, under the rule's scope,
    /// in every unit the finding has evidence in. A copy located in two
    /// members stays when only one of them is excepted.
    fn exception_covers(
        &self,
        finding: &Finding,
        source: super::UnlessSource,
        findings: &[Finding],
        host_ids: Option<&FxHashSet<&str>>,
        layout: crate::composite_rules::ReportLayout<'_>,
    ) -> bool {
        use crate::composite_rules::Scope;
        let scope = match source {
            super::UnlessSource::Trait(_) => Scope::File,
            super::UnlessSource::Composite(i) => self.rules.composite(i).effective_scope(),
        };
        if scope == Scope::Outer {
            return true;
        }
        let references: Vec<&str> = self
            .unless_conditions(source)
            .iter()
            .flat_map(Condition::trait_references)
            .map(String::as_str)
            .collect();
        let suppressors: Vec<&Finding> = findings
            .iter()
            .filter(|f| {
                references
                    .iter()
                    .any(|id| self.trait_reference_matches(id, &f.id))
            })
            .collect();
        // The host's findings are about the file its anonymous leaves are in.
        let host_excepts = host_ids.is_some_and(|ids| {
            references
                .iter()
                .any(|id| self.unless_trait_id_matches(id, ids))
        });
        let mut units: FxHashSet<&str> = finding
            .evidence
            .iter()
            .map(|e| {
                scope.exception_key(
                    e.location.as_deref(),
                    layout.archive_contents,
                    layout.file_type,
                )
            })
            .collect();
        if units.is_empty() {
            units.insert("");
        }
        units.iter().all(|unit| {
            (unit.is_empty() && host_excepts)
                || suppressors
                    .iter()
                    .any(|f| scope.holds_in(f, unit, layout.archive_contents, layout.file_type))
        })
    }

    /// The findings whose ids satisfy `finding`'s `unless:` legs, with the bytes
    /// they matched — the retroactive equivalent of `suppression_legs`, resolved
    /// against the surviving set rather than a live `ConditionResult`.
    fn retroactive_suppressor_legs(
        &self,
        finding: &Finding,
        findings: &[Finding],
    ) -> Vec<crate::types::SuppressionLeg> {
        let index = self.unless_index();
        let Some(source) = index.by_id.get(finding.id.as_str()) else {
            return Vec::new();
        };
        let mut legs = Vec::new();
        for cond in self.unless_conditions(*source) {
            // A union is one leg; emit every concrete suppressor only once.
            for suppressor in findings.iter().filter(|f| {
                cond.trait_references()
                    .iter()
                    .any(|id| self.trait_reference_matches(id, &f.id))
            }) {
                legs.push(crate::types::SuppressionLeg {
                    id: suppressor.id.clone(),
                    spans: crate::types::traits_findings::finding_spans(suppressor),
                });
            }
        }
        // By id, so which legs survive the cap does not depend on the order
        // the findings were produced in.
        legs.sort_by(|a, b| a.id.cmp(&b.id));
        legs.dedup_by(|a, b| a.id == b.id);
        legs.truncate(crate::types::MAX_EVIDENCE_PER_TRAIT);
        legs
    }

    /// Remove `removed`, then cascade: a composite that fired on a removed
    /// trait cited it in `trait_refs`, and that citation is now evidence the
    /// engine has decided does not hold. Strike the dead reference; a composite
    /// left with none of the trait evidence it fired on goes with it, which in
    /// turn can orphan a composite built on *that* one — so the cascade runs to
    /// a fixed point.
    ///
    /// Without this a retroactive suppression removed the trait but left every
    /// composite standing on it: the composite survived as a finding whose
    /// stated evidence was no longer in the report, and `trait_refs` named a
    /// trait no consumer could resolve.
    ///
    /// A composite keeping *some* of its cited legs is kept. That is exact for
    /// `any:`, and conservative for `all:` — a multi-leg `all:` that loses one
    /// leg is no longer satisfied, but re-deciding that needs the leg semantics
    /// the definition holds, not the flat `trait_refs` list. Keeping it errs
    /// toward reporting, which is the right way to err for a detector.
    ///
    /// A composite that loses *every* cited leg is kept only when its
    /// definition is satisfied again by legs still present, and it then cites
    /// those. `trait_refs` records the legs of the fixed-point round the rule
    /// first matched in, and a matched rule is not re-evaluated, so an `any:`
    /// alternative that matched a round later was never cited.
    pub(super) fn remove_findings_and_orphaned_dependents(
        &self,
        findings: &mut Vec<Finding>,
        removed: FxHashSet<crate::types::Istr>,
        context: &FxHashSet<&str>,
    ) {
        let mut removed = removed;
        while !removed.is_empty() {
            findings.retain(|f| !removed.contains(f.id.as_str()));

            // Shared handles, not copies: the ids outlive the `iter_mut` below
            // either way, and a copy of every id per round was an allocation
            // per finding.
            let owned_ids: Vec<crate::types::Istr> =
                findings.iter().map(|f| f.id.clone()).collect();
            let mut current_ids: FxHashSet<&str> =
                owned_ids.iter().map(crate::types::Istr::as_str).collect();
            current_ids.extend(context.iter().copied());
            let current_ids = ReferencedIds::new(current_ids);
            let mut orphaned: FxHashSet<crate::types::Istr> = FxHashSet::default();
            for finding in findings.iter_mut() {
                if finding.trait_refs.is_empty() {
                    continue;
                }
                let before = finding.trait_refs.len();
                finding.trait_refs.retain(|r| !removed.contains(r.as_str()));
                // By id through the index: a scan of every composite per
                // finding was quadratic in a large report.
                let composite = self
                    .composite_id_index()
                    .get(finding.id.as_str())
                    .map(|&idx| self.rules.composite(idx));
                let composite_invalidated = composite
                    .is_some_and(|rule| !self.composite_trait_legs_still_match(rule, &current_ids));
                if composite_invalidated {
                    orphaned.insert(finding.id.clone());
                } else if finding.trait_refs.is_empty() && before > 0 {
                    match composite
                        .and_then(|rule| self.trait_legs_resatisfying(rule, &current_ids))
                    {
                        Some(legs) => finding.trait_refs = legs,
                        None => {
                            orphaned.insert(finding.id.clone());
                        }
                    }
                }
            }
            if !orphaned.is_empty() {
                tracing::debug!(
                    "Retroactive unless-suppression: removing {} composites left with no cited evidence",
                    orphaned.len()
                );
            }
            removed = orphaned;
        }
    }

    /// The findings that satisfy `rule` again by its trait legs alone, or
    /// `None` when they do not. Every `all:` trait leg must still be present
    /// and enough `any:` trait legs to meet `needs`; an `any:` alternative
    /// that is not a trait reference cannot be re-checked here, so it does
    /// not count. Conditions on the file's own content are unaffected by a
    /// suppression and hold as they did.
    fn trait_legs_resatisfying(
        &self,
        rule: &crate::composite_rules::CompositeTrait,
        current_ids: &ReferencedIds<'_>,
    ) -> Option<Vec<crate::types::Istr>> {
        // Scanned, not looked up: the legs are cited in the set's order.
        let current_ids = &current_ids.ids;
        let backing = |condition: &Condition| -> Vec<&str> {
            let refs = condition.trait_references();
            if refs
                .iter()
                .all(|id| id.trim_end_matches('/').contains("::"))
            {
                return refs
                    .iter()
                    .filter_map(|id| current_ids.get(id.trim_end_matches('/')).copied())
                    .collect();
            }
            current_ids
                .iter()
                .copied()
                .filter(|candidate| {
                    refs.iter()
                        .any(|id| self.trait_reference_matches(id, candidate))
                })
                .collect()
        };
        fn trait_conditions(conditions: Option<&Vec<Condition>>) -> Vec<&Condition> {
            conditions
                .into_iter()
                .flatten()
                .filter(|condition| condition.is_trait_reference())
                .collect()
        }

        let mut legs: Vec<&str> = Vec::new();
        for condition in trait_conditions(rule.all.as_ref()) {
            let found = backing(condition);
            if found.is_empty() {
                return None;
            }
            legs.extend(found);
        }
        if let Some(any) = &rule.any {
            let needed = rule.needs.unwrap_or(1).min(any.len());
            let mut satisfied = 0;
            for condition in trait_conditions(Some(any)) {
                let found = backing(condition);
                if !found.is_empty() {
                    satisfied += 1;
                    legs.extend(found);
                }
            }
            if satisfied < needed {
                return None;
            }
        }
        if legs.is_empty() {
            return None;
        }
        legs.sort_unstable();
        legs.dedup();
        Some(legs.into_iter().map(|id| id.to_string().into()).collect())
    }

    /// Check the trait-reference parts of a previously matched composite after
    /// retroactive `unless:` suppression removed findings. This catches a
    /// composite that still has its `all:` legs but lost the only `any:` leg
    /// that made it match. Conditions that inspect bytes or other context are
    /// unchanged by this pass; a mixed `any:` group is therefore left alone.
    fn composite_trait_legs_still_match(
        &self,
        rule: &crate::composite_rules::CompositeTrait,
        current_ids: &ReferencedIds<'_>,
    ) -> bool {
        // The same suffix and directory-prefix rules as an ordinary trait
        // reference, answered from the index.
        let matches = |id: &str| current_ids.count(id) > 0;

        if let Some(all) = &rule.all {
            for condition in all {
                if condition.is_trait_reference()
                    && !condition.trait_references().iter().any(|id| matches(id))
                {
                    return false;
                }
            }
        }

        if let Some(any) = &rule.any
            && any.iter().all(Condition::is_trait_reference)
        {
            let mut matched = 0;
            for condition in any {
                let refs = condition.trait_references();
                let count = if refs
                    .iter()
                    .all(|id| id.trim_end_matches('/').contains("::"))
                {
                    refs.iter()
                        .filter(|id| current_ids.ids.contains(id.trim_end_matches('/')))
                        .count()
                } else if let [id] = refs {
                    current_ids.count(id)
                } else {
                    // Several references may name one id; count each id once.
                    current_ids
                        .ids
                        .iter()
                        .filter(|candidate| {
                            refs.iter()
                                .any(|id| self.trait_reference_matches(id, candidate))
                        })
                        .count()
                };
                matched += count;
            }
            if matched < rule.needs.unwrap_or(1) {
                return false;
            }
        }

        true
    }

    /// The retroactive-suppression tables, built on first use (see
    /// [`super::UnlessIndex`]). Definition IDs are qualified at load time
    /// (e.g. "well-known/foo::bar-id") and cover both traits and composites.
    pub(super) fn unless_index(&self) -> &super::UnlessIndex {
        self.unless_index.get_or_init(|| {
            let mut index = super::UnlessIndex::default();
            let traits = self
                .rules
                .all_traits()
                .iter()
                .enumerate()
                .filter(|(_, t)| t.unless.is_some())
                .map(|(i, t)| (t.id.as_str(), super::UnlessSource::Trait(i)));
            let composites = self
                .rules
                .all_composites()
                .iter()
                .enumerate()
                .filter(|(_, r)| r.unless.is_some())
                .map(|(i, r)| (r.id.as_str(), super::UnlessSource::Composite(i)));
            for (id, source) in traits.chain(composites) {
                // Last insert wins: composites shadow a trait sharing their
                // qualified ID, as in the map this index replaced.
                index.by_id.insert(id.to_owned(), source);
            }
            index
        })
    }

    /// The `unless:` list behind an [`super::UnlessSource`] handle. The index
    /// only stores definitions whose `unless` is present, so the fallback arm
    /// is unreachable in practice.
    fn unless_conditions(&self, source: super::UnlessSource) -> &[Condition] {
        match source {
            super::UnlessSource::Trait(i) => self.rules.trait_def(i).unless.as_deref(),
            super::UnlessSource::Composite(i) => self.rules.composite(i).unless.as_deref(),
        }
        .unwrap_or_default()
    }

    /// Check whether a trait ID from an `unless:` condition matches any finding in the set.
    ///
    /// Mirrors the ID-matching logic used in `eval_trait` so that retroactive suppression
    /// behaves identically to runtime evaluation.
    fn unless_trait_id_matches(&self, id: &str, all_ids: &FxHashSet<&str>) -> bool {
        let trimmed = id.trim_end_matches('/');
        if trimmed.contains("::") {
            return all_ids.contains(trimmed);
        }
        if !trimmed.contains('/') {
            return all_ids.iter().any(|finding_id| {
                finding_id
                    .strip_suffix(trimmed)
                    .is_some_and(|prefix| prefix.ends_with("::") || prefix.ends_with('/'))
            });
        }
        all_ids.iter().any(|finding_id| {
            finding_id.strip_prefix(trimmed).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with("::") || rest.starts_with('/')
            })
        })
    }

    /// Check whether one finding id satisfies a trait reference, including
    /// exact, same-directory suffix, and directory-prefix references.
    fn trait_reference_matches(&self, id: &str, finding_id: &str) -> bool {
        reference_matches(id, finding_id)
    }
}

/// Whether the trait reference `id` names the finding `finding_id`.
fn reference_matches(id: &str, finding_id: &str) -> bool {
    let id = id.trim_end_matches('/');

    // Specific reference (contains `::`): exact match only.
    if id.contains("::") {
        return finding_id == id;
    }

    // No slashes: suffix match (short name, same-directory style).
    // e.g. "terminate" matches "execution/process::terminate"
    if !id.contains('/') {
        return finding_id
            .strip_suffix(id)
            .is_some_and(|prefix| prefix.ends_with("::") || prefix.ends_with('/'));
    }

    // Has slashes but no `::`: directory-prefix match.
    // e.g. "micro-behaviors/fs" matches any finding under that path.
    finding_id
        .strip_prefix(id)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::") || rest.starts_with('/'))
}

/// The finding ids of one suppression round, arranged for the three ways a
/// trait reference names a finding ([`reference_matches`]):
/// exactly, as a directory it sits under, or by its short name.
///
/// Each composite finding re-checks its legs against every id every round.
/// Scanning the set per reference made that findings × references × ids: on a
/// 10,400-member APK, 15% of everything the thread carrying the archive did
/// after its members were analyzed. The directory table and the name table
/// are each built only when a reference needs it; most rounds ask for exact
/// ids alone.
struct ReferencedIds<'a> {
    ids: FxHashSet<&'a str>,
    /// Ids under each directory: for every prefix of an id whose rest is
    /// empty or starts with `::` or `/`, how many ids have it.
    under: std::cell::OnceCell<rustc_hash::FxHashMap<&'a str, usize>>,
    /// Ids with each short name: for every suffix of an id that follows `::`
    /// or `/`, how many ids have it.
    named: std::cell::OnceCell<rustc_hash::FxHashMap<&'a str, usize>>,
}

impl<'a> ReferencedIds<'a> {
    fn new(ids: FxHashSet<&'a str>) -> Self {
        Self {
            ids,
            under: std::cell::OnceCell::new(),
            named: std::cell::OnceCell::new(),
        }
    }

    /// How many ids `reference` matches, as [`reference_matches`] decides.
    fn count(&self, reference: &str) -> usize {
        let reference = reference.trim_end_matches('/');
        if reference.contains("::") {
            return usize::from(self.ids.contains(reference));
        }
        let table = if reference.contains('/') {
            self.under.get_or_init(|| self.cuts(true))
        } else {
            self.named.get_or_init(|| self.cuts(false))
        };
        table.get(reference).copied().unwrap_or(0)
    }

    /// How many ids have each part an id is cut into: what comes before a
    /// cut for the directories (`under`), what comes after for the names.
    fn cuts(&self, under: bool) -> rustc_hash::FxHashMap<&'a str, usize> {
        let mut table = rustc_hash::FxHashMap::default();
        for &id in &self.ids {
            let bytes = id.as_bytes();
            // Every cut is beside an ASCII separator or at an end, so each
            // is a character boundary, and each cut of one id has its own
            // length: an id is counted once per table entry.
            for cut in 0..=bytes.len() {
                if under {
                    let rest = &bytes[cut..];
                    if rest.is_empty() || rest[0] == b'/' || rest.starts_with(b"::") {
                        *table.entry(&id[..cut]).or_default() += 1;
                    }
                } else {
                    let before = &bytes[..cut];
                    if before.ends_with(b"/") || before.ends_with(b"::") {
                        *table.entry(&id[cut..]).or_default() += 1;
                    }
                }
            }
        }
        table
    }
}

#[cfg(test)]
mod referenced_ids_tests {
    use super::*;

    /// The index must count exactly the ids a scan with `reference_matches`
    /// finds, for every kind of reference and the awkward separators.
    #[test]
    fn counts_what_a_scan_of_the_ids_counts() {
        let ids = [
            "a/b/c::x",
            "a/b/c::y",
            "a/b::x",
            "a/b",
            "a/bc::x",
            "a",
            "x",
            "q::x",
            "a/b/c:::x",
            "a/b/c::x/y",
            "a/b/c::",
            "a/b/",
            "é/ü::ñ",
            "é/ü/ñ",
            "",
        ];
        let references = [
            "a",
            "a/",
            "a/b",
            "a/b/",
            "a/b/c",
            "a/bc",
            "a/b/c::x",
            "a/b/c::x/",
            "x",
            "y",
            ":x",
            "c",
            "b",
            "",
            "/",
            "é/ü",
            "ñ",
            "ü",
            "a/b/c::",
            "q",
            "x/y",
            "zz",
            "a/b/c::x/y",
        ];
        let index = ReferencedIds::new(ids.iter().copied().collect());
        for reference in references {
            let scanned = index
                .ids
                .iter()
                .filter(|id| reference_matches(reference, id))
                .count();
            assert_eq!(index.count(reference), scanned, "reference {reference:?}");
        }
    }
}

#[cfg(test)]
mod raw_gate_plan_tests;

#[cfg(test)]
mod merge_own_finding_tests;
