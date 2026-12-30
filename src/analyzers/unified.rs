//! Unified source code analyzer for all AST-based languages.
//!
//! This module provides a single analyzer that handles all tree-sitter supported
//! languages through configuration rather than separate implementations.
//!
//! # Design Philosophy
//!
//! Instead of having 15+ nearly-identical analyzer files, we:
//! 1. Define language configurations (tree-sitter language, node types, etc.)
//! 2. Use a single analysis pipeline that works for all languages
//! 3. Rely on the trait/YAML system for capability detection
//! 4. Keep binary analyzers (ELF, PE, Mach-O) and manifest analyzers separate

use crate::composite_rules::context::AstKindCache;

use crate::analyzers::symbol_extraction;
use crate::analyzers::{AnalysisInput, Analyzer, FileType, FileTypeExt};
use crate::capabilities::record_ast_kind_node;
use crate::types::{AnalysisReport, Function, StringInfo, TargetInfo};
use anyhow::Result;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use std::hash::Hasher;
use std::path::Path;
use std::sync::Arc;

/// Identity for `report.strings` dedup. JS `string` + `string_fragment` land
/// at the same trimmed offset; a linear `iter().any` on every push was
/// O(n²) memcmp on minified members (the CRT memcpy/memcmp bucket).
type SeenStringKey = (u64, u8, u64, u64);

/// Bound retained AST/decoded strings in aggregate, not by literal length.
/// Large embedded resources must remain visible to literal-based rules.
#[derive(Default)]
struct SeenStrings {
    keys: FxHashSet<SeenStringKey>,
    bytes: usize,
    truncated: bool,
}

impl SeenStrings {
    fn has_room(&mut self, length: usize) -> bool {
        let fits = self.keys.len() < crate::strings::MAX_STRINGS_PER_FILE
            && length <= crate::strings::MAX_TOTAL_STRING_BYTES.saturating_sub(self.bytes);
        if !fits && !self.truncated {
            tracing::warn!("source string retention limit reached; some literal evidence omitted");
            self.truncated = true;
        }
        fits
    }
}

fn seen_string_key(info: &StringInfo) -> SeenStringKey {
    let mut value_hash = FxHasher::default();
    value_hash.write(info.value.as_bytes());
    let mut chain_hash = FxHasher::default();
    for step in &info.encoding_chain {
        chain_hash.write(step.as_bytes());
        chain_hash.write_u8(0xff);
    }
    (
        info.offset.unwrap_or(u64::MAX),
        match info.section.as_deref() {
            Some("ast") => 1,
            Some("decoded") => 2,
            Some("ast-number") => 3,
            Some("ast-docstring") => 4,
            _ => 0,
        },
        chain_hash.finish(),
        value_hash.finish(),
    )
}

fn push_unique_string(report: &mut AnalysisReport, seen: &mut SeenStrings, info: StringInfo) {
    let key = seen_string_key(&info);
    if !seen.keys.contains(&key) && seen.has_room(info.value.len()) {
        seen.keys.insert(key);
        seen.bytes += info.value.len();
        report.strings.push(info);
    }
}

/// Configuration for a language analyzer.
#[derive(Clone, Debug)]
pub(crate) struct LanguageConfig {
    /// Language identifier (e.g., "python", "javascript")
    pub name: &'static str,
    /// File type for reports
    pub file_type: &'static str,
    /// Node types for function declarations
    pub function_node_types: &'static [&'static str],
    /// Field name for function names (usually "name")
    pub function_name_field: &'static str,
    /// Node types for string literals
    pub string_node_types: &'static [&'static str],
}

/// Get the language configuration for a file type.
#[must_use]
pub(crate) fn config_for_file_type(
    file_type: &crate::analyzers::FileType,
) -> Option<LanguageConfig> {
    use crate::analyzers::FileType;

    match file_type {
        FileType::Python => Some(LanguageConfig {
            name: "python",
            file_type: "python",
            function_node_types: &["function_definition", "async_function_definition"],
            function_name_field: "name",
            string_node_types: &["string", "string_content"],
        }),
        FileType::JavaScript => Some(LanguageConfig {
            name: "javascript",
            file_type: "javascript",
            function_node_types: &[
                "function_declaration",
                "function_expression",
                "arrow_function",
                "method_definition",
            ],
            function_name_field: "name",
            string_node_types: &["string", "template_string"],
        }),
        FileType::TypeScript => Some(LanguageConfig {
            name: "typescript",
            file_type: "javascript",
            function_node_types: &[
                "function_declaration",
                "function_expression",
                "arrow_function",
                "method_definition",
            ],
            function_name_field: "name",
            string_node_types: &["string", "template_string"],
        }),
        FileType::Go => Some(LanguageConfig {
            name: "go",
            file_type: "go",
            function_node_types: &["function_declaration", "method_declaration"],
            function_name_field: "name",
            string_node_types: &["raw_string_literal", "interpreted_string_literal"],
        }),
        FileType::Rust => Some(LanguageConfig {
            name: "rust",
            file_type: "rust",
            function_node_types: &["function_item"],
            function_name_field: "name",
            string_node_types: &["string_literal", "raw_string_literal"],
        }),
        FileType::Ruby => Some(LanguageConfig {
            name: "ruby",
            file_type: "ruby",
            function_node_types: &["method", "singleton_method"],
            function_name_field: "name",
            string_node_types: &[
                "string",
                "string_content",
                "simple_symbol",
                "delimited_symbol",
                "bare_symbol",
                "hash_key_symbol",
            ],
        }),
        FileType::Php => Some(LanguageConfig {
            name: "php",
            file_type: "php",
            function_node_types: &["function_definition", "method_declaration"],
            function_name_field: "name",
            string_node_types: &["string", "encapsed_string"],
        }),
        FileType::Shell => Some(LanguageConfig {
            name: "shell",
            file_type: "shell",
            function_node_types: &["function_definition"],
            function_name_field: "name",
            string_node_types: &["string", "raw_string"],
        }),
        FileType::Lua => Some(LanguageConfig {
            name: "lua",
            file_type: "lua",
            function_node_types: &["function_declaration", "local_function"],
            function_name_field: "name",
            string_node_types: &["string"],
        }),
        FileType::Perl => Some(LanguageConfig {
            name: "perl",
            file_type: "perl",
            function_node_types: &["subroutine_declaration", "method_declaration"],
            function_name_field: "name",
            string_node_types: &["string_literal", "interpolated_string"],
        }),
        FileType::PowerShell => Some(LanguageConfig {
            name: "powershell",
            file_type: "powershell",
            function_node_types: &["function_statement"],
            function_name_field: "name",
            string_node_types: &["string_literal", "expandable_string_literal"],
        }),
        FileType::Java => Some(LanguageConfig {
            name: "java",
            file_type: "java",
            function_node_types: &["method_declaration", "constructor_declaration"],
            function_name_field: "name",
            string_node_types: &["string_literal"],
        }),
        FileType::CSharp => Some(LanguageConfig {
            name: "csharp",
            file_type: "csharp",
            function_node_types: &["method_declaration", "constructor_declaration"],
            function_name_field: "name",
            string_node_types: &["string_literal", "verbatim_string_literal"],
        }),
        FileType::C => Some(LanguageConfig {
            name: "c",
            file_type: "c",
            function_node_types: &["function_definition"],
            function_name_field: "declarator",
            string_node_types: &["string_literal"],
        }),
        FileType::Swift => Some(LanguageConfig {
            name: "swift",
            file_type: "swift",
            function_node_types: &["function_declaration"],
            function_name_field: "name",
            string_node_types: &["line_string_literal", "multi_line_string_literal"],
        }),
        FileType::ObjectiveC => Some(LanguageConfig {
            name: "objective_c",
            file_type: "objective_c",
            function_node_types: &["function_definition", "method_definition"],
            function_name_field: "declarator",
            string_node_types: &["string_literal"],
        }),
        FileType::Groovy => Some(LanguageConfig {
            name: "groovy",
            file_type: "groovy",
            function_node_types: &["method_declaration", "function_declaration"],
            function_name_field: "name",
            // The grammar uses Java's character_literal node name for Groovy
            // single-quoted strings, including multi-character commands.
            string_node_types: &["string", "gstring", "character_literal"],
        }),
        FileType::Scala => Some(LanguageConfig {
            name: "scala",
            file_type: "scala",
            function_node_types: &["function_definition"],
            function_name_field: "name",
            string_node_types: &["string", "interpolated_string"],
        }),
        FileType::Kotlin => Some(LanguageConfig {
            name: "kotlin",
            file_type: "kotlin",
            function_node_types: &["fun_declaration", "function_declaration"],
            function_name_field: "name",
            string_node_types: &["line_string_literal", "multi_line_string_literal"],
        }),
        FileType::Zig => Some(LanguageConfig {
            name: "zig",
            file_type: "zig",
            function_node_types: &["fn_decl"],
            function_name_field: "name",
            string_node_types: &["string_literal"],
        }),
        FileType::Elixir => Some(LanguageConfig {
            name: "elixir",
            file_type: "elixir",
            function_node_types: &["call"], // def/defp are calls in Elixir's AST
            function_name_field: "target",
            string_node_types: &["string", "charlist"],
        }),
        FileType::Makefile => Some(LanguageConfig {
            name: "makefile",
            file_type: "makefile",
            function_node_types: &["rule"],
            function_name_field: "target",
            string_node_types: &["string"],
        }),
        _ => None,
    }
}

/// Unified source code analyzer.
///
/// Works with any tree-sitter supported language through configuration.
#[derive(Clone)]
pub(crate) struct UnifiedSourceAnalyzer {
    config: LanguageConfig,
    file_type: crate::analyzers::FileType,
    engine: crate::Engine,
    /// When true, skip embedded payload detection to prevent recursion.
    /// Set for analyzers created for inner analysis (e.g. decoded PowerShell).
    skip_embedded_detection: bool,
    /// Per-request cancellation flag.
    cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Where the source sits when it is a leaf of another file.
    lineage: Option<crate::analyzers::Lineage>,
}

impl std::fmt::Debug for UnifiedSourceAnalyzer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnifiedSourceAnalyzer")
            .field("config", &self.config)
            .field("file_type", &self.file_type)
            .field("engine", &self.engine)
            .finish()
    }
}

impl UnifiedSourceAnalyzer {
    /// Create a new analyzer for the given language configuration.
    pub(crate) fn new(config: LanguageConfig, file_type: crate::analyzers::FileType) -> Self {
        Self {
            config,
            file_type,
            engine: crate::Engine::empty(),
            skip_embedded_detection: false,
            cancellation: None,
            lineage: None,
        }
    }

    /// Create an analyzer for the given file type.
    #[must_use]
    pub(crate) fn for_file_type(file_type: &crate::analyzers::FileType) -> Option<Self> {
        config_for_file_type(file_type).map(|config| Self::new(config, *file_type))
    }

    /// Create analyzer with pre-existing capability mapper (wraps in Arc)
    #[cfg(test)]
    pub(crate) fn with_capability_mapper(
        mut self,
        capability_mapper: crate::capabilities::CapabilityMapper,
    ) -> Self {
        self.engine = crate::Engine::from_rules(std::sync::Arc::new(capability_mapper));
        self
    }

    /// Analyze under `engine`: its rules and settings.
    pub(crate) fn with_engine(mut self, engine: crate::Engine) -> Self {
        self.engine = engine;
        self
    }

    /// Analyze `content` (decoded from `bytes`) with the filefacts context
    /// opened on `bytes`, then adopt a self-extracting script's payload.
    fn analyze_with_ctx(
        &self,
        input: &AnalysisInput<'_>,
        content: &str,
        bytes: &[u8],
        ctx: &crate::analysis_context::AnalysisContext<'_>,
    ) -> AnalysisReport {
        let mut report = self.analyze_source_impl(
            input.path,
            content,
            input.strings,
            input.sha256.clone(),
            self.engine.compact_members(),
            Some(ctx),
            Some(input.data),
        );
        if self.file_type == FileType::Shell && !self.skip_embedded_detection {
            self.adopt_shell_payload(&mut report, ctx, bytes, input.depth);
        }
        report
    }

    /// Unpack and analyze the archive a self-extracting script carries past
    /// its text (a Makeself installer's tar.gz, say), where filefacts located
    /// it (`shell.payload_*`). Its members become leaves of the script, at
    /// the script's own depth so nested installers stay within the archive
    /// depth limit.
    fn adopt_shell_payload(
        &self,
        report: &mut AnalysisReport,
        ctx: &crate::analysis_context::AnalysisContext<'_>,
        bytes: &[u8],
        depth: u32,
    ) {
        let values = ctx.parsed.values();
        let Some(kind) = values
            .get("shell.payload_archive")
            .and_then(serde_json::Value::as_str)
        else {
            return;
        };
        let extent = |key| {
            values
                .get(key)
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
        };
        let Some(payload) = extent("shell.payload_offset")
            .zip(extent("shell.payload_size"))
            .and_then(|(offset, size)| bytes.get(offset..offset.checked_add(size)?))
        else {
            return;
        };
        let config = crate::analyzers::archive::ArchiveAnalyzerConfig::default()
            .with_depth(depth as usize)
            .with_cancellation(self.cancellation.clone());
        match crate::analyzers::overlay::analyze_overlay(
            payload,
            kind,
            &report.target.path,
            &self.engine,
            None,
            Some(&config),
        ) {
            Ok(overlay) => {
                let mut tools = std::mem::take(&mut report.metadata.tools_used);
                crate::analyzers::overlay::adopt_overlay(report, &mut tools, overlay);
                report.metadata.tools_used = tools;
            }
            Err(error) => {
                tracing::warn!(%error, kind, path = %report.target.path, "script payload not analyzed");
            }
        }
    }

    /// Disable embedded payload detection (base64 binary, PowerShell -EncodedCommand).
    /// Used for inner analysis to prevent recursive calling.
    pub(crate) fn without_embedded_detection(mut self) -> Self {
        self.skip_embedded_detection = true;
        self
    }

    /// Mark the analyzed source as a leaf of a `parent` file, decoded out of
    /// it through `encoding` when it was: its rules read `parent.type` and
    /// `file.encoding`.
    pub(crate) fn with_parent(
        mut self,
        parent: crate::analyzers::FileType,
        encoding: Option<Vec<String>>,
    ) -> Self {
        self.lineage = Some(crate::analyzers::Lineage::new(parent, encoding));
        self
    }

    /// Set per-request cancellation flag.
    #[must_use]
    pub(crate) fn with_cancellation(
        mut self,
        flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        self.cancellation = flag;
        self
    }

    /// Analyze `content` as this analyzer's configured language, forcing the
    /// parse grammar instead of re-detecting from `file_path`.
    ///
    /// `analyze_source` opens its context with `open`, which re-runs
    /// filefacts detection on the path. That is correct when `file_path` is a
    /// real file, but wrong for embedded code analyzed under a synthetic
    /// virtual path (`host.php##shell@0x0`): detection lands on `Unknown` and
    /// no AST is produced. The embedded-code detector already knows the inner
    /// language — it created this analyzer `for_file_type` — so the parse must
    /// honor that, not the virtual path.
    pub(crate) fn analyze_source_as_configured(
        &self,
        file_path: &Path,
        content: &str,
    ) -> AnalysisReport {
        if crate::validation_performance::active()
            && !self
                .cancellation
                .as_ref()
                .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        {
            let sha256 = crate::analyzers::utils::calculate_sha256(content.as_bytes());
            let is_yara_ext = file_path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara")
                });
            let opts_key = format!(
                "unified-cfg:{}:{}:{}:{}:{}:{}",
                self.file_type.label(),
                crate::analyzers::Lineage::cache_key(self.lineage.as_ref(), self.config.file_type),
                self.skip_embedded_detection,
                is_yara_ext,
                self.engine.compact_members(),
                self.engine.rules().traits_revision(),
            );
            let path_str = file_path.display().to_string();
            if let Some(mut cached) =
                crate::validation_performance::lookup_session_report(&sha256, &opts_key)
                && (cached.target.path == path_str
                    || crate::shared_resources::adopt_report_under(
                        &mut cached,
                        &path_str,
                        self.engine.rules().as_ref(),
                    ))
            {
                crate::restamp_path_derived_values(&mut cached, file_path);
                return cached;
            }
            let ctx = Some(crate::analysis_context::AnalysisContext::open_with(
                filefacts::OpenOptions::new().file_type(self.file_type),
                file_path,
                content.as_bytes(),
            ));
            let report = self.analyze_source_impl(
                file_path,
                content,
                &[],
                Some(sha256.clone()),
                false,
                ctx.as_ref(),
                Some(content.as_bytes()),
            );
            if crate::yara_engine::yara_degradation().is_none()
                && !crate::analysis_cache::evaluation_incomplete(&report)
            {
                crate::validation_performance::store_session_report(&sha256, &opts_key, &report);
            }
            return report;
        }
        let ctx = Some(crate::analysis_context::AnalysisContext::open_with(
            filefacts::OpenOptions::new().file_type(self.file_type),
            file_path,
            content.as_bytes(),
        ));
        self.analyze_source_impl(
            file_path,
            content,
            &[],
            None,
            false,
            ctx.as_ref(),
            Some(content.as_bytes()),
        )
    }

    pub(crate) fn analyze_source(&self, file_path: &Path, content: &str) -> AnalysisReport {
        let ctx = Some(crate::analysis_context::AnalysisContext::open(
            file_path,
            content.as_bytes(),
        ));
        self.analyze_source_impl(
            file_path,
            content,
            &[],
            None,
            false,
            ctx.as_ref(),
            Some(content.as_bytes()),
        )
    }

    // Mirrors the fields of an `AnalysisInput` plus the decoded `content`; the
    // path-based entry has no `AnalysisInput` to pass, so the pieces are
    // threaded individually rather than bundled.
    #[allow(clippy::too_many_arguments)]
    fn analyze_source_impl(
        &self,
        file_path: &Path,
        content: &str,
        preextracted_stng: &[stng::ExtractedString],
        precomputed_sha256: Option<String>,
        compact_filefacts_values: bool,
        source_ctx: Option<&crate::analysis_context::AnalysisContext<'_>>,
        original_bytes: Option<&[u8]>,
    ) -> AnalysisReport {
        let start = std::time::Instant::now();

        // Create target info
        let target = TargetInfo {
            path: file_path.display().to_string(),
            file_type: self.config.file_type.to_string(),
            size_bytes: original_bytes.map_or(content.len(), <[u8]>::len) as u64,
            sha256: precomputed_sha256.unwrap_or_else(|| {
                crate::analyzers::utils::calculate_sha256(
                    original_bytes.unwrap_or(content.as_bytes()),
                )
            }),
            architectures: None,
        };

        let mut report = AnalysisReport::new(target);
        crate::analyzers::Lineage::mark(self.lineage.as_ref(), &mut report);

        // `pyc.*` kv now comes from filefacts's dual emission step
        // in `evaluate_and_merge_findings`; no synthesis here.

        // Add structural feature

        let has_preextracted = !preextracted_stng.is_empty();
        // `source_ctx` is resolved by the caller — the threaded context when it
        // was opened on these exact bytes, else one opened on the normalized
        // `content` (UTF-16/lossy inputs diverge from the original bytes).
        let source_ast = source_ctx.and_then(crate::analysis_context::AnalysisContext::source_ast);
        let tree = source_ast.map(|ast| ast.tree);

        let mut ast_kind_cache = None;
        let mut ast_nodes_by_kind = None;
        let mut ast_node_text = crate::composite_rules::evaluators::NodeTextIndex::default();
        let mut seen_strings = SeenStrings::default();
        if let Some(tree) = tree {
            // One walk for functions, string/number/comment literals,
            // AstNodesByKind, and the trait kind-cache.
            let mapper = Arc::clone(self.engine.rules());
            let rule_ft = mapper.detect_file_type(self.config.file_type);
            let plan = mapper.ast_kind_cache_plan(rule_ft);
            let mut cache = FxHashMap::default();
            let mut by_kind =
                crate::composite_rules::context::AstNodesByKind::for_language(&tree.language());
            self.extract_ast_facts(
                tree,
                content,
                &mut report,
                &plan.required,
                &plan.call_types,
                &mut cache,
                &mut ast_node_text,
                &mut by_kind,
                &mut seen_strings,
            );
            ast_nodes_by_kind = Some(by_kind);
            if !plan.required.is_empty() {
                ast_kind_cache = Some(cache);
            }
        }
        if let Some(ctx) = source_ctx {
            symbol_extraction::ingest_filefacts_calls(&ctx.parsed, &mut report);
        }

        // Use caller-supplied strings if any; otherwise source them from the
        // threaded filefacts context (the string-extraction authority). When
        // the caller didn't open one, there are simply no pre-extracted strings.
        let stng_strings: &[stng::ExtractedString] = if has_preextracted {
            preextracted_stng
        } else {
            source_ctx.map_or(&[], crate::analysis_context::AnalysisContext::text_rows)
        };

        // Convert stng decoded strings to StringInfo and add to report.
        // Only decoded strings (base64, xor, etc.): raw literals are already
        // in the AST.
        let decoded: Vec<&stng::ExtractedString> = stng_strings
            .iter()
            .filter(|es| {
                matches!(
                    es.method,
                    stng::StringMethod::Base64Decode
                        | stng::StringMethod::Base64ObfuscatedDecode
                        | stng::StringMethod::Base32Decode
                        | stng::StringMethod::Base85Decode
                        | stng::StringMethod::XorDecode
                        | stng::StringMethod::HexDecode
                        | stng::StringMethod::UrlDecode
                        | stng::StringMethod::UnicodeEscapeDecode
                        | stng::StringMethod::ScriptDecode
                        | stng::StringMethod::Base64KeystreamDecode
                )
            })
            .collect();
        // A decoder's output can itself be encoded. Peel the rest so the
        // string is the innermost content and the chain records how it was
        // reached (`base64+base64`) — see the same call in the generic
        // analyzer. Each string is peeled on its own, so a bundle's thousands
        // are peeled side by side, and added in their order below.
        let peel = |es: &&stng::ExtractedString| {
            let chain: Vec<String> = super::generic::stng_method_encoding(es.method)
                .iter()
                .map(|link| (*link).to_string())
                .collect();
            super::generic::peel_nested_encoding(&es.value, chain)
        };
        let peeled: Vec<(String, Vec<String>)> = if decoded.len()
            >= crate::extractors::encoded_payload::PARALLEL_MIN_STRINGS
            && crate::rayon_nest::inner_work_parallel()
        {
            decoded.par_iter().map(peel).collect()
        } else {
            decoded.iter().map(peel).collect()
        };
        for (es, (value, encoding_chain)) in decoded.into_iter().zip(peeled) {
            let decoded = crate::types::StringInfo {
                value: value.into(),
                offset: Some(es.data_offset),
                string_type: es.kind,
                encoding: "utf-8".to_string(),
                section: Some("decoded".to_string()),
                encoding_chain,
                fragments: None,
            };
            // Source literals are decoded separately below because stng's
            // byte scan can see a whole minified line rather than each
            // quoted value. Avoid double-counting when both paths recover
            // the same encoded literal at the same source offset.
            push_unique_string(&mut report, &mut seen_strings, decoded);
        }

        // A reconstructed string is evidence of embedded content, not proof
        // that the carrier evaluates it. Keep it in the decoded string index.
        if matches!(self.file_type, FileType::JavaScript | FileType::TypeScript)
            && let Some(tree) = tree
        {
            for (offset, value) in super::js_padded_xor::decode(content, tree) {
                push_unique_string(
                    &mut report,
                    &mut seen_strings,
                    StringInfo {
                        value: value.into(),
                        offset: Some(offset),
                        string_type: None,
                        encoding: "utf-8".to_string(),
                        section: Some("decoded".to_string()),
                        encoding_chain: vec!["hex".into(), "xor".into()],
                        fragments: None,
                    },
                );
            }
        }

        drop(seen_strings);

        if tree.is_some() {
            // Call sites were ingested from filefacts above, before this:
            // the alias pass below rewrites everything already in
            // `report.imports`, so they have to be present for
            // `alias.decompress` to resolve to `zlib.decompress`.
            // Module imports come from filefacts's per-language queries; cleave
            // only adds Python `__import__` alias resolution on top.
            if let Some(ctx) = source_ctx {
                symbol_extraction::ingest_filefacts_imports(
                    &ctx.parsed,
                    &self.file_type,
                    &mut report,
                );
                // A module's export surface (CommonJS `exports.x = …`), so a
                // diff sees the API a release adds, not only what it calls.
                report.exports.extend(ctx.exports_from_filefacts());
            }

            // Analyze paths and environment variables

            // `text.*` / `identifiers.*` / `strings.*` / `comments.*` /
            // `functions.*` / `imports.*` metrics all flow through
            // filefacts's source extractor now and get merged into
            // `report.filefacts_metrics` inside the capability mapper.
        }
        // Detect base64 binary payloads and plain embedded code.
        // Guard against recursion: when this analyzer was created for inner analysis
        // (e.g. decoding a -EncodedCommand payload), skip to avoid infinite loops.
        if !self.skip_embedded_detection {
            let parent = file_path.display().to_string();
            if matches!(self.file_type, FileType::JavaScript | FileType::TypeScript)
                && let Some(ast) = source_ast
            {
                for command in unpack::js_xor_command::decode(ast.source, ast.tree) {
                    if let Some(layer) = super::embedded_code_detector::analyze_decoded_script_layer(
                        &parent,
                        &command.text,
                        command.offset,
                        crate::extractors::language_file_type(command.language),
                        &crate::analyzers::Lineage::new(
                            self.file_type,
                            Some(vec!["hex".into(), "xor".into()]),
                        ),
                        &self.engine,
                        parent.matches("##").count(),
                        false,
                    ) {
                        report.files.push(layer);
                    }
                }
            }
            if self.file_type == FileType::Python
                && let Some(ast) = source_ast
            {
                for command in unpack::python_encoded_command::decode(ast.source, ast.tree) {
                    if let Some(layer) = super::embedded_code_detector::analyze_decoded_script_layer(
                        &parent,
                        &command.text,
                        command.offset,
                        FileType::Shell,
                        &crate::analyzers::Lineage::new(self.file_type, Some(command.chain)),
                        &self.engine,
                        0,
                        false,
                    ) {
                        report.files.push(layer);
                    }
                }
            }
            // stng already found/decoded obfuscated script blobs during string
            // extract, but it shreds `DeobfuscationResult.decoded` into
            // `ScriptDecode` fragments. Keep the full payload as a typed
            // source layer here and skip the home-grown EncodedCommand scan.
            report.files.extend(
                crate::analyzers::embedded_code_detector::analyze_script_deobfuscation_layers(
                    &parent,
                    self.file_type,
                    content,
                    &self.engine,
                    0,
                    self.cancellation.as_deref(),
                ),
            );
            if self.file_type == FileType::Lua
                && let Some(ast) =
                    source_ctx.and_then(crate::analysis_context::AnalysisContext::source_ast)
                && let Some(decoded) = unpack::lua_constants::decode(ast.source, ast.tree)
                && let Some(layer) =
                    crate::analyzers::embedded_code_detector::analyze_decoded_script_layer(
                        &parent,
                        &decoded,
                        0,
                        FileType::Lua,
                        &crate::analyzers::Lineage::new(
                            self.file_type,
                            Some(vec!["lua-constant-strings".to_string()]),
                        ),
                        &self.engine,
                        0,
                        false,
                    )
            {
                report.files.push(layer);
            }
            // Reduce only proved constant decoder calls; retain the original
            // host and expose the result as a separate, bounded source layer.
            if matches!(self.config.name, "javascript" | "typescript")
                && let Some(ast) =
                    source_ctx.and_then(crate::analysis_context::AnalysisContext::source_ast)
            {
                let table = unpack::js_string_table::decode(ast.source, ast.tree);
                if let Some(decoded) = &table
                    && let Some(layer) =
                        crate::analyzers::embedded_code_detector::analyze_decoded_script_layer(
                            &parent,
                            decoded,
                            0,
                            FileType::JavaScript,
                            &crate::analyzers::Lineage::new(
                                self.file_type,
                                Some(vec!["js-constant-string-table".to_string()]),
                            ),
                            &self.engine,
                            0,
                            false,
                        )
                {
                    report.files.push(layer);
                }
                // js-confuser layers (Function bodies, concealed strings,
                // nested programs), stacked over the table reduction above.
                for layer in unpack::js_confuser::layers(ast.source, table.as_deref()) {
                    let chain = layer.chain.iter().map(|m| (*m).to_string()).collect();
                    if let Some(found) =
                        crate::analyzers::embedded_code_detector::analyze_decoded_script_layer(
                            &parent,
                            &layer.text,
                            layer.offset as u64,
                            FileType::JavaScript,
                            &crate::analyzers::Lineage::new(self.file_type, Some(chain)),
                            &self.engine,
                            0,
                            false,
                        )
                    {
                        report.files.push(found);
                    }
                }
            }
            if matches!(self.config.name, "javascript" | "typescript")
                && let Some(ast) =
                    source_ctx.and_then(crate::analysis_context::AnalysisContext::source_ast)
            {
                for (offset, decoded) in unpack::js_joined_module::decode(ast.source, ast.tree) {
                    for (inner, extra_chain) in unpack::js_joined_module::encrypted_layers(
                        ast.source, ast.tree, &decoded, offset,
                    ) {
                        let mut chain = vec!["js-joined-base64-module".to_string()];
                        chain.extend(extra_chain);
                        if let Some(layer) =
                            crate::analyzers::embedded_code_detector::analyze_decoded_script_layer(
                                &parent,
                                &inner,
                                offset,
                                FileType::JavaScript,
                                &crate::analyzers::Lineage::new(self.file_type, Some(chain)),
                                &self.engine,
                                0,
                                false,
                            )
                        {
                            report.files.push(layer);
                        }
                    }
                    if let Some(layer) =
                        crate::analyzers::embedded_code_detector::analyze_decoded_script_layer(
                            &parent,
                            &decoded,
                            offset,
                            FileType::JavaScript,
                            &crate::analyzers::Lineage::new(
                                self.file_type,
                                Some(vec!["js-joined-base64-module".to_string()]),
                            ),
                            &self.engine,
                            0,
                            false,
                        )
                    {
                        report.files.push(layer);
                    }
                }
            }
            if matches!(self.config.name, "javascript" | "typescript" | "perl")
                && let Some(ctx) = source_ctx
            {
                // Plaintext views in another language, not concealment.
                crate::analyzers::embedded_layers::attach(
                    &mut report,
                    &parent,
                    self.file_type,
                    ctx,
                    &self.engine,
                );
            }
            if self.file_type == FileType::Shell
                && let Some(ctx) = source_ctx
            {
                // Standalone crontabs classify as Shell; carve each scheduled
                // command column as a declared `##shell` leaf so shell AST and
                // call rules see the real command rather than `* * * * *`.
                super::declared_sources::append(
                    &ctx.parsed,
                    &self.engine,
                    &mut report,
                    self.cancellation.as_ref(),
                );
            }
            // Borrow the host haystack instead of copying `content` and
            // `report.strings` per member.
            // A module containing only immutable quoted constants has no
            // executable use of those strings. Keep its encoded layers, but
            // do not infer program behavior from plain quoted source examples.
            let data_only = matches!(self.config.name, "javascript" | "typescript" | "python")
                && source_ctx
                    .is_some_and(|ctx| ctx.parsed.metrics().get("source.data_only") == Some(1.0));
            let encoded_constants: Vec<_> = if data_only {
                report
                    .strings
                    .iter()
                    .filter(|s| !s.encoding_chain.is_empty())
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let layers = crate::analyzers::embedded_code_detector::process_all_strings_with_host(
                &parent,
                if data_only {
                    &encoded_constants
                } else {
                    &report.strings
                },
                &self.engine,
                0,
                Some(&self.file_type),
                self.cancellation.as_deref(),
                true,
                if data_only { None } else { Some(content) },
            );
            report.files.extend(layers);
        }

        if let Some(ctx) = source_ctx {
            let view = crate::types::FilefactsView::of(ctx, compact_filefacts_values);
            if !view.is_empty() {
                report.filefacts = Some(view);
            }
            report.identity = ctx.identity();
        }

        // Source traits need inline YARA before composites are evaluated.
        // Borrow original bytes: the parser's recovered UTF-8 source is a
        // syntax view and can replace bytes in legacy/polyglot scripts.
        let rule_bytes = source_ctx.map_or(content.as_bytes(), |ctx| ctx.content);
        let yara_bytes = original_bytes.unwrap_or(rule_bytes);
        let is_yara_rule_source = self.file_type == FileType::Yara
            || file_path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara")
                });
        let inline_yara = if is_yara_rule_source {
            None
        } else {
            self.engine.yara().map(|yara| {
                crate::process_yara_result(
                    &mut report,
                    Some(yara.scan_bytes(yara_bytes, Some(&self.file_type.yara_filetypes()))),
                    Some(yara),
                )
            })
        };

        // Evaluate all rules (atomic + composite) and merge into report,
        // borrowing the same filefacts context used for source AST extraction.
        let matching_start = tracing::enabled!(tracing::Level::DEBUG).then(std::time::Instant::now);
        self.engine.evaluate_and_merge_findings_with_precomputed(
            &mut report,
            rule_bytes,
            crate::capabilities::AnalysisBorrow::with_filefacts(tree, source_ctx)
                .with_ast_kind_cache(ast_kind_cache.as_ref())
                .with_ast_node_text(&ast_node_text)
                .with_ast_nodes_by_kind(ast_nodes_by_kind.as_ref()),
            inline_yara.as_ref(),
            None,
            None,
            None,
        );

        report.metadata.analysis_duration_ms = start.elapsed().as_millis() as u64;
        if let Some(matching_start) = matching_start {
            tracing::debug!(
                path = %file_path.display(),
                size_bytes = content.len(),
                preparation_ms = matching_start.duration_since(start).as_millis() as u64,
                matching_ms = matching_start.elapsed().as_millis() as u64,
                total_ms = report.metadata.analysis_duration_ms,
                "source analysis timing",
            );
        }

        report
            .metadata
            .tools_used
            .push(format!("tree-sitter-{}", self.config.name));

        report
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_ast_facts<'a, 'src>(
        &self,
        tree: &'a tree_sitter::Tree,
        content: &'src str,
        report: &mut AnalysisReport,
        required_node_types: &FxHashSet<String>,
        call_node_types: &FxHashSet<&'static str>,
        kind_cache: &mut AstKindCache,
        node_text: &mut crate::composite_rules::evaluators::NodeTextIndex<'src>,
        nodes_by_kind: &mut crate::composite_rules::context::AstNodesByKind<'a>,
        seen_strings: &mut SeenStrings,
    ) {
        let source = content.as_bytes();
        let mut cursor = tree.walk();
        self.walk_ast_facts(
            &mut cursor,
            source,
            report,
            required_node_types,
            call_node_types,
            kind_cache,
            node_text,
            nodes_by_kind,
            seen_strings,
        );
        node_text.finish();
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_ast_facts<'a, 'src>(
        &self,
        cursor: &mut tree_sitter::TreeCursor<'a>,
        source: &'src [u8],
        report: &mut AnalysisReport,
        required_node_types: &FxHashSet<String>,
        call_node_types: &FxHashSet<&'static str>,
        kind_cache: &mut AstKindCache,
        node_text: &mut crate::composite_rules::evaluators::NodeTextIndex<'src>,
        nodes_by_kind: &mut crate::composite_rules::context::AstNodesByKind<'a>,
        seen_strings: &mut SeenStrings,
    ) {
        const F_FUNCTION: u8 = 1 << 0;
        const F_STRING: u8 = 1 << 1;
        const F_NUMERIC: u8 = 1 << 2;
        const F_COMMENT: u8 = 1 << 3;
        const F_AST_COMMENT: u8 = 1 << 4;
        const F_FOR_STMT: u8 = 1 << 5;
        const F_PAIR: u8 = 1 << 6;
        const F_INDEXED_TEXT: u8 = 1 << 7;
        const NODE_TEXT_MASK: u8 = F_AST_COMMENT | F_FOR_STMT | F_PAIR | F_INDEXED_TEXT;

        let language = cursor.node().language();
        let kind_flags = cached_kind_flags(&self.config, &language);
        let kind_count = kind_flags.len();
        let word_count = kind_count.div_ceil(64);
        let mut seen_kids = vec![0u64; word_count];
        let mut req_mask = vec![0u64; word_count];
        let mut req_overflow = false;
        for req in required_node_types {
            let mut matched_id = false;
            for named in [true, false] {
                let id = language.id_for_node_kind(req, named) as usize;
                if id < kind_count && language.node_kind_for_id(id as u16) == Some(req.as_str()) {
                    req_mask[id >> 6] |= 1u64 << (id & 63);
                    matched_id = true;
                }
            }
            if !matched_id {
                req_overflow = true;
            }
        }

        let is_python = self.config.name == "python";
        let byte_limit = source
            .len()
            .min(crate::composite_rules::evaluators::AST_QUERY_BYTE_LIMIT);
        let mut depth: u32 = 0;
        loop {
            let node = cursor.node();
            if node.start_byte() < byte_limit && node.is_named() {
                nodes_by_kind.record_named(node);
            }
            let kid = node.kind_id() as usize;
            let (f, is_req) = if kid < kind_count {
                let w = kid >> 6;
                let bit = 1u64 << (kid & 63);
                seen_kids[w] |= bit;
                (kind_flags[kid], req_overflow || (req_mask[w] & bit) != 0)
            } else {
                let kind = node.kind();
                node_text.insert_kind(kind);
                (
                    compute_kind_flag(&self.config, kind),
                    required_node_types.contains(kind),
                )
            };

            if f != 0 || is_req {
                let kind = node.kind();
                if f & NODE_TEXT_MASK != 0 {
                    node_text.record_node_flagged(
                        kind,
                        &node,
                        source,
                        f & F_AST_COMMENT != 0,
                        f & F_FOR_STMT != 0,
                        f & F_PAIR != 0,
                        f & F_INDEXED_TEXT != 0,
                    );
                }
                if is_req {
                    record_ast_kind_node(
                        kind,
                        &node,
                        source,
                        required_node_types,
                        call_node_types,
                        kind_cache,
                    );
                }
                if f & F_FUNCTION != 0 {
                    let name = self
                        .extract_function_name(&node, source)
                        .unwrap_or_else(|| "anonymous".to_string());

                    report.functions.push(Function {
                        name,
                        offset: Some(format!("0x{:x}", node.start_byte())),
                        size: Some((node.end_byte() - node.start_byte()) as u64),
                        complexity: None,
                        calls: Vec::new(),
                        control_flow: None,
                        register_usage: None,
                        constants: Vec::new(),
                        signature: None,
                        nesting: None,
                        call_patterns: None,
                    });
                }

                if f & F_STRING != 0 {
                    self.collect_string_node(
                        &node,
                        source,
                        report,
                        seen_strings,
                        is_python && is_python_docstring_literal(cursor),
                    );
                } else if f & F_NUMERIC != 0 {
                    if let Ok(text) = node.utf8_text(source)
                        && let Some((value, radix)) = parse_numeric_literal(text)
                    {
                        report.strings.push(StringInfo {
                            value: value.to_string().into(),
                            offset: Some(node.start_byte() as u64),
                            string_type: None,
                            encoding: radix.to_string(),
                            section: Some("ast-number".to_string()),
                            encoding_chain: Vec::new(),
                            fragments: None,
                        });
                    }
                } else if f & F_COMMENT != 0
                    && let Ok(text) = node.utf8_text(source)
                {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() && trimmed.len() < 10000 {
                        report.comments.push(StringInfo {
                            value: trimmed.to_string().into(),
                            offset: Some(node.start_byte() as u64),
                            string_type: None,
                            encoding: "utf-8".to_string(),
                            section: Some("comment".to_string()),
                            encoding_chain: Vec::new(),
                            fragments: None,
                        });
                    }
                }
            }

            if cursor.goto_first_child() {
                depth += 1;
                node_text.note_depth(depth);
                continue;
            }
            if cursor.goto_next_sibling() {
                continue;
            }
            loop {
                if !cursor.goto_parent() {
                    for (w, &bits) in seen_kids.iter().enumerate() {
                        let mut rem = bits;
                        let base = w * 64;
                        while rem != 0 {
                            let tz = rem.trailing_zeros() as usize;
                            rem &= rem - 1;
                            if let Some(kind) = language.node_kind_for_id((base + tz) as u16) {
                                node_text.insert_kind(kind);
                            }
                        }
                    }
                    return;
                }
                depth -= 1;
                if cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }

    fn collect_string_node(
        &self,
        node: &tree_sitter::Node<'_>,
        source: &[u8],
        report: &mut AnalysisReport,
        seen_strings: &mut SeenStrings,
        is_docstring: bool,
    ) {
        let Ok(text) = node.utf8_text(source) else {
            return;
        };
        let s = text
            .trim_start_matches('"')
            .trim_end_matches('"')
            .trim_start_matches('\'')
            .trim_end_matches('\'')
            .trim_start_matches('`')
            .trim_end_matches('`')
            .trim_start_matches("[[")
            .trim_end_matches("]]")
            .trim_start_matches("@\"")
            .trim_end_matches("\"@")
            .trim_start_matches(':'); // Ruby symbol literals like :alias_method

        if s.is_empty() || !seen_strings.has_room(s.len()) {
            return;
        }
        // `s` is a subslice of `text` after the leading quote/
        // bracket bytes are trimmed, so the node start must be
        // advanced by that delta — otherwise the recorded offset
        // points at the opening quote while `value` excludes it,
        // shifting every downstream span one byte left (the span
        // would cover `"gzi` instead of `gzip`).
        let lead = s.as_ptr() as u64 - text.as_ptr() as u64;
        let offset = node.start_byte() as u64 + lead;
        let literal = StringInfo {
            value: s.to_string().into(),
            offset: Some(offset),
            string_type: None,
            encoding: "utf-8".to_string(),
            section: Some(if is_docstring { "ast-docstring" } else { "ast" }.to_string()),
            encoding_chain: Vec::new(),
            fragments: None,
        };
        push_unique_string(report, seen_strings, literal);

        // The literal as the program will actually use it, when the source
        // spelled it with escapes. Pushed *in addition to* the raw form, and
        // into the same `ast` section, so that `type: literal` sees both: rules
        // that deliberately match escaped spellings (obfuscation detectors
        // keying on `\x` runs) keep working, while rules written against the
        // plain text start working.
        //
        // Without this, an obfuscator's string table defeats the literal
        // matcher outright — `js-obfuscator` escapes every space, so a shipped
        // `powershell\x20-Command\x20\x22irm\x20…\x20|\x20iex\x22` is
        // invisible to a rule looking for `powershell -Command`. It also made
        // `cleave facts literals`, which reports the decoded value, disagree
        // with what rules could match — so an author following the rule guide
        // would write a matcher against a string that could never fire.
        let is_python_raw = |raw: &str| {
            let trimmed = raw.trim_start_matches(['b', 'B', 'f', 'F', 'r', 'R', 'u', 'U']);
            let prefix = &raw[..raw.len() - trimmed.len()];
            !prefix.is_empty()
                && prefix.len() <= 2
                && (trimmed.starts_with('"') || trimmed.starts_with('\''))
                && prefix.bytes().any(|b| matches!(b, b'r' | b'R'))
        };
        let is_raw_string = match self.config.name {
            "lua" => {
                text.starts_with('[')
                    || node.parent().is_some_and(|parent| {
                        parent.kind() == "string"
                            && parent
                                .utf8_text(source)
                                .is_ok_and(|raw| raw.starts_with('['))
                    })
            }
            "python" => {
                is_python_raw(text)
                    || node.parent().is_some_and(|parent| {
                        parent.kind() == "string"
                            && parent.utf8_text(source).is_ok_and(is_python_raw)
                    })
            }
            "go" | "rust" => node.kind() == "raw_string_literal",
            "shell" => node.kind() == "raw_string",
            "csharp" => {
                matches!(
                    node.kind(),
                    "verbatim_string_literal" | "raw_string_literal"
                ) || text.starts_with("@\"")
            }
            _ => false,
        };
        let decoded_escapes = if is_raw_string {
            // Raw/verbatim string literals preserve backslashes verbatim.
            s.to_string()
        } else {
            filefacts::decode_source_escapes_for_type(
                s,
                FileType::from_label(self.config.file_type).unwrap_or(FileType::Unknown),
            )
        };
        if decoded_escapes != s {
            let unescaped = StringInfo {
                value: decoded_escapes.into(),
                offset: Some(offset),
                string_type: None,
                encoding: "utf-8".to_string(),
                section: Some(if is_docstring { "ast-docstring" } else { "ast" }.to_string()),
                // Deliberately no encoding chain. This is the same datum as the
                // source literal, normalised — not a concealment layer wrapped
                // around it. Recording it as encoded would make every ordinary
                // string that merely contains a `\n` look deliberately hidden,
                // and `type: encoded` rules exist precisely to find the strings
                // someone took the trouble to hide.
                encoding_chain: Vec::new(),
                fragments: None,
            };
            push_unique_string(report, seen_strings, unescaped);
        }

        // stng intentionally uses a conservative threshold
        // when decoding arbitrary byte runs. In minified source,
        // however, its raw scan often sees the whole line rather
        // than the individual quoted values. Decode compact,
        // syntactically confirmed hex string literals here so
        // obfuscated API names such as `createDecipher` and
        // `_compile` remain available to `type: encoded` rules.
        // Requiring six printable decoded bytes rejects hashes,
        // keys, color values, and arbitrary binary material.
        if let Some(decoded) = decode_printable_hex_literal(s) {
            let decoded = StringInfo {
                value: decoded.into(),
                offset: Some(offset),
                string_type: None,
                encoding: "utf-8".to_string(),
                section: Some("decoded".to_string()),
                encoding_chain: vec!["hex".to_string()],
                fragments: None,
            };
            push_unique_string(report, seen_strings, decoded);
        }

        // Language-specific stng adapters do not all recognize the same
        // source-level Base64 spellings. Kotlin, for example, exposes a
        // parser-confirmed literal but historically did not emit the decoded
        // companion that Elixir emitted for the identical unpadded payload.
        // Decode isolated literals here so `type: encoded` has a consistent
        // surface across unified source languages. Requiring a substantial,
        // wholly printable payload avoids turning hashes and binary resources
        // into misleading decoded-string facts.
        if let Some(decoded) = decode_printable_base64_literal(s) {
            let decoded = StringInfo {
                value: decoded.into(),
                offset: Some(offset),
                string_type: None,
                encoding: "utf-8".to_string(),
                section: Some("decoded".to_string()),
                encoding_chain: vec!["base64".to_string()],
                fragments: None,
            };
            push_unique_string(report, seen_strings, decoded);
        }
    }

    /// Name a function definition.
    ///
    /// A function symbol is the function's name and nothing else -- `g`, not
    /// `g(void)`. In C the configured field (`declarator`) does not hold the
    /// name: it holds a `function_declarator` whose own text is the whole
    /// signature, wrapped in a `pointer_declarator` when the function returns
    /// a pointer. Taking that node's text verbatim named every C function
    /// after its parameter list, which no `type: symbol` matcher could equal
    /// and which disagreed with the name filefacts reports for the same node.
    /// Descend to the identifier instead.
    fn extract_function_name<'a>(
        &self,
        node: &tree_sitter::Node<'a>,
        source: &[u8],
    ) -> Option<String> {
        // Try the configured field name first
        if let Some(name_node) = node.child_by_field_name(self.config.function_name_field)
            && let Some(name) = declarator_identifier(&name_node, source, 0)
        {
            return Some(name);
        }

        // Fallback: look for identifier children
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                if (child.kind() == "identifier" || child.kind() == "name")
                    && let Ok(name) = child.utf8_text(source)
                    && !name.is_empty()
                {
                    return Some(name.to_string());
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
        None
    }
}

/// Return whether a Python string node belongs to the module, class, or
/// function docstring: a standalone string expression in the first statement
/// slot of that scope. Nested literals in a call in that slot are not docs.
fn is_python_docstring_literal(at: &tree_sitter::TreeCursor<'_>) -> bool {
    // A copy of the walk's cursor climbs in constant time per step, where
    // `Node::parent` descends from the root each time it is asked.
    let mut up = at.clone();
    while up.node().kind() != "expression_statement" {
        if !up.goto_parent() {
            return false;
        }
    }
    let expression = up.node();

    let Some(expr_value) = expression.named_child(0) else {
        return false;
    };
    if !matches!(expr_value.kind(), "string" | "concatenated_string") {
        return false;
    }
    if !up.goto_parent() {
        return false;
    }
    let scope_body = up.node();
    let scope_body_kind = scope_body.kind();
    if scope_body_kind != "module"
        && !(scope_body_kind == "block"
            && up.goto_parent()
            && matches!(up.node().kind(), "function_definition" | "class_definition"))
    {
        return false;
    }

    scope_body.named_child(0).is_some_and(|first| {
        first.kind() == "expression_statement"
            && first.start_byte() == expression.start_byte()
            && first.end_byte() == expression.end_byte()
    })
}

/// Resolve a declarator to the identifier it declares.
///
/// Returns the node's own text when it already names something; otherwise
/// follows the `declarator` field inward (`pointer_declarator` ->
/// `function_declarator` -> `identifier`) and, failing that, takes the first
/// identifier-ish named child. Bounded so a pathological declarator chain
/// cannot recurse without end.
fn declarator_identifier(
    node: &tree_sitter::Node<'_>,
    source: &[u8],
    depth: usize,
) -> Option<String> {
    const MAX_DECLARATOR_DEPTH: usize = 32;
    if depth > MAX_DECLARATOR_DEPTH {
        return None;
    }
    if matches!(
        node.kind(),
        "identifier"
            | "name"
            | "field_identifier"
            | "type_identifier"
            | "property_identifier"
            | "simple_identifier"
            | "word"
    ) {
        return node
            .utf8_text(source)
            .ok()
            .map(str::to_string)
            .filter(|n| !n.is_empty());
    }
    let declarator = node.child_by_field_name("declarator");
    if let Some(inner) = &declarator
        && let Some(name) = declarator_identifier(inner, source, depth + 1)
    {
        return Some(name);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        // Searched above. Searching it again at every level doubles the work
        // per level, and `*****/` left of a cut comment nests dozens deep.
        if Some(child) == declarator {
            continue;
        }
        if let Some(name) = declarator_identifier(&child, source, depth + 1) {
            return Some(name);
        }
    }
    None
}

/// Decode a parser-confirmed hexadecimal string literal when it yields a
/// meaningful printable ASCII token. This is deliberately narrower than a
/// generic hex decoder: source literals are already isolated from comments and
/// surrounding syntax, and six decoded bytes is enough for concealed API names
/// while excluding short colors and numeric constants.
fn decode_printable_hex_literal(value: &str) -> Option<String> {
    const MIN_DECODED_LEN: usize = 6;

    if value.len() < MIN_DECODED_LEN * 2 || !value.len().is_multiple_of(2) {
        return None;
    }
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }

    let mut decoded = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(pair).ok()?;
        decoded.push(u8::from_str_radix(pair, 16).ok()?);
    }
    if !decoded.iter().all(|byte| matches!(byte, 0x20..=0x7e)) {
        return None;
    }

    String::from_utf8(decoded).ok()
}

/// Decode a parser-confirmed Base64 string literal when it yields meaningful
/// printable text. Both padded and unpadded standard/Base64URL forms are
/// accepted because runtime decoders commonly accept omitted padding.
fn decode_printable_base64_literal(value: &str) -> Option<String> {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    };

    const MIN_ENCODED_LEN: usize = 24;
    const MIN_DECODED_LEN: usize = 16;

    let cleaned: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.len() < MIN_ENCODED_LEN || cleaned.len() % 4 == 1 {
        return None;
    }
    if !cleaned.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=')
    }) {
        return None;
    }

    let decoded = STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()?;
    if decoded.len() < MIN_DECODED_LEN
        || !decoded
            .iter()
            .all(|byte| matches!(byte, b'\n' | b'\r' | b'\t' | 0x20..=0x7e))
    {
        return None;
    }

    String::from_utf8(decoded).ok()
}

fn compute_kind_flag(config: &LanguageConfig, kind: &str) -> u8 {
    let mut flag = 0u8;
    if config.function_node_types.contains(&kind) {
        flag |= 1 << 0;
    }
    if config.string_node_types.contains(&kind) || kind.contains("string") {
        flag |= 1 << 1;
    }
    if is_numeric_node_kind(kind) {
        flag |= 1 << 2;
    }
    if kind.contains("comment") {
        flag |= 1 << 3;
    }
    if matches!(kind, "comment" | "line_comment" | "block_comment") {
        flag |= 1 << 4;
    }
    if kind == "for_statement" {
        flag |= 1 << 5;
    }
    if kind == "pair" {
        flag |= 1 << 6;
    }
    if crate::composite_rules::evaluators::indexed_kind(kind) {
        flag |= 1 << 7;
    }
    flag
}

/// Precomputed per-`kind_id` classification flags for one `(config, grammar)`
/// pair so `walk_ast_facts` classifies every AST node in one array load
/// instead of running string-contains and linear scans on millions of nodes.
fn cached_kind_flags(config: &LanguageConfig, language: &tree_sitter::Language) -> Arc<[u8]> {
    static CACHE: std::sync::OnceLock<
        parking_lot::RwLock<FxHashMap<(&'static str, tree_sitter::Language), Arc<[u8]>>>,
    > = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(hit) = cache.read().get(&(config.name, language.clone())) {
        return Arc::clone(hit);
    }
    let count = language.node_kind_count();
    let table: Arc<[u8]> = (0..count)
        .map(|id| {
            language
                .node_kind_for_id(id as u16)
                .map_or(0, |kind| compute_kind_flag(config, kind))
        })
        .collect();
    cache
        .write()
        .entry((config.name, language.clone()))
        .or_insert_with(|| Arc::clone(&table));
    table
}

/// Heuristic: tree-sitter node names that correspond to integer
/// numeric literals across our supported grammars. Generic enough to
/// avoid per-language config; the parser fails fast on non-numeric
/// matches via [`parse_numeric_literal`].
#[inline]
fn is_numeric_node_kind(kind: &str) -> bool {
    // Skip float-family kinds: numeric-literal matching is integer-only
    // (chmod 0o777, port 4444, sentinel 0xDEADBEEF). Floats would need
    // their own parsing path and aren't a malware-rule target.
    if kind.contains("float") || kind.contains("real") {
        return false;
    }
    kind == "number"
        || kind == "integer"
        || kind.contains("integer_literal")
        || kind.contains("int_literal")
        || kind.contains("number_literal")
}

/// Parse a numeric-literal source text into `(value, radix)`. Returns
/// `None` for unparseable input (floats, BigInts, weird suffixes).
///
/// Detects the source-written radix from prefix:
///   - `0x` / `0X`  → 16
///   - `0o` / `0O`  → 8
///   - `0b` / `0B`  → 2
///   - else         → 10
///
/// Strips underscores (Rust/Python/JS use them as digit separators) and
/// common integer suffixes (`u8`, `i64`, `L`, `n` for BigInt, `i` for
/// imaginary). Returns `None` rather than truncating on overflow.
fn parse_numeric_literal(text: &str) -> Option<(i64, u32)> {
    // Reject floating-point shapes that slipped through the node-kind filter.
    if text.contains('.') || text.contains('e') || text.contains('E') {
        // 'e'/'E' guard would false-reject hex literals like 0xE5 — only apply
        // when we haven't yet seen an 0x prefix.
        if !(text.starts_with("0x") || text.starts_with("0X")) {
            return None;
        }
        if text.contains('.') {
            return None;
        }
    }
    let (rest, radix) = if let Some(s) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
    {
        (s, 16u32)
    } else if let Some(s) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
        (s, 8u32)
    } else if let Some(s) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
        (s, 2u32)
    } else {
        (text, 10u32)
    };
    // Strip digit separators + the most common integer-type suffixes that
    // appear in source-language literals. Anything that wouldn't be a
    // valid digit-in-this-radix character is dropped so suffixes like
    // `_u32`, `L`, `n` (BigInt), `i` (imaginary) don't break parsing.
    let cleaned: String = rest
        .chars()
        .take_while(|c| c.is_digit(radix) || *c == '_')
        .filter(|c| *c != '_')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    i64::from_str_radix(&cleaned, radix)
        .ok()
        .map(|v| (v, radix))
}

#[cfg(test)]
mod numeric_literal_tests;

impl Analyzer for UnifiedSourceAnalyzer {
    fn analyze_input(&self, input: &AnalysisInput<'_>) -> Result<AnalysisReport> {
        // A leaf's input says where it sits. A flag set on the analyzer
        // wins over one the input carries.
        let this = &Self {
            lineage: input.lineage.clone().or_else(|| self.lineage.clone()),
            cancellation: self
                .cancellation
                .clone()
                .or_else(|| input.cancellation.clone()),
            ..self.clone()
        };
        // Handle UTF-16 encoding. Shares `normalize_text_encoding` with the
        // rest of the engine rather than repeating the BOM check, so a BOM
        // that lies about the encoding is treated the same everywhere: this
        // copy decoded on the BOM alone, which left source analysis reading
        // mojibake for any single-byte script with `FF FE` in front of it.
        let bytes = crate::file_io::normalize_text_encoding(input.data);

        let content = filefacts::source_text_for_ast(&bytes);

        // Reuse the threaded context only when it covers the exact bytes we
        // analyze (no UTF-16 normalization); otherwise open one on those
        // decoded bytes. The two contexts have different byte lifetimes,
        // so each branch makes its own call rather than merging into one option.
        let reuse = matches!(bytes, std::borrow::Cow::Borrowed(_));
        match input.parsed_ctx {
            Some(ctx) if reuse => Ok(this.analyze_with_ctx(input, &content, &bytes, ctx)),
            _ => {
                let owned_ctx = crate::analysis_context::AnalysisContext::open(input.path, &bytes);
                Ok(this.analyze_with_ctx(input, &content, &bytes, &owned_ctx))
            }
        }
    }

    fn analyze(&self, file_path: &Path) -> Result<AnalysisReport> {
        let data = std::fs::read(file_path)?;
        let input = AnalysisInput::new(file_path, &data, self.file_type);
        self.analyze_input(&input)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
