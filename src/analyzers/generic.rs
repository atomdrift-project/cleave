//! Generic source code analyzer.
//!
//! Fallback analyzer for file types without dedicated analyzers.
//! Uses tree-sitter for symbol extraction where available, otherwise
//! falls back to basic text/regex-based analysis.

use crate::analyzers::FileType;
use crate::analyzers::symbol_extraction;
use crate::analyzers::{AnalysisInput, Analyzer, FileTypeExt};
use crate::types::{AnalysisReport, StringInfo, TargetInfo};
use anyhow::Result;
use std::path::Path;
use std::sync::Arc;

/// Generic analyzer that works with any text file.
///
/// For languages with tree-sitter support, extracts symbols via AST.
/// For all files, extracts strings and runs trait matching.
#[derive(Debug, Clone)]
pub(crate) struct GenericAnalyzer {
    file_type: FileType,
    engine: crate::Engine,
    detect_embedded: bool,
    /// Where the source sits when it is a leaf of another file.
    lineage: Option<crate::analyzers::Lineage>,
}

/// A file's text as the analysis reads it: text it was given, or the
/// UTF-8-lossy view of its bytes, made when first read.
///
/// A type with no syntax tree whose strings and bytes were passed in never
/// reads it, and the view of a binary is a copy at least the binary's size
/// (U+FFFD is three bytes): a 248 MB static library paid for one of those,
/// and nothing looked at it.
struct LossyText<'a> {
    bytes: &'a [u8],
    text: std::sync::OnceLock<std::borrow::Cow<'a, str>>,
}

impl<'a> LossyText<'a> {
    fn of_text(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            text: std::sync::OnceLock::from(std::borrow::Cow::Borrowed(text)),
        }
    }

    fn of_bytes(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            text: std::sync::OnceLock::new(),
        }
    }

    fn get(&self) -> &str {
        self.text
            .get_or_init(|| String::from_utf8_lossy(self.bytes))
    }
}

impl GenericAnalyzer {
    /// Create a new generic analyzer for the given file type
    #[must_use]
    pub(crate) fn new(file_type: FileType) -> Self {
        Self {
            file_type,
            engine: crate::Engine::empty(),
            detect_embedded: true,
            lineage: None,
        }
    }

    /// Analyze under `engine`: its rules and settings.
    #[must_use]
    pub(crate) fn with_engine(mut self, engine: crate::Engine) -> Self {
        self.engine = engine;
        self
    }

    /// Decoded children are already bounded by their caller; do not restart
    /// embedded detection at depth zero inside the fallback analyzer.
    pub(crate) fn without_embedded_detection(mut self) -> Self {
        self.detect_embedded = false;
        self
    }

    /// Mark the analyzed source as a leaf of a `parent` file, decoded out of
    /// it through `encoding` when it was: its rules read `parent.type` and
    /// `file.encoding`.
    pub(crate) fn with_parent(mut self, parent: FileType, encoding: Option<Vec<String>>) -> Self {
        self.lineage = Some(crate::analyzers::Lineage::new(parent, encoding));
        self
    }

    /// Call-expression node-kind names for this file type, used to
    /// project filefacts's cached tree into the report's symbols. The
    /// grammars themselves live in filefacts; cleave only carries the
    /// node-kind labels its rule engine wants to match against.
    fn call_node_types(&self) -> Option<&'static [&'static str]> {
        match self.file_type {
            FileType::ObjectiveC => Some(&["message_expression", "call_expression"]),
            FileType::Groovy => Some(&["method_call", "function_call"]),
            FileType::Scala => Some(&["call_expression", "method_call"]),
            FileType::Swift | FileType::Zig => Some(&["call_expression"]),
            FileType::Elixir => Some(&["call"]),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn analyze_source(&self, file_path: &Path, content: &str) -> AnalysisReport {
        let ctx = Some(crate::analysis_context::AnalysisContext::open(
            file_path,
            content.as_bytes(),
        ));
        self.analyze_source_internal(
            file_path,
            &LossyText::of_text(content),
            None,
            None,
            None,
            None,
            false,
            ctx.as_ref(),
            None,
        )
    }

    /// Analyze `content` as this analyzer's file type, forcing it instead of
    /// identifying from `file_path`. A decoded layer's virtual path
    /// (`x.bat##batch-expansion@0x0`) names no real extension, so identifying
    /// from it reports the layer's own content as mismatching its "extension".
    pub(crate) fn analyze_source_as_configured(
        &self,
        file_path: &Path,
        content: &str,
    ) -> AnalysisReport {
        if crate::validation_performance::active() {
            let sha256 = crate::analyzers::utils::calculate_sha256(content.as_bytes());
            let opts_key = format!(
                "generic-cfg:{}:{}:{}:{}:{}",
                self.file_type.label(),
                crate::analyzers::Lineage::cache_key(self.lineage.as_ref(), self.file_type.label()),
                self.detect_embedded,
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
            let report = self.analyze_source_internal(
                file_path,
                &LossyText::of_text(content),
                None,
                None,
                None,
                Some(sha256.clone()),
                false,
                ctx.as_ref(),
                None,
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
        self.analyze_source_internal(
            file_path,
            &LossyText::of_text(content),
            None,
            None,
            None,
            None,
            false,
            ctx.as_ref(),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)] // Existing input projections plus cancellation.
    fn analyze_source_internal(
        &self,
        file_path: &Path,
        content: &LossyText<'_>,
        stng_strings: Option<&[stng::ExtractedString]>,
        original_bytes: Option<&[u8]>,
        analysis_bytes: Option<&[u8]>,
        precomputed_sha256: Option<String>,
        compact_filefacts_values: bool,
        source_ctx: Option<&crate::analysis_context::AnalysisContext<'_>>,
        cancellation: Option<&Arc<std::sync::atomic::AtomicBool>>,
    ) -> AnalysisReport {
        let start = std::time::Instant::now();
        tracing::debug!(
            "GenericAnalyzer: Starting analysis of {}",
            file_path.display()
        );

        // Use original bytes for hash/size if available, otherwise fall back to content
        // This fixes incorrect hash/size when analyzing binary files as text
        let (size_bytes, sha256) = if let Some(bytes) = original_bytes {
            (
                bytes.len() as u64,
                precomputed_sha256
                    .unwrap_or_else(|| crate::analyzers::utils::calculate_sha256(bytes)),
            )
        } else {
            (
                content.get().len() as u64,
                precomputed_sha256.unwrap_or_else(|| {
                    crate::analyzers::utils::calculate_sha256(content.get().as_bytes())
                }),
            )
        };

        let file_type = crate::analyzers::FileTypeExt::report_file_type(&self.file_type);
        let node_types = self.call_node_types();
        let target = TargetInfo {
            path: file_path.display().to_string(),
            file_type: file_type.clone(),
            size_bytes,
            sha256,
            architectures: None,
        };
        tracing::debug!("GenericAnalyzer: Target created in {:?}", start.elapsed());

        let mut report = AnalysisReport::new(target);
        crate::analyzers::Lineage::mark(self.lineage.as_ref(), &mut report);
        let eval_bytes = analysis_bytes
            .or(original_bytes)
            .unwrap_or_else(|| content.get().as_bytes());
        // `source_ctx` is resolved by the caller — either the context lib.rs
        // opened once and threaded in, or one the caller opened on `eval_bytes`.
        let source_ast = source_ctx.and_then(crate::analysis_context::AnalysisContext::source_ast);

        // Unknown binary carriers can wrap an otherwise valid executable:
        // analyze each image filefacts located as a child rather than
        // treating the wrapper as a PE.
        if self.detect_embedded
            && matches!(self.file_type, FileType::Unknown | FileType::Data)
            && let Some(ctx) = source_ctx
        {
            let host = file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("data");
            for image in
                crate::analyzers::embedded_images::EmbeddedImage::from_values(ctx.parsed.values())
            {
                if cancellation.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
                    break;
                }
                let Some(bytes) = image.bytes(eval_bytes) else {
                    continue;
                };
                if let Some(files) = crate::analyzers::utils::analyze_embedded_as_child(
                    &bytes,
                    host,
                    self.file_type,
                    &image,
                    self.engine.clone(),
                    None,
                    &report.analysis_gaps,
                ) {
                    report.files.extend(files);
                }
            }
        }

        // A template's Perl blocks, which its markup or text hides from the
        // Perl rules.
        if self.detect_embedded
            && matches!(
                self.file_type,
                FileType::Html | FileType::Text | FileType::Unknown
            )
            && let Some(ctx) = source_ctx
        {
            crate::analyzers::embedded_layers::attach(
                &mut report,
                &file_path.display().to_string(),
                self.file_type,
                ctx,
                &self.engine,
            );
        }

        // `pyc.*` kv comes from filefacts's dual emission in the
        // capability mapper — no synthesis needed here.

        let parser_name = if node_types.is_some() {
            format!("tree-sitter-{file_type}")
        } else {
            "text-analysis".to_string()
        };

        // Symbol/import extraction reuses filefacts's cached tree. When
        // filefacts has no tree for this file type (or refused to parse,
        // e.g. oversized source), AST-based extraction is silently
        // skipped — text and string features still flow downstream.
        let t_tree = std::time::Instant::now();
        if let Some(ctx) = source_ctx {
            // Calls first: `ingest_filefacts_imports` rewrites Python
            // `__import__` aliases across everything already in
            // `report.imports`, so the call sites have to be there for
            // `alias.decompress` to become `zlib.decompress`.
            symbol_extraction::ingest_filefacts_calls(&ctx.parsed, &mut report);
            symbol_extraction::ingest_filefacts_imports(&ctx.parsed, &self.file_type, &mut report);
            report.exports.extend(ctx.exports_from_filefacts());
        }
        let tree = source_ast.map(|ast| ast.tree);
        tracing::debug!(
            "GenericAnalyzer: Tree-sitter symbol extraction completed in {:?}",
            t_tree.elapsed()
        );

        let allow_unknown_binary_strings = self.file_type == FileType::Unknown
            && Path::new(&file_path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("com"))
            && content.get().len() <= 4096;

        if self.file_type == FileType::Unknown && !allow_unknown_binary_strings {
            tracing::debug!(
                "GenericAnalyzer: Skipping full string extraction and embedded code analysis for unknown file"
            );
        } else {
            // Extract strings (AST-based if we have a tree, stng-based otherwise)
            let t_strings = std::time::Instant::now();
            if tree.is_some() {
                // Tree-sitter available: use AST-based extraction (more accurate)
                self.extract_strings(content.get(), tree, &mut report);
                if let Some(stng_results) = stng_strings {
                    for es in stng_results {
                        if is_decoded_stng_method(es.method) {
                            push_stng_string(&mut report, es);
                        }
                    }
                }
                tracing::debug!(
                    "GenericAnalyzer: Tree-sitter string extraction completed in {:?}",
                    t_strings.elapsed()
                );
            } else if let Some(stng_results) = stng_strings {
                // No tree-sitter: use stng results (passed from caller)
                for es in stng_results {
                    push_stng_string(&mut report, es);
                }
                tracing::debug!(
                    "GenericAnalyzer: Used {} stng strings in {:?}",
                    stng_results.len(),
                    t_strings.elapsed()
                );
            } else {
                // No tree-sitter and no stng: fallback to regex (inefficient, shouldn't happen)
                self.extract_strings(content.get(), tree, &mut report);
                tracing::warn!(
                    "GenericAnalyzer: Fallback regex string extraction in {:?} (stng strings should be passed)",
                    t_strings.elapsed()
                );
            }

            // A binary format's parser literals (DEX const-strings) keep
            // filefacts' source anchors, so literal rules can tell used
            // constants from the string pool.
            if let Some(ctx) = source_ctx {
                report
                    .strings
                    .extend(crate::strings::parser_literal_strings(ctx));
            }

            if self.detect_embedded {
                // Analyze embedded code in strings
                let t_embedded = std::time::Instant::now();
                let layers =
                    crate::analyzers::embedded_code_detector::process_all_strings_with_host(
                        &file_path.display().to_string(),
                        &report.strings,
                        &self.engine,
                        0,
                        Some(&self.file_type),
                        None,
                        false,
                        matches!(self.file_type, FileType::Batch | FileType::Text)
                            .then(|| content.get()),
                    );
                report.files.extend(layers);
                // HTML script islands can carry a complete literal-table program;
                // extracting its individual strings loses the reconstruction order.
                if matches!(self.file_type, FileType::Html | FileType::Vbs) {
                    report.files.extend(
                    crate::analyzers::embedded_code_detector::analyze_script_deobfuscation_layers(
                        &file_path.display().to_string(),
                        self.file_type,
                        content.get(),
                        &self.engine,
                        0,
                        cancellation.map(AsRef::as_ref),
                    ),
                );
                }
                // cmd builds its commands from `set` fragments at run time, so the
                // command words only exist after expansion; replay it as a layer.
                if self.file_type == FileType::Batch {
                    report.files.extend(
                        crate::analyzers::embedded_code_detector::analyze_batch_expansion_layer(
                            &file_path.display().to_string(),
                            self.file_type,
                            eval_bytes,
                            &self.engine,
                        ),
                    );
                }
                if self.file_type == FileType::Lnk
                    && let Some(ctx) = source_ctx
                {
                    report.files.extend(
                        crate::analyzers::embedded_code_detector::analyze_shortcut_command_layers(
                            &file_path.display().to_string(),
                            ctx.parsed.values(),
                            &self.engine,
                            cancellation.map(AsRef::as_ref),
                        ),
                    );
                }
                tracing::debug!(
                    "GenericAnalyzer: Embedded code analysis completed in {:?}",
                    t_embedded.elapsed()
                );
            }
        }

        // Recover a bounded self-read/certutil hex envelope as data. PE analysis
        // supplies behavioral findings; the carrier records encoding provenance.
        if self.file_type == FileType::Batch
            && let Some(payload) = unpack::batch_self_hex::recover(content.get().as_bytes())
        {
            let member = format!("certutil-hex/payload-{}.exe", payload.offset);
            let virtual_path = format!("{}!{}", file_path.display(), member);
            let child = (|| -> Result<AnalysisReport> {
                let temp = tempfile::Builder::new().suffix(".exe").tempfile()?;
                std::fs::write(temp.path(), &payload.data)?;
                let input =
                    AnalysisInput::new(Path::new(&virtual_path), &payload.data, FileType::Pe)
                        .with_backing_path(temp.path())
                        .at_depth(1);
                crate::analyzers::pe::PEAnalyzer::new()
                    .with_engine(self.engine.clone())
                    .with_cancellation(cancellation.cloned())
                    .without_embedded_scan()
                    .analyze_input(&input)
            })();
            match child {
                Ok(child) => {
                    let first = report.files.len();
                    crate::analyzers::subfile::attach_member(
                        &mut report,
                        child,
                        &payload.data,
                        FileType::Pe,
                        &member,
                        &virtual_path,
                        &self.engine,
                    );
                    if let Some(file) = report.files.get_mut(first) {
                        file.encoding = Some(vec!["batch-self-hex".to_string()]);
                    }
                }
                Err(error) => report
                    .metadata
                    .errors
                    .push(format!("Batch hex PE: {error:#}")),
            }
        }

        // Analyze paths and environment variables
        let t_paths = std::time::Instant::now();
        tracing::debug!(
            "GenericAnalyzer: Path/env analysis completed in {:?}",
            t_paths.elapsed()
        );

        // Compute basic metrics
        let t_metrics = std::time::Instant::now();
        self.compute_metrics(content, original_bytes, source_ctx, &mut report);
        tracing::debug!(
            "GenericAnalyzer: Metrics computed in {:?}",
            t_metrics.elapsed()
        );

        if let Some(ctx) = source_ctx {
            let view = crate::types::FilefactsView::of(ctx, compact_filefacts_values);
            if !view.is_empty() {
                report.filefacts = Some(view);
            }
            report.identity = ctx.identity();
            super::declared_sources::append(&ctx.parsed, &self.engine, &mut report, cancellation);
        }

        // Evaluate all rules (atomic + composite) and merge into report.
        //
        // Use byte-accurate analysis bytes when available, otherwise the
        // original binary bytes (`original_bytes`) rather than
        // `content.as_bytes()` — the latter is the UTF-8-lossy view, which
        // for binary inputs (LNK / pyc / RPM / etc. routed through this
        // analyzer) replaces every non-UTF-8 byte with U+FFFD (3 bytes
        // `EF BF BD`) and shifts every offset, corrupting filefacts's
        // header reads and any other byte-precise probe.
        let t_eval = std::time::Instant::now();
        // Source/script and opaque bytes must be scanned before trait
        // evaluation so inline YARA conditions can support composites.
        let is_yara_rule_source = self.file_type == FileType::Yara
            || file_path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara")
                });
        let skip_yara = matches!(self.file_type, FileType::Ani | FileType::Nrbf)
            .then_some(false)
            .unwrap_or_else(|| {
                crate::engine::yara_skip_reason(
                    &report.target.path,
                    self.file_type,
                    eval_bytes.len(),
                )
                .is_some()
            });
        let inline_yara = if !is_yara_rule_source
            && !skip_yara
            && (matches!(
                self.file_type,
                FileType::Data | FileType::Ani | FileType::Nrbf
            ) || self.file_type.is_analyzed())
        {
            // Ani/Nrbf are analyzed as opaque data: they also take data rules.
            let mut file_types = self.file_type.yara_filetypes();
            if matches!(self.file_type, FileType::Ani | FileType::Nrbf) {
                file_types.extend(FileType::Data.yara_filetypes());
            }
            let result = self
                .engine
                .yara()
                .filter(|e| e.is_loaded())
                .map(|e| e.scan_bytes(eval_bytes, Some(file_types.as_slice())));
            crate::process_yara_result(&mut report, result, self.engine.yara().map(AsRef::as_ref))
        } else {
            std::collections::HashMap::new()
        };
        self.engine.evaluate_and_merge_findings_with_precomputed(
            &mut report,
            eval_bytes,
            crate::capabilities::AnalysisBorrow::with_filefacts(tree, source_ctx),
            Some(&inline_yara),
            None,
            None,
            None,
        );
        tracing::debug!(
            "GenericAnalyzer: Rule evaluation completed in {:?}",
            t_eval.elapsed()
        );

        report.metadata.analysis_duration_ms = start.elapsed().as_millis() as u64;
        report.metadata.tools_used.push(parser_name);

        report
    }

    fn extract_strings(
        &self,
        content: &str,
        tree: Option<&tree_sitter::Tree>,
        report: &mut AnalysisReport,
    ) {
        if let Some(tree) = tree {
            // AST-based string extraction
            self.extract_strings_ast(&tree.root_node(), content.as_bytes(), report);
        } else {
            // Regex-based string extraction for files without tree-sitter
            self.extract_strings_regex(content, report);
        }
    }

    fn extract_strings_ast<'a>(
        &self,
        root: &tree_sitter::Node<'a>,
        source: &[u8],
        report: &mut AnalysisReport,
    ) {
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            let kind = node.kind();

            // Common string node types across languages
            if (kind.contains("string")
                || kind == "string_literal"
                || kind == "interpreted_string_literal"
                || kind == "raw_string_literal")
                && let Ok(text) = node.utf8_text(source)
            {
                let s = text
                    .trim_start_matches('"')
                    .trim_end_matches('"')
                    .trim_start_matches('\'')
                    .trim_end_matches('\'')
                    .trim_start_matches('`')
                    .trim_end_matches('`');
                if !s.is_empty() && s.len() < 10000 {
                    // `s` is a subslice of `text` after the leading quote bytes
                    // are trimmed; advance the node start by that delta so the
                    // offset aligns with the unquoted `value`. Without this the
                    // offset points at the opening quote while the length is the
                    // content length, shifting downstream spans one byte left.
                    let lead = s.as_ptr() as u64 - text.as_ptr() as u64;
                    report.strings.push(StringInfo {
                        value: s.to_string().into(),
                        offset: Some(node.start_byte() as u64 + lead),
                        string_type: None,
                        encoding: "utf-8".to_string(),
                        section: Some("ast".to_string()),
                        encoding_chain: Vec::new(),
                        fragments: None,
                    });
                }
            }

            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return;
                }
            }
        }
    }

    fn extract_strings_regex(&self, content: &str, report: &mut AnalysisReport) {
        fn double_quote_re() -> Option<&'static regex::Regex> {
            static_regex!(r#""([^"\\]|\\.){0,1000}""#)
        }
        fn single_quote_re() -> Option<&'static regex::Regex> {
            static_regex!(r#"'([^'\\]|\\.){0,1000}'"#)
        }

        if let Some(re) = double_quote_re() {
            for cap in re.find_iter(content) {
                let s = cap.as_str().trim_start_matches('"').trim_end_matches('"');
                if !s.is_empty() {
                    report.strings.push(StringInfo {
                        value: s.to_string().into(),
                        offset: Some(cap.start() as u64),
                        string_type: None,
                        encoding: "utf-8".to_string(),
                        section: Some("regex".to_string()),
                        encoding_chain: Vec::new(),
                        fragments: None,
                    });
                }
            }
        }

        if let Some(re) = single_quote_re() {
            for cap in re.find_iter(content) {
                let s = cap.as_str().trim_start_matches('\'').trim_end_matches('\'');
                if !s.is_empty() {
                    report.strings.push(StringInfo {
                        value: s.to_string().into(),
                        offset: Some(cap.start() as u64),
                        string_type: None,
                        encoding: "utf-8".to_string(),
                        section: Some("regex".to_string()),
                        encoding_chain: Vec::new(),
                        fragments: None,
                    });
                }
            }
        }
    }

    fn compute_metrics(
        &self,
        content: &LossyText<'_>,
        original_bytes: Option<&[u8]>,
        ctx: Option<&crate::analysis_context::AnalysisContext<'_>>,
        report: &mut AnalysisReport,
    ) {
        // Pull `text.*` (+ `file.entropy`) directly from filefacts.
        // Reuse the already-open parse when the analyze pipeline supplies one;
        // only the context-less re-entry paths (tests, embedded-code) re-parse.
        match ctx {
            Some(ctx) => Self::pull_text_metrics(&ctx.parsed, report),
            None => {
                let bytes = original_bytes.unwrap_or_else(|| content.get().as_bytes());
                {
                    let parsed = filefacts::open(bytes);
                    Self::pull_text_metrics(&parsed, report);
                }
            }
        }
    }

    fn pull_text_metrics(parsed: &filefacts::ParsedFile<'_>, report: &mut AnalysisReport) {
        use crate::types::core::MetricsExt;
        let flat = report
            .filefacts_metrics
            .get_or_insert_with(Default::default);
        for (k, v) in parsed.metrics().iter() {
            if k.starts_with("text.") || k == "file.entropy" {
                flat.set_f(k.to_string(), v);
            }
        }
    }
}

fn is_decoded_stng_method(method: stng::StringMethod) -> bool {
    matches!(
        method,
        stng::StringMethod::XorDecode
            | stng::StringMethod::XorStackPair
            | stng::StringMethod::Base64Decode
            | stng::StringMethod::Base64ObfuscatedDecode
            | stng::StringMethod::HexDecode
            | stng::StringMethod::UrlDecode
            | stng::StringMethod::UnicodeEscapeDecode
            | stng::StringMethod::Base32Decode
            | stng::StringMethod::Base85Decode
            | stng::StringMethod::ScriptDecode
            | stng::StringMethod::CfmlDecode
            | stng::StringMethod::Base64KeystreamDecode
    )
}

fn push_stng_string(report: &mut AnalysisReport, es: &stng::ExtractedString) {
    let frags = es.fragments();
    let fragments = (!frags.is_empty()).then(|| {
        frags
            .iter()
            .map(|f| format!("{:#x}+{}", f.offset, f.length))
            .collect()
    });

    // Preserve stng's decoded-string encoding so `type: encoded,
    // encoding: xor` rules can match XOR/base64/hex/etc. content.
    let encoding_chain: Vec<String> = stng_method_encoding(es.method)
        .iter()
        .map(|link| (*link).to_string())
        .collect();

    // stng reports the decoder that ran, which is one link. When its output is
    // *itself* encoded -- `base64 --decode | base64 --decode`, hex over base64,
    // the nested-wrapper family -- peel the rest here so the string carries the
    // innermost content and the chain that produced it (`base64+base64`).
    //
    // Done on the existing string rather than by emitting one per layer: the
    // payload extractor already represents a stacked payload as a single
    // artifact with a multi-link chain, and splitting layers into separate
    // entries would contradict that. Reuses its peeler so both agree.
    let (value, encoding_chain) = peel_nested_encoding(&es.value, encoding_chain);

    report.strings.push(crate::types::binary::StringInfo {
        value: value.into(),
        offset: Some(es.data_offset),
        string_type: es.kind,
        encoding: "utf-8".to_string(),
        section: None,
        encoding_chain,
        fragments,
    });
}

/// Peel any further encodings wrapping an already-decoded string.
///
/// Returns the innermost text and the full chain that reached it. A value that
/// is not further encoded comes back untouched with its one-link chain, so this
/// is a no-op for the overwhelming majority of decoded strings; only a stacked
/// payload grows a link. Non-UTF-8 output (a decompressed binary stage) keeps
/// the original text -- the chain still records what was found, but the string
/// corpus stays text.
/// The encoding-chain steps for a string stng recovered by decoding, empty
/// when the method only located the string. Each name is also the `<encoding>`
/// of a `metadata/encoding/layer::<encoding>` id, so it must be listed in
/// `embedded_code_detector::ENCODED_LAYER_NAMES`.
pub(super) fn stng_method_encoding(method: stng::StringMethod) -> &'static [&'static str] {
    use stng::StringMethod as M;
    match method {
        M::XorDecode | M::XorStackPair => &["xor"],
        M::Base64Decode => &["base64"],
        M::Base64ObfuscatedDecode => &["base64-obf"],
        M::HexDecode => &["hex"],
        M::UrlDecode => &["url"],
        M::UnicodeEscapeDecode => &["unicode-escape"],
        M::Base32Decode => &["base32"],
        M::Base85Decode => &["base85"],
        M::ScriptDecode => &["script"],
        // Base64 whose bytes were then XORed with a keystream shared by the
        // whole string table: two links, outermost first.
        M::Base64KeystreamDecode => &["base64", "xor"],
        _ => &[],
    }
}

pub(crate) fn peel_nested_encoding(value: &str, chain: Vec<String>) -> (String, Vec<String>) {
    if chain.is_empty() {
        return (value.to_string(), chain);
    }
    let depth_before = chain.len();
    let (bytes, chain) =
        crate::extractors::encoded_payload::decompress_and_nest(value.as_bytes(), chain, 0);
    if chain.len() > depth_before
        && let Ok(inner) = String::from_utf8(bytes)
    {
        return (inner, chain);
    }
    (value.to_string(), chain)
}

impl Analyzer for GenericAnalyzer {
    fn analyze_input(&self, input: &AnalysisInput<'_>) -> Result<AnalysisReport> {
        // A leaf's input says where it sits.
        let this = &Self {
            lineage: input.lineage.clone().or_else(|| self.lineage.clone()),
            ..self.clone()
        };
        if this.file_type == FileType::Cfml
            && let Some(decoded) = unpack::cfml::decrypt_template(input.data)
        {
            let source_ctx = crate::analysis_context::AnalysisContext::open_with(
                filefacts::OpenOptions::new().file_type(filefacts::FileType::Cfml),
                input.path,
                &decoded,
            );
            let report = this.analyze_source_internal(
                input.path,
                &LossyText::of_bytes(&decoded),
                Some(source_ctx.text_rows()),
                Some(input.data),
                Some(&decoded),
                input.sha256.clone(),
                this.engine.compact_members(),
                Some(&source_ctx),
                input.cancellation.as_ref(),
            );
            return Ok(report);
        }

        // Use data and strings from input (no file read, no string extraction).
        // Reuse the threaded context, else open one on the same `input.data`.
        let fallback = input.open_ctx_fallback();
        let source_ctx = input.parsed_ctx.or(fallback.as_ref());
        // A model is gigabytes of weights past its header. Rules see the
        // header; the parts worth reading are analyzed as decoded layers.
        let header = (this.file_type == FileType::Gguf).then(|| {
            crate::extractors::encoded_payload::gguf_header(
                source_ctx.map(|c| &c.parsed),
                input.data,
            )
        });
        let mut report = this.analyze_source_internal(
            input.path,
            &LossyText::of_bytes(header.unwrap_or(input.data)),
            Some(input.strings),
            Some(input.data),
            header,
            input.sha256.clone(),
            this.engine.compact_members(),
            source_ctx,
            input.cancellation.as_ref(),
        );
        if this.detect_embedded
            && this.file_type == FileType::DosCom
            && let Some(unpack::dos_word_xor::Decoded {
                offset,
                recipe,
                data: decoded,
            }) = unpack::dos_word_xor::decode(input.data)
        {
            let encoding = vec![recipe.name().to_owned()];
            let name = crate::types::leaf_path(
                &input.path.display().to_string(),
                recipe.name(),
                offset as u64,
            );
            let path = Path::new(&name);
            let child_ctx = crate::analysis_context::AnalysisContext::open_with(
                filefacts::OpenOptions::new().file_type(filefacts::FileType::DosCom),
                path,
                &decoded,
            );
            let child = GenericAnalyzer::new(FileType::DosCom)
                .with_engine(this.engine.clone())
                .without_embedded_detection();
            let child_report = child.analyze_source_internal(
                path,
                &LossyText::of_bytes(&decoded),
                Some(child_ctx.text_rows()),
                Some(&decoded),
                Some(&decoded),
                None,
                this.engine.compact_members(),
                Some(&child_ctx),
                input.cancellation.as_ref(),
            );
            let mut child_report = child_report;
            child_report.encoding = Some(encoding);
            let (leaf, _) =
                child_report.into_leaf(&this.engine, name, input.depth.saturating_add(1), &decoded);
            report.files.push(leaf);
        }
        // A static library is an `ar` archive: filefacts lists its members
        // and the archive analyzer reads them, so a payload stored there
        // (a PE named `virus`) is analyzed rather than hidden.
        if self.detect_embedded && self.file_type == FileType::StaticLib {
            self.attach_static_library_members(input, &mut report);
        }
        Ok(report)
    }
}

impl GenericAnalyzer {
    /// Analyze the members of the static library `input` and attach them
    /// (and their findings not already on the library) to `report`.
    fn attach_static_library_members(
        &self,
        input: &AnalysisInput<'_>,
        report: &mut AnalysisReport,
    ) {
        let mut analyzer = crate::analyzers::archive::ArchiveAnalyzer::new()
            .with_engine(self.engine.clone())
            .with_depth(input.depth as usize);
        if let Some(flag) = input.cancellation.clone() {
            analyzer = analyzer.with_cancellation(flag);
        }
        match analyzer.analyze_input(input) {
            Ok(members) => {
                let known: std::collections::HashSet<_> =
                    report.findings.iter().map(|f| f.id.clone()).collect();
                report.findings.extend(
                    members
                        .findings
                        .into_iter()
                        .filter(|f| !known.contains(&f.id)),
                );
                report.files.extend(members.files);
            }
            Err(error) => report
                .metadata
                .errors
                .push(format!("static library members unreadable: {error:#}")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
