//! PDF analyzer entry point.
//!
//! All PDF metric extraction (lenient byte-scan parser, stream
//! anomaly detection, form-field overlap analysis, action/embedded
//! file/info dict surfacing, JavaScript payload resolution) lives in
//! filefacts. This module:
//!
//! 1. Lets the capability mapper run trait evaluation against the
//!    `pdf.*` metrics filefacts surfaces.
//! 2. After the merge, looks at `report.values_tree.pdf.javascript[]`
//!    — filefacts resolves every `/JS` site (inline literal, hex
//!    string, or indirect ref into a Flate-encoded stream) to the
//!    full JavaScript bytes — and routes each entry through the
//!    standard JavaScript analyzer as a depth-1 sub-file, mirroring
//!    the VBA-module pattern in `office::analyze_vba_subfiles`. This
//!    promotes JS-specific traits (eval-chain density, unescape /
//!    fromCharCode obfuscation, identifier entropy, etc.) on the
//!    actual code rather than the bare metadata count.

use super::{AnalysisInput, Analyzer, FileType, analyzer_for_file_type_arc};
use crate::types::{AnalysisReport, TargetInfo};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::path::Path;

/// PDF analyzer — defers extraction to filefacts and runs trait
/// evaluation against the merged metric set.
#[derive(Debug)]
pub(crate) struct PdfAnalyzer {
    engine: crate::Engine,
}

impl PdfAnalyzer {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            engine: crate::Engine::empty(),
        }
    }

    #[must_use]
    pub(crate) fn with_engine(mut self, engine: crate::Engine) -> Self {
        self.engine = engine;
        self
    }

    fn analyze_pdf(
        &self,
        file_path: &Path,
        data: &[u8],
        lineage: Option<&crate::analyzers::Lineage>,
    ) -> AnalysisReport {
        self.analyze_pdf_with_ctx(file_path, data, lineage, None, None)
    }

    fn analyze_pdf_with_ctx<'a>(
        &self,
        file_path: &'a Path,
        data: &'a [u8],
        lineage: Option<&crate::analyzers::Lineage>,
        precomputed_sha256: Option<String>,
        parsed_ctx: Option<&crate::analysis_context::AnalysisContext<'a>>,
    ) -> AnalysisReport {
        let sha256 = precomputed_sha256.unwrap_or_else(|| {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hex::encode(hasher.finalize())
        });

        let target = TargetInfo {
            path: file_path.display().to_string(),
            file_type: "pdf".to_string(),
            size_bytes: data.len() as u64,
            sha256,
            architectures: None,
        };
        let mut report = AnalysisReport::new(target);
        crate::analyzers::Lineage::mark(lineage, &mut report);
        report.metadata.tools_used.push("pdf-analyzer".to_string());

        // Filefacts's dual-emission inside `evaluate_and_merge_findings`
        // populates every `pdf.*` metric onto `report.filefacts_metrics`
        // and merges the structured kv view onto `report.values_tree`
        // for the trait engine.
        let owned_ctx = parsed_ctx.is_none().then(|| {
            crate::analysis_context::AnalysisContext::open_with(
                self.engine.filefacts_options(),
                file_path,
                data,
            )
        });
        let filefacts_ctx = parsed_ctx.or(owned_ctx.as_ref());
        // Page text filefacts decoded through each font's ToUnicode CMap
        // (literals), so `type: text` rules read what the page says even
        // when its content streams are compressed or glyph-coded.
        if let Some(ctx) = filefacts_ctx {
            report
                .strings
                .extend(crate::strings::parser_literal_strings(ctx));
        }
        self.engine.evaluate_and_merge_findings_with_precomputed(
            &mut report,
            data,
            crate::capabilities::AnalysisBorrow::with_filefacts(None, filefacts_ctx),
            None,
            None,
            None,
            None,
        );

        // Route each embedded JavaScript payload through the standard
        // JS analyzer as a depth-1 sub-file. Runs *after* the
        // capability mapper so the parent PDF's own findings stay
        // visible; the sub-file's findings get tagged with a
        // `pdf-js:object:<id>` location prefix on the way up.
        let doc_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("document");
        let findings_before_subfiles = report.findings.len();
        self.analyze_javascript_subfiles(&mut report, doc_name);

        // Container composites — if both a PDF-level signal and a
        // JS-side signal fire, the composite layer can combine them.
        // Matches the office analyzer's pattern.
        let nested_findings: Vec<_> = report.findings[findings_before_subfiles..].to_vec();
        if !nested_findings.is_empty() {
            let container_findings = self
                .engine
                .rules()
                .evaluate_container_composites_after_own_traits(
                    &report,
                    data,
                    &nested_findings,
                    &report.target.file_type,
                    // PDF subfile findings are not origin-stamped yet; see
                    // SCOPE_PLAN.md ("Open"). `None` keeps every leg reachable here
                    // rather than silently dropping them.
                    None,
                );
            report.findings.extend(container_findings);
        }

        report
    }

    /// Walk `report.values_tree.pdf.javascript[]` (populated by
    /// filefacts) and analyze each payload as a virtual JavaScript
    /// sub-file at depth 1.
    ///
    /// Mirrors `office::analyze_vba_subfiles`:
    /// 1. Build a virtual path `<doc>##javascript@<offset>` so the
    ///    JS analyzer sees it as a freestanding file.
    /// 2. Run the cancellation-aware string extractor (text hint —
    ///    JavaScript source is ASCII-shaped; no XOR scan).
    /// 3. Invoke the JS analyzer via `analyzer_for_file_type_arc`.
    /// 4. Merge findings upward with `pdf-js:object:<id>` location
    ///    prefix, best-wins on `(crit, conf)` collision.
    /// 5. Push the sub-report as a `FileAnalysis` at depth 1 so the
    ///    JSON output shows the JS as a nested file.
    fn analyze_javascript_subfiles(&self, report: &mut AnalysisReport, doc_name: &str) {
        let payloads = collect_js_payloads(report);
        if payloads.is_empty() {
            return;
        }

        let Some(analyzer) = analyzer_for_file_type_arc(&FileType::JavaScript, &self.engine) else {
            tracing::warn!("JavaScript analyzer unavailable; skipping PDF JS sub-files");
            return;
        };

        for payload in payloads {
            let js_bytes = payload.content.as_bytes();
            // A /JS action has no file name: it is an anonymous source, so
            // it is a `##` layer named by where its `/JS` key sits. Its
            // findings are still lifted into the document (below), which the
            // composites over PDF and script findings rely on.
            let object_label = payload
                .source_object_id
                .map_or_else(|| "anon".to_string(), |id| format!("object{id}"));
            let virtual_path_str = crate::types::leaf_path(doc_name, "javascript", payload.offset);
            let member_path = &virtual_path_str[doc_name.len() + 2..];
            let virtual_path = Path::new(&virtual_path_str);

            // filefacts is the string-extraction authority and the source
            // parser: open the JS payload once and thread it into the sub-file
            // analyzer so it is parsed a single time.
            // The name carries no extension, so say what it is.
            let js_ctx = crate::analysis_context::AnalysisContext::open_with(
                filefacts::OpenOptions::new().file_type(filefacts::FileType::JavaScript),
                virtual_path,
                js_bytes,
            );
            let strings = js_ctx.text_rows();
            let input =
                AnalysisInput::with_strings(virtual_path, js_bytes, strings, FileType::JavaScript)
                    .with_parsed_ctx(&js_ctx);

            match analyzer.analyze_input(&input) {
                Ok(sub_report) => super::subfile::attach_member(
                    report,
                    sub_report,
                    js_bytes,
                    FileType::JavaScript,
                    member_path,
                    &virtual_path_str,
                    &self.engine,
                ),
                Err(e) => {
                    tracing::warn!(
                        object = %object_label,
                        error = %e,
                        "Failed to analyze PDF JavaScript payload as sub-file",
                    );
                }
            }
        }
    }
}

/// One decoded JavaScript payload extracted by filefacts.
///
/// Identified by the *carrier* object id (where the `/JS` key was
/// declared) rather than the target stream id — when the same JS
/// blob is referenced from multiple `/JS` sites, we still produce
/// one sub-file per carrier so per-site findings stay distinguishable.
#[derive(Debug, Clone)]
struct JsPayload {
    /// File offset of the `/JS` key.
    offset: u64,
    source_object_id: Option<u32>,
    content: String,
}

/// Read the `pdf.javascript[]` array out of a report's values tree.
///
/// Each entry is `{source, target_object_id?, filters?, content,
/// content_bytes}` per filefacts's schema. We extract the source
/// object id (parsed from the `"object:N"` string) and the raw
/// content; everything else has already informed filefacts's own
/// metrics and we don't re-emit it here.
fn collect_js_payloads(report: &AnalysisReport) -> Vec<JsPayload> {
    let Some(tree) = report.values_tree.as_deref() else {
        return Vec::new();
    };
    let Some(arr) = tree
        .get("pdf")
        .and_then(|v| v.get("javascript"))
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let content = obj
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if content.is_empty() {
            continue;
        }
        let source_object_id = obj
            .get("source")
            .and_then(|v| v.as_str())
            .and_then(|s| s.strip_prefix("object:"))
            .and_then(|s| s.parse::<u32>().ok());
        out.push(JsPayload {
            offset: obj
                .get("offset")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            source_object_id,
            content,
        });
    }
    out
}

impl Default for PdfAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer for PdfAnalyzer {
    fn analyze_input(&self, input: &AnalysisInput<'_>) -> Result<AnalysisReport> {
        Ok(self.analyze_pdf_with_ctx(
            input.path,
            input.data,
            input.lineage.as_ref(),
            input.sha256.clone(),
            input.parsed_ctx,
        ))
    }

    fn analyze(&self, file_path: &Path) -> Result<AnalysisReport> {
        let data = std::fs::read(file_path)?;
        Ok(self.analyze_pdf(file_path, &data, None))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Text drawn from a compressed content stream reaches `report.strings`
    /// through filefacts' page-text literals.
    #[test]
    fn compressed_page_text_reaches_report_strings() {
        use std::io::Write;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"BT /F1 12 Tf 72 700 Td (send bitcoin to this wallet) Tj ET")
            .expect("compress page text");
        let body = z.finish().expect("finish zlib stream");
        let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R \
/Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n\
5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
            .to_vec();
        pdf.extend(
            format!(
                "4 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
                body.len()
            )
            .as_bytes(),
        );
        pdf.extend(&body);
        pdf.extend(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
        let report = PdfAnalyzer::new().analyze_pdf(Path::new("x.pdf"), &pdf, None);
        assert!(
            report
                .strings
                .iter()
                .any(|s| s.value.contains("send bitcoin to this wallet")),
            "{:?}",
            report.strings
        );
    }

    /// `collect_js_payloads` returns an empty list when filefacts didn't
    /// populate `pdf.javascript[]` (PDF without any /JS sites).
    #[test]
    fn collect_js_payloads_empty_when_no_javascript() {
        let mut report = AnalysisReport::new(TargetInfo {
            path: "x.pdf".into(),
            file_type: "pdf".into(),
            size_bytes: 0,
            sha256: String::new(),
            architectures: None,
        });
        // Even with a pdf subtree, no `.javascript` array → empty.
        report.merge_kv_subtree("pdf", json!({"shape": {"object_count": 3}}));
        assert!(collect_js_payloads(&report).is_empty());
    }

    /// `collect_js_payloads` parses every entry in the filefacts-shaped
    /// JSON, recovering the source object id from `"object:N"`.
    #[test]
    fn collect_js_payloads_parses_filefacts_shape() {
        let mut report = AnalysisReport::new(TargetInfo {
            path: "x.pdf".into(),
            file_type: "pdf".into(),
            size_bytes: 0,
            sha256: String::new(),
            architectures: None,
        });
        report.merge_kv_subtree(
            "pdf",
            json!({
                "javascript": [
                    {"source": "object:11", "content": "app.alert('one');", "content_bytes": 17},
                    {"source": "object:42", "target_object_id": 99, "content": "var x = 1;", "content_bytes": 10},
                    {"source": "object:unknown", "content": "", "content_bytes": 0}
                ]
            }),
        );
        let payloads = collect_js_payloads(&report);
        assert_eq!(payloads.len(), 2, "empty content entry should be skipped");
        assert_eq!(payloads[0].source_object_id, Some(11));
        assert_eq!(payloads[0].content, "app.alert('one');");
        assert_eq!(payloads[1].source_object_id, Some(42));
        assert_eq!(payloads[1].content, "var x = 1;");
    }

    /// End-to-end smoke test — a PDF with an inline `/JS (literal)`
    /// produces a depth-1 sub-file analysis. The virtual path uses the
    /// archive-delimiter convention so downstream consumers can show
    /// it as a nested entry.
    #[test]
    fn pdf_with_inline_javascript_emits_subfile() {
        let pdf = b"%PDF-1.5\n5 0 obj << /Type /Action /S /JavaScript /JS (app.alert('hi from inline')) >> endobj\n%%EOF";
        let analyzer = PdfAnalyzer::new();
        let report = analyzer.analyze_pdf(Path::new("/tmp/inline.pdf"), pdf, None);
        assert!(
            !report.files.is_empty(),
            "expected at least one JS sub-file entry, got {} files",
            report.files.len(),
        );
        let js_file = &report.files[0];
        assert_eq!(js_file.depth, 1);
        assert!(
            js_file.path.contains("##javascript@"),
            "virtual path was {:?}",
            js_file.path,
        );
    }

    /// Stream-encoded JS — `/JS 4 0 R` referencing a FlateDecode'd
    /// stream — must also surface as a sub-file. This is the malware-
    /// realistic shape (inline literals are unusual for obfuscated
    /// payloads since they're size-limited).
    #[test]
    fn pdf_with_flate_javascript_stream_emits_subfile() {
        use std::io::Write;
        // Compress a recognizable JS blob with zlib (=Flate).
        let js = b"app.alert('this is in a compressed stream'); var pwned = true;";
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        let write_result = encoder.write_all(js);
        assert!(write_result.is_ok(), "write JS stream: {write_result:?}");
        let flate_result = encoder.finish();
        assert!(flate_result.is_ok(), "finish JS stream: {flate_result:?}");
        let Ok(flate) = flate_result else {
            return;
        };
        let mut pdf: Vec<u8> = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.5\n");
        pdf.extend_from_slice(b"3 0 obj << /Type /Action /S /JavaScript /JS 4 0 R >> endobj\n");
        pdf.extend_from_slice(
            format!(
                "4 0 obj << /Length {} /Filter /FlateDecode >>\nstream\n",
                flate.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&flate);
        pdf.extend_from_slice(b"\nendstream endobj\n%%EOF\n");
        let analyzer = PdfAnalyzer::new();
        let report = analyzer.analyze_pdf(Path::new("/tmp/stream.pdf"), &pdf, None);
        assert!(
            !report.files.is_empty(),
            "expected JS sub-file for FlateDecode'd /JS stream, got {} files",
            report.files.len(),
        );
        // The carrier object id is 3 (where the /JS key sits).
        let js_file = &report.files[0];
        assert!(
            js_file.path.contains("##javascript@"),
            "virtual path was {:?}",
            js_file.path,
        );
    }

    /// A PDF without any JavaScript must NOT add sub-files. This
    /// guards against the analyzer running JS over arbitrary content.
    #[test]
    fn pdf_without_javascript_has_no_subfiles() {
        let pdf = b"%PDF-1.5\n5 0 obj << /Type /Page /MediaBox [0 0 100 100] >> endobj\n%%EOF";
        let analyzer = PdfAnalyzer::new();
        let report = analyzer.analyze_pdf(Path::new("/tmp/nojs.pdf"), pdf, None);
        assert!(
            report.files.is_empty(),
            "expected no sub-files for PDF without JavaScript, got {:?}",
            report.files.iter().map(|f| &f.path).collect::<Vec<_>>(),
        );
    }

    /// Two distinct `/JS` sites on the same PDF must each produce
    /// their own sub-file entry — `report.files` should contain two
    /// nested entries with distinct `object<N>.js` paths.
    #[test]
    fn multiple_javascript_actions_emit_one_subfile_each() {
        let pdf = b"%PDF-1.5\n\
                    5 0 obj << /Type /Action /S /JavaScript /JS (var first = 1;) >> endobj\n\
                    8 0 obj << /Type /Action /S /JavaScript /JS (var second = 2;) >> endobj\n\
                    %%EOF";
        let analyzer = PdfAnalyzer::new();
        let report = analyzer.analyze_pdf(Path::new("/tmp/two.pdf"), pdf, None);
        let paths: Vec<&str> = report.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            report.files.len(),
            2,
            "expected one sub-file per /JS site, got {paths:?}",
        );
        assert!(paths.iter().any(|p| p.contains("##javascript@")));
        assert!(paths.iter().any(|p| p.contains("##javascript@")));
    }

    /// The JS sub-analyzer's tree-sitter parse populates the sub-file's
    /// AST projections. That's the canonical "the JS bytes really were
    /// handed to the JavaScript analyzer" signal — if the sub-file came
    /// back with no AST keys we'd know we routed bytes to the wrong
    /// analyzer (or analyze_input bailed early). We use AST presence
    /// rather than findings count because traits change over time and
    /// would make this test brittle.
    #[test]
    fn js_subfile_receives_actual_javascript_analysis() {
        // Real JS with multiple call-shaped tokens — tree-sitter will
        // parse this as JS, populate `ast.call_targets`, and the sub-
        // analyzer will emit a Source code-metrics row.
        let pdf = b"%PDF-1.5\n5 0 obj << /Type /Action /S /JavaScript /JS \
            (function pwn() { eval(atob('YWxlcnQoMSk=')); document.write('x'); }) \
            >> endobj\n%%EOF";
        let analyzer = PdfAnalyzer::new();
        let report = analyzer.analyze_pdf(Path::new("/tmp/realjs.pdf"), pdf, None);
        assert_eq!(report.files.len(), 1);
        let js_file = &report.files[0];
        // file_type was set by AnalysisInput::with_strings(... JavaScript).
        assert_eq!(
            js_file.file_type, "javascript",
            "sub-file should be tagged as JS, was {:?}",
            js_file.file_type,
        );
        // The unified JS analyzer routes through filefacts' source
        // extractor, which emits `source.language` for a parsed JS file.
        // Its presence is proof the sub-file went through real
        // source-code extraction (and not, say, a generic binary path).
        let language = js_file.kv.get("source.language").and_then(|v| v.as_str());
        assert_eq!(
            language,
            Some("javascript"),
            "expected `source.language=javascript` after JS sub-analysis; got {:?}",
            js_file.kv.keys().collect::<Vec<_>>(),
        );
    }

    /// Findings from the JS sub-analysis must be tagged with a
    /// `pdf-js:object<id>` location prefix so analysts can map each
    /// finding back to the carrier object. This mirrors how
    /// `analyze_vba_subfiles` tags `vba:<module>` on every evidence.
    #[test]
    fn js_subfile_findings_get_location_tagged() {
        // The same JS as the AST test, but here we assert any findings
        // surfaced from the sub-analyzer carry the location prefix.
        // We don't require any specific finding ID — just that *if*
        // findings exist, they're tagged correctly.
        let pdf = b"%PDF-1.5\n9 0 obj << /Type /Action /S /JavaScript /JS \
            (function pwn() { eval(atob('YWxlcnQoMSk=')); document.write('x'); }) \
            >> endobj\n%%EOF";
        let analyzer = PdfAnalyzer::new();
        let report = analyzer.analyze_pdf(Path::new("/tmp/loc.pdf"), pdf, None);
        // Walk every top-level finding's evidence list. Any evidence
        // whose location was set by the sub-file path must start with
        // the expected prefix.
        let mut tagged_count = 0;
        let mut untagged_count = 0;
        for finding in &report.findings {
            for evidence in &finding.evidence {
                if let Some(loc) = &evidence.location {
                    if loc.starts_with("pdf-js:object9") {
                        tagged_count += 1;
                    } else {
                        assert!(
                            !loc.starts_with("pdf-js:"),
                            "unexpected pdf-js location prefix: {loc}"
                        );
                        untagged_count += 1;
                    }
                }
            }
        }
        // If nothing fires today, that's also fine — but if it does
        // fire, the tagging must be in place. Don't require a count.
        assert!(
            tagged_count > 0 || untagged_count == 0 || report.findings.is_empty(),
            "JS sub-findings exist but were not tagged: {tagged_count} tagged, {untagged_count} untagged",
        );
    }
}
