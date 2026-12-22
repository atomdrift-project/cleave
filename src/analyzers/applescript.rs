//! AppleScript analyzer.
//!
//! Analyzes AppleScript files for macOS-specific threats.

use crate::analyzers::{AnalysisInput, Analyzer};
use crate::strings::StringExtractor;
use crate::types::{AnalysisReport, TargetInfo};
use anyhow::Result;

#[derive(Debug)]
pub(crate) struct AppleScriptAnalyzer {
    engine: crate::Engine,
    string_extractor: StringExtractor,
}

impl AppleScriptAnalyzer {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            engine: crate::Engine::empty(),
            string_extractor: StringExtractor::new(),
        }
    }

    /// Analyze under `engine`: its rules and settings.
    #[must_use]
    pub(crate) fn with_engine(mut self, engine: crate::Engine) -> Self {
        self.engine = engine;
        self
    }

    /// Add what filefacts parsed (a compiled script's Apple events and
    /// literals) to the report and embedded scan.
    fn add_parsed_facts(
        ctx: &crate::analysis_context::AnalysisContext<'_>,
        report: &mut AnalysisReport,
        compact_values: bool,
    ) {
        report.imports = ctx.imports_from_filefacts();
        let view = crate::types::FilefactsView::of(ctx, compact_values);
        if !view.is_empty() {
            report.filefacts = Some(view);
        }
        report
            .strings
            .extend(crate::strings::parser_literal_strings(ctx));
    }
}

impl Default for AppleScriptAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer for AppleScriptAnalyzer {
    fn analyze_input(&self, input: &AnalysisInput<'_>) -> Result<AnalysisReport> {
        let target = TargetInfo {
            path: input.path.display().to_string(),
            file_type: "applescript".to_string(),
            size_bytes: input.data.len() as u64,
            sha256: input
                .sha256
                .clone()
                .unwrap_or_else(|| crate::analyzers::utils::calculate_sha256(input.data)),
            architectures: None,
        };

        let mut report = AnalysisReport::new(target);

        // Reuse the threaded context, else open one on the same `input.data`.
        let fallback = input.open_ctx_fallback();
        let filefacts_ctx = input.parsed_ctx.or(fallback.as_ref());

        // Use pre-extracted strings if available, otherwise source them from
        // filefacts (the string-extraction authority).
        if !input.strings.is_empty() {
            report.strings = self.string_extractor.convert_stng_strings(input.strings);
        } else if let Some(ctx) = filefacts_ctx {
            let text = ctx.parsed.text();
            report.strings = self
                .string_extractor
                .convert_stng_iter(text.iter(), text.len());
        }
        if let Some(ctx) = filefacts_ctx {
            Self::add_parsed_facts(ctx, &mut report, self.engine.compact_members());
            super::declared_sources::append(
                &ctx.parsed,
                &self.engine,
                &mut report,
                input.cancellation.as_ref(),
            );
        }

        // Analyze embedded code in strings
        let layers = crate::analyzers::embedded_code_detector::process_all_strings(
            &input.path.display().to_string(),
            &report.strings,
            &self.engine,
            0,
            Some(&crate::FileType::AppleScript),
            input.cancellation.as_deref(),
        );
        report.files.extend(layers);
        input.mark_parent(&mut report);

        self.engine.evaluate_and_merge_findings_with_precomputed(
            &mut report,
            input.data,
            crate::capabilities::AnalysisBorrow::with_filefacts(None, filefacts_ctx),
            None,
            None,
            None,
            None,
        );

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::path::Path;

    #[test]
    fn compiled_jxa_runs_javascript_rules_standalone_and_inside_zip() {
        use std::io::{Cursor, Write};
        use std::sync::Arc;

        let mut script = b"JsOsaDAS1.001.00".to_vec();
        plist::to_writer_binary(
            &mut script,
            &serde_json::json!({ "script": "console.log('compiled-jxa-probe');" }),
        )
        .unwrap();
        script.extend_from_slice(b"jscr\0\x01\0\x0c\xfa\xde\xde\xad");

        let rules = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            rules.path(),
            r#"
defaults:
  for: [javascript]
traits:
  - id: test/source::compiled-jxa-probe
    desc: JavaScript literal in compiled wrapper
    crit: notable
    if:
      type: literal
      exact: compiled-jxa-probe
"#,
        )
        .unwrap();
        let engine = crate::Engine::from_rules(Arc::new(
            crate::capabilities::CapabilityMapper::from_yaml(rules.path()).unwrap(),
        ));

        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("control.data", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(&script).unwrap();
        let archive = zip.finish().unwrap().into_inner();

        for (data, name) in [(script, "control.data"), (archive, "control.zip")] {
            let report = engine
                .analyze_bytes(data, name, &crate::AnalysisOptions::default())
                .unwrap();
            assert!(report.files.iter().any(|child| {
                child.file_type == "javascript"
                    && child.path.ends_with("control.data!!/scpt/jxa_source")
                    && child
                        .findings
                        .iter()
                        .any(|finding| finding.id == "test/source::compiled-jxa-probe")
            }));
        }
    }

    #[test]
    fn scpt_base64_facts_use_shared_literal_rows_once() {
        let bytes = include_bytes!("../../tests/fixtures/scpt-base64.scpt");
        let ctx = crate::analysis_context::AnalysisContext::open(Path::new("base64.scpt"), bytes);
        let mut report = AnalysisReport::new(TargetInfo {
            path: "base64.scpt".into(),
            file_type: "applescript".into(),
            size_bytes: bytes.len() as u64,
            sha256: String::new(),
            architectures: None,
        });
        let text = ctx.parsed.text();
        report.strings = StringExtractor::new().convert_stng_iter(text.iter(), text.len());
        AppleScriptAnalyzer::add_parsed_facts(&ctx, &mut report, false);
        let rows: Vec<_> = report
            .strings
            .iter()
            .filter(|s| {
                s.section.as_deref() == Some("literal")
                    && s.value == r"printf '%s\n' 'SCPT_BASE64_OK'"
            })
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].encoding_chain, ["scpt", "base64"]);
        assert_eq!(
            report
                .strings
                .iter()
                .filter(|s| s.section.as_deref() == Some("literal"))
                .count(),
            ctx.parsed.literals().iter().count()
        );
    }

    #[test]
    fn compiled_facts_reach_rule_inputs() {
        let bytes = include_bytes!("../../tests/fixtures/applescript/shell_script.scpt");
        let ctx =
            crate::analysis_context::AnalysisContext::open(Path::new("shell_script.scpt"), bytes);
        let mut report = AnalysisReport::new(TargetInfo {
            path: "shell_script.scpt".into(),
            file_type: "applescript".into(),
            size_bytes: bytes.len() as u64,
            sha256: String::new(),
            architectures: None,
        });
        AppleScriptAnalyzer::add_parsed_facts(&ctx, &mut report, false);
        assert!(
            report
                .strings
                .iter()
                .any(|s| s.value == "whoami" && s.section.as_deref() == Some("literal"))
        );
        assert!(
            report
                .filefacts
                .as_ref()
                .unwrap()
                .symbols
                .iter()
                .any(|s| matches!(s,
                    filefacts::Symbol::Call { target: Some(target), args, .. }
                    if target == "syso.exec" && matches!(args.first(),
                        Some(filefacts::Arg::String { value }) if value == "whoami")
                ))
        );
    }
}
