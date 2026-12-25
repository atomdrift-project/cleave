//! Analyze a unified diff as the container it is: each file it changes
//! becomes a `!!` member under its own name, read in its own language by the
//! rules that read any other file of that type.
//!
//! When the file the patch was made for is found, in the same archive or
//! beside a scanned file, the member is the patched file, whole. Otherwise it
//! is the fragment filefacts rebuilds from the added and context lines.
//! Context is there so the parse and the rules see an added line in its place,
//! but it is code the patch did not write, and a fragment is only part of a
//! file. So a finding on one stands only when some of its evidence is on an
//! added line: what rests on old code, on whole-file metrics or on an absence
//! is dropped. The diff itself keeps its own findings as text.
use super::subfile::{MAX_SUBFILE_DEPTH, flatten_subreport, pick_analyzer};
use super::{AnalysisInput, FileType, Lineage};
use crate::types::{AnalysisGap, AnalysisReport, Evidence, FileAnalysis, Finding};
use filefacts::PatchedFile;
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) mod originals;

const MAX_FILES: usize = 500;
const MAX_TOTAL_BYTES: usize = 10 * 1024 * 1024;

/// Attach each file that the diff `input` changes to `report`. `input` that is
/// not a diff changes nothing.
pub(super) fn append(
    input: &AnalysisInput<'_>,
    parsed: &filefacts::ParsedFile<'_>,
    engine: &crate::Engine,
    report: &mut AnalysisReport,
) {
    let files = parsed.patched_files();
    if files.is_empty() {
        return;
    }
    let depth = input.depth.saturating_add(1);
    if depth > MAX_SUBFILE_DEPTH {
        report.analysis_gaps.record(AnalysisGap::NestingLimit);
        return;
    }
    let host = Host {
        file_type: input.file_type,
        depth,
        engine,
        cancellation: input.cancellation.as_ref(),
    };
    let mut total = 0;
    for (index, file) in files.iter().enumerate() {
        let patched = file.original.as_deref().and_then(|name| {
            input
                .trees
                .iter()
                .find_map(|tree| file.apply(&originals::read_in(tree, name)?))
        });
        total += patched.as_ref().map_or(file.source.len(), Vec::len);
        if index >= MAX_FILES || total > MAX_TOTAL_BYTES || host.is_cancelled() {
            report
                .analysis_gaps
                .record(AnalysisGap::EmbeddedSourceIncomplete);
            break;
        }
        // Reported depths count from this report's file; only the limit above
        // counts from where the analysis began.
        let path = format!("{}!!{}", report.target.path, member_name(&file.path));
        match host.analyze(file, patched.as_deref(), &path, 1) {
            Ok(files) => report.files.extend(files),
            Err(error) => report
                .metadata
                .errors
                .push(format!("patched file {path}: {error:#}")),
        }
    }
}

/// The diff whose files are analyzed.
pub(super) struct Host<'a> {
    pub(super) file_type: FileType,
    /// How deep its files sit, from where the analysis began.
    pub(super) depth: u32,
    pub(super) engine: &'a crate::Engine,
    pub(super) cancellation: Option<&'a Arc<AtomicBool>>,
}

impl Host<'_> {
    pub(super) fn is_cancelled(&self) -> bool {
        self.cancellation
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// The entries for `file` and what is decoded out of it: of the whole
    /// `patched` file, or of the fragment the diff shows. They are named under
    /// `path` and reported at `report_depth`. A type nothing analyzes has none.
    pub(super) fn analyze(
        &self,
        file: &PatchedFile,
        patched: Option<&[u8]>,
        path: &str,
        report_depth: u32,
    ) -> anyhow::Result<Vec<FileAnalysis>> {
        let bytes = patched.unwrap_or(&file.source);
        let member = member_name(&file.path);
        let file_type =
            filefacts::FileId::from_path_and_bytes(Path::new(&member), bytes).file_type();
        let Some(analyzer) = pick_analyzer(file_type, self.engine) else {
            return Ok(Vec::new());
        };
        let mut input = AnalysisInput::new(Path::new(path), bytes, file_type).at_depth(self.depth);
        input.lineage = Some(Lineage::member(self.file_type));
        input.cancellation = self.cancellation.cloned();
        let mut child = analyzer.analyze_input(&input)?;
        // The diff shows all of a file it creates.
        if patched.is_none() && file.original.is_some() {
            child
                .findings
                .retain(|finding| rests_on(finding, &file.added));
        }
        child.dedupe_findings();
        let doomed = self.engine.rules().doomed_low_value_ids(&child.findings);
        crate::context::capture(&mut child, bytes, file_type, &doomed);
        tracing::debug!(path, whole = patched.is_some(), "analyzed patched file");
        Ok(flatten_subreport(
            child,
            bytes,
            path,
            &format!("archive:{member}"),
            report_depth,
            self.engine,
        ))
    }
}

/// Whether any evidence of `finding` is on one of the `added` ranges.
fn rests_on(finding: &Finding, added: &[Range<usize>]) -> bool {
    finding.evidence.iter().any(|evidence| {
        let len = evidence.match_len.unwrap_or(evidence.value.len() as u64);
        let touches = |start: u64| {
            let end = start.saturating_add(len.max(1));
            added
                .iter()
                .any(|range| start < range.end as u64 && end > range.start as u64)
        };
        evidence.offsets.iter().copied().any(touches)
            || Evidence::byte_offset(evidence).is_some_and(touches)
    })
}

/// The diff's name for a file as a member path. The name is the patch
/// author's: it must not climb out of the patch or read as a member or a layer
/// of something else.
pub(super) fn member_name(path: &str) -> String {
    let name = path
        .split('/')
        .filter(|part| !matches!(*part, "" | "." | ".."))
        .collect::<Vec<_>>()
        .join("/")
        .replace('!', "%21")
        .replace('#', "%23");
    if name.is_empty() {
        "unnamed".to_owned()
    } else {
        name
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::analyzers::{Analyzer, FileType, generic::GenericAnalyzer};

    fn analyze(diff: &str) -> AnalysisReport {
        GenericAnalyzer::new(FileType::Text)
            .analyze_input(&AnalysisInput::new(
                Path::new("fix.patch"),
                diff.as_bytes(),
                FileType::Text,
            ))
            .unwrap()
    }

    #[test]
    fn each_changed_file_is_a_member_of_its_own_type() {
        let report = analyze(
            "--- a/src/run.c\n+++ b/src/run.c\n@@ -1 +1,2 @@\n int a;\n+int b;\n\
             --- /dev/null\n+++ b/setup.py\n@@ -0,0 +1 @@\n+import os\n",
        );
        let files: Vec<_> = report
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.file_type.as_str(), f.depth))
            .collect();
        assert_eq!(
            files,
            [
                ("fix.patch!!src/run.c", "c", 1),
                ("fix.patch!!setup.py", "python", 1)
            ]
        );
    }

    #[test]
    fn a_patch_beside_its_original_shows_the_patched_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fix.patch");
        let diff = "--- a/x.c\n+++ b/x.c\n@@ -1 +1,2 @@\n int a;\n+int b;\n";
        let sha = |original: &str| {
            std::fs::write(dir.path().join("x.c"), original).unwrap();
            let trees = [dir.path().to_path_buf()];
            let mut input = AnalysisInput::new(&path, diff.as_bytes(), FileType::Text);
            input.trees = &trees;
            let report = GenericAnalyzer::new(FileType::Text)
                .analyze_input(&input)
                .unwrap();
            report.files[0].sha256.clone()
        };
        let digest = |text: &str| crate::leaves::digest(text.as_bytes());
        assert_eq!(sha("int a;\nint z;\n"), digest("int a;\nint b;\nint z;\n"));
        assert_eq!(sha("other\n"), digest("int a;\nint b;\n"), "the fragment");
    }

    #[test]
    fn plain_text_has_no_members() {
        assert!(analyze("--- a\n+++ b\nnothing here\n").files.is_empty());
    }

    /// A patch that adds a patch that adds a patch: the depth limit ends it.
    #[test]
    fn nested_patches_stop_at_the_depth_limit() {
        let mut diff = "--- /dev/null\n+++ b/x.c\n@@ -0,0 +1 @@\n+int x;\n".to_owned();
        for _ in 0..MAX_SUBFILE_DEPTH + 3 {
            let lines = diff.lines().count();
            let body: String = diff.lines().map(|line| format!("+{line}\n")).collect();
            diff = format!("--- /dev/null\n+++ b/n.patch\n@@ -0,0 +1,{lines} @@\n{body}");
        }
        let deepest = analyze(&diff).files.iter().map(|f| f.depth).max();
        assert_eq!(deepest, Some(MAX_SUBFILE_DEPTH));
    }

    #[test]
    fn a_finding_needs_evidence_on_an_added_line() {
        let finding = |offsets: Vec<u64>| {
            let mut finding = Finding::structural("t::x".to_owned(), "x".to_owned(), 1.0);
            finding.evidence.push(Evidence {
                value: "abcd".to_owned(),
                offsets,
                ..Default::default()
            });
            finding
        };
        let added = std::slice::from_ref(&(10..20));
        assert!(rests_on(&finding(vec![10]), added));
        assert!(rests_on(&finding(vec![7]), added), "spans into it");
        assert!(rests_on(&finding(vec![0, 19]), added));
        assert!(!rests_on(&finding(vec![6]), added), "ends before it");
        assert!(!rests_on(&finding(vec![20]), added));
        assert!(!rests_on(&finding(vec![]), added), "a whole-file fact");
    }

    #[test]
    fn member_names_stay_inside_the_patch() {
        assert_eq!(member_name("src/run.c"), "src/run.c");
        assert_eq!(member_name("/etc/../../x"), "etc/x");
        assert_eq!(member_name("a!!b##shell@0x0"), "a%21%21b%23%23shell@0x0");
        assert_eq!(member_name("../.."), "unnamed");
    }
}
