//! Analyze a unified diff as the container it is: each file it changes
//! becomes a `!!` member under its own name, read in its own language by the
//! rules that read any other file of that type.
//!
//! When the file the patch was made for is found, in the same archive or
//! beside a scanned file, the member is the patched file, whole. Otherwise it
//! is the fragment filefacts rebuilds from the added and context lines.
//! Old code is there so the parse and the rules see an added line in its
//! place, but the patch did not write it. So a finding on either stands only
//! when some of its evidence is on an added line: what rests on old code, on
//! whole-file metrics or on an absence is dropped.
//!
//! The old code of a whole file can also hide an added line: it can use up the
//! places a matcher records, or change how the line parses. So the fragment is
//! read first and vouches for what it shows. The diff itself keeps its own
//! findings as text.
use super::archive::locate_archive_root_findings;
use super::subfile::{MAX_SUBFILE_DEPTH, flatten_subreport, pick_analyzer};
use super::{AnalysisInput, FileType, Lineage};
use crate::types::{AnalysisGap, AnalysisReport, Criticality, Evidence, FileAnalysis, Finding};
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
        total += patched.as_ref().unwrap_or(file).source.len();
        if index >= MAX_FILES || total > MAX_TOTAL_BYTES || host.is_cancelled() {
            report
                .analysis_gaps
                .record(AnalysisGap::EmbeddedSourceIncomplete);
            break;
        }
        // Reported depths count from this report's file; only the limit above
        // counts from where the analysis began.
        let path = format!("{}!!{}", report.target.path, member_name(&file.path));
        let fragment = host.analyze(file, None, &path, 1);
        let analyzed = match (&fragment, patched) {
            (Ok(files), Some(whole)) => host.analyze(&whole, files.first(), &path, 1),
            _ => fragment,
        };
        match analyzed {
            Ok(files) => report.files.extend(files),
            Err(error) => report
                .metadata
                .errors
                .push(format!("patched file {path}: {error:#}")),
        }
    }
    let joined = joined_findings(report, input.data, engine);
    report.findings.extend(joined);
}

/// What the files a patch changes show together. They are one change, in a
/// package that may hold many, so they are joined here and not left to the
/// package. A `scope: archive` rule sees the patch's own findings beside them,
/// as it sees an archive's beside its members'.
fn joined_findings(report: &AnalysisReport, diff: &[u8], engine: &crate::Engine) -> Vec<Finding> {
    let mut own = report.findings.clone();
    locate_archive_root_findings(&mut own);
    let members: Vec<&FileAnalysis> = report.files.iter().collect();
    engine
        .rules()
        .evaluate_container_composites_with_members_after_own_traits(
            report,
            diff,
            own.iter()
                .chain(members.iter().flat_map(|file| &file.findings)),
            &report.target.file_type,
            Some(&crate::pipeline::container_origins(report)),
            Some(&members),
        )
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

    /// The entries for `file`, a fragment or whole, and what is decoded out
    /// of it, named under `path` and reported at `report_depth`. A type nothing
    /// analyzes has none. For a whole file, `fragment` is the entry of what
    /// the diff shows of it.
    pub(super) fn analyze(
        &self,
        file: &PatchedFile,
        fragment: Option<&FileAnalysis>,
        path: &str,
        report_depth: u32,
    ) -> anyhow::Result<Vec<FileAnalysis>> {
        let bytes = file.source.as_slice();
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
        if file.original.is_some() {
            let vouched = fragment.map_or(&[][..], |entry| &entry.findings);
            let among = |all: &[Finding], id: &str| all.iter().any(|finding| finding.id == *id);
            let missed: Vec<Finding> = vouched
                .iter()
                .filter(|f| f.crit >= Criticality::Suspicious && !among(&child.findings, &f.id))
                .cloned()
                .map(unplaced)
                .collect();
            child
                .findings
                .retain(|f| rests_on(f, &file.added) || among(vouched, &f.id));
            child.findings.extend(missed);
        }
        child.dedupe_findings();
        let doomed = self.engine.rules().doomed_low_value_ids(&child.findings);
        crate::context::capture(&mut child, bytes, file_type, &doomed);
        tracing::debug!(path, bytes = bytes.len(), "analyzed patched file");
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

/// `finding` without its places, which are the fragment's and not the file's.
fn unplaced(mut finding: Finding) -> Finding {
    finding.precomputed_spans = None;
    for evidence in &mut finding.evidence {
        evidence.offsets.clear();
        evidence.location = None;
    }
    finding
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
pub(in crate::analyzers) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::analyzers::{Analyzer, FileType, generic::GenericAnalyzer};

    /// Rules that find `int old`, `int new`, and the two together.
    pub(in crate::analyzers) fn old_and_new_rules() -> crate::Engine {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules.yaml");
        std::fs::write(
            &rules,
            r#"
defaults: {for: [c], platforms: [unix], crit: notable}
traits:
  - id: test/patched::old
    desc: Old code
    if: {type: text, substr: int old}
  - id: test/patched::new
    desc: New code
    if: {type: text, substr: int new}
composite_rules:
  - id: test/patched::both
    desc: New code beside old
    all: [{id: test/patched::old}, {id: test/patched::new}]
"#,
        )
        .unwrap();
        let rules = crate::capabilities::CapabilityMapper::from_yaml(&rules).unwrap();
        crate::Engine::from_rules(Arc::new(rules))
    }

    pub(in crate::analyzers) fn finding_ids(file: &FileAnalysis) -> Vec<String> {
        let mut ids: Vec<_> = file.findings.iter().map(|f| f.id.to_string()).collect();
        ids.sort();
        ids
    }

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

    /// Old code is context: it can complete a finding but not make one.
    #[test]
    fn findings_on_a_whole_file_need_an_added_line() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x.c"), "int old;\nint a;\nint z;\n").unwrap();
        let ids = |added: &str, whole: bool| {
            let diff = format!("--- a/x.c\n+++ b/x.c\n@@ -2 +2,2 @@\n int a;\n+int {added};\n");
            let mut input =
                AnalysisInput::new(Path::new("x.patch"), diff.as_bytes(), FileType::Text);
            let trees = [dir.path().to_path_buf()];
            input.trees = if whole { &trees } else { &[] };
            let report = GenericAnalyzer::new(FileType::Text)
                .with_engine(old_and_new_rules())
                .analyze_input(&input)
                .unwrap();
            finding_ids(&report.files[0])
        };
        assert_eq!(ids("b", true), [""; 0], "the original's own code");
        assert_eq!(
            ids("new", true),
            ["test/patched::both", "test/patched::new"]
        );
        assert_eq!(ids("new", false), ["test/patched::new"], "no original");
    }

    /// Old code can use up a matcher's places, or change how a line parses.
    #[test]
    fn a_fragment_vouches_for_what_it_shows() {
        let whole = |original: &[u8]| {
            filefacts::patched_files(b"--- a/x.c\n+++ b/x.c\n@@ -2 +2,2 @@\n int a;\n+int b;\n")[0]
                .apply(original)
                .unwrap()
        };
        let engine = old_and_new_rules();
        let host = Host {
            file_type: FileType::Text,
            depth: 1,
            engine: &engine,
            cancellation: None,
        };
        let mut fragment = FileAnalysis::default();
        for (id, crit) in [
            ("test/patched::old", Criticality::Notable),
            ("test/patched::shell", Criticality::Suspicious),
        ] {
            let mut finding = Finding::structural(id.to_owned(), String::new(), 1.0);
            finding.crit = crit;
            finding.evidence = vec![Evidence::default().with_offset(7)];
            fragment.findings.push(finding);
        }
        let read = |original: &[u8]| {
            host.analyze(&whole(original), Some(&fragment), "x.patch!!x.c", 1)
                .unwrap()
                .remove(0)
        };
        let file = read(b"int old;\nint a;\n");
        assert_eq!(
            finding_ids(&file),
            ["test/patched::old", "test/patched::shell"]
        );
        let shell = file.findings.iter().find(|f| f.id == "test/patched::shell");
        assert_eq!(shell.unwrap().evidence[0].byte_offset(), None, "not here");
        let file = read(b"int z;\nint a;\n");
        assert_eq!(
            finding_ids(&file),
            ["test/patched::shell"],
            "worth a second view"
        );
    }

    /// Two files of one patch are one change; two patches are not.
    #[test]
    fn the_files_of_one_patch_are_read_together() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules.yaml");
        std::fs::write(
            &rules,
            r#"
defaults: {for: [c], platforms: [unix], crit: notable}
traits:
  - id: test/joined::left
    desc: Left code
    if: {type: text, substr: int left}
  - id: test/joined::right
    desc: Right code
    if: {type: text, substr: int right}
  - id: test/joined::patch
    desc: Patch header
    for: [text]
    if: {type: text, substr: "+++ b/"}
composite_rules:
  - id: test/joined::both
    desc: One change adds both
    for: [text, c]
    scope: archive
    all: [{id: test/joined::patch}, {id: test/joined::left}, {id: test/joined::right}]
"#,
        )
        .unwrap();
        let rules = crate::capabilities::CapabilityMapper::from_yaml(&rules).unwrap();
        let engine = crate::Engine::from_rules(Arc::new(rules));
        let adds = |name: &str, line: &str| {
            format!("--- a/{name}\n+++ b/{name}\n@@ -1 +1,2 @@\n int a;\n+{line}\n")
        };
        let joined = |diff: &str| {
            GenericAnalyzer::new(FileType::Text)
                .with_engine(engine.clone())
                .analyze_input(&AnalysisInput::new(
                    Path::new("fix.patch"),
                    diff.as_bytes(),
                    FileType::Text,
                ))
                .unwrap()
                .findings
                .iter()
                .any(|finding| finding.id == "test/joined::both")
        };
        let left = adds("l.c", "int left;");
        assert!(joined(&(left.clone() + &adds("r.c", "int right;"))));
        assert!(!joined(&left));
        let context = "--- a/r.c\n+++ b/r.c\n@@ -1 +1,2 @@\n int right;\n+int b;\n";
        assert!(!joined(&(left + context)), "old code is not the change");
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
