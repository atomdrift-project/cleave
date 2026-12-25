//! Unified sub-file dispatcher.
//!
//! Cleave produces fresh bytes from several places: decoded base64
//! blobs in shell scripts, archive members, format-embedded
//! payloads (PDF `/JS` actions, Office VBA modules, OLE2
//! executables, …). Each case eventually wants the same thing:
//! "given these bytes and a [`FileType`], hand them to the right
//! analyzer, merge findings back, attach the result as a nested
//! file at the next depth."
//!
//! Every producer routes through here, so which analyzer runs, how
//! evidence locations are tagged, and how recursion is bounded are
//! decided in one place. The caller still owns *when* to call: it
//! knows the virtual path, source location, and the parent report it
//! wants to merge into.
//!
//! ## Recursion bound
//!
//! Every entry point passes the parent's depth. We refuse to
//! recurse past [`MAX_SUBFILE_DEPTH`] — protects against
//! base64-inside-base64-inside-base64 chains and tar-bombs nesting
//! deeper than the policy ceiling.

use crate::analyzers::archive::ArchiveAnalyzer;
use crate::analyzers::{AnalysisInput, FileType, FileTypeExt, analyzer_for_file_type_arc};
use crate::types::{AnalysisReport, FileAnalysis, Finding};
use std::collections::HashMap;
use std::path::Path;

/// Hard cap on sub-file recursion. Each layer adds one — base64
/// (1) → tar.gz (2) → tar member (3) → embedded base64 inside that
/// member (4). Real samples rarely exceed 3; deeper chains are
/// almost certainly a zip-bomb / decoder-storm and not worth the
/// memory.
pub const MAX_SUBFILE_DEPTH: u32 = 6;

/// Run the appropriate analyzer over `bytes`, then return the
/// resulting [`FileAnalysis`] entries at `parent_depth + 1`,
/// flattened into a single vec (sub-files of the analysis itself
/// come back in the same list, with their depths already bumped).
///
/// The caller is responsible for pushing the returned entries into
/// `parent.files` and folding any findings they want lifted into
/// the parent's finding stream — different call sites want
/// different lift semantics (best-wins dedup vs.
/// container-composite re-evaluation vs. straight append). Keeping
/// that policy out of the dispatcher means one shape change here
/// doesn't ripple through every caller.
///
/// `location_prefix` is prepended to every sub-finding's
/// `evidence.location`, with the original location appended after
/// a `:`. Conventions:
/// - `embedded@<offset>` — base64-decoded payload at byte offset
/// - `archive:<member-path>` — archive member, and every
///   format-embedded payload attached via `attach_member`
///
/// Returns an empty vec on any failure (analyzer unavailable,
/// depth exceeded, parse error). Sub-file analysis is best-effort
/// — caller's parent report stays intact regardless.
pub fn analyze_subfile_bytes(
    bytes: &[u8],
    virtual_path: &str,
    file_type: FileType,
    location_prefix: &str,
    parent_depth: u32,
    engine: &crate::Engine,
) -> Vec<FileAnalysis> {
    let child_depth = parent_depth.saturating_add(1);
    if child_depth > MAX_SUBFILE_DEPTH {
        tracing::debug!(
            virtual_path,
            parent_depth,
            "sub-file recursion depth ceiling hit; skipping",
        );
        // The ceiling counts from where the analysis began, so a container
        // reached through fewer layers analyzes this payload. Leave an entry
        // carrying the gap: the parent's report must not be cached as if
        // the payload had been analyzed and found empty.
        let entry = bare_entry(bytes, virtual_path, file_type, child_depth);
        entry
            .analysis_gaps
            .record(crate::types::AnalysisGap::NestingLimit);
        return vec![entry];
    }

    let Some(analyzer) = pick_analyzer(file_type, engine) else {
        // A file nothing analyzes is still a file.
        tracing::debug!(?file_type, virtual_path, "no analyzer for sub-file type");
        return vec![bare_entry(bytes, virtual_path, file_type, child_depth)];
    };

    // Construct the AnalysisInput against the virtual path so the
    // sub-analyzer's filefacts call uses the right path-based hints
    // (extension classification, etc.) without ever touching disk.
    let path = Path::new(virtual_path);
    let mut report = match analyzer.analyze_input(&AnalysisInput::new(path, bytes, file_type)) {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(virtual_path, error = %e, "sub-file analysis failed; skipping");
            return Vec::new();
        }
    };

    // The dispatcher bypasses the top-level analysis orchestrator. Finish
    // context on the child's own bytes before evidence gets semantic labels.
    report.dedupe_findings();
    let doomed = engine.rules().doomed_low_value_ids(&report.findings);
    crate::context::capture(&mut report, bytes, file_type, &doomed);
    flatten_subreport(
        report,
        bytes,
        virtual_path,
        location_prefix,
        child_depth,
        engine,
    )
}

/// The entry for a payload left unanalyzed: what it is, and nothing more.
fn bare_entry(bytes: &[u8], virtual_path: &str, file_type: FileType, depth: u32) -> FileAnalysis {
    let mut entry = FileAnalysis::new(
        0,
        virtual_path.to_string(),
        file_type.report_file_type(),
        crate::leaves::digest(bytes),
        bytes.len() as u64,
    );
    entry.depth = depth;
    entry
}

/// Attach an analyzed format-embedded payload (an Office VBA module, an OLE2
/// executable stream, a PDF `/JS` action) to its container `parent` the way
/// the archive analyzer attaches a member.
///
/// The member is first finished on its *own* bytes — findings deduped and
/// render context captured — because the per-analyzer path never runs
/// capture (the lib/archive orchestration normally does). Its findings are
/// then lifted into the parent's stream, best-wins per id (higher
/// criticality, then confidence), with evidence relabeled
/// `archive:<member_path>[:<loc>]`. That scheme, not a private one, is what
/// every byte-position consumer keys off — context capture, span derivation,
/// member attribution all skip `archive:`-scoped evidence on the container
/// and let the member render it itself. A private prefix (`ole:`, `vba:`,
/// `pdf-js:`) hid the evidence from that logic, so the container reported
/// every member content match as an offset-less matcher bug and the member,
/// stripped of its findings, rendered nothing. Evidence already
/// `archive:`-scoped (an overlay nested inside the member) keeps its label.
///
/// `member_path` is the member's path relative to the container
/// (`ole/Binary.x`, `vba/Module1.vbs`); `virtual_path` is the full nested
/// path recorded on the attached [`FileAnalysis`].
pub(crate) fn attach_member(
    parent: &mut AnalysisReport,
    mut member: AnalysisReport,
    bytes: &[u8],
    file_type: FileType,
    member_path: &str,
    virtual_path: &str,
    engine: &crate::Engine,
) {
    member.dedupe_findings();
    let doomed = engine.rules().doomed_low_value_ids(&member.findings);
    crate::context::capture(&mut member, bytes, file_type, &doomed);

    let mut by_id: HashMap<crate::types::Istr, usize> = parent
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| (f.id.clone(), i))
        .collect();
    for finding in &member.findings {
        let mut lifted: Finding = finding.clone();
        for evidence in &mut lifted.evidence {
            match &evidence.location {
                None => evidence.location = Some(format!("archive:{member_path}")),
                Some(loc) if !loc.starts_with("archive:") => {
                    evidence.location = Some(format!("archive:{member_path}:{loc}"));
                }
                _ => {}
            }
        }
        match by_id.get(lifted.id.as_str()) {
            Some(&idx) => {
                let existing = &parent.findings[idx];
                if (lifted.crit, lifted.conf.total_cmp(&existing.conf))
                    > (existing.crit, std::cmp::Ordering::Equal)
                {
                    parent.findings[idx] = lifted;
                }
            }
            None => {
                by_id.insert(lifted.id.clone(), parent.findings.len());
                parent.findings.push(lifted);
            }
        }
    }

    let (mut file_entry, nested_files, _archive_contents) = member.into_file_analysis(0, engine);
    file_entry.path = virtual_path.to_string();
    file_entry.depth = 1;
    file_entry.compute_summary();
    parent.files.push(file_entry);
    for mut nested in nested_files {
        nested.depth += 1;
        parent.files.push(nested);
    }
}

/// Pick the right analyzer for a [`FileType`]. Archives go through
/// [`ArchiveAnalyzer`] (which has its own recursion machinery for
/// the tar.gz → tar → member case); everything else goes through
/// [`analyzer_for_file_type_arc`] (binaries, source code, Office,
/// PDF). Returns `None` for types with no analyzer at all
/// (`FileType::Unknown`, certain meta-types).
pub(crate) fn pick_analyzer(
    file_type: FileType,
    engine: &crate::Engine,
) -> Option<Box<dyn crate::analyzers::Analyzer>> {
    if file_type.is_archive() {
        // Cleave's archive analyzer handles tar / zip / tar.gz /
        // tar.xz / .gem / .crate / .apk / … with in-memory extraction
        // when the input path doesn't exist (which is always the
        // case for synthesized sub-paths).
        Some(Box::new(ArchiveAnalyzer::new().with_engine(engine.clone())))
    } else {
        analyzer_for_file_type_arc(&file_type, engine)
    }
}

/// Convert a sub-analyzer's [`AnalysisReport`] into a list of
/// [`FileAnalysis`] entries ready to attach to the parent:
/// - The primary entry sits at `child_depth` with `virtual_path`.
/// - Every evidence location on every finding is tagged with
///   `location_prefix:<orig>` (or just `location_prefix` when the
///   sub-analyzer didn't set one).
/// - Nested files the sub-analyzer produced (archive members,
///   sub-sub-files) come along with their depths bumped by
///   `child_depth` so the lineage stays correct.
pub(super) fn flatten_subreport(
    report: crate::types::AnalysisReport,
    bytes: &[u8],
    virtual_path: &str,
    location_prefix: &str,
    child_depth: u32,
    engine: &crate::Engine,
) -> Vec<FileAnalysis> {
    let (mut primary, nested) =
        report.into_leaf(engine, virtual_path.to_string(), child_depth, bytes);
    tag_findings(&mut primary, location_prefix);

    let mut out = Vec::with_capacity(1 + nested.len());
    out.push(primary);
    for mut entry in nested {
        // Nested files already carry their relative depth from the
        // sub-analyzer (e.g. archive member is depth 1 inside the
        // archive's own report). Shift by child_depth so the depth
        // reflects the full lineage from the root.
        entry.depth = entry.depth.saturating_add(child_depth);
        // For doubly-nested entries (archive-of-base64-of-tar.gz), this chains
        // the prefix so locations read top-down — each layer's caller adds its
        // own prefix, never overwriting.
        tag_findings(&mut entry, location_prefix);
        out.push(entry);
    }
    out
}

fn tag_findings(file: &mut FileAnalysis, location_prefix: &str) {
    for finding in &mut file.findings {
        for evidence in &mut finding.evidence {
            // An archive-scoped leg already refers to a deeper child. Keep
            // that provenance intact; local legs must retain their concrete
            // offset before a decoded/embedded label replaces the location.
            if evidence
                .location
                .as_deref()
                .is_some_and(|loc| loc.starts_with("archive:"))
            {
                continue;
            }
            evidence.reanchor_offset(0);
            evidence.location = Some(match evidence.location.as_deref() {
                Some(loc) => format!("{location_prefix}:{loc}"),
                None => location_prefix.to_string(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recursion ceiling is enforced — at depth `MAX_SUBFILE_DEPTH`
    /// the helper refuses to dispatch regardless of the bytes' contents,
    /// and leaves one entry carrying `NestingLimit` so the parent's report
    /// is not cached as if the payload had been analyzed.
    #[test]
    fn refuses_to_recurse_past_ceiling() {
        let engine = crate::Engine::empty();
        let result = analyze_subfile_bytes(
            b"print('hi')\n",
            "deep.py",
            FileType::Python,
            "ceiling-test",
            MAX_SUBFILE_DEPTH, // parent already at ceiling → child > ceiling
            &engine,
        );
        assert_eq!(result.len(), 1, "one placeholder entry at the ceiling");
        assert!(result[0].findings.is_empty(), "the payload is not analyzed");
        assert!(
            result[0]
                .analysis_gaps
                .contains(crate::types::AnalysisGap::NestingLimit)
        );
    }

    /// A payload no analyzer reads is still a file: named, typed, hashed.
    #[test]
    fn unknown_filetype_is_still_a_file() {
        let engine = crate::Engine::empty();
        let bytes = b"\x00\x00\x00\x00";
        let result = analyze_subfile_bytes(
            bytes,
            "x.bin##xor@0x0",
            FileType::Unknown,
            "unknown-test",
            0,
            &engine,
        );
        assert_eq!(result.len(), 1);
        let file = &result[0];
        assert_eq!(file.path, "x.bin##xor@0x0");
        assert_eq!(file.depth, 1);
        assert_eq!(
            file.sha256,
            crate::analyzers::utils::calculate_sha256(bytes)
        );
        assert!(file.findings.is_empty());
    }

    /// Source-language path: a tiny Python snippet routes through
    /// `UnifiedSourceAnalyzer` (via `analyzer_for_file_type_arc`)
    /// and comes back as a single `FileAnalysis` at child depth.
    #[test]
    fn source_language_returns_single_entry_at_child_depth() {
        let engine = crate::Engine::empty();
        let result = analyze_subfile_bytes(
            b"import os\nprint(os.environ)\n",
            "parent.sh!!script.py",
            FileType::Python,
            "embedded-py",
            0,
            &engine,
        );
        assert_eq!(result.len(), 1, "expected one entry, got {result:?}");
        assert_eq!(result[0].depth, 1);
        assert_eq!(result[0].path, "parent.sh!!script.py");
        assert_eq!(result[0].file_type, "python");
    }
}
