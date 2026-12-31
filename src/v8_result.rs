//! Canonical encoder and decoder for Hopper / `atomscan -f json-full` /
//! beamline version 8 NDJSON result bodies.
//!
//! All tools emitting or consuming v8 NDJSON (`scan`, `postdoc`, Hopper
//! `scanresult`, beamline `?full=1`, `cleave render`, and `cleave diff`) share
//! this single wire codec so encoding and decoding cannot diverge:
//! - Line 0: header `{"v": 8, "scan": {...}, "files": N}`
//! - Lines `1..=N`: one [`FileEntry`] line per unique file (`files[0]` is the
//!   root); caller-specific opinion/ref objects (`verdict`, `ml`, `floor`,
//!   `llm`, `drift_*`, `openhash`, `scanners`, `refs`) travel as opaque
//!   [`serde_json::value::RawValue`] slots so `cleave` stays independent of
//!   grading policy.
//! - Following lines: one placement-free report line per file with non-empty
//!   `report`, in file order, produced by [`encode_report_line`] with keys
//!   sorted at every level and `traits[*].from[*]` / `refs[*]` citing other
//!   files by `"sha256"` (or omitting both `"file"` and `"sha256"` for
//!   self-citations).

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context as _, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::types::compact::{CompactFacts, CompactFile, CompactRef, CompactReport, CompactTrait};
use crate::types::file_analysis::{ARCHIVE_DELIMITER, ENCODING_DELIMITER};
use crate::types::{AnalysisGaps, ContextLine, Suppression};

/// Wire version of the NDJSON result body format.
pub const VERSION: u8 = 8;

/// Cap on file lines accepted or emitted in one result body (matches Hopper's
/// `scanresult.MaxFiles`).
pub const MAX_FILES: usize = 1_000_000;

/// Maximum archive nesting depth traversed when rebuilding paths from v8
/// `contents` edges.
const MAX_NESTING_DEPTH: usize = 32;

/// Keys of a [`CompactFile`] a placement-free v8 report line never carries:
/// `sha`, `size`, `type`, and `ident` live on the file line, and the rest say
/// where the file sat or which run produced it.
pub const PLACEMENT_KEYS: [&str; 12] = [
    "id", "pid", "depth", "dp", "path", "rel", "via", "role", "sha", "size", "type", "ident",
];

// ============================================================================
// Encoding
// ============================================================================

/// Scan metadata carried on the version 8 header line.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ScanStamp<'a> {
    /// Scanner build version.
    pub engine: &'a str,
    /// Ruleset commit or content revision.
    pub ruleset: &'a str,
    /// When the ruleset's traits were committed (RFC 3339 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ruleset_at: Option<&'a str>,
    /// Rule feed slug, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feed: Option<&'a str>,
    /// Recommended hostile cutoff per 100M benign files (`"cutoff"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cutoff: Option<u16>,
    /// Uploading worker identifier, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker: Option<&'a str>,
    /// When the analysis ran (RFC 3339 UTC).
    pub at: &'a str,
    /// Elapsed analysis duration in milliseconds, when timed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
}

/// Immediate archive/encoding children of a file line.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Contents<'a> {
    /// 0-based indices into the body's file lines.
    pub children: Vec<usize>,
    /// Member path step for each child (aligned with [`Self::children`]).
    pub paths: Vec<&'a str>,
}

/// One file line in a version 8 NDJSON result body.
///
/// Caller-specific grading opinions and reference lists are passed as
/// pre-serialized [`RawValue`] slices so `cleave` owns the wire framing
/// without depending on ML, LLM, or Hopper verdict types.
#[derive(Debug, Default, Serialize)]
pub struct FileEntry<'a> {
    /// SHA-256 hex digest of this file's bytes.
    pub sha256: &'a str,
    /// File size in bytes.
    pub size: u64,
    /// Detected file type (e.g. `"elf"`, `"deb"`, `"javascript"`).
    #[serde(rename = "type")]
    pub file_type: &'a str,
    /// Combined verdict object, when judged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<&'a RawValue>,
    /// ML juror opinion object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ml: Option<&'a RawValue>,
    /// Heuristic floor juror opinion object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub floor: Option<&'a RawValue>,
    /// File LLM juror opinion object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm: Option<&'a RawValue>,
    /// Diff-rule (`gained:`, `lost:`, `delta.`) drift juror opinion object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift_traits: Option<&'a RawValue>,
    /// Heuristic drift juror opinion object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift_heuristic: Option<&'a RawValue>,
    /// LLM drift juror opinion object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift_llm: Option<&'a RawValue>,
    /// ML drift juror opinion object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift_ml: Option<&'a RawValue>,
    /// Atomdrift OpenHash opinion (shown output only; never uploaded).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openhash: Option<&'a RawValue>,
    /// Non-fatal warning string (shown output only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<&'a str>,
    /// Third-party scanner opinions keyed by scanner name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanners: Option<BTreeMap<&'a str, &'a RawValue>>,
    /// SHA-256 hex digest of this file's canonical report line, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<&'a str>,
    /// Normalized identity claim block, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ident: Option<&'a RawValue>,
    /// Direct archive/encoding children of this file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contents: Option<Contents<'a>>,
    /// Pre-serialized JSON array of artifact-level references (`files[0]` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refs: Option<&'a RawValue>,
}

/// Canonical placement-free report line and its SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedReport {
    /// Hex-encoded SHA-256 of [`Self::text`].
    pub digest: String,
    /// Canonical single-line JSON with sorted keys and content-addressed citations.
    pub text: String,
}

#[derive(Serialize)]
struct WireHeader<'a> {
    v: u8,
    scan: &'a ScanStamp<'a>,
    files: usize,
}

/// Streaming encoder for a version 8 NDJSON result body.
///
/// Writes the header and each [`FileEntry`] immediately, holding only borrowed
/// references to each file's report line until [`Self::finish`] appends them
/// in file order.
#[derive(Debug)]
pub struct Encoder<'a> {
    out: Vec<u8>,
    expected: usize,
    written: usize,
    reports: Vec<&'a str>,
}

impl<'a> Encoder<'a> {
    /// Start a version 8 result body with `file_count` file lines.
    pub fn start(scan: &ScanStamp<'_>, file_count: usize) -> Result<Self> {
        ensure!(
            (1..=MAX_FILES).contains(&file_count),
            "v8 result file count {file_count} out of bounds (1..={MAX_FILES})"
        );
        let mut out = Vec::new();
        serde_json::to_writer(
            &mut out,
            &WireHeader {
                v: VERSION,
                scan,
                files: file_count,
            },
        )
        .context("serializing v8 result header")?;
        out.push(b'\n');
        Ok(Self {
            out,
            expected: file_count,
            written: 0,
            reports: Vec::new(),
        })
    }

    /// Write one [`FileEntry`] line and queue its matching `report_line`, if any.
    ///
    /// Enforces that `entry.report` is present if and only if `report_line` is
    /// present, keeping the file lines and report lines strictly 1-to-1.
    pub fn push_file(&mut self, entry: &FileEntry<'_>, report_line: Option<&'a str>) -> Result<()> {
        ensure!(
            self.written < self.expected,
            "v8 result wrote more than declared {} file lines",
            self.expected
        );
        ensure!(
            entry.report.is_some() == report_line.is_some(),
            "v8 file line {} must pair a report digest with a report line",
            self.written
        );
        serde_json::to_writer(&mut self.out, entry)
            .with_context(|| format!("serializing v8 file line {}", self.written))?;
        self.out.push(b'\n');
        if let Some(report) = report_line {
            self.reports.push(report);
        }
        self.written += 1;
        Ok(())
    }

    /// Append all queued report lines in file order and return the finished body.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        ensure!(
            self.written == self.expected,
            "v8 result wrote {} file lines, expected {}",
            self.written,
            self.expected
        );
        for report in self.reports {
            self.out.extend_from_slice(report.as_bytes());
            self.out.push(b'\n');
        }
        Ok(self.out)
    }
}

/// Encode a slice of `(FileEntry, Option<report_line>)` pairs into a complete
/// version 8 NDJSON result body.
pub fn encode(scan: &ScanStamp<'_>, files: &[(FileEntry<'_>, Option<&str>)]) -> Result<Vec<u8>> {
    let mut enc = Encoder::start(scan, files.len())?;
    for (entry, report_line) in files {
        enc.push_file(entry, *report_line)?;
    }
    enc.finish()
}

/// Project a [`CompactFile`] into a canonical, placement-free v8 report line
/// and its SHA-256 hex digest.
///
/// Strips [`PLACEMENT_KEYS`], drops dependency-verdict traits (`dep`), rewrites
/// scan-local `file` ids inside `traits[*].from` and `refs[*]` to content
/// digests (`sha256`, or omitted when citing this file itself), and sorts all
/// object keys recursively so identical findings always hash identically.
pub fn encode_report_line<'a>(
    file: &CompactFile,
    sha_of: &impl Fn(u32) -> Option<&'a str>,
) -> Result<EncodedReport> {
    // Round-trip through text rather than `serde_json::to_value`: that avoids
    // widening `f32` to `f64` (`0.1` -> `0.10000000149011612`), keeping the
    // shortest decimal spelling the compact report writes.
    let raw = serde_json::to_string(file).context("serializing compact file for v8 report line")?;
    let mut value: Value =
        serde_json::from_str(&raw).context("parsing serialized compact file for v8 report line")?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow!("compact file did not serialize as a JSON object"))?;
    for key in PLACEMENT_KEYS {
        object.remove(key);
    }
    if let Some(Value::Array(traits)) = object.get_mut("traits") {
        // Dependency verdicts pinned onto the file are about another artifact.
        // They are appended last, so retaining drops no `uses` indices.
        traits.retain(|t| t.get("dep").is_none());
        for finding in traits.iter_mut() {
            if let Some(Value::Array(sources)) = finding.get_mut("from") {
                sources.retain_mut(|source| cite(source, &file.sha, sha_of));
            }
        }
        if traits.is_empty() {
            object.remove("traits");
        }
    }
    if let Some(Value::Array(refs)) = object.get_mut("refs") {
        for declared in refs.iter_mut() {
            cite(declared, &file.sha, sha_of);
        }
    }
    sort_keys(&mut value);
    let text = serde_json::to_string(&value).context("encoding canonical v8 report line")?;
    let digest = hex::encode(Sha256::digest(text.as_bytes()));
    Ok(EncodedReport { digest, text })
}

/// Relative member step from `parent` to `child` for `contents.paths`.
///
/// Exact inverse of the decoder's tree reconstruction: strips `parent` and any
/// leading `!!` (`ARCHIVE_DELIMITER`), while preserving a leading `##`
/// (`ENCODING_DELIMITER`) so decoded/carved layers round-trip cleanly.
#[must_use]
pub fn relative_member_path<'a>(child: &'a str, parent: &str) -> &'a str {
    if let Some(rest) = child.strip_prefix(parent) {
        return rest.strip_prefix(ARCHIVE_DELIMITER).unwrap_or(rest);
    }
    match child.rsplit_once(ARCHIVE_DELIMITER) {
        Some((_, leaf)) => leaf,
        None => child
            .find(ENCODING_DELIMITER)
            .and_then(|at| child.get(at..))
            .unwrap_or(child),
    }
}

/// Replace the scan-local `file` id in `entry` with the cited file's `sha256`,
/// or with nothing when the cited file is the report's own. Returns `false`
/// when the id names no file, so the caller can drop the entry.
fn cite<'a>(entry: &mut Value, own: &str, sha_of: &impl Fn(u32) -> Option<&'a str>) -> bool {
    let Some(object) = entry.as_object_mut() else {
        return true;
    };
    let Some(id) = object.remove("file") else {
        return true;
    };
    let Some(sha) = id
        .as_u64()
        .and_then(|id| u32::try_from(id).ok())
        .and_then(sha_of)
    else {
        return false;
    };
    if sha != own {
        object.insert("sha256".to_owned(), Value::String(sha.to_owned()));
    }
    true
}

fn sort_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            for (key, mut child) in entries {
                sort_keys(&mut child);
                map.insert(key, child);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(sort_keys),
        _ => {}
    }
}

// ============================================================================
// Decoding
// ============================================================================

/// A decoded version 8 NDJSON result, projected back into a [`CompactReport`]
/// with tree placement and resolved citation ids.
pub(crate) struct DecodedV8 {
    /// Reconstructed compact report (root at `files[0]`).
    pub compact: CompactReport,
    /// Parallel to `compact.files`: `true` when the corresponding file line
    /// carried a report line, `false` for listed-only archive members.
    pub has_report: Vec<bool>,
}

#[derive(Deserialize)]
struct HeaderProbe {
    v: Option<u64>,
    files: Option<usize>,
}

#[derive(Deserialize)]
struct DecodedStamp {
    #[serde(default)]
    ruleset: Option<String>,
}

#[derive(Deserialize)]
struct HeaderLine {
    v: u8,
    files: usize,
    #[serde(default)]
    scan: Option<DecodedStamp>,
}

#[derive(Deserialize)]
struct ContentsLine {
    #[serde(default)]
    children: Vec<usize>,
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(Deserialize)]
struct FileLine {
    sha256: String,
    #[serde(default)]
    size: u64,
    #[serde(rename = "type", default)]
    file_type: String,
    #[serde(default)]
    report: Option<String>,
    #[serde(default)]
    ident: Option<Value>,
    #[serde(default)]
    contents: Option<ContentsLine>,
}

/// Legacy v4–v6 trait entry preserved by Hopper when converting pre-v7 results
/// into version 8 bodies (`"ts": [{"i": id, "l": crit}]`).
#[derive(Deserialize)]
struct LegacyTrait {
    #[serde(rename = "i")]
    id: String,
    #[serde(rename = "l", default)]
    criticality: u8,
    #[serde(rename = "d", default)]
    description: String,
    #[serde(rename = "c", default)]
    confidence: f32,
}

/// Report line stripped of placement keys (`id`, `path`, `type`, `sha`, `size`,
/// `ident`) — those live on the corresponding [`FileLine`].
#[derive(Default, Deserialize)]
struct ReportLine {
    #[serde(default)]
    analysis_gaps: AnalysisGaps,
    #[serde(rename = "traits", alias = "find", default)]
    findings: Vec<CompactTrait>,
    #[serde(default)]
    ts: Vec<LegacyTrait>,
    #[serde(rename = "supp", default)]
    suppressions: Vec<Suppression>,
    #[serde(default)]
    refs: Vec<CompactRef>,
    #[serde(rename = "ctx", default)]
    context: Vec<ContextLine>,
    #[serde(default)]
    facts: CompactFacts,
    #[serde(rename = "mol", default)]
    formula: Option<String>,
    #[serde(default)]
    risk: i64,
}

/// Whether `bytes` begins with a version 8 NDJSON header (`{"v": 8, "files": N}`).
///
/// Unambiguous against `CompactReport` (`"v": "8"|"9"` string and `"files": [...]`
/// array) and raw v3 (`"schema_version"` string).
#[must_use]
pub fn looks_like_v8_ndjson(bytes: &[u8]) -> bool {
    let trimmed = bytes.trim_ascii_start();
    let first_line = trimmed
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or_default()
        .trim_ascii_end();
    serde_json::from_slice::<HeaderProbe>(first_line)
        .is_ok_and(|probe| probe.v == Some(u64::from(VERSION)) && probe.files.is_some())
}

/// Decode a version 8 NDJSON result body directly into a [`CompactReport`].
pub fn decode_compact(ndjson: &[u8]) -> Result<CompactReport> {
    decode(ndjson, None).map(|decoded| decoded.compact)
}

/// Parse a decompressed version 8 NDJSON result body into a [`DecodedV8`].
///
/// When `root_path` is `Some(path)`, the root node uses that path (e.g.
/// `"<root>"` for diff pairing). When `None`, the root path derives from the
/// artifact's `ident.name.value`, falling back to its SHA-256 or `"<root>"`.
pub(crate) fn decode(ndjson: &[u8], root_path: Option<&str>) -> Result<DecodedV8> {
    let text = std::str::from_utf8(ndjson).context("stored v8 result is not valid UTF-8")?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());

    let header_raw = lines
        .next()
        .ok_or_else(|| anyhow!("stored v8 result is empty"))?;
    let header: HeaderLine =
        serde_json::from_str(header_raw).context("stored v8 result header is malformed")?;
    ensure!(
        header.v == VERSION,
        "unsupported stored result version {}; expected {VERSION}",
        header.v
    );
    ensure!(
        header.files >= 1 && header.files <= MAX_FILES,
        "stored v8 result file count {} out of bounds",
        header.files
    );

    let mut files = Vec::with_capacity(header.files);
    for idx in 0..header.files {
        let raw = lines
            .next()
            .ok_or_else(|| anyhow!("stored v8 result truncated at file line {idx}"))?;
        let file: FileLine = serde_json::from_str(raw)
            .with_context(|| format!("stored v8 result file line {idx} is malformed"))?;
        files.push(file);
    }

    let mut reports: Vec<Option<ReportLine>> = Vec::with_capacity(files.len());
    for (idx, file) in files.iter().enumerate() {
        if file.report.as_deref().unwrap_or_default().is_empty() {
            reports.push(None);
            continue;
        }
        let raw = lines
            .next()
            .ok_or_else(|| anyhow!("stored v8 result truncated at report line for file {idx}"))?;
        let report: ReportLine = serde_json::from_str(raw)
            .with_context(|| format!("stored v8 result report line for file {idx} is malformed"))?;
        reports.push(Some(report));
    }

    let root_ident = files[0]
        .ident
        .as_ref()
        .and_then(|v| serde_json::from_value::<filefacts::Identity>(v.clone()).ok());
    let derived_root = root_path
        .map(str::to_owned)
        .or_else(|| {
            root_ident
                .as_ref()
                .and_then(|id| id.name.as_ref())
                .map(|c| c.value.clone())
                .filter(|name| !name.is_empty())
        })
        .or_else(|| (!files[0].sha256.is_empty()).then(|| files[0].sha256.clone()))
        .unwrap_or_else(|| "<root>".to_owned());

    let mut compact_files = Vec::with_capacity(files.len());
    let mut has_report = Vec::with_capacity(files.len());
    let mut stack = Vec::new();
    emit_tree(
        0,
        None,
        &derived_root,
        &files,
        &reports,
        &mut stack,
        &mut compact_files,
        &mut has_report,
    );

    resolve_citations(&mut compact_files);

    let traits_version = header
        .scan
        .and_then(|s| s.ruleset)
        .filter(|r| !r.is_empty());

    Ok(DecodedV8 {
        compact: CompactReport {
            traits_version,
            files: compact_files,
            ..CompactReport::default()
        },
        has_report,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_tree(
    idx: usize,
    parent: Option<u32>,
    path: &str,
    files: &[FileLine],
    reports: &[Option<ReportLine>],
    stack: &mut Vec<usize>,
    out: &mut Vec<CompactFile>,
    has_report: &mut Vec<bool>,
) {
    if idx >= files.len() || stack.len() >= MAX_NESTING_DEPTH || stack.contains(&idx) {
        return;
    }
    let Ok(id) = u32::try_from(out.len()) else {
        return;
    };
    let Ok(depth) = u32::try_from(stack.len()) else {
        return;
    };
    let file = &files[idx];
    let report = reports.get(idx).and_then(Option::as_ref);
    out.push(compact_file_from_v8(id, parent, depth, path, file, report));
    has_report.push(report.is_some());

    let Some(contents) = &file.contents else {
        return;
    };
    stack.push(idx);
    for (&child_idx, member_path) in contents.children.iter().zip(&contents.paths) {
        // Decoded/carved layers already carry `##` (`ENCODING_DELIMITER`) as
        // their relative step; joining with `!!` would diverge from live paths.
        let child_path = if member_path.starts_with(ENCODING_DELIMITER) {
            format!("{path}{member_path}")
        } else {
            format!("{path}{ARCHIVE_DELIMITER}{member_path}")
        };
        emit_tree(
            child_idx,
            Some(id),
            &child_path,
            files,
            reports,
            stack,
            out,
            has_report,
        );
    }
    stack.pop();
}

fn compact_file_from_v8(
    id: u32,
    parent: Option<u32>,
    depth: u32,
    path: &str,
    file: &FileLine,
    report: Option<&ReportLine>,
) -> CompactFile {
    let identity = file
        .ident
        .as_ref()
        .and_then(|v| serde_json::from_value::<filefacts::Identity>(v.clone()).ok());
    let mut cf = CompactFile {
        id,
        path: path.to_owned(),
        file_type: file.file_type.clone(),
        sha: file.sha256.clone(),
        size: file.size,
        depth,
        parent,
        identity,
        ..CompactFile::default()
    };
    if let Some(r) = report {
        cf.analysis_gaps = r.analysis_gaps.clone();
        cf.risk = r.risk;
        cf.formula = r.formula.clone();
        cf.findings = if !r.findings.is_empty() {
            r.findings.clone()
        } else {
            r.ts.iter().map(compact_trait_from_legacy).collect()
        };
        cf.suppressions = r.suppressions.clone();
        cf.refs = r.refs.clone();
        cf.context = r.context.clone();
        cf.facts = r.facts.clone();
    }
    cf
}

fn compact_trait_from_legacy(tr: &LegacyTrait) -> CompactTrait {
    CompactTrait {
        id: tr.id.clone(),
        criticality: tr.criticality,
        description: tr.description.clone(),
        confidence: tr.confidence,
        ..CompactTrait::default()
    }
}

/// Resolve content-addressed v8 citations (`sha256` / self-citation `{}`) in
/// `traits[*].from` and `refs[*]` back to the reconstructed tree's `files[]`
/// ids. Citations to members dropped by retention map to `u32::MAX` so
/// inherited traits keep a non-root `src` without colliding with real ids.
fn resolve_citations(files: &mut [CompactFile]) {
    let mut sha_to_id: HashMap<String, u32> = HashMap::with_capacity(files.len());
    for file in files.iter() {
        sha_to_id.entry(file.sha.clone()).or_insert(file.id);
    }
    for file in files.iter_mut() {
        let own_id = file.id;
        for tr in &mut file.findings {
            for src in &mut tr.from {
                if let Some(sha) = src.sha256.as_deref() {
                    src.file = sha_to_id.get(sha).copied().unwrap_or(u32::MAX);
                } else if src.file == 0 {
                    src.file = own_id;
                }
            }
        }
        for declared in &mut file.refs {
            if declared.target_file.is_none()
                && let Some(sha) = declared.sha256.as_deref()
            {
                declared.target_file = sha_to_id.get(sha).copied();
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::types::compact::{CompactDep, CompactSource};

    #[test]
    fn encode_and_decode_roundtrip_across_render_and_diff() {
        let root_sha = "1".repeat(64);
        let member_sha = "2".repeat(64);
        let carved_sha = "3".repeat(64);

        let root_compact = CompactFile {
            id: 0,
            path: "/tmp/demo.deb".into(),
            file_type: "deb".into(),
            sha: root_sha.clone(),
            size: 2048,
            risk: 25,
            findings: vec![
                CompactTrait {
                    id: "micro-behaviors/fs/read".into(),
                    criticality: 3,
                    description: "Reads file".into(),
                    confidence: 0.8,
                    from: vec![CompactSource {
                        file: 1,
                        sha256: None,
                        line: Some(4),
                        offset: Some(12),
                    }],
                    ..CompactTrait::default()
                },
                CompactTrait {
                    id: "objectives/composite".into(),
                    criticality: 4,
                    description: "Self + member".into(),
                    confidence: 0.9,
                    from: vec![
                        CompactSource {
                            file: 0,
                            sha256: None,
                            line: None,
                            offset: None,
                        },
                        CompactSource {
                            file: 2,
                            sha256: None,
                            line: Some(1),
                            offset: Some(0),
                        },
                    ],
                    ..CompactTrait::default()
                },
                // Dependency finding must be stripped from the report line.
                CompactTrait {
                    id: "intel/ref/dep".into(),
                    criticality: 4,
                    description: "Dep verdict".into(),
                    confidence: 0.9,
                    dep: Some(CompactDep {
                        locator: "pkg:npm/foo@1.0.0".into(),
                        sha: "4".repeat(64),
                        file_type: "tgz".into(),
                    }),
                    ..CompactTrait::default()
                },
            ],
            refs: vec![CompactRef {
                locator: "./run.sh".into(),
                kind: "local".into(),
                source: Some("package.json:main".into()),
                offset: Some(8),
                target_file: Some(1),
                sha256: None,
            }],
            ..CompactFile::default()
        };
        let member_compact = CompactFile {
            id: 1,
            path: "/tmp/demo.deb!!data/run.sh".into(),
            file_type: "shell".into(),
            sha: member_sha.clone(),
            size: 120,
            depth: 1,
            parent: Some(0),
            findings: vec![CompactTrait {
                id: "micro-behaviors/fs/read".into(),
                criticality: 3,
                description: "Reads file".into(),
                confidence: 0.8,
                ev: vec![[12, 8]],
                ..CompactTrait::default()
            }],
            context: vec![ContextLine {
                loc: 0,
                line: Some(1),
                col: Some(1),
                data: b"#!/bin/sh\ncat /etc/passwd\n".to_vec(),
            }],
            ..CompactFile::default()
        };
        let carved_compact = CompactFile {
            id: 2,
            path: "/tmp/demo.deb!!data/run.sh##shell@0xa".into(),
            file_type: "shell".into(),
            sha: carved_sha.clone(),
            size: 16,
            depth: 2,
            parent: Some(1),
            ..CompactFile::default()
        };

        let shas = HashMap::from([
            (0u32, root_sha.as_str()),
            (1u32, member_sha.as_str()),
            (2u32, carved_sha.as_str()),
        ]);
        let sha_of = |id: u32| shas.get(&id).copied();

        let root_rep = encode_report_line(&root_compact, &sha_of).unwrap();
        let member_rep = encode_report_line(&member_compact, &sha_of).unwrap();
        let carved_rep = encode_report_line(&carved_compact, &sha_of).unwrap();

        // Placement keys, dep traits, and scan-local numeric `file` ids must be gone.
        let root_json: Value = serde_json::from_str(&root_rep.text).unwrap();
        for key in PLACEMENT_KEYS {
            assert!(root_json.get(key).is_none(), "leaked placement key {key}");
        }
        assert_eq!(root_json["traits"].as_array().unwrap().len(), 2);
        assert_eq!(root_json["traits"][0]["from"][0]["sha256"], member_sha);
        assert!(root_json["traits"][0]["from"][0].get("file").is_none());
        // Self-citation omits both `file` and `sha256`.
        assert_eq!(root_json["traits"][1]["from"][0], serde_json::json!({}));
        assert_eq!(root_json["refs"][0]["sha256"], member_sha);
        assert!(root_json["refs"][0].get("file").is_none());

        let member_step = relative_member_path(&member_compact.path, &root_compact.path);
        let carved_step = relative_member_path(&carved_compact.path, &member_compact.path);
        assert_eq!(member_step, "data/run.sh");
        assert_eq!(carved_step, "##shell@0xa");

        let ident = serde_json::value::to_raw_value(&serde_json::json!({
            "name": {"value": "demo", "source": "deb.name", "verified": false},
            "trust": "unsigned",
        }))
        .unwrap();
        let verdict = serde_json::value::to_raw_value(&serde_json::json!({
            "class": "benign",
            "fires_at": -1,
            "by": "ml",
        }))
        .unwrap();

        let stamp = ScanStamp {
            engine: "3.4.2",
            ruleset: "r1234",
            cutoff: Some(207),
            at: "2026-12-30T12:00:00Z",
            ..ScanStamp::default()
        };
        let body = encode(
            &stamp,
            &[
                (
                    FileEntry {
                        sha256: &root_sha,
                        size: 2048,
                        file_type: "deb",
                        verdict: Some(&verdict),
                        report: Some(&root_rep.digest),
                        ident: Some(&ident),
                        contents: Some(Contents {
                            children: vec![1],
                            paths: vec![member_step],
                        }),
                        ..FileEntry::default()
                    },
                    Some(root_rep.text.as_str()),
                ),
                (
                    FileEntry {
                        sha256: &member_sha,
                        size: 120,
                        file_type: "shell",
                        report: Some(&member_rep.digest),
                        contents: Some(Contents {
                            children: vec![2],
                            paths: vec![carved_step],
                        }),
                        ..FileEntry::default()
                    },
                    Some(member_rep.text.as_str()),
                ),
                (
                    FileEntry {
                        sha256: &carved_sha,
                        size: 16,
                        file_type: "shell",
                        report: Some(&carved_rep.digest),
                        ..FileEntry::default()
                    },
                    Some(carved_rep.text.as_str()),
                ),
            ],
        )
        .unwrap();

        // Same encoded bytes must decode cleanly through BOTH `report_input` and `DiffInput`.
        assert!(looks_like_v8_ndjson(&body));
        let loaded = crate::report_input::decode(&body).expect("report_input decodes encoded v8");
        assert_eq!(loaded.traits_version.as_deref(), Some("r1234"));
        assert_eq!(loaded.report.files.len(), 3);
        assert_eq!(loaded.report.files[0].path, "demo");
        assert_eq!(loaded.report.files[1].path, "demo!!data/run.sh");
        assert_eq!(loaded.report.files[2].path, "demo!!data/run.sh##shell@0xa");
        assert_eq!(
            loaded.report.files[0].precompact_refs.as_ref().unwrap()[0].target_file,
            Some(1)
        );

        let diff_input =
            crate::diff::DiffInput::from_v8_result(&body).expect("DiffInput decodes encoded v8");
        assert_eq!(diff_input.sha256(), root_sha);
    }

    #[test]
    fn encoder_rejects_mismatched_report_digest_and_line() {
        let stamp = ScanStamp {
            engine: "3.4.2",
            ruleset: "r1",
            at: "2026-12-30T12:00:00Z",
            ..ScanStamp::default()
        };
        let entry = FileEntry {
            sha256: "a",
            size: 1,
            file_type: "text",
            report: Some("deadbeef"),
            ..FileEntry::default()
        };
        assert!(encode(&stamp, &[(entry, None)]).is_err());
    }
}
