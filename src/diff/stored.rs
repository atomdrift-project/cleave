//! Reconstruct [`DiffUnit`]s from Hopper's version 8 NDJSON stored result body.
//!
//! Used when the previous release's raw bytes cannot be fetched (for example
//! during an upstream registry outage) so drift analysis can still compare the
//! newly analyzed artifact against the baseline's stored findings, metrics,
//! symbols, sections, and identity.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::Value;

use crate::types::binary::Section;
use crate::types::compact::{CompactFacts, CompactRef, CompactSection, CompactTrait};
use crate::types::file_analysis::ARCHIVE_DELIMITER;
use crate::types::traits_findings::{Finding, FindingKind};
use crate::types::{AnalysisGaps, Criticality};

use super::{DiffUnit, ROOT, inventory_complete, local_declarations, symbols};

/// Maximum archive nesting depth traversed when rebuilding paths from v8
/// `contents` edges.
const MAX_NESTING_DEPTH: usize = 32;

/// Cap on file lines accepted in a single stored result body (matches Hopper's
/// `scanresult.MaxFiles`).
const MAX_V8_FILES: usize = 1_000_000;

#[derive(Deserialize)]
struct HeaderLine {
    v: u8,
    files: usize,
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
    report: String,
    #[serde(default)]
    ident: Option<Value>,
    #[serde(default)]
    contents: Option<ContentsLine>,
}

/// Report line stripped of placement keys (`id`, `path`, `type`, `sha`, `size`,
/// `ident`) — those live on the corresponding [`FileLine`].
#[derive(Default, Deserialize)]
struct ReportLine {
    #[serde(default)]
    analysis_gaps: AnalysisGaps,
    #[serde(rename = "traits", default)]
    findings: Vec<CompactTrait>,
    #[serde(default)]
    refs: Vec<CompactRef>,
    #[serde(default)]
    facts: CompactFacts,
}

/// Parse a decompressed version 8 NDJSON result body into [`DiffUnit`]s rooted
/// at `<root>`.
pub(super) fn units_from_v8_result(ndjson: &[u8]) -> Result<Vec<DiffUnit>> {
    let text = std::str::from_utf8(ndjson).context("stored v8 result is not valid UTF-8")?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());

    let header_raw = lines
        .next()
        .ok_or_else(|| anyhow!("stored v8 result is empty"))?;
    let header: HeaderLine =
        serde_json::from_str(header_raw).context("stored v8 result header is malformed")?;
    ensure!(
        header.v == 8,
        "unsupported stored result version {}; expected 8",
        header.v
    );
    ensure!(
        header.files >= 1 && header.files <= MAX_V8_FILES,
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
        if file.report.is_empty() {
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

    let mut units = Vec::with_capacity(files.len());
    let mut stack = Vec::new();
    emit_tree(0, ROOT, &files, &reports, &mut stack, &mut units);
    Ok(units)
}

fn emit_tree(
    idx: usize,
    path: &str,
    files: &[FileLine],
    reports: &[Option<ReportLine>],
    stack: &mut Vec<usize>,
    out: &mut Vec<DiffUnit>,
) {
    if idx >= files.len() || stack.len() >= MAX_NESTING_DEPTH || stack.contains(&idx) {
        return;
    }
    let file = &files[idx];
    let report = reports.get(idx).and_then(Option::as_ref);
    out.push(unit_from_stored(path, file, report));

    let Some(contents) = &file.contents else {
        return;
    };
    stack.push(idx);
    for (&child_idx, member_path) in contents.children.iter().zip(&contents.paths) {
        let child_path = format!("{path}{ARCHIVE_DELIMITER}{member_path}");
        emit_tree(child_idx, &child_path, files, reports, stack, out);
    }
    stack.pop();
}

fn unit_from_stored(path: &str, file: &FileLine, report: Option<&ReportLine>) -> DiffUnit {
    let (findings, facts, refs, complete) = match report {
        Some(r) => (
            r.findings.iter().map(finding_from_compact).collect(),
            Some(&r.facts),
            Some(r.refs.as_slice()),
            inventory_complete(&r.analysis_gaps),
        ),
        None => (Vec::new(), None, None, false),
    };

    let mut metrics = BTreeMap::new();
    if let Some(compact_metrics) = facts.and_then(|f| f.metrics.as_ref()) {
        flatten_compact_metrics(&compact_metrics.0, "", &mut metrics);
    }
    if file.size > 0 {
        metrics
            .entry("file.size".to_owned())
            .or_insert(file.size as f64);
    }
    let filefacts_metrics = (!metrics.is_empty()).then_some(metrics);

    DiffUnit {
        path: path.to_owned(),
        file_type: file.file_type.clone(),
        sha: file.sha256.clone(),
        findings,
        filefacts_metrics,
        kv_flat: Vec::new(),
        symbols: symbols(&[], &[], facts),
        complete,
        strings: Vec::new(),
        sections: facts
            .map(|f| sections_from_compact(&f.sections))
            .unwrap_or_default(),
        identity: file
            .ident
            .as_ref()
            .and_then(|v| serde_json::from_value::<filefacts::Identity>(v.clone()).ok()),
        local_declarations: local_declarations(None, refs),
    }
}

fn finding_from_compact(tr: &CompactTrait) -> Finding {
    let mut finding = Finding::new(
        tr.id.as_str(),
        FindingKind::Capability,
        tr.description.as_str(),
        tr.confidence,
    )
    .with_criticality(crit_from_rank(tr.criticality));
    if let Some(mbc) = &tr.mbc {
        finding.mbc = Some(mbc.as_str().into());
    }
    if let Some(attack) = &tr.attack {
        finding.attack = Some(attack.as_str().into());
    }
    if !tr.ev.is_empty() {
        finding.match_count = tr.ev.len();
        finding.precomputed_spans = Some(tr.ev.clone());
    } else {
        finding.match_count = 1;
    }
    finding.src = tr.from.first().map(|s| s.file);
    finding
}

const fn crit_from_rank(rank: u8) -> Criticality {
    match rank {
        5 => Criticality::Hostile,
        4 => Criticality::Suspicious,
        3 => Criticality::Notable,
        2 => Criticality::Baseline,
        1 => Criticality::Component,
        _ => Criticality::Filtered,
    }
}

fn flatten_compact_metrics(value: &Value, prefix: &str, out: &mut BTreeMap<String, f64>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    if k == "default" {
                        String::new()
                    } else {
                        k.clone()
                    }
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_compact_metrics(v, &next, out);
            }
        }
        Value::Number(n) if !prefix.is_empty() => {
            if let Some(f) = n.as_f64()
                && f.is_finite()
            {
                out.insert(prefix.to_owned(), f);
            }
        }
        _ => {}
    }
}

fn sections_from_compact(sections: &[CompactSection]) -> Vec<Section> {
    sections
        .iter()
        .map(|s| Section {
            name: s.name.clone(),
            address: None,
            offset: Some(s.offset),
            size: s.size,
            entropy: s.entropy,
            permissions: (!s.flags.is_empty()).then(|| s.flags.clone()),
            flags: Vec::new(),
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;

    use super::super::{DiffInput, ScopeMask, diff_inputs_with_mapper};
    use super::*;
    use crate::capabilities::CapabilityMapper;

    fn sample_v8(root_sha: &str, version: &str, member_sha: &str, member_traits: &str) -> Vec<u8> {
        let header = r#"{"v":8,"files":2,"scan":{"at":"2026-01-01T00:00:00Z","engine":"3.4.2","ruleset":"abc12345"}}"#;
        let mut ident = serde_json::to_value(filefacts::Identity::default()).unwrap();
        ident["name"] = serde_json::json!({"value": "demo", "source": "package.json"});
        ident["version"] = serde_json::json!({"value": version, "source": "package.json"});
        let root_file = format!(
            r#"{{"sha256":"{root_sha}","size":2048,"type":"zip","report":"r0","contents":{{"children":[1],"paths":["pkg-{version}/index.js"]}},"ident":{ident}}}"#
        );
        let member_file =
            format!(r#"{{"sha256":"{member_sha}","size":512,"type":"javascript","report":"r1"}}"#);
        let root_report = format!(
            r#"{{"traits":[{member_traits}],"facts":{{"metrics":{{"file":{{"size":2048}}}}}}}}"#
        );
        let member_report = format!(
            r#"{{"traits":[{member_traits}],"facts":{{"metrics":{{"file":{{"size":512}},"text":{{"lines":10}}}},"imp":[["libc","open"]],"exp":[["init"]],"sec":[[".text",0,256,5.2,"rx"]]}}}}"#
        );
        format!("{header}\n{root_file}\n{member_file}\n{root_report}\n{member_report}\n")
            .into_bytes()
    }

    #[test]
    fn parses_v8_result_and_diffs_gained_traits() {
        let old_body = sample_v8(
            "aaaa",
            "1.0.0",
            "1111",
            r#"{"id":"micro-behaviors/fs/read","crit":3,"desc":"reads file","conf":0.8,"spans":[[10,4]]}"#,
        );
        let new_body = sample_v8(
            "bbbb",
            "1.0.1",
            "2222",
            r#"{"id":"micro-behaviors/fs/read","crit":3,"desc":"reads file","conf":0.8},{"id":"objectives/exfiltration/http/post","crit":4,"desc":"uploads data","conf":0.9,"spans":[[40,12]]}"#,
        );

        let old_input = DiffInput::from_v8_result(&old_body).unwrap();
        let new_input = DiffInput::from_v8_result(&new_body).unwrap();
        assert_eq!(old_input.sha256(), "aaaa");
        assert_eq!(new_input.sha256(), "bbbb");

        let mapper = CapabilityMapper::empty();
        let report = diff_inputs_with_mapper(
            (Path::new("demo-1.0.0.zip"), old_input),
            (Path::new("demo-1.0.1.zip"), new_input),
            ScopeMask::stored_report(),
            0,
            &mapper,
        );
        let diff = report.diff.expect("diff report present");
        assert_eq!(diff.summary.files_changed, 2);
        // Versioned root directories (`pkg-1.0.0/` -> `pkg-1.0.1/`) normalize to `pkg/`.
        let member = diff
            .files
            .iter()
            .find(|f| f.path == "<root>!!pkg/index.js")
            .expect("member entry present");
        let traits = member.scopes.traits.as_ref().expect("traits scope present");
        assert_eq!(traits.added.len(), 1);
        assert_eq!(traits.added[0].id, "objectives/exfiltration/http/post");
        assert_eq!(traits.added[0].crit, Criticality::Suspicious);
        assert!(traits.removed.is_empty());
        // Metrics/kv/symbols/strings/sections are excluded from ScopeMask::stored_report().
        assert!(member.scopes.metrics.is_none());
        assert!(member.scopes.symbols.is_none());
    }

    #[test]
    fn unchanged_member_takes_sha_fast_path() {
        let tr = r#"{"id":"micro-behaviors/fs/read","crit":3,"desc":"reads file","conf":0.8}"#;
        let old_body = sample_v8("aaaa", "1.0.0", "same", tr);
        let new_body = sample_v8("bbbb", "1.0.1", "same", tr);

        let mapper = CapabilityMapper::empty();
        let report = diff_inputs_with_mapper(
            (
                Path::new("demo-1.0.0.zip"),
                DiffInput::from_v8_result(&old_body).unwrap(),
            ),
            (
                Path::new("demo-1.0.1.zip"),
                DiffInput::from_v8_result(&new_body).unwrap(),
            ),
            ScopeMask::stored_report(),
            0,
            &mapper,
        );
        let diff = report.diff.expect("diff report present");
        assert_eq!(diff.summary.files_changed, 1);
        assert_eq!(diff.summary.files_unchanged, 1);
    }

    #[test]
    fn rejects_wrong_version_or_truncated_reports() {
        let bad_ver = br#"{"v":7,"files":1,"scan":{}}"#;
        assert!(DiffInput::from_v8_result(bad_ver).is_err());

        let truncated = br#"{"v":8,"files":1,"scan":{}}
{"sha256":"aaaa","size":10,"type":"text","report":"r0"}
"#;
        assert!(DiffInput::from_v8_result(truncated).is_err());
    }
}
