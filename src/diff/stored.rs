//! Reconstruct [`DiffUnit`]s from Hopper's version 8 NDJSON stored result body.
//!
//! Delegates wire decoding to [`crate::v8_result`] so diffing and offline
//! rendering ([`crate::report_input`]) share one canonical parser.

use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::Value;

use crate::types::Criticality;
use crate::types::binary::Section;
use crate::types::compact::{CompactFile, CompactSection, CompactSource, CompactTrait};
use crate::types::traits_findings::{Finding, FindingKind};

use super::{DiffUnit, ROOT, inventory_complete, local_declarations, symbols};

/// Parse a decompressed version 8 NDJSON result body into [`DiffUnit`]s rooted
/// at `<root>`.
pub(super) fn units_from_v8_result(ndjson: &[u8]) -> Result<Vec<DiffUnit>> {
    let decoded = crate::v8_result::decode(ndjson, Some(ROOT))?;
    Ok(decoded
        .compact
        .files
        .into_iter()
        .zip(decoded.has_report)
        .map(|(file, has_report)| unit_from_compact(file, has_report))
        .collect())
}

fn unit_from_compact(file: CompactFile, has_report: bool) -> DiffUnit {
    let own_id = file.id;
    let (findings, facts, refs, complete) = if has_report {
        (
            file.findings
                .iter()
                .map(|tr| finding_from_compact(tr, own_id))
                .collect(),
            Some(&file.facts),
            Some(file.refs.as_slice()),
            inventory_complete(&file.analysis_gaps),
        )
    } else {
        (Vec::new(), None, None, false)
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
        path: file.path,
        file_type: file.file_type,
        sha: file.sha,
        findings,
        filefacts_metrics,
        kv_flat: Vec::new(),
        symbols: symbols(&[], &[], facts),
        complete,
        strings: Vec::new(),
        sections: facts
            .map(|f| sections_from_compact(&f.sections))
            .unwrap_or_default(),
        identity: file.identity,
        local_declarations: local_declarations(None, refs),
    }
}

fn finding_from_compact(tr: &CompactTrait, own_id: u32) -> Finding {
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
    finding.src = resolve_source_file(&tr.from, own_id);
    finding
}

fn resolve_source_file(from: &[CompactSource], own_id: u32) -> Option<u32> {
    if from.is_empty() {
        return None;
    }
    // Prefer a cross-file citation when a composite lists both self and child
    // legs; `v8_result::decode` already resolved `sha256` into `src.file`.
    if let Some(src) = from.iter().find(|s| s.sha256.is_some() || s.file != own_id) {
        return Some(src.file);
    }
    Some(from[0].file)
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

    #[test]
    fn decodes_v8_sha256_and_self_citations_encoding_paths_and_legacy_keys() {
        let body = concat!(
            r#"{"v":8,"files":3,"scan":{"at":"2026-12-28T00:00:00Z","engine":"3.4.2","ruleset":"r1"}}"#,
            "\n",
            r#"{"sha256":"rootsha","size":2048,"type":"deb","report":"r0","contents":{"children":[1],"paths":["data/etc/cron.d/job"]}}"#,
            "\n",
            r###"{"sha256":"membersha","size":290,"type":"shell","report":"r1","contents":{"children":[2],"paths":["##shell@0xa6"]}}"###,
            "\n",
            r#"{"sha256":"carvedsha","size":123,"type":"shell","report":"r2"}"#,
            "\n",
            // Root report: inherited from retained member via sha256, inherited from dropped member via sha256,
            // self-cited composite leg + child leg, legacy numeric file id, and native finding.
            r#"{"traits":["#,
            r#"{"id":"micro-behaviors/fs/read","crit":3,"desc":"from member","conf":0.8,"from":[{"sha256":"membersha"}]},"#,
            r#"{"id":"metadata/lang/shebang::sh","crit":2,"desc":"from dropped","conf":1.0,"from":[{"sha256":"droppedsha"}]},"#,
            r#"{"id":"objectives/composite","crit":4,"desc":"mixed","conf":0.9,"from":[{"line":1,"off":0},{"line":4,"off":20,"sha256":"membersha"}]},"#,
            r#"{"id":"objectives/self","crit":3,"desc":"self only","conf":0.7,"from":[{}]},"#,
            r#"{"id":"objectives/legacy","crit":3,"desc":"legacy","conf":0.7,"from":[{"file":2}]},"#,
            r#"{"id":"metadata/native","crit":3,"desc":"native","conf":0.95}"#,
            r#"],"refs":[{"to":"./helper.sh","kind":"local","source":"package.json:main","sha256":"membersha"}]}"#,
            "\n",
            // Legacy v7 `"find"` spelling on member.
            r#"{"find":[{"id":"micro-behaviors/fs/read","crit":3,"desc":"from find","conf":0.8}]}"#,
            "\n",
            // Legacy v4-v6 `"ts"` spelling on carved child.
            r#"{"ts":[{"i":"micro-behaviors/process/replace::shell-exec","l":3,"d":"exec","c":0.5}]}"#,
            "\n",
        );

        let input = DiffInput::from_v8_result(body.as_bytes()).expect("v8 with citations decodes");
        assert_eq!(input.0.len(), 3);

        // Root findings resolve sha256 -> member index, unretained sha256 -> u32::MAX,
        // self-citation -> own_idx (0), legacy -> 2, native -> None.
        let root = &input.0[0];
        let src_of = |id: &str| {
            root.findings
                .iter()
                .find(|f| f.id == id)
                .expect("finding present")
                .src
        };
        assert_eq!(src_of("micro-behaviors/fs/read"), Some(1));
        assert_eq!(src_of("metadata/lang/shebang::sh"), Some(u32::MAX));
        assert_eq!(src_of("objectives/composite"), Some(1));
        assert_eq!(src_of("objectives/self"), Some(0));
        assert_eq!(src_of("objectives/legacy"), Some(2));
        assert_eq!(src_of("metadata/native"), None);
        assert_eq!(
            root.local_declarations,
            vec![("./helper.sh".to_owned(), "package.json:main".to_owned())]
        );

        // Member uses `"find"` alias.
        let member = &input.0[1];
        assert_eq!(member.path, "<root>!!data/etc/cron.d/job");
        assert_eq!(member.findings.len(), 1);
        assert_eq!(member.findings[0].id, "micro-behaviors/fs/read");

        // Carved child uses `##` without an extra `!!`, and decodes legacy `"ts"`.
        let carved = &input.0[2];
        assert_eq!(carved.path, "<root>!!data/etc/cron.d/job##shell@0xa6");
        assert_eq!(carved.findings.len(), 1);
        assert_eq!(
            carved.findings[0].id,
            "micro-behaviors/process/replace::shell-exec"
        );
        assert_eq!(carved.findings[0].crit, Criticality::Notable);
    }
}
