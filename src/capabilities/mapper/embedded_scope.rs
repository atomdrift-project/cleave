//! Anonymous embedded leaves join their host file for `scope: file`.
//!
//! `##` names an anonymous embedded leaf: part of a file, analyzed on its own
//! but named by nothing except where it sits. Quoted code
//! (`host##shell@0x1f40`), a carved binary (`host##elf@0xb0a0`) and a source
//! range in another language (`host##python@0x32c`) are slices of the host's
//! bytes; a payload decoded from it (`host##base64@0x200`) is not. Each leaf has
//! its own hash and its own rules, but it is still the host file:
//! `scope: file` pools the host with all of them, while `scope: leaf` keeps
//! each apart. `!!` names a file of its own (an archive member, a carve its
//! carrier names); joining those is `scope: archive`.
//!
//! A leaf's findings are copied into its host located at `anon:<leaf
//! suffix>`, which the `file` key collapses and the `leaf` key keeps. A
//! slice's offsets shift by where it starts, so a file rule's `near_bytes`
//! measures across it in the host's bytes. Decoded bytes are not the host's,
//! and a leaf with no offset in its name has no place in the host: their
//! evidence has no position there, as a file-wide fact has none. Proximity
//! among a decoded leaf's own legs is measured in its own bytes, when the
//! leaf runs its rules.
//!
//! Facts that describe only the leaf stay with it: unlocated metrics, so a
//! snippet's line count is not its carrier's, and its `parent.type` and
//! `file.encoding`, so the host seems neither to sit inside itself nor to be
//! decoded. Composites the leaf built from
//! them are lifted.

use crate::composite_rules::ANONYMOUS_LEAF_PREFIX;
use crate::types::AnalysisReport;
use crate::types::file_analysis::{ARCHIVE_DELIMITER, ENCODING_DELIMITER, leaf_step};
use crate::types::{FileAnalysis, Finding};
use rustc_hash::{FxHashMap, FxHashSet};

/// The path of `leaf` below `host` (`##elf@0xb0a0`), when every step between
/// them is anonymous, and where its bytes start in the host's. That is known
/// only when every step is a slice at a named offset; nothing at or below a
/// decoding has a place in the host. `files` names the intermediate leaves,
/// whose `encoding` tells a decoding from a slice.
fn anonymous_leaf<'a>(
    host: &str,
    leaf: &'a FileAnalysis,
    files: &FxHashMap<&str, &FileAnalysis>,
) -> Option<(&'a str, Option<u64>)> {
    let suffix = leaf.path.strip_prefix(host)?;
    let steps = suffix.strip_prefix(ENCODING_DELIMITER)?;
    if steps.contains(ARCHIVE_DELIMITER) {
        return None;
    }
    let mut start = Some(0u64);
    let mut end = host.len();
    for segment in steps.split(ENCODING_DELIMITER) {
        end += ENCODING_DELIMITER.len() + segment.len();
        let slice = files
            .get(&leaf.path[..end])
            .is_some_and(|f| f.encoding.is_none());
        start = match (start, leaf_step(segment)) {
            (Some(start), Some((_, at))) if slice => Some(start.saturating_add(at)),
            _ => None,
        };
    }
    Some((suffix, start))
}

/// Whether `finding` describes only the leaf that holds it: an atom over
/// unlocated metrics (a snippet's line count is not its carrier's), its
/// `parent.type` (the host has no parent of its own) or its `file.encoding`
/// (the host was not decoded).
fn describes_only_the_leaf(finding: &Finding) -> bool {
    finding.trait_refs.is_empty()
        && !finding.evidence.is_empty()
        && finding.evidence.iter().all(|e| {
            e.method == "metrics"
                || e.location
                    .as_deref()
                    .is_some_and(|l| l.starts_with("value:parent.") || l == "value:file.encoding")
        })
}

/// Findings of `host`'s anonymous embedded leaves among `files`, located at
/// `anon:<leaf suffix>` with whatever positions they have in the host's
/// bytes: those of decoded leaves first, then those of slices and other views.
pub(super) fn anonymous_leaf_findings(
    host: &str,
    files: &[&FileAnalysis],
) -> (Vec<Finding>, Vec<Finding>) {
    let by_path: FxHashMap<&str, &FileAnalysis> = files
        .iter()
        .map(|file| (file.path.as_str(), *file))
        .collect();
    let (mut decoded, mut views) = (Vec::new(), Vec::new());
    for file in files {
        let Some((suffix, start)) = anonymous_leaf(host, file, &by_path) else {
            continue;
        };
        let lifted = file
            .findings
            .iter()
            .filter(|finding| !describes_only_the_leaf(finding))
            .map(|finding| {
                let mut lifted = finding.clone();
                lifted.precomputed_spans = None;
                for evidence in &mut lifted.evidence {
                    match start {
                        Some(start) => evidence.reanchor_offset(start),
                        None => evidence.offsets.clear(),
                    }
                    evidence.location = Some(format!("{ANONYMOUS_LEAF_PREFIX}{suffix}"));
                }
                lifted
            });
        if file.encoding.is_some() {
            decoded.extend(lifted);
        } else {
            views.extend(lifted);
        }
    }
    (decoded, views)
}

/// Whether the file at `path` is an anonymous leaf of the file above it: its
/// last edge is `##`, not an archive member inside an anonymous leaf.
pub(super) fn is_anonymous_leaf(path: &str) -> bool {
    path.rfind(ENCODING_DELIMITER).is_some_and(|split| {
        path.rfind(ARCHIVE_DELIMITER)
            .is_none_or(|member| member < split)
    })
}

impl super::CapabilityMapper {
    /// An anonymous leaf (`##`: a decoded layer, quoted code, a carved
    /// binary) is part of its file, so a file-scoped `unless:` on one of its
    /// findings is decided with its parent's findings in view, and a
    /// composite built on a withdrawn leg goes with it. Rules scoped to the
    /// leaf keep to the leaf. Never import context through an archive-member
    /// edge: reference data in one member must not suppress executable code
    /// in another member.
    pub(super) fn recheck_anonymous_leaf_exclusions(&self, report: &mut AnalysisReport) {
        // Most reports list no anonymous leaf, and the tables below are
        // sorted and filled from every file for the leaves alone.
        if !report.files.iter().any(|f| is_anonymous_leaf(&f.path)) {
            return;
        }
        let mut order: Vec<usize> = (0..report.files.len()).collect();
        order.sort_by_key(|&idx| report.files[idx].depth);
        let mut path_order: Vec<usize> = (0..report.files.len()).collect();
        path_order.sort_unstable_by(|&a, &b| report.files[a].path.cmp(&report.files[b].path));
        // Where the findings attributed to another record (`src`) are, by
        // that record's id: the only copies a leaf's withdrawn finding has
        // outside the leaf. Findings are only ever removed below, so these
        // stay a superset of what a rescan would find. Rescanning every
        // finding of every file for each leaf was quadratic: 4 s of one core
        // on a 100 MiB package with thousands of leaves.
        let root_sources: FxHashSet<u32> = report.findings.iter().filter_map(|f| f.src).collect();
        let mut holders: FxHashMap<u32, Vec<usize>> = FxHashMap::default();
        for (holder, file) in report.files.iter().enumerate() {
            for source in file.findings.iter().filter_map(|f| f.src) {
                let files = holders.entry(source).or_default();
                if files.last() != Some(&holder) {
                    files.push(holder);
                }
            }
        }
        for idx in order {
            let child_path = &report.files[idx].path;
            if !is_anonymous_leaf(child_path) {
                continue;
            }
            let Some(split) = child_path.rfind(ENCODING_DELIMITER) else {
                continue;
            };
            let parent_path = child_path[..split].to_owned();
            let parent_findings = if parent_path == report.target.path {
                &report.findings
            } else if let Ok(position) =
                path_order.binary_search_by(|&i| report.files[i].path.as_str().cmp(&parent_path))
            {
                &report.files[path_order[position]].findings
            } else {
                continue;
            };
            // What the parent inherited from another member is not about the
            // file this leaf is part of.
            let context: FxHashSet<&str> = parent_findings
                .iter()
                .filter(|f| {
                    crate::composite_rules::Scope::File.holds_in(
                        f,
                        "",
                        &report.archive_contents,
                        &report.target.file_type,
                    )
                })
                .map(|f| f.id.as_str())
                .collect();
            let original: FxHashSet<_> = report.files[idx]
                .findings
                .iter()
                .map(|f| f.id.clone())
                .collect();
            let mut survivors = report.files[idx].findings.clone();
            self.apply_retroactive_unless_suppression_with_targets(
                &mut survivors,
                crate::composite_rules::ReportLayout {
                    archive_contents: &report.archive_contents,
                    file_type: &report.target.file_type,
                },
                None,
                None,
                Some(&context),
                None,
            );
            let surviving: FxHashSet<_> = survivors.iter().map(|f| f.id.clone()).collect();
            let removed: FxHashSet<_> = original.difference(&surviving).cloned().collect();
            if removed.is_empty() {
                continue;
            }
            let child_id = report.files[idx].id;
            report.files[idx]
                .findings
                .retain(|f| !removed.contains(&f.id));
            // Remove only copies explicitly attributed to this leaf.
            if root_sources.contains(&child_id) {
                report
                    .findings
                    .retain(|f| f.src != Some(child_id) || !removed.contains(&f.id));
            }
            for &holder in holders.get(&child_id).into_iter().flatten() {
                report.files[holder]
                    .findings
                    .retain(|f| f.src != Some(child_id) || !removed.contains(&f.id));
            }
            self.strike_withdrawn_leaf_legs(report, &path_order, &parent_path, &removed);
        }
    }

    /// A composite of `parent_path` that drew a leg from findings an
    /// anonymous leaf below it has just withdrawn loses that leg, and goes
    /// if nothing it stands on remains, as a composite of the leaf itself
    /// does. What the parent holds itself is never struck, and every leg
    /// its anonymous leaves still hold still counts.
    fn strike_withdrawn_leaf_legs(
        &self,
        report: &mut AnalysisReport,
        path_order: &[usize],
        parent_path: &str,
        withdrawn: &FxHashSet<crate::types::Istr>,
    ) {
        // `path_order` lists the files by path, so those below the parent
        // are next to each other and the parent is found by search.
        let below = format!("{parent_path}{ENCODING_DELIMITER}");
        let from = path_order.partition_point(|&i| report.files[i].path.as_str() < below.as_str());
        let legs: Vec<String> = path_order[from..]
            .iter()
            .map(|&i| &report.files[i])
            .take_while(|f| f.path.starts_with(below.as_str()))
            .filter(|f| !f.path[below.len()..].contains(ARCHIVE_DELIMITER))
            .flat_map(|f| f.findings.iter().map(|finding| finding.id.to_string()))
            .collect();
        let legs: FxHashSet<&str> = legs.iter().map(String::as_str).collect();
        let parent = if parent_path == report.target.path {
            &mut report.findings
        } else {
            // The first file of that path, as a walk of the files finds it.
            let from = path_order.partition_point(|&i| report.files[i].path.as_str() < parent_path);
            let first = path_order[from..]
                .iter()
                .copied()
                .take_while(|&i| report.files[i].path == parent_path)
                .min();
            let Some(first) = first else {
                return;
            };
            &mut report.files[first].findings
        };
        let own: FxHashSet<&str> = parent.iter().map(|f| f.id.as_str()).collect();
        let struck: FxHashSet<crate::types::Istr> = withdrawn
            .iter()
            .filter(|id| !own.contains(id.as_str()) && !legs.contains(id.as_str()))
            .cloned()
            .collect();
        if struck.is_empty() {
            return;
        }
        tracing::debug!(parent = %parent_path, ?struck, "leaf legs withdrawn under their parent");
        self.remove_findings_and_orphaned_dependents(parent, struck, &legs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Evidence;

    fn finding(id: &str, method: &str, location: Option<&str>) -> Finding {
        let mut finding = Finding::capability(id.into(), id.into(), 1.0);
        finding.evidence.push(Evidence {
            method: method.into(),
            location: location.map(Into::into),
            ..Default::default()
        });
        finding
    }

    fn leaf(path: &str, decoded: bool, findings: Vec<Finding>) -> FileAnalysis {
        let mut leaf = FileAnalysis::new(1, path.into(), "shell".into(), String::new(), 1);
        leaf.encoding = decoded.then(|| vec!["base64".to_string()]);
        leaf.findings = findings;
        leaf
    }

    fn starts(host: &str, files: &[&FileAnalysis]) -> Vec<Option<Option<u64>>> {
        let by_path = files.iter().map(|f| (f.path.as_str(), *f)).collect();
        files
            .iter()
            .map(|file| anonymous_leaf(host, file, &by_path).map(|(_, at)| at))
            .collect()
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn lifted_findings_sit_in_the_host_and_keep_leaf_facts_back() {
        let mut composite = finding("x::snippet-composite", "composite", None);
        composite.trait_refs.push("x::line-count".into());
        let snippet = leaf(
            "/s/carrier.py##shell@0x40",
            false,
            vec![
                finding("x::curl", "text", Some("0x5")),
                finding("x::line-count", "metrics", None),
                finding("x::in-python", "value", Some("value:parent.type")),
                composite,
            ],
        );
        let decoded = leaf(
            "/s/carrier.py##base64@0x200",
            true,
            vec![finding("x::decoded", "text", Some("0x30"))],
        );
        let named = leaf(
            "/s/carrier.py!!embedded:pe:a.dll@0x10",
            false,
            vec![finding("x::named", "text", Some("0x1"))],
        );

        let (decoded, views) =
            anonymous_leaf_findings("/s/carrier.py", &[&snippet, &decoded, &named]);
        let ids = |lifted: &[Finding]| -> Vec<String> {
            lifted.iter().map(|f| f.id.to_string()).collect()
        };
        assert_eq!(ids(&views), ["x::curl", "x::snippet-composite"]);
        assert_eq!(ids(&decoded), ["x::decoded"]);

        let curl = &views[0].evidence[0];
        assert_eq!(curl.location.as_deref(), Some("anon:##shell@0x40"));
        assert_eq!(curl.offsets, [0x45]);
        assert!(
            views[1].evidence[0].offsets.is_empty(),
            "positionless stays positionless"
        );
        let decoded = &decoded[0].evidence[0];
        assert_eq!(decoded.location.as_deref(), Some("anon:##base64@0x200"));
        assert!(
            decoded.offsets.is_empty(),
            "decoded bytes have no place in the host"
        );
    }

    #[test]
    fn host_start_follows_every_step_below_the_host() {
        let host = "/s/dropper";
        let carve = leaf("/s/dropper##elf@0x10", false, Vec::new());
        let snippet = leaf("/s/dropper##elf@0x10##shell@0x20", false, Vec::new());
        let layer = leaf("/s/dropper##elf@0x10##base64@0x20", true, Vec::new());
        let in_layer = leaf(
            "/s/dropper##elf@0x10##base64@0x20##pe@0x5",
            false,
            Vec::new(),
        );
        let view = leaf("/s/dropper##jobs-build-steps-0-run", false, Vec::new());
        let named = leaf("/s/dropper!!embedded:pe:a.dll@0x10", false, Vec::new());
        let in_named = leaf("/s/dropper##elf@0x10!!lib/a.so", false, Vec::new());
        let sibling = leaf("/s/dropper2##elf@0x10", false, Vec::new());
        let host_itself = leaf("/s/dropper", false, Vec::new());
        assert_eq!(
            starts(
                host,
                &[
                    &carve,
                    &snippet,
                    &layer,
                    &in_layer,
                    &view,
                    &named,
                    &in_named,
                    &sibling,
                    &host_itself
                ]
            ),
            [
                Some(Some(0x10)),
                Some(Some(0x30)),
                Some(None),
                Some(None),
                Some(None),
                None,
                None,
                None,
                None,
            ]
        );
    }
}
