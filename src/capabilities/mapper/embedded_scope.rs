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
//! suffix>`, which the `file` key collapses and the `leaf` key keeps. Their
//! offsets move into the host's byte space, so a file rule's `near_bytes`
//! measures across leaves: a slice shifts by where it starts; decoded bytes do
//! not map back one to one, so evidence inside a decoded leaf sits where its
//! encoded form starts; a leaf with no offset in its name has no place in the
//! host, and its evidence loses its positions.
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

/// Where a leaf's evidence lands in its host's byte space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement {
    /// A slice of the host's bytes starting here: local offsets shift by it.
    Slice(u64),
    /// Decoded from the host's bytes starting here: every position maps to it.
    Decoded(u64),
    /// Nothing in the leaf's name says where it sits.
    Unplaced,
}

/// The path of `leaf` below `host` (`##elf@0xb0a0`) and where it lands in the
/// host, when every step between them is anonymous. `files` names the
/// intermediate leaves, whose `encoding` tells a decoding from a slice.
fn anonymous_leaf<'a>(
    host: &str,
    leaf: &'a FileAnalysis,
    files: &FxHashMap<&str, &FileAnalysis>,
) -> Option<(&'a str, Placement)> {
    let suffix = leaf.path.strip_prefix(host)?;
    let steps = suffix.strip_prefix(ENCODING_DELIMITER)?;
    if steps.contains(ARCHIVE_DELIMITER) {
        return None;
    }
    let mut placement = Placement::Slice(0);
    let mut end = host.len();
    for segment in steps.split(ENCODING_DELIMITER) {
        end += ENCODING_DELIMITER.len() + segment.len();
        let decoded = files.get(&leaf.path[..end]).map(|f| f.encoding.is_some());
        placement = match (placement, leaf_step(segment).map(|(_, at)| at), decoded) {
            (Placement::Slice(start), Some(at), Some(false)) => {
                Placement::Slice(start.saturating_add(at))
            }
            (Placement::Slice(start), Some(at), Some(true)) => {
                Placement::Decoded(start.saturating_add(at))
            }
            (inside @ Placement::Decoded(_), ..) => inside,
            _ => Placement::Unplaced,
        };
    }
    Some((suffix, placement))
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
/// `anon:<leaf suffix>` with their positions in the host's byte space: those
/// of decoded leaves first, then those of slices and other views.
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
        let Some((suffix, placement)) = anonymous_leaf(host, file, &by_path) else {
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
                    match placement {
                        Placement::Slice(start) => evidence.reanchor_offset(start),
                        Placement::Decoded(start) => {
                            if evidence.byte_offset().is_some() {
                                evidence.offsets = vec![start];
                            }
                        }
                        Placement::Unplaced => evidence.offsets.clear(),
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
        let mut order: Vec<usize> = (0..report.files.len()).collect();
        order.sort_by_key(|&idx| report.files[idx].depth);
        let mut path_order: Vec<usize> = (0..report.files.len()).collect();
        path_order.sort_unstable_by(|&a, &b| report.files[a].path.cmp(&report.files[b].path));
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
            let parent_ids: Vec<String> =
                parent_findings.iter().map(|f| f.id.to_string()).collect();
            let context: FxHashSet<&str> = parent_ids.iter().map(String::as_str).collect();
            let original: FxHashSet<_> = report.files[idx]
                .findings
                .iter()
                .map(|f| f.id.clone())
                .collect();
            let mut survivors = report.files[idx].findings.clone();
            self.apply_retroactive_unless_suppression_with_targets(
                &mut survivors,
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
            report
                .findings
                .retain(|f| f.src != Some(child_id) || !removed.contains(&f.id));
            for file in &mut report.files {
                file.findings
                    .retain(|f| f.src != Some(child_id) || !removed.contains(&f.id));
            }
            self.strike_withdrawn_leaf_legs(report, &parent_path, &removed);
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
        parent_path: &str,
        withdrawn: &FxHashSet<crate::types::Istr>,
    ) {
        let below = format!("{parent_path}{ENCODING_DELIMITER}");
        let legs: Vec<String> = report
            .files
            .iter()
            .filter(|f| {
                f.path
                    .strip_prefix(below.as_str())
                    .is_some_and(|rest| !rest.contains(ARCHIVE_DELIMITER))
            })
            .flat_map(|f| f.findings.iter().map(|finding| finding.id.to_string()))
            .collect();
        let legs: FxHashSet<&str> = legs.iter().map(String::as_str).collect();
        let parent = if parent_path == report.target.path {
            &mut report.findings
        } else if let Some(file) = report.files.iter_mut().find(|f| f.path == parent_path) {
            &mut file.findings
        } else {
            return;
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

    fn placements(host: &str, files: &[&FileAnalysis]) -> Vec<Option<Placement>> {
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
        assert_eq!(decoded.offsets, [512]);
    }

    #[test]
    fn placement_follows_every_step_below_the_host() {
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
            placements(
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
                Some(Placement::Slice(0x10)),
                Some(Placement::Slice(0x30)),
                Some(Placement::Decoded(0x30)),
                Some(Placement::Decoded(0x30)),
                Some(Placement::Unplaced),
                None,
                None,
                None,
                None,
            ]
        );
    }
}
