//! The drift rules, run over a finished diff.
//!
//! Every changed or added file is one record: the findings of its two sides,
//! and the measurements of the change. The measurements go into the metrics
//! and values rules already read, under `delta.`
//! ([`crate::capabilities::drift`] lists them), so no matcher is special to
//! drift.

use super::{Compared, DiffUnit, UnitPair};
use crate::capabilities::drift::{DriftRules, GROWTH, OLD, RuleTrace, visible};
use crate::composite_rules::{FileType, Platform};
use crate::types::{
    AnalysisReport, Criticality, DiffSummary, Drift, FileDiffEntry, FileDrift, FileStatus, Finding,
    Release, Scope, TargetInfo,
};
use filefacts::Identity;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// What the drift rules find in each of `entries`, whose sides are `pairs` in
/// the same order. `None` when there are no `rules`.
pub(super) fn judge(
    rules: &DriftRules,
    pairs: &[UnitPair],
    entries: &[FileDiffEntry],
    summary: &DiffSummary,
    release: Release,
) -> Option<Drift> {
    if rules.is_empty() {
        return None;
    }
    let common = release_metrics(pairs, summary, release);
    let platforms = [Platform::All];
    let files = pairs
        .par_iter()
        .zip(entries)
        .filter_map(|(pair, entry)| {
            let new = match entry.status {
                FileStatus::Added | FileStatus::Changed => pair.new.as_ref()?,
                FileStatus::Removed | FileStatus::Unchanged => return None,
            };
            let old = pair.old.as_ref();
            let report = record(old, new, entry, &common, release);
            let before = old.map_or_else(Vec::new, |old| visible(&old.findings));
            let after = visible(&new.findings);
            let ctx = crate::capabilities::drift::context(
                &report,
                FileType::from_str(&new.file_type),
                &platforms,
                &before,
                &after,
            );
            let findings = rules.evaluate(&ctx);
            (!findings.is_empty()).then(|| FileDrift {
                path: entry.path.clone(),
                file_type: entry.file_type.clone(),
                findings,
            })
        })
        .collect();
    Some(Drift { release, files })
}

/// Why each of `ids` fires or does not: every condition of the rule, against
/// each file it fired on, or else the one file that came closest.
pub(super) fn explain(
    rules: &DriftRules,
    compared: &Compared,
    ids: &[String],
) -> anyhow::Result<String> {
    let Compared {
        pairs,
        entries,
        summary,
        release,
        ..
    } = compared;
    let common = release_metrics(pairs, summary, *release);
    let platforms = [Platform::All];
    let mut out = format!("change: {} ({} steps)\n", release.unit, release.steps);
    for id in ids {
        let mut traces: Vec<(FileDiffIndex, RuleTrace)> = Vec::new();
        let mut known = false;
        for (at, (pair, entry)) in pairs.iter().zip(entries).enumerate() {
            let (FileStatus::Added | FileStatus::Changed, Some(new)) = (entry.status, &pair.new)
            else {
                continue;
            };
            let old = pair.old.as_ref();
            let report = record(old, new, entry, &common, *release);
            let before = old.map_or_else(Vec::new, |old| visible(&old.findings));
            let after = visible(&new.findings);
            let ctx = crate::capabilities::drift::context(
                &report,
                FileType::from_str(&new.file_type),
                &platforms,
                &before,
                &after,
            );
            let found = rules.trace(&ctx, id);
            known |= !found.is_empty();
            traces.extend(found.into_iter().map(|trace| (at, trace)));
        }
        anyhow::ensure!(
            known || !rules.selects_any(id),
            "nothing changed between the two sides, so no rule was tried"
        );
        anyhow::ensure!(
            known,
            "`{id}` is not a rule about a change: it uses no `gained:`, `lost:` or `delta.` fact"
        );
        // Best first, and past the best only files the rule fired on.
        traces.sort_by_key(|(_, trace)| std::cmp::Reverse((trace.fired, trace.met())));
        let mut shown = std::collections::BTreeSet::new();
        for (at, trace) in &traces {
            if trace.fired || !shown.contains(&trace.id) {
                shown.insert(trace.id.clone());
                out.push_str(&trace.render(&entries[*at].path));
            }
        }
    }
    Ok(out)
}

/// Where a file is in the diff's entries.
type FileDiffIndex = usize;

/// The measurements every record of this release carries.
fn release_metrics(
    pairs: &[UnitPair],
    summary: &DiffSummary,
    release: Release,
) -> BTreeMap<String, f64> {
    let touched = summary.files_added + summary.files_removed + summary.files_changed;
    let mut metrics = BTreeMap::from([
        ("delta.steps".to_owned(), release.steps as f64),
        (
            "delta.files_added".to_owned(),
            f64::from(summary.files_added),
        ),
        (
            "delta.files_removed".to_owned(),
            f64::from(summary.files_removed),
        ),
        (
            "delta.files_changed".to_owned(),
            f64::from(summary.files_changed),
        ),
        (
            "delta.files_unchanged".to_owned(),
            f64::from(summary.files_unchanged),
        ),
        ("delta.files_touched".to_owned(), f64::from(touched)),
        (
            "delta.overall_roc".to_owned(),
            f64::from(summary.overall_roc),
        ),
    ]);
    for scope in Scope::ALL {
        metrics.insert(
            format!("delta.scope_roc.{}", scope.as_str()),
            f64::from(summary.scope_roc.get(scope)),
        );
    }
    let (old, new) = (
        convictions(pairs.iter().filter_map(|pair| pair.old.as_ref())),
        convictions(pairs.iter().filter_map(|pair| pair.new.as_ref())),
    );
    let lost = |crit| {
        old.iter()
            .filter(|&(id, was)| *was == crit && !new.contains_key(id))
            .count() as f64
    };
    metrics.insert("delta.lost.hostile".to_owned(), lost(Criticality::Hostile));
    metrics.insert(
        "delta.lost.suspicious".to_owned(),
        lost(Criticality::Suspicious),
    );
    metrics
}

/// The distinct suspicious and hostile findings anywhere on one side.
fn convictions<'a>(units: impl Iterator<Item = &'a DiffUnit>) -> FxHashMap<&'a str, Criticality> {
    units
        .flat_map(|unit| &unit.findings)
        .filter(|finding: &&Finding| finding.crit >= Criticality::Suspicious)
        .map(|finding| (finding.id.as_str(), finding.crit))
        .collect()
}

/// One file's record, as the report a rule reads: its own metrics, and every
/// `delta.` fact.
fn record(
    old: Option<&DiffUnit>,
    new: &DiffUnit,
    entry: &FileDiffEntry,
    common: &BTreeMap<String, f64>,
    release: Release,
) -> AnalysisReport {
    let mut metrics = common.clone();
    let new_metrics = new.filefacts_metrics.as_ref();
    if let (Some(from), Some(to)) = (
        old.and_then(|old| old.filefacts_metrics.as_ref()),
        new_metrics,
    ) {
        for (name, &was) in from {
            let Some(&is) = to.get(name).filter(|&&is| is != was) else {
                continue;
            };
            metrics.insert(format!("{OLD}{name}"), was);
            if was > 0.0 {
                metrics.insert(format!("{GROWTH}{name}"), is / was);
            }
        }
    }
    let status = match entry.status {
        FileStatus::Added => "added",
        _ => "changed",
    };
    let moved: Vec<&str> = old.map_or_else(Vec::new, |old| {
        let was: BTreeMap<&str, &Value> = old
            .kv_flat
            .iter()
            .map(|(path, v)| (path.as_str(), v))
            .collect();
        new.kv_flat
            .iter()
            .filter(|(path, is)| was.get(path.as_str()).is_some_and(|was| *was != is))
            .map(|(path, _)| path.as_str())
            .collect()
    });
    let mut report = AnalysisReport::new(TargetInfo {
        path: entry.path.clone(),
        file_type: new.file_type.clone(),
        size_bytes: new_metrics
            .and_then(|metrics| metrics.get("file.size"))
            .map_or(0, |&size| size as u64),
        sha256: new.sha.clone(),
        architectures: None,
    });
    report.filefacts_metrics = Some(metrics);
    report.values_tree = Some(Box::new(json!({
        "delta": {
            "unit": release.unit.as_str(),
            "status": status,
            "identity": identity_changes(old.and_then(|old| old.identity.as_ref()), new.identity.as_ref()),
            "values": moved,
        }
    })));
    report
}

/// Which parts of a file's identity are not what they were. The version is
/// left out, since a release exists to change it, and so is everything a
/// release restates freely: descriptions, links, build paths.
fn identity_changes(old: Option<&Identity>, new: Option<&Identity>) -> Vec<&'static str> {
    let (Some(old), Some(new)) = (old, new) else {
        return Vec::new();
    };
    // Who signed, and not when: every release is signed anew.
    let signer = |identity: &Identity| {
        identity.signer.as_ref().map(|s| {
            (
                s.common_name.clone(),
                s.organization.clone(),
                s.subject.clone(),
            )
        })
    };
    let claim = |claim: &Option<filefacts::Claim>| claim.as_ref().map(|c| c.value.clone());
    [
        ("name", claim(&old.name) != claim(&new.name)),
        (
            "identifier",
            claim(&old.identifier) != claim(&new.identifier),
        ),
        (
            "organization",
            claim(&old.organization) != claim(&new.organization),
        ),
        ("team_id", claim(&old.team_id) != claim(&new.team_id)),
        ("signer", signer(old) != signer(new)),
        ("trust", old.trust != new.trust),
    ]
    .into_iter()
    .filter_map(|(part, changed)| changed.then_some(part))
    .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
