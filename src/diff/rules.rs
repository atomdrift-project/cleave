//! The diff rules, run over a finished diff.
//!
//! Every changed or added file is one record: the findings of its two sides,
//! and the measurements of the change. The measurements go into the metrics
//! and values rules already read, under `delta.`
//! ([`crate::capabilities::diff_rules`] lists them), so no matcher is special to
//! a difference.

use super::{Compared, DiffUnit, UnitPair};
use crate::capabilities::diff_rules::{DiffRules, GROWTH, OLD, Record, visible};
use crate::types::{
    AnalysisReport, Criticality, DiffSummary, FileDiffEntry, FileStatus, Finding, Release, Scope,
    TargetInfo,
};
use base64::Engine;
use filefacts::Identity;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// Add to each of `entries` what the rules about a difference find in it.
/// `pairs` are their sides, in the same order.
pub(super) fn evaluate(
    rules: &DiffRules,
    pairs: &[UnitPair],
    entries: &mut [FileDiffEntry],
    summary: &DiffSummary,
    release: Release,
) {
    if rules.is_empty() {
        return;
    }
    let change = Change::of(pairs, summary, release);
    pairs.par_iter().zip(entries).for_each(|(pair, entry)| {
        if let Some(record) = change.record(pair, entry) {
            entry.findings = rules.evaluate(&record.context());
        }
    });
}

/// Why each of `ids` fires or does not: every condition of the rule, against
/// each file it fired on, or else the one file that came closest.
pub(super) fn explain(
    rules: &DiffRules,
    compared: &Compared,
    ids: &[String],
) -> anyhow::Result<String> {
    let release = compared.release;
    let change = Change::of(&compared.pairs, &compared.summary, release);
    let records: Vec<Record<'_>> = compared
        .pairs
        .iter()
        .zip(&compared.entries)
        .filter_map(|(pair, entry)| change.record(pair, entry))
        .collect();
    let mut out = format!("change: {} ({} steps)\n", release.unit, release.steps);
    for id in ids {
        let mut traces = Vec::new();
        for record in &records {
            for trace in rules.trace(&record.context(), id) {
                traces.push((&record.report.target.path, trace));
            }
        }
        if traces.is_empty() {
            anyhow::ensure!(
                !rules.selects_any(id),
                "nothing changed between the two sides, so no rule was tried"
            );
            anyhow::bail!(
                "`{id}` is not a rule about a change: it uses no `gained:`, `lost:` or `delta.` fact"
            );
        }
        // Best first, and past the best only files the rule fired on.
        traces.sort_by_key(|(_, trace)| Reverse((trace.fired, trace.met())));
        let mut shown = FxHashSet::default();
        for (path, trace) in &traces {
            if shown.insert(&trace.id) || trace.fired {
                out.push_str(&trace.render(path));
            }
        }
    }
    Ok(out)
}

/// What the records of one diff share.
struct Change<'a> {
    release: Release,
    metrics: BTreeMap<String, f64>,
    /// The findings of the files the release removed, by file type and each id
    /// once: the old side of a file it added. Files are paired by path, so a
    /// renamed one arrives as a removal and an addition, and gained nothing by
    /// moving. An attack that adds a file to a package it leaves whole has no
    /// such old side.
    removed: FxHashMap<&'a str, BTreeMap<&'a str, &'a Finding>>,
    /// Declaring fields for local references in the new side, keyed by the target path.
    local_reference_sources: FxHashMap<String, BTreeSet<&'a str>>,
}

impl<'a> Change<'a> {
    fn of(pairs: &'a [UnitPair], summary: &DiffSummary, release: Release) -> Self {
        let mut removed: FxHashMap<&str, BTreeMap<&str, &Finding>> = FxHashMap::default();
        let mut local_reference_sources = FxHashMap::<String, BTreeSet<&str>>::default();
        for pair in pairs {
            if let Some(unit) = &pair.new {
                for (target, source) in &unit.local_declarations {
                    if let Some(path) =
                        crate::types::reference_graph::resolve_relative_path(&unit.path, target)
                    {
                        local_reference_sources
                            .entry(path)
                            .or_default()
                            .insert(source);
                    }
                }
            } else if let Some(old) = &pair.old {
                let of_type = removed.entry(&old.file_type).or_default();
                for finding in visible(&old.findings) {
                    of_type.entry(&finding.id).or_insert(finding);
                }
            }
        }
        Self {
            release,
            metrics: release_metrics(pairs, summary, release),
            removed,
            local_reference_sources,
        }
    }

    /// The record of `pair`, whose difference is `entry`, or `None` when the
    /// release left the file alone or removed it.
    fn record(&self, pair: &'a UnitPair, entry: &FileDiffEntry) -> Option<Record<'a>> {
        let status = match entry.status {
            FileStatus::Added => "added",
            FileStatus::Changed => "changed",
            FileStatus::Removed | FileStatus::Unchanged => return None,
        };
        let new = pair.new.as_ref()?;
        let old = pair.old.as_ref();

        let mut metrics = self.metrics.clone();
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
        let old_findings = match (old, self.removed.get(new.file_type.as_str())) {
            (Some(old), _) => visible(&old.findings),
            (None, Some(removed)) => removed.values().copied().collect(),
            (None, None) => Vec::new(),
        };
        let new_findings = visible(&new.findings);
        let had: FxHashSet<&str> = old_findings.iter().map(|f| f.id.as_str()).collect();
        for (name, crit) in [
            ("delta.gained.hostile", Criticality::Hostile),
            ("delta.gained.suspicious", Criticality::Suspicious),
        ] {
            let gained: FxHashSet<&str> = new_findings
                .iter()
                .filter(|finding| finding.crit == crit)
                .map(|finding| finding.id.as_str())
                .filter(|id| !had.contains(id))
                .collect();
            metrics.insert(name.to_owned(), gained.len() as f64);
        }
        let (moved, origin_pin_changes) = old.map_or_else(
            || (Vec::new(), Vec::new()),
            |old| {
                let was: BTreeMap<&str, &Value> = old
                    .kv_flat
                    .iter()
                    .map(|(path, v)| (path.as_str(), v))
                    .collect();
                let moved: Vec<&str> = new
                    .kv_flat
                    .iter()
                    .filter(|(path, is)| was.get(path.as_str()).is_some_and(|was| *was != is))
                    .map(|(path, _)| path.as_str())
                    .collect();
                let origin_pin_changes = if new.file_type == "package-lock.json" {
                    lockfile_origin_pin_changes(&was, &new.kv_flat, &moved)
                } else {
                    Vec::new()
                };
                (moved, origin_pin_changes)
            },
        );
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
        let old_identity = old.and_then(|old| old.identity.as_ref());
        let new_identity = new.identity.as_ref();
        let local_reference_sources = self
            .local_reference_sources
            .get(&new.path)
            .map_or_else(|| Value::Array(Vec::new()), |sources| json!(sources));
        let mut values = json!({
            "delta": {
                "unit": self.release.unit.as_str(),
                "status": status,
                "identity": identity_changes(old_identity, new_identity),
                "values": moved,
                "local_reference_sources": local_reference_sources,
                "package_lock": {"origin_pin_changes": origin_pin_changes},
            }
        });
        for (side, identity) in [("old", old_identity), ("new", new_identity)] {
            if let Some(version) = identity.and_then(|identity| identity.version.as_ref()) {
                values["delta"][side] = json!({"identity": {"version": version.value}});
            }
        }
        report.values_tree = Some(Box::new(values));
        Some(Record {
            report,
            old: old_findings,
            new: new_findings,
        })
    }
}

/// Find registry host and integrity changes on the same locked entry. A
/// version update or an unchanged pin on a mirror does not replace pinned
/// bytes at an existing version.
fn lockfile_origin_pin_changes(
    was: &BTreeMap<&str, &Value>,
    new: &[(String, Value)],
    moved: &[&str],
) -> Vec<String> {
    let mut entries = moved
        .iter()
        .filter_map(|path| {
            let entry = path.strip_suffix(".resolved")?;
            (entry.starts_with("packages.node_modules/") || entry.starts_with("dependencies."))
                .then_some(entry)
                .map(|entry| (entry, *path))
        })
        .peekable();
    if entries.peek().is_none() {
        return Vec::new();
    }

    let current: FxHashMap<&str, &Value> = new.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let mut changed = BTreeSet::new();
    for (entry, source) in entries {
        let version = format!("{entry}.version");
        if !matches!((was.get(version.as_str()), current.get(version.as_str())),
            (Some(old), Some(new)) if old.is_string() && old == new)
        {
            continue;
        }

        let integrity = format!("{entry}.integrity");
        let pins = (
            was.get(integrity.as_str()).and_then(|v| v.as_str()),
            current.get(integrity.as_str()).and_then(|v| v.as_str()),
        );
        if !matches!(pins, (Some(old), Some(new)) if changed_integrity_pin(old, new)) {
            continue;
        }

        let urls = (
            was.get(source).and_then(|v| v.as_str()).and_then(http_url),
            current
                .get(source)
                .and_then(|v| v.as_str())
                .and_then(http_url),
        );
        if let (Some(old), Some(new)) = urls
            && let (Some(source), Some(destination)) = (old.host_str(), new.host_str())
            && source != destination
        {
            changed.insert(format!("{source} -> {destination}"));
        }
    }
    changed.into_iter().collect()
}

fn http_url(value: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(value).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

fn changed_integrity_pin(old: &str, new: &str) -> bool {
    let parse = |pin: &str| {
        let (algorithm, digest) = pin.split_once('-')?;
        let expected = match algorithm {
            "sha1" => 20,
            "sha256" => 32,
            "sha384" => 48,
            "sha512" => 64,
            _ => return None,
        };
        let digest = base64::engine::general_purpose::STANDARD
            .decode(digest)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(digest))
            .ok()?;
        (digest.len() == expected).then_some((expected, digest))
    };
    old != new
        && matches!((parse(old), parse(new)),
        (Some((old_size, old)), Some((new_size, new))) if old_size == new_size && old != new)
}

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
