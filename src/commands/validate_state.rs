//! What each fixture was last analyzed as, so an edit re-analyzes only the
//! fixtures it can have changed.
//!
//! A rule produces findings only on files whose type its `for:` admits (and
//! on the files of rules that depend on it, see
//! [`CapabilityMapper::rule_file_scopes`]). After a run, every fixture is
//! recorded with the types of the files its report held, every trait file
//! with a content digest and its scope. The next run digests the trait files
//! again, takes the scopes of those that changed, appeared or went away under
//! both the old and the new rule set, and re-analyzes a fixture only when its
//! types meet that scope, when its own bytes changed, or when it did not pass
//! last time. Everything the scope rule cannot follow (YARA sources, the
//! engine, settings, the fixture tree's expectations) is a full run.
//!
//! The state is advisory for scheduling and reuse only: every fixture's
//! verdict was produced by a full analysis of that fixture under a rule set
//! that, for its types, is the one in force.
use super::Target;
use crate::composite_rules::{FileType, TypeMask};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const FORMAT: &str = "cleave-validate-fixtures-v2";

#[derive(Serialize, Deserialize)]
pub(super) struct FixtureState {
    format: String,
    engine: String,
    settings: Vec<u8>,
    expectations: String,
    /// Digest of every rule source that is not a trait YAML file (YARA
    /// sources, manifests, files the trait loader skips): a change there
    /// cannot be scoped and widens to every fixture.
    other_sources: [u8; 32],
    /// Trait YAML files by root-relative path.
    rules: BTreeMap<String, RuleFile>,
    /// Fixtures by root-relative path.
    fixtures: BTreeMap<String, Fixture>,
}

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct RuleFile {
    digest: [u8; 32],
    /// The types this file's rules and their dependents admit.
    scope: [u64; 4],
}

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Fixture {
    digest: [u8; 32],
    /// `(len, mtime_secs, mtime_nanos)` when recorded, allowing unchanged
    /// fixtures on incremental runs to reuse `digest` without re-reading
    /// 33k files from disk.
    #[serde(default)]
    stamp: Option<(u64, i64, u32)>,
    /// Cached uncompressed byte length (for `.xz` scheduling without re-opening
    /// 31k files on full runs).
    #[serde(default)]
    uncompressed_size: Option<u64>,
    /// The types of every file in the fixture's report.
    types: [u64; 4],
    passed: bool,
    /// How long its last analysis took, for scheduling (see `Plan::whales`).
    pub(super) elapsed_ms: u64,
}

fn metadata_stamp(metadata: Option<&std::fs::Metadata>) -> Option<(u64, i64, u32)> {
    let meta = metadata?;
    let modified = meta.modified().ok()?;
    let (secs, nanos) = match modified.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (i64::try_from(d.as_secs()).ok()?, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (-i64::try_from(d.as_secs()).ok()?, d.subsec_nanos())
        }
    };
    Some((meta.len(), secs, nanos))
}

/// The trait YAML files and other sources of the current tree, digested.
pub(super) struct CurrentRules {
    rules: BTreeMap<String, [u8; 32]>,
    other_sources: [u8; 32],
}

impl CurrentRules {
    /// Digest the snapshot the mapper was loaded from. Trait files are the
    /// ones the loader reads (`.yaml`, outside `third-party/`, not a README
    /// or EXAMPLE); everything else in the snapshot is an "other" source.
    pub(super) fn of(sources: &crate::rule_sources::RuleSources) -> Self {
        let mut rules = BTreeMap::new();
        let mut other = Sha256::new();
        let digests: Vec<(String, bool, [u8; 32])> = sources
            .files()
            .par_iter()
            .map(|file| {
                let key = crate::capabilities::scope_key(&file.relative_path);
                let is_trait_file = crate::rule_sources::is_trait_file(&file.relative_path);
                let mut hash = Sha256::new();
                hash.update(&file.bytes);
                (key, is_trait_file, hash.finalize().into())
            })
            .collect();
        for (key, is_trait_file, digest) in digests {
            if is_trait_file {
                rules.insert(key, digest);
            } else {
                other.update((key.len() as u64).to_le_bytes());
                other.update(key.as_bytes());
                other.update(digest);
            }
        }
        Self {
            rules,
            other_sources: other.finalize().into(),
        }
    }
}

/// Which fixtures the current run analyzes, and what it reuses.
pub(super) struct Plan {
    /// Per target, whether it is analyzed this run.
    pub(super) run: Vec<bool>,
    /// Per target, its record from the last run, where there is one.
    previous: Vec<Option<Fixture>>,
    /// Per target, whether it runs for its own sake (new, its bytes changed,
    /// or it did not pass last time) rather than only for an edited rule.
    fixture_changed: Vec<bool>,
    /// Scope keys of the trait files edited, added or removed since the last
    /// run; `None` when every fixture runs regardless.
    edited_rules: Option<BTreeSet<String>>,
}

impl Plan {
    /// Analyze everything; nothing to reuse.
    pub(super) fn full(targets: usize) -> Self {
        Self {
            run: vec![true; targets],
            previous: vec![None; targets],
            fixture_changed: vec![true; targets],
            edited_rules: None,
        }
    }

    /// The trait files edited since the last run, when the plan follows them.
    pub(super) fn edited_rules(&self) -> Option<&BTreeSet<String>> {
        self.edited_rules.as_ref()
    }

    /// Whether target `i` runs for its own sake: every rule's cost on it is
    /// unmeasured, not only an edited rule's.
    pub(super) fn fixture_changed(&self, i: usize) -> bool {
        self.fixture_changed[i]
    }

    pub(super) fn reused(&self) -> usize {
        self.run.iter().filter(|run| !**run).count()
    }

    /// The last run's duration of target `i`, when known.
    pub(super) fn previous_elapsed_ms(&self, i: usize) -> Option<u64> {
        self.previous[i].as_ref().map(|f| f.elapsed_ms)
    }
}

/// Root-relative key of a fixture.
fn fixture_key(root: &Path, target: &Target) -> String {
    let relative = target.path().strip_prefix(root).unwrap_or(target.path());
    relative.to_string_lossy().replace('\\', "/")
}

/// Content digests of every fixture, read in parallel.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn fixture_digests(targets: &[Target]) -> Vec<Option<[u8; 32]>> {
    fixture_digests_incremental(targets, Path::new(""), None)
}

/// Content digests of every fixture, reusing the recorded digest when a
/// fixture's `(size, mtime)` metadata stamp matches `previous`.
pub(super) fn fixture_digests_incremental(
    targets: &[Target],
    root: &Path,
    previous: Option<&FixtureState>,
) -> Vec<Option<[u8; 32]>> {
    targets
        .par_iter()
        .map(|t| {
            if let Some(prev) = previous
                && let Some(cur_stamp) = metadata_stamp(t.metadata.as_ref())
                && let Some(record) = prev.fixtures.get(&fixture_key(root, t))
                && record.stamp == Some(cur_stamp)
            {
                return Some(record.digest);
            }
            let bytes = std::fs::read(t.path()).ok()?;
            Some(Sha256::digest(&bytes).into())
        })
        .collect()
}

/// Cached uncompressed sizes for unchanged fixtures from `previous`.
pub(super) fn reused_uncompressed_sizes(
    targets: &[Target],
    root: &Path,
    previous: Option<&FixtureState>,
) -> Vec<Option<u64>> {
    let Some(prev) = previous else {
        return vec![None; targets.len()];
    };
    targets
        .par_iter()
        .map(|t| {
            let cur_stamp = metadata_stamp(t.metadata.as_ref())?;
            let record = prev.fixtures.get(&fixture_key(root, t))?;
            (record.stamp == Some(cur_stamp))
                .then_some(record.uncompressed_size)
                .flatten()
        })
        .collect()
}

impl FixtureState {
    pub(super) fn path(traits_dir: &Path) -> Option<PathBuf> {
        let tag = hex::encode(Sha256::digest(traits_dir.as_os_str().as_encoded_bytes()));
        Some(
            crate::cache::cache_dir()
                .ok()?
                .join(format!("validate-fixtures-{}.bin", &tag[..16])),
        )
    }

    /// Any recorded state matching the current schema format, regardless of
    /// engine/settings, so unchanged fixture content digests can still be
    /// reused by `(size, mtime)` stamp across rebuilds.
    pub(super) fn load_any(path: &Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        let (state, _): (Self, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).ok()?;
        (state.format == FORMAT).then_some(state)
    }

    pub(super) fn matches_run(&self, engine: &str, settings: &[u8], expectations: &str) -> bool {
        self.format == FORMAT
            && self.engine == engine
            && self.settings == settings
            && self.expectations == expectations
    }

    /// Decide what the current run must analyze.
    ///
    /// `scopes` is the current rule set's file scopes; a changed or removed
    /// file contributes its recorded scope, a changed or added file the
    /// current one, so a rule whose `for:` moved is followed on both sides.
    pub(super) fn plan(
        previous: Option<&Self>,
        root: &Path,
        targets: &[Target],
        digests: &[Option<[u8; 32]>],
        current: &CurrentRules,
        scopes: &BTreeMap<String, TypeMask>,
    ) -> Plan {
        let Some(previous) = previous else {
            return Plan::full(targets.len());
        };
        if previous.other_sources != current.other_sources {
            tracing::info!(
                "rule sources outside the trait files changed; every fixture is analyzed"
            );
            return Plan::full(targets.len());
        }
        let mut affected = TypeMask::EMPTY;
        let mut edited = BTreeSet::new();
        for (path, old) in &previous.rules {
            match current.rules.get(path) {
                Some(digest) if *digest == old.digest => {}
                Some(_) => {
                    edited.insert(path.clone());
                    affected |= TypeMask::from_words(old.scope);
                    affected |= scopes.get(path).copied().unwrap_or(TypeMask::ALL);
                }
                None => {
                    edited.insert(path.clone());
                    affected |= TypeMask::from_words(old.scope);
                }
            }
        }
        for path in current.rules.keys() {
            if !previous.rules.contains_key(path) {
                edited.insert(path.clone());
                affected |= scopes.get(path).copied().unwrap_or(TypeMask::ALL);
            }
        }
        let mut run = Vec::with_capacity(targets.len());
        let mut fixture_changed = Vec::with_capacity(targets.len());
        let mut previous_records = Vec::with_capacity(targets.len());
        for (target, digest) in targets.iter().zip(digests) {
            let record = previous.fixtures.get(&fixture_key(root, target)).cloned();
            let (changed, rules_reach) = match (&record, digest) {
                (Some(record), Some(digest)) => (
                    !record.passed || record.digest != *digest,
                    TypeMask::from_words(record.types).intersects(affected),
                ),
                _ => (true, true),
            };
            run.push(changed || rules_reach);
            fixture_changed.push(changed);
            previous_records.push(record);
        }
        let changed_files = edited.len();
        let plan = Plan {
            run,
            previous: previous_records,
            fixture_changed,
            edited_rules: Some(edited),
        };
        tracing::info!(
            changed_files,
            analyzed = targets.len() - plan.reused(),
            reused = plan.reused(),
            "fixtures an edit can have changed"
        );
        plan
    }

    /// Record this run: the current rule files with their scopes, each
    /// analyzed fixture from its report, each reused fixture as it was.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record(
        root: &Path,
        engine: &str,
        settings: &[u8],
        expectations: &str,
        current: CurrentRules,
        scopes: &BTreeMap<String, TypeMask>,
        targets: &[Target],
        digests: &[Option<[u8; 32]>],
        plan: &Plan,
        outcomes: &[Option<FixtureOutcome>],
    ) -> Self {
        let rules = current
            .rules
            .into_iter()
            .map(|(path, digest)| {
                let scope = scopes.get(&path).copied().unwrap_or(TypeMask::ALL);
                (
                    path,
                    RuleFile {
                        digest,
                        scope: scope.words(),
                    },
                )
            })
            .collect();
        let mut fixtures = BTreeMap::new();
        for (i, target) in targets.iter().enumerate() {
            let Some(digest) = digests[i] else { continue };
            let record = if plan.run[i] {
                match &outcomes[i] {
                    Some(outcome) => Fixture {
                        digest,
                        stamp: metadata_stamp(target.metadata.as_ref()),
                        uncompressed_size: outcome.uncompressed_size,
                        types: outcome.types.words(),
                        passed: outcome.passed,
                        elapsed_ms: outcome.elapsed_ms,
                    },
                    None => continue,
                }
            } else {
                match &plan.previous[i] {
                    Some(previous) => {
                        let mut kept = previous.clone();
                        if kept.stamp.is_none() {
                            kept.stamp = metadata_stamp(target.metadata.as_ref());
                        }
                        kept
                    }
                    None => continue,
                }
            };
            fixtures.insert(fixture_key(root, target), record);
        }
        Self {
            format: FORMAT.to_owned(),
            engine: engine.to_owned(),
            settings: settings.to_vec(),
            expectations: expectations.to_owned(),
            other_sources: current.other_sources,
            rules,
            fixtures,
        }
    }

    pub(super) fn store(&self, path: &Path) {
        match bincode::serde::encode_to_vec(self, bincode::config::standard()) {
            Ok(bytes) => {
                if let Err(error) = crate::cache::atomic_write(path, &bytes) {
                    tracing::debug!(%error, "fixture state not stored");
                }
            }
            Err(error) => tracing::debug!(%error, "fixture state not encoded"),
        }
    }
}

/// What a run learned about one analyzed fixture.
pub(super) struct FixtureOutcome {
    pub(super) types: TypeMask,
    pub(super) passed: bool,
    pub(super) elapsed_ms: u64,
    pub(super) uncompressed_size: Option<u64>,
}

/// The types of every file in `report`, as the rules see them.
pub(super) fn report_types(report: &crate::AnalysisReport) -> TypeMask {
    let mut mask = TypeMask::EMPTY;
    for name in std::iter::once(report.target.file_type.as_str())
        .chain(report.files.iter().map(|f| f.file_type.as_str()))
    {
        let file_type = FileType::from_str(name);
        mask |= file_type.type_bit();
        // A small unidentified `.com` is evaluated as DOS COM (see
        // `CapabilityMapper::evaluation_file_type`).
        if file_type == FileType::Unknown {
            mask |= FileType::DosCom.type_bit();
        }
    }
    mask
}
