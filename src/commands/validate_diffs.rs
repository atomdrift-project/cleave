//! Pair fixtures: two versions of something, and what the diff rules should
//! make of the change.
//!
//! A pair is a directory named `<case>.diff` holding `old/` and `new/`. It is
//! filed by its expected severity like every fixture. That severity is the
//! worst finding about the difference between the two sides, or `baseline` when
//! there is none. Neither side is judged as a file of its own.

use super::{FixtureSummary, Target, safe_path};
use anyhow::{Context, Result};
use cleave::{CapabilityMapper, Criticality};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Move every file of a pair out of `targets`, and return the pairs.
pub(super) fn take_pairs(targets: &mut Vec<Target>) -> BTreeMap<PathBuf, Criticality> {
    let mut pairs = BTreeMap::new();
    targets.retain(|target| {
        let mut dirs = target.path.ancestors().skip(1);
        let Some(pair) = dirs.find(|dir| dir.extension().is_some_and(|ext| ext == "diff")) else {
            return true;
        };
        pairs.insert(pair.to_path_buf(), target.expected);
        false
    });
    pairs
}

/// Judge every pair, adding each to `summary`. Returns how many failed.
pub(super) fn judge(
    pairs: &BTreeMap<PathBuf, Criticality>,
    options: &cleave::AnalysisOptions,
    mapper: &Arc<CapabilityMapper>,
    summary: &mut FixtureSummary,
) -> usize {
    let mut failures = 0;
    for (pair, &expected) in pairs {
        let count = summary.count_mut(expected);
        count.total += 1;
        match worst(pair, options, mapper) {
            Ok((found, _)) if found == expected => count.passed += 1,
            Ok((found, findings)) => {
                eprintln!(
                    "❌ {}: expected {}, found {}",
                    safe_path(pair),
                    expected.letter(),
                    found.letter()
                );
                for finding in findings {
                    eprintln!("     {finding}");
                }
                failures += 1;
            }
            Err(error) => {
                eprintln!("❌ {}: analysis failed: {error:#}", safe_path(pair));
                failures += 1;
            }
        }
    }
    failures
}

/// The worst finding between a pair's sides, and all of them to show.
fn worst(
    pair: &Path,
    options: &cleave::AnalysisOptions,
    mapper: &Arc<CapabilityMapper>,
) -> Result<(Criticality, Vec<String>)> {
    let side = |name: &str| -> Result<PathBuf> {
        let side = pair.join(name);
        anyhow::ensure!(side.is_dir(), "a pair needs {name}/");
        Ok(side)
    };
    let report = cleave::diff::diff_paths_with_mapper(
        &side("old")?,
        &side("new")?,
        options,
        cleave::diff::ScopeMask::all(),
        0,
        mapper,
    )
    .with_context(|| format!("comparing the sides of {}", safe_path(pair)))?;
    let mut found = Criticality::Baseline;
    let mut shown = Vec::new();
    for file in report.diff.iter().flat_map(|diff| &diff.files) {
        for finding in &file.findings {
            found = found.max(finding.crit);
            shown.push(format!(
                "{:10} {}  {}",
                format!("{:?}", finding.crit).to_lowercase(),
                finding.id,
                safe_path(Path::new(&file.path))
            ));
        }
    }
    Ok((found, shown))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn target(path: &str, expected: Criticality) -> Target {
        Target {
            path: path.into(),
            expected,
            metadata: None,
        }
    }

    #[test]
    fn a_pair_is_one_fixture_and_its_files_are_none() {
        let mut targets = vec![
            target("t/hostile/a.js", Criticality::Hostile),
            target("t/hostile/x.diff/old/a.js", Criticality::Hostile),
            target("t/hostile/x.diff/new/lib/a.js", Criticality::Hostile),
            target("t/baseline/y.diff/new/a.js", Criticality::Baseline),
            // A file may be called what it likes.
            target("t/notable/notes.diff", Criticality::Notable),
        ];
        let pairs = take_pairs(&mut targets);
        let left: Vec<_> = targets.iter().map(|t| t.path.to_str().unwrap()).collect();
        assert_eq!(left, ["t/hostile/a.js", "t/notable/notes.diff"]);
        assert_eq!(
            pairs.into_iter().collect::<Vec<_>>(),
            [
                ("t/baseline/y.diff".into(), Criticality::Baseline),
                ("t/hostile/x.diff".into(), Criticality::Hostile),
            ]
        );
    }
}
