//! How large a change two versions declare themselves to be.

use crate::types::{Release, Unit};
use std::cmp::Ordering;

/// The version numbers of one side, and its prerelease tag.
#[derive(Debug, PartialEq, Eq)]
struct Version {
    numbers: Vec<u64>,
    prerelease: Option<String>,
}

/// The change from `old` to `new`, from the versions each side claims.
pub(super) fn between(old: Option<&str>, new: Option<&str>) -> Release {
    let (Some(old), Some(new)) = (old.and_then(claimed), new.and_then(claimed)) else {
        return Release::default();
    };
    let width = old.numbers.len().max(new.numbers.len());
    let number = |version: &Version, at: usize| version.numbers.get(at).copied().unwrap_or(0);
    for at in 0..width {
        let (from, to) = (number(&old, at), number(&new, at));
        match to.cmp(&from) {
            Ordering::Equal => {}
            Ordering::Less => return of(Unit::Downgrade),
            Ordering::Greater => {
                return Release {
                    unit: match at {
                        0 => Unit::Major,
                        1 => Unit::Minor,
                        _ => Unit::Patch,
                    },
                    steps: to - from,
                };
            }
        }
    }
    // One set of numbers: a release outranks every prerelease of it.
    of(match (&old.prerelease, &new.prerelease) {
        (None, None) => Unit::Same,
        (None, Some(_)) => Unit::Downgrade,
        (Some(_), None) => Unit::Prerelease,
        (Some(old), Some(new)) => match prerelease_order(old, new) {
            Ordering::Less => Unit::Prerelease,
            Ordering::Equal => Unit::Same,
            Ordering::Greater => Unit::Downgrade,
        },
    })
}

fn of(unit: Unit) -> Release {
    Release { unit, steps: 0 }
}

/// A version as a manifest claims it: `1.2.3`, `v1.2.3-rc.1`, `1.4.0.dev34`.
fn claimed(text: &str) -> Option<Version> {
    let text = text.trim().trim_start_matches(['v', 'V', '=']);
    // Build metadata orders nothing.
    let text = text.split('+').next().unwrap_or(text);
    let end = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let mut numbers = text[..end]
        .split('.')
        .filter(|part| !part.is_empty())
        .map(|part| part.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    if numbers.is_empty() {
        return None;
    }
    let tag = text[end..].trim_start_matches(['.', '-', '_']);
    // A post-release (`1.0.post1`) comes after its release, as a patch does.
    if let Some(post) = tag.strip_prefix("post") {
        numbers.resize(numbers.len().max(3), 0);
        numbers.push(post.trim_start_matches('.').parse().unwrap_or(1));
        return Some(Version {
            numbers,
            prerelease: None,
        });
    }
    Some(Version {
        numbers,
        prerelease: (!tag.is_empty()).then(|| tag.to_ascii_lowercase()),
    })
}

/// `rc.2` before `rc.10` before `rc.10.1`: runs of digits compare as numbers,
/// everything else as text.
fn prerelease_order(old: &str, new: &str) -> Ordering {
    let (mut old, mut new) = (runs(old), runs(new));
    loop {
        match (old.next(), new.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(a), Some(b)) => {
                let order = match (a.parse::<u64>(), b.parse::<u64>()) {
                    (Ok(a), Ok(b)) => a.cmp(&b),
                    _ => a.cmp(b),
                };
                if order != Ordering::Equal {
                    return order;
                }
            }
        }
    }
}

/// `text` as alternating runs of digits and letters, separators dropped.
fn runs(text: &str) -> impl Iterator<Item = &str> {
    text.split(['.', '-', '_']).flat_map(|part| {
        let mut rest = part;
        std::iter::from_fn(move || {
            let digit = rest.chars().next()?.is_ascii_digit();
            let end = rest
                .find(|c: char| c.is_ascii_digit() != digit)
                .unwrap_or(rest.len());
            let (run, tail) = rest.split_at(end);
            rest = tail;
            Some(run)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(old: &str, new: &str) -> (Unit, u64) {
        let release = between(Some(old), Some(new));
        (release.unit, release.steps)
    }

    #[test]
    fn the_component_that_moved_names_the_unit() {
        assert_eq!(unit("5.4.5", "5.6.0"), (Unit::Minor, 2));
        assert_eq!(unit("4.2.1", "4.2.2"), (Unit::Patch, 1));
        assert_eq!(unit("12.0.0", "13.0.0"), (Unit::Major, 1));
        assert_eq!(unit("4.4.6.4", "4.4.6.5"), (Unit::Patch, 1));
        assert_eq!(unit("1.0", "1.0.1"), (Unit::Patch, 1));
        assert_eq!(unit("v1.2.3", "1.2.3"), (Unit::Same, 0));
    }

    #[test]
    fn going_backwards_is_a_downgrade_however_small() {
        assert_eq!(unit("12.0.0", "9.1.6"), (Unit::Downgrade, 0));
        assert_eq!(unit("1.0.0", "1.0.0-rc.1"), (Unit::Downgrade, 0));
        assert_eq!(unit("1.0.0-rc.10", "1.0.0-rc.2"), (Unit::Downgrade, 0));
    }

    #[test]
    fn prereleases_order_by_number() {
        assert_eq!(unit("6.0.0-rc.1", "6.0.0"), (Unit::Prerelease, 0));
        assert_eq!(unit("6.0.0-rc.2", "6.0.0-rc.10"), (Unit::Prerelease, 0));
        assert_eq!(unit("1.4.0.dev34", "1.4.0.dev35"), (Unit::Prerelease, 0));
        assert_eq!(unit("1.4.0.dev34", "1.4.1"), (Unit::Patch, 1));
        assert_eq!(unit("1.0", "1.0.post1"), (Unit::Patch, 1));
        assert_eq!(unit("1.0.0+a", "1.0.0+b"), (Unit::Same, 0));
    }

    #[test]
    fn an_unreadable_side_is_unknown() {
        assert_eq!(between(None, Some("1.0")).unit, Unit::Unknown);
        assert_eq!(unit("nightly", "1.0"), (Unit::Unknown, 0));
        assert_eq!(unit("", ""), (Unit::Unknown, 0));
        // More digits than a number holds is not a version.
        assert_eq!(unit("99999999999999999999.0", "1.0"), (Unit::Unknown, 0));
    }
}
