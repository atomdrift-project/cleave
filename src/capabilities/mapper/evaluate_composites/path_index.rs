//! The mapper's `type: path` traits, indexed for matching entry names.

use crate::composite_rules::PathQuery;

/// Which part of an archive entry name a path trait matches.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PathScope {
    Base,
    Dir,
    Full,
}

impl PathScope {
    pub(super) fn of(self, entry_name: &str) -> &str {
        match self {
            Self::Base => crate::composite_rules::evaluators::misc::path_basename(entry_name),
            Self::Dir => crate::composite_rules::evaluators::misc::path_dirname(entry_name),
            Self::Full => entry_name,
        }
    }
}

/// One `type: path` trait with its per-trait constants hoisted out of the
/// entry loop (lowercased needles, resolved regex).
#[derive(Debug)]
pub(crate) struct PathTrait {
    pub(super) trait_idx: usize,
    /// Lowercased when `case_insensitive`, matching the target's casing.
    pub(super) exact: Option<String>,
    pub(super) substr: Option<String>,
    pub(super) regex: Option<std::sync::Arc<crate::composite_rules::condition::TraitRegex>>,
    pub(super) case_insensitive: bool,
    pub(super) scope: PathScope,
}

/// Every path trait of a mapper, plus an any-of atom gate for the regex-only
/// ones (`mandatory_atom_set`: every match contains one of the atoms). Built
/// once per mapper: `evaluate_path_traits_for_file` runs this pass for every
/// member file, and rebuilding the list (a regex lookup per trait) and running
/// every path regex on every path was a measured cost.
#[derive(Debug, Default)]
pub(crate) struct PathTraitIndex {
    pub(super) traits: Vec<PathTrait>,
    /// `gated[i]`: trait `i` only runs on entries the atom sweep nominated.
    pub(super) gated: Vec<bool>,
    /// `[case-sensitive, ASCII-case-insensitive]` atom automata.
    pub(super) automata: [Option<aho_corasick::AhoCorasick>; 2],
    pub(super) atom_to_traits: [Vec<Vec<u32>>; 2],
}

impl PathTraitIndex {
    pub(crate) fn build(rules: &super::super::store::RuleStore) -> Self {
        use crate::composite_rules::Condition;
        use rayon::prelude::*;
        // Across the build pool ([`crate::build_once`]), in rule order: each
        // path regex is compiled here, and one after another they were
        // 0.2 s during which every member of an archive waited for the index.
        let traits: Vec<PathTrait> = rules
            .par_loaded_traits()
            .filter_map(|(trait_idx, trait_def)| {
                // `basename` matches the final path component; `path` matches the
                // full entry path (or its dir/base when scoped). Archive members
                // carry their real entry path, so `path` traits detect member
                // layouts (`node_modules/X/package.json`, nested `*.jar!…`, …).
                let Condition::Path(PathQuery {
                    exact,
                    substr,
                    regex,
                    case_insensitive,
                    basename,
                    dirname,
                    ..
                }) = &trait_def.r#if
                else {
                    return None;
                };
                let case_insensitive = *case_insensitive;
                let lower = |s: &String| {
                    if case_insensitive {
                        s.to_lowercase()
                    } else {
                        s.clone()
                    }
                };
                Some(PathTrait {
                    trait_idx,
                    exact: exact.as_ref().map(lower),
                    substr: substr.as_ref().map(lower),
                    // Resolved via `lazy_regex` (applies `(?i)` when
                    // case-insensitive), as the per-entry path did.
                    regex: regex.as_deref().and_then(|r| {
                        crate::composite_rules::condition::lazy_regex(Some(r), case_insensitive)
                    }),
                    case_insensitive,
                    scope: if *basename {
                        PathScope::Base
                    } else if *dirname {
                        PathScope::Dir
                    } else {
                        PathScope::Full
                    },
                })
            })
            .collect();

        let mut gated = vec![false; traits.len()];
        let mut patterns: [Vec<String>; 2] = [Vec::new(), Vec::new()];
        let mut slots: [rustc_hash::FxHashMap<String, usize>; 2] = Default::default();
        let mut atom_to_traits: [Vec<Vec<u32>>; 2] = [Vec::new(), Vec::new()];
        for (ti, pt) in traits.iter().enumerate() {
            if let Some(needle) = pt.exact.as_deref().or(pt.substr.as_deref()) {
                // Scoped targets (basename / dirname) are substrings of the
                // full entry name, so an ASCII atom match on the full entry
                // name is a sound superset for both exact and substr path
                // traits. Non-ASCII literals stay ungated to preserve full
                // Unicode case-folding semantics.
                if !needle.is_empty() && needle.is_ascii() {
                    gated[ti] = true;
                    let k = usize::from(pt.case_insensitive);
                    let key = if pt.case_insensitive {
                        needle.to_ascii_lowercase()
                    } else {
                        needle.to_owned()
                    };
                    let slot = *slots[k].entry(key.clone()).or_insert_with(|| {
                        patterns[k].push(key);
                        atom_to_traits[k].push(Vec::new());
                        patterns[k].len() - 1
                    });
                    atom_to_traits[k][slot].push(ti as u32);
                }
                continue;
            }
            if pt.regex.is_none() {
                continue;
            }
            let Condition::Path(PathQuery {
                regex: Some(raw), ..
            }) = &rules.trait_def(pt.trait_idx).r#if
            else {
                continue;
            };
            // Atoms of the pattern `lazy_regex` actually compiled.
            let atoms = if pt.case_insensitive {
                crate::capabilities::derivation_memo::shared_atom_set(&format!("(?i){raw}"))
            } else {
                crate::capabilities::derivation_memo::shared_atom_set(raw)
            };
            let Some(atoms) = atoms else { continue };
            if atoms.is_empty() || atoms.iter().any(|(a, _)| a.is_empty()) {
                continue;
            }
            gated[ti] = true;
            for (atom, ci) in atoms.iter() {
                let k = usize::from(*ci);
                let key = if *ci {
                    atom.to_ascii_lowercase()
                } else {
                    atom.clone()
                };
                let slot = *slots[k].entry(key.clone()).or_insert_with(|| {
                    patterns[k].push(key);
                    atom_to_traits[k].push(Vec::new());
                    patterns[k].len() - 1
                });
                atom_to_traits[k][slot].push(ti as u32);
            }
        }
        let build = |pats: &[String], ci: bool| {
            if pats.is_empty() {
                return Ok(None);
            }
            aho_corasick::AhoCorasick::builder()
                .ascii_case_insensitive(ci)
                .build(pats)
                .map(Some)
        };
        match (build(&patterns[0], false), build(&patterns[1], true)) {
            (Ok(cs), Ok(ci)) => Self {
                traits,
                gated,
                automata: [cs, ci],
                atom_to_traits,
            },
            // A gate that failed to build must never hide a match.
            _ => Self {
                gated: vec![false; traits.len()],
                traits,
                automata: [None, None],
                atom_to_traits: [Vec::new(), Vec::new()],
            },
        }
    }
}
