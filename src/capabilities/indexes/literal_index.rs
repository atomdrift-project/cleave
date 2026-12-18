//! Prefilter index over `type: literal` (`Condition::Literal`) traits.
//!
//! Batches `exact`, `substr`, `word`, and atom-bearing `regex` literal traits
//! into a single pass over `report.strings` entries tagged as literals
//! (`"ast"`, `"literal"`, `"ast-docstring"`). A trait whose indexed needle or
//! mandatory atoms appear in no literal string is skipped without running its
//! evaluator; a trait that hits receives the exact slice of candidate literal
//! indices so `eval_string_literal_with_options` scans only those strings.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::composite_rules::LiteralQuery;
use crate::types::AnalysisReport;

/// Index for fast batched `Condition::Literal` candidate gating.
#[derive(Clone, Default, Debug)]
pub(crate) struct LiteralMatchIndex {
    /// Case-sensitive exact literal -> trait indices.
    exact_cs: FxHashMap<String, Vec<usize>>,
    /// ASCII-lowercased case-insensitive exact literal -> trait indices.
    exact_ci: FxHashMap<String, Vec<usize>>,
    /// Minimum byte length across `exact_cs` keys (`usize::MAX` if empty).
    min_exact_cs_len: usize,
    /// Minimum byte length across `exact_ci` keys (`usize::MAX` if empty).
    min_exact_ci_len: usize,
    /// Case-sensitive substring / word / regex-atom automaton.
    atom_cs_automaton: Option<AhoCorasick>,
    atom_cs_to_traits: Vec<Vec<usize>>,
    /// ASCII case-insensitive substring / word / regex-atom automaton.
    atom_ci_automaton: Option<AhoCorasick>,
    atom_ci_to_traits: Vec<Vec<usize>>,
    /// All on-platform `Condition::Literal` traits soundly gated by this index.
    indexed_traits: FxHashSet<usize>,
}

impl LiteralMatchIndex {
    /// Build index over on-platform `Condition::Literal` traits accepted by `keep`.
    /// `indexed_traits` records every on-platform gateable literal trait even
    /// when `keep` rejects it (matching `StringMatchIndex::build_filtered`).
    pub(crate) fn build_filtered(
        traits: &crate::capabilities::mapper::store::RuleStore,
        platforms: &[Platform],
        keep: &(dyn Fn(usize) -> bool + Sync),
    ) -> Self {
        let mut exact_cs: FxHashMap<String, Vec<usize>> = FxHashMap::default();
        let mut exact_ci: FxHashMap<String, Vec<usize>> = FxHashMap::default();
        let mut min_exact_cs_len = usize::MAX;
        let mut min_exact_ci_len = usize::MAX;
        let mut indexed_traits: FxHashSet<usize> = FxHashSet::default();

        type Atoms = Option<std::sync::Arc<[(String, bool)]>>;
        let atoms_by_trait: FxHashMap<usize, Atoms> = traits
            .par_loaded_traits()
            .filter_map(|(trait_idx, trait_def)| {
                if !platforms_intersect(&trait_def.platforms, platforms) {
                    return None;
                }
                match &trait_def.r#if {
                    Condition::Literal(LiteralQuery {
                        regex: Some(regex_str),
                        exact: None,
                        substr: None,
                        word: None,
                        case_insensitive,
                        ..
                    }) => {
                        let flagged;
                        let pat = if *case_insensitive {
                            flagged = format!("(?i){regex_str}");
                            flagged.as_str()
                        } else {
                            regex_str.as_str()
                        };
                        let atoms =
                            super::super::derivation_memo::shared_atom_set(pat).or_else(|| {
                                super::super::derivation_memo::shared_extended_atom_set(pat)
                            });
                        Some((trait_idx, atoms))
                    }
                    _ => None,
                }
            })
            .collect();

        let mut atom_cs_patterns: Vec<String> = Vec::new();
        let mut atom_cs_map: FxHashMap<String, usize> = FxHashMap::default();
        let mut atom_cs_to_traits: Vec<Vec<usize>> = Vec::new();
        let mut atom_ci_patterns: Vec<String> = Vec::new();
        let mut atom_ci_map: FxHashMap<String, usize> = FxHashMap::default();
        let mut atom_ci_to_traits: Vec<Vec<usize>> = Vec::new();

        let mut add_atom = |trait_idx: usize, atom: &str, ci: bool| {
            let (map, patterns, to_traits) = if ci {
                (
                    &mut atom_ci_map,
                    &mut atom_ci_patterns,
                    &mut atom_ci_to_traits,
                )
            } else {
                (
                    &mut atom_cs_map,
                    &mut atom_cs_patterns,
                    &mut atom_cs_to_traits,
                )
            };
            let key = if ci {
                atom.to_ascii_lowercase()
            } else {
                atom.to_owned()
            };
            if let Some(&slot) = map.get(&key) {
                to_traits[slot].push(trait_idx);
            } else {
                map.insert(key.clone(), patterns.len());
                patterns.push(key);
                to_traits.push(vec![trait_idx]);
            }
        };

        for (trait_idx, trait_def) in traits.loaded_traits() {
            if !platforms_intersect(&trait_def.platforms, platforms) {
                continue;
            }
            let Condition::Literal(LiteralQuery {
                kind,
                exact,
                substr,
                word,
                regex,
                case_insensitive,
                ..
            }) = &trait_def.r#if
            else {
                continue;
            };
            // `kind: number` compares parsed values (0x6c6e6b71 == 1819175793),
            // never string text; its `exact` field cannot gate it here.
            if kind.as_deref() == Some("number") {
                continue;
            }

            // Follow `StringMatcher::resolve` precedence: exact -> substr -> word -> regex.
            if let Some(exact_str) = exact {
                indexed_traits.insert(trait_idx);
                if !keep(trait_idx) {
                    continue;
                }
                if *case_insensitive {
                    let key = exact_str.to_ascii_lowercase();
                    min_exact_ci_len = min_exact_ci_len.min(key.len());
                    exact_ci.entry(key).or_default().push(trait_idx);
                } else {
                    min_exact_cs_len = min_exact_cs_len.min(exact_str.len());
                    exact_cs
                        .entry(exact_str.clone())
                        .or_default()
                        .push(trait_idx);
                }
            } else if let Some(substr_str) = substr {
                if substr_str.is_empty() || (*case_insensitive && !substr_str.is_ascii()) {
                    continue;
                }
                indexed_traits.insert(trait_idx);
                if !keep(trait_idx) {
                    continue;
                }
                add_atom(trait_idx, substr_str, *case_insensitive);
            } else if let Some(word_str) = word {
                if word_str.is_empty() || (*case_insensitive && !word_str.is_ascii()) {
                    continue;
                }
                indexed_traits.insert(trait_idx);
                if !keep(trait_idx) {
                    continue;
                }
                add_atom(trait_idx, word_str, *case_insensitive);
            } else if regex.is_some()
                && let Some(Some(atoms)) = atoms_by_trait.get(&trait_idx)
                && !atoms.is_empty()
                && atoms.iter().all(|(a, _)| !a.is_empty())
            {
                indexed_traits.insert(trait_idx);
                if !keep(trait_idx) {
                    continue;
                }
                for (atom, atom_ci) in atoms.iter() {
                    add_atom(trait_idx, atom, *atom_ci);
                }
            }
        }

        let (atom_cs_automaton, atom_ci_automaton) = rayon::join(
            || build_index_automaton(&atom_cs_patterns, false),
            || build_index_automaton(&atom_ci_patterns, true),
        );

        // If an automaton unexpectedly failed to build, never hide traits it
        // was supposed to gate.
        if (atom_cs_automaton.is_none() && !atom_cs_patterns.is_empty())
            || (atom_ci_automaton.is_none() && !atom_ci_patterns.is_empty())
        {
            return Self::default();
        }

        Self {
            exact_cs,
            exact_ci,
            min_exact_cs_len,
            min_exact_ci_len,
            atom_cs_automaton,
            atom_cs_to_traits,
            atom_ci_automaton,
            atom_ci_to_traits,
            indexed_traits,
        }
    }

    pub(crate) fn is_indexed_trait(&self, trait_idx: usize) -> bool {
        self.indexed_traits.contains(&trait_idx)
    }

    /// Sweep all literal strings in `report` once, returning for each candidate
    /// indexed `Condition::Literal` trait the ascending indices into
    /// `report.strings` that matched one of its needles/atoms.
    pub(crate) fn find_candidates(&self, report: &AnalysisReport) -> FxHashMap<usize, Vec<u32>> {
        let mut out: FxHashMap<usize, Vec<u32>> = FxHashMap::default();
        if self.indexed_traits.is_empty() || report.strings.is_empty() {
            return out;
        }
        let has_exact_cs = !self.exact_cs.is_empty();
        let has_exact_ci = !self.exact_ci.is_empty();
        let cs_ac = self.atom_cs_automaton.as_ref();
        let ci_ac = self.atom_ci_automaton.as_ref();
        let mut lower_buf = String::new();

        for (i, string_info) in report.strings.iter().enumerate() {
            if !matches!(
                string_info.section.as_deref(),
                Some("ast" | "literal" | "ast-docstring")
            ) {
                continue;
            }
            let str_idx = i as u32;
            let val = string_info.value.as_str();
            let bytes = val.as_bytes();

            if has_exact_cs
                && bytes.len() >= self.min_exact_cs_len
                && let Some(traits) = self.exact_cs.get(val)
            {
                for &trait_idx in traits {
                    let list = out.entry(trait_idx).or_default();
                    if list.last() != Some(&str_idx) {
                        list.push(str_idx);
                    }
                }
            }
            if has_exact_ci && bytes.len() >= self.min_exact_ci_len {
                lower_buf.clear();
                lower_buf.push_str(val);
                lower_buf.make_ascii_lowercase();
                if let Some(traits) = self.exact_ci.get(&lower_buf) {
                    for &trait_idx in traits {
                        let list = out.entry(trait_idx).or_default();
                        if list.last() != Some(&str_idx) {
                            list.push(str_idx);
                        }
                    }
                }
            }
            if let Some(ac) = cs_ac {
                for mat in ac.find_overlapping_iter(bytes) {
                    for &trait_idx in &self.atom_cs_to_traits[mat.pattern().as_usize()] {
                        let list = out.entry(trait_idx).or_default();
                        if list.last() != Some(&str_idx) {
                            list.push(str_idx);
                        }
                    }
                }
            }
            if let Some(ac) = ci_ac {
                for mat in ac.find_overlapping_iter(bytes) {
                    for &trait_idx in &self.atom_ci_to_traits[mat.pattern().as_usize()] {
                        let list = out.entry(trait_idx).or_default();
                        if list.last() != Some(&str_idx) {
                            list.push(str_idx);
                        }
                    }
                }
            }
        }
        out
    }
}
