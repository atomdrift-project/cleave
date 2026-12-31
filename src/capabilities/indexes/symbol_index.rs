//! Index over symbol patterns.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

/// Index for fast symbol matching.
///
/// Batches three pattern kinds across traits in a single pass per symbol:
/// - `exact`: hashmap lookup (O(1) per symbol per pattern).
/// - `substr`: Aho-Corasick automaton (O(symbol_len) per symbol, all patterns at once).
/// - `regex`: literal-prefix Aho-Corasick prefilter + full-regex verification on candidates.
///   Regexes with no extractable literal are batched into a single `RegexSet` so the
///   fallback path is O(symbol_len × set_cost) instead of O(symbols × patterns).
#[derive(Clone, Default, Debug)]
pub(super) struct CsSymbolSlot {
    pub(super) substr_traits: Vec<usize>,
    pub(super) regex_traits: Vec<usize>,
    pub(super) fallbacks: Vec<u32>,
}

#[derive(Clone, Default, Debug)]
pub(crate) struct SymbolMatchIndex {
    /// Case-sensitive exact symbol -> trait indices
    pub(super) exact_symbols: FxHashMap<String, Vec<usize>>,
    /// Set of all trait indices with symbol patterns (for lookup)
    pub(super) symbol_trait_indices: FxHashSet<usize>,

    /// Unified case-sensitive Aho-Corasick automaton covering `substr` patterns,
    /// mandatory `regex` literal atoms, and case-sensitive fallback atoms in one sweep.
    pub(super) cs_automaton: Option<AhoCorasick>,
    /// Per-AC-pattern targets for [`Self::cs_automaton`].
    pub(super) cs_slots: Vec<CsSymbolSlot>,

    /// Per-trait pattern and verifier regex, compiled on its first
    /// literal-prefilter hit by [`compile_once`].
    pub(super) trait_regex: Vec<Option<(String, OnceLock<Option<Arc<TraitRegex>>>)>>,

    /// Regex traits with no single extractable literal atom, compiled individually.
    pub(super) regex_fallback_patterns: Vec<String>,
    pub(super) regex_fallback_regexes: Vec<OnceLock<Option<ScratchRegex>>>,
    pub(super) regex_fallback_traits: Vec<usize>,
    /// Case-insensitive any-of atom gate for fallbacks (case-sensitive atoms
    /// share [`Self::cs_automaton`]).
    pub(super) ci_fallback_automaton: Option<AhoCorasick>,
    pub(super) ci_fallback_to_fallbacks: Vec<Vec<u32>>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) regex_fallback_gated: Vec<bool>,
    /// Fallback positions where `!regex_fallback_gated[fi]`, avoiding a scan
    /// over all gated fallbacks on every symbol list.
    pub(super) ungated_fallbacks: Vec<u32>,
}

impl SymbolMatchIndex {
    /// Build index, keeping only traits whose platform set intersects `platforms`.
    /// Off-platform traits keep their absolute index slot but contribute no patterns.
    ///
    /// Only traits `keep` accepts contribute patterns; `is_symbol_trait` still
    /// classifies every on-platform trait (see `StringMatchIndex::build_filtered`).
    pub(crate) fn build_filtered(
        traits: &crate::capabilities::mapper::store::RuleStore,
        platforms: &[Platform],
        keep: &(dyn Fn(usize) -> bool + Sync),
    ) -> Self {
        let num_traits = traits.trait_count();
        let mut exact_symbols: FxHashMap<String, Vec<usize>> = FxHashMap::default();
        let mut symbol_trait_indices: FxHashSet<usize> = FxHashSet::default();

        // Substr collection — de-dupe patterns so multiple traits sharing the
        // same substr share one AC slot.
        let mut substr_patterns: Vec<String> = Vec::new();
        let mut substr_pattern_map: FxHashMap<String, usize> = FxHashMap::default();
        let mut substr_to_traits: Vec<Vec<usize>> = Vec::new();

        // Regex-literal-prefix collection
        let mut regex_literals: Vec<String> = Vec::new();
        let mut regex_literal_map: FxHashMap<String, usize> = FxHashMap::default();
        let mut regex_literal_to_traits: Vec<Vec<usize>> = Vec::new();

        // Dense Vec for per-trait regex lookup.
        let mut trait_regex = vec![None; num_traits];

        let mut regex_fallback_traits: Vec<usize> = Vec::new();
        let mut regex_fallback_patterns: Vec<String> = Vec::new();

        for (trait_idx, trait_def) in traits.loaded_traits() {
            if !platforms_intersect(&trait_def.platforms, platforms) {
                continue;
            }
            match &trait_def.r#if {
                Condition::Symbol(SymbolQuery {
                    exact: Some(exact_str),
                    substr: None,
                    regex: None,
                    ..
                }) => {
                    symbol_trait_indices.insert(trait_idx);
                    if !keep(trait_idx) {
                        continue;
                    }
                    exact_symbols
                        .entry(normalize_symbol(exact_str))
                        .or_default()
                        .push(trait_idx);
                }
                Condition::Symbol(SymbolQuery {
                    exact: None,
                    substr: Some(substr_str),
                    regex: None,
                    ..
                }) => {
                    let normalized = normalize_symbol(substr_str);
                    if normalized.is_empty() {
                        continue;
                    }
                    symbol_trait_indices.insert(trait_idx);
                    if !keep(trait_idx) {
                        continue;
                    }
                    if let Some(&idx) = substr_pattern_map.get(&normalized) {
                        substr_to_traits[idx].push(trait_idx);
                    } else {
                        let idx = substr_patterns.len();
                        substr_pattern_map.insert(normalized.clone(), idx);
                        substr_patterns.push(normalized);
                        substr_to_traits.push(vec![trait_idx]);
                    }
                }
                Condition::Symbol(SymbolQuery {
                    exact: None,
                    substr: None,
                    regex: Some(regex_str),
                    ..
                }) => {
                    symbol_trait_indices.insert(trait_idx);
                    if !keep(trait_idx) {
                        continue;
                    }
                    trait_regex[trait_idx] = Some((regex_str.clone(), OnceLock::new()));
                    // Prefer the longest *mandatory* literal anywhere in the
                    // pattern (not just a prefix). A prefix-only extractor dumps
                    // most symbol regexes into the no-literal `RegexSet`, whose
                    // per-symbol PikeVM `which_overlapping` scan was the single
                    // biggest CPU hotspot (profiled). An inner-literal atom lets
                    // the cheap Aho-Corasick prefilter cover them instead.
                    let atom = super::super::derivation_memo::mandatory_atom_utf8(regex_str);
                    match atom {
                        Some(literal) => {
                            let normalized = normalize_symbol(&literal);
                            if normalized.len() >= 3 {
                                if let Some(&idx) = regex_literal_map.get(&normalized) {
                                    regex_literal_to_traits[idx].push(trait_idx);
                                } else {
                                    let idx = regex_literals.len();
                                    regex_literal_map.insert(normalized.clone(), idx);
                                    regex_literals.push(normalized);
                                    regex_literal_to_traits.push(vec![trait_idx]);
                                }
                            } else {
                                regex_fallback_traits.push(trait_idx);
                                regex_fallback_patterns.push(regex_str.clone());
                            }
                        }
                        None => {
                            regex_fallback_traits.push(trait_idx);
                            regex_fallback_patterns.push(regex_str.clone());
                        }
                    }
                }
                _ => {}
            }
        }

        let regex_fallback_regexes = regex_fallback_patterns
            .iter()
            .map(|_| OnceLock::new())
            .collect();

        // Any-of atom gate for the fallbacks; a pattern without a guaranteed
        // set stays on the full sweep, and so does every fallback if either
        // automaton fails to build (a missing gate must never hide a match).
        let mut regex_fallback_gated = vec![false; regex_fallback_patterns.len()];
        let mut atom_patterns: [Vec<String>; 2] = [Vec::new(), Vec::new()];
        let mut atom_maps: [FxHashMap<String, usize>; 2] =
            [FxHashMap::default(), FxHashMap::default()];
        let mut fallback_atom_to_fallbacks: [Vec<Vec<u32>>; 2] = [Vec::new(), Vec::new()];
        for (fi, pattern) in regex_fallback_patterns.iter().enumerate() {
            let Some(atoms) = super::super::derivation_memo::shared_atom_set(pattern)
                .or_else(|| super::super::derivation_memo::shared_extended_atom_set(pattern))
            else {
                continue;
            };
            if atoms.is_empty() || atoms.iter().any(|(a, _)| a.is_empty()) {
                continue;
            }
            regex_fallback_gated[fi] = true;
            for (atom, ci) in atoms.iter() {
                let k = usize::from(*ci);
                let key = if *ci {
                    atom.to_ascii_lowercase()
                } else {
                    atom.clone()
                };
                let slot = match atom_maps[k].get(&key) {
                    Some(&slot) => slot,
                    None => {
                        let slot = atom_patterns[k].len();
                        atom_maps[k].insert(key.clone(), slot);
                        atom_patterns[k].push(key);
                        fallback_atom_to_fallbacks[k].push(Vec::new());
                        slot
                    }
                };
                #[allow(clippy::cast_possible_truncation)]
                fallback_atom_to_fallbacks[k][slot].push(fi as u32);
            }
        }

        // Merge substr_patterns, regex_literals, and CS fallback atoms into a
        // single case-sensitive Aho-Corasick automaton so each symbol is swept
        // once instead of three times.
        let mut cs_patterns: Vec<String> = Vec::with_capacity(
            substr_patterns.len() + regex_literals.len() + atom_patterns[0].len(),
        );
        let mut cs_map: FxHashMap<String, usize> = FxHashMap::default();
        let mut cs_slots: Vec<CsSymbolSlot> = Vec::new();
        fn ensure_cs_slot<'a>(
            pat: &str,
            cs_patterns: &mut Vec<String>,
            cs_map: &mut FxHashMap<String, usize>,
            cs_slots: &'a mut Vec<CsSymbolSlot>,
        ) -> &'a mut CsSymbolSlot {
            let idx = if let Some(&idx) = cs_map.get(pat) {
                idx
            } else {
                let idx = cs_patterns.len();
                let owned = pat.to_owned();
                cs_map.insert(owned.clone(), idx);
                cs_patterns.push(owned);
                cs_slots.push(CsSymbolSlot::default());
                idx
            };
            &mut cs_slots[idx]
        }
        for (pat, traits_for_pat) in substr_patterns.iter().zip(&substr_to_traits) {
            ensure_cs_slot(pat, &mut cs_patterns, &mut cs_map, &mut cs_slots)
                .substr_traits
                .extend_from_slice(traits_for_pat);
        }
        for (pat, traits_for_pat) in regex_literals.iter().zip(&regex_literal_to_traits) {
            ensure_cs_slot(pat, &mut cs_patterns, &mut cs_map, &mut cs_slots)
                .regex_traits
                .extend_from_slice(traits_for_pat);
        }
        for (pat, fbs) in atom_patterns[0].iter().zip(&fallback_atom_to_fallbacks[0]) {
            ensure_cs_slot(pat, &mut cs_patterns, &mut cs_map, &mut cs_slots)
                .fallbacks
                .extend_from_slice(fbs);
        }

        let cs_automaton = (!cs_patterns.is_empty())
            .then(|| build_index_automaton(&cs_patterns, false))
            .flatten();
        let mut ci_fallback_automaton = build_index_automaton(&atom_patterns[1], true);
        let mut ci_fallback_to_fallbacks = std::mem::take(&mut fallback_atom_to_fallbacks[1]);
        if (cs_automaton.is_none() && !cs_patterns.is_empty() && !atom_patterns[0].is_empty())
            || (ci_fallback_automaton.is_none() && !atom_patterns[1].is_empty())
        {
            ci_fallback_automaton = None;
            ci_fallback_to_fallbacks.clear();
            for slot in &mut cs_slots {
                slot.fallbacks.clear();
            }
            regex_fallback_gated.iter_mut().for_each(|g| *g = false);
        }
        let ungated_fallbacks: Vec<u32> = regex_fallback_gated
            .iter()
            .enumerate()
            .filter_map(|(fi, &gated)| {
                #[allow(clippy::cast_possible_truncation)]
                (!gated).then_some(fi as u32)
            })
            .collect();
        tracing::debug!(
            gated = regex_fallback_gated.iter().filter(|g| **g).count(),
            fallbacks = regex_fallback_gated.len(),
            "symbol fallback atom gate"
        );

        tracing::debug!(
            "Built SymbolMatchIndex: {} exact, {} substr, {} regex-literal, {} regex-fallback",
            exact_symbols.len(),
            substr_to_traits.len(),
            regex_literal_to_traits.len(),
            regex_fallback_traits.len(),
        );

        Self {
            exact_symbols,
            symbol_trait_indices,
            cs_automaton,
            cs_slots,
            trait_regex,
            regex_fallback_patterns,
            regex_fallback_regexes,
            regex_fallback_traits,
            ci_fallback_automaton,
            ci_fallback_to_fallbacks,
            regex_fallback_gated,
            ungated_fallbacks,
        }
    }

    /// Presence-only match sweep over `symbols`: skips `Evidence` construction
    /// and breaks out of each regex's symbol loop on the first match.
    pub(crate) fn find_matches(&self, symbols: &[&str]) -> FxHashSet<usize> {
        const PARALLEL_THRESHOLD: usize = 4096;
        if symbols.len() >= PARALLEL_THRESHOLD
            && crate::rayon_nest::inner_work_parallel()
            && (self.cs_automaton.is_some()
                || self.ci_fallback_automaton.is_some()
                || !self.regex_fallback_regexes.is_empty())
        {
            return self.find_matches_parallel_inner(symbols, false).0;
        }
        self.find_matches_sequential_inner(symbols, false).0
    }

    /// Emit one Evidence for (trait_idx, symbol) into `evidence`, respecting the
    /// per-trait MAX cap. Pulls the entry once per (trait, symbol) pair — cheaper
    /// than `entry().or_default()` when a trait matches many symbols.
    #[inline(always)]
    pub(super) fn push_evidence(
        evidence: &mut FxHashMap<usize, Vec<Evidence>>,
        trait_idx: usize,
        symbol: &str,
    ) {
        let entry = evidence.entry(trait_idx).or_default();
        if entry.len() >= MAX_EVIDENCE_PER_TRAIT {
            return;
        }
        entry.push(Evidence {
            method: "symbol".to_string(),
            source: "symbol_index".to_string(),
            value: symbol.to_string(),
            location: None,
            ..Default::default()
        });
    }

    /// Single pass over `symbols`: simultaneously evaluates exact, substr-AC,
    /// regex-literal-prefilter, and regex fallback RegexSet. For each hit,
    /// records evidence so trait evaluation can reuse it via the
    /// `cached_evidence` fast path.
    pub(crate) fn find_matches_with_evidence(
        &self,
        symbols: &[&str],
    ) -> (FxHashSet<usize>, FxHashMap<usize, Vec<Evidence>>) {
        // Parallel path threshold matches StringMatchIndex.
        const PARALLEL_THRESHOLD: usize = 4096;
        if symbols.len() >= PARALLEL_THRESHOLD
            && crate::rayon_nest::inner_work_parallel()
            && (self.cs_automaton.is_some()
                || self.ci_fallback_automaton.is_some()
                || !self.regex_fallback_regexes.is_empty())
        {
            return self.find_matches_parallel_inner(symbols, true);
        }
        self.find_matches_sequential_inner(symbols, true)
    }

    pub(super) fn find_matches_sequential_inner(
        &self,
        symbols: &[&str],
        collect_evidence: bool,
    ) -> (FxHashSet<usize>, FxHashMap<usize, Vec<Evidence>>) {
        let mut matched: FxHashSet<usize> = FxHashSet::default();
        let mut evidence: FxHashMap<usize, Vec<Evidence>> = FxHashMap::default();
        let mut regex_candidates: Vec<(usize, u32)> = Vec::new();
        let mut fallback_candidates: Vec<(u32, u32)> = Vec::new();

        fn normalize(symbol: &str) -> &str {
            let n = symbol.strip_prefix('_').unwrap_or(symbol);
            n.strip_prefix('_').unwrap_or(n)
        }

        for (pos, &symbol) in symbols.iter().enumerate() {
            let normalized = normalize(symbol);
            if normalized.is_empty() {
                continue;
            }
            #[allow(clippy::cast_possible_truncation)]
            let pos_u32 = pos as u32;

            // Exact: O(1) hashmap lookup.
            if let Some(trait_indices) = self.exact_symbols.get(normalized) {
                for &trait_idx in trait_indices {
                    matched.insert(trait_idx);
                    if collect_evidence {
                        Self::push_evidence(&mut evidence, trait_idx, symbol);
                    }
                }
            }

            // Unified case-sensitive AC pass: substr + regex literals + CS fallback atoms.
            if let Some(ref ac) = self.cs_automaton {
                for mat in ac.find_overlapping_iter(normalized) {
                    let slot = &self.cs_slots[mat.pattern().as_usize()];
                    for &trait_idx in &slot.substr_traits {
                        matched.insert(trait_idx);
                        if collect_evidence {
                            Self::push_evidence(&mut evidence, trait_idx, symbol);
                        }
                    }
                    for &trait_idx in &slot.regex_traits {
                        regex_candidates.push((trait_idx, pos_u32));
                    }
                    for &fi in &slot.fallbacks {
                        fallback_candidates.push((fi, pos_u32));
                    }
                }
            }

            if let Some(ref ac) = self.ci_fallback_automaton {
                for mat in ac.find_overlapping_iter(normalized) {
                    for &fi in &self.ci_fallback_to_fallbacks[mat.pattern().as_usize()] {
                        fallback_candidates.push((fi, pos_u32));
                    }
                }
            }
        }
        // Lexicographic unstable sort + dedup groups each pattern's symbol positions
        // in ascending sweep order without per-symbol FxHashSet clears.
        fallback_candidates.sort_unstable();
        fallback_candidates.dedup();
        regex_candidates.sort_unstable();
        regex_candidates.dedup();

        if crate::rayon_nest::inner_work_parallel() {
            let traits: Vec<usize> = regex_candidates
                .chunk_by(|a, b| a.0 == b.0)
                .map(|group| group[0].0)
                .filter(|&t| {
                    matches!(self.trait_regex.get(t), Some(Some((_, slot))) if slot.get().is_none())
                })
                .collect();
            let fallbacks: Vec<usize> = if symbols.is_empty() {
                Vec::new()
            } else {
                fallback_candidates
                    .chunk_by(|a, b| a.0 == b.0)
                    .map(|group| group[0].0 as usize)
                    .chain(self.ungated_fallbacks.iter().map(|&fi| fi as usize))
                    .filter(|&fi| {
                        self.regex_fallback_regexes
                            .get(fi)
                            .is_some_and(|slot| slot.get().is_none())
                    })
                    .collect()
            };
            if traits.len() + fallbacks.len() > 1 {
                rayon::join(
                    || {
                        traits.par_iter().for_each(|&t| {
                            self.trait_regex(t);
                        });
                    },
                    || {
                        fallbacks.par_iter().for_each(|&fi| {
                            self.fallback_regex(fi);
                        });
                    },
                );
            }
        }
        for group in regex_candidates.chunk_by(|a, b| a.0 == b.0) {
            let trait_idx = group[0].0;
            if !collect_evidence && matched.contains(&trait_idx) {
                continue;
            }
            if let Some(re) = self.trait_regex(trait_idx) {
                re.with_scratch(|cache| {
                    for &(_, pos) in group {
                        let symbol = symbols[pos as usize];
                        if re.is_match_cached(normalize(symbol), cache) {
                            matched.insert(trait_idx);
                            if collect_evidence {
                                Self::push_evidence(&mut evidence, trait_idx, symbol);
                            } else {
                                break;
                            }
                        }
                    }
                });
            }
        }

        if !symbols.is_empty() {
            let max_sym_len = symbols
                .iter()
                .map(|s| normalize(s).len())
                .max()
                .unwrap_or(0);
            // 1. Verify only the gated fallbacks actually nominated by an atom hit.
            for group in fallback_candidates.chunk_by(|a, b| a.0 == b.0) {
                let fi = group[0].0 as usize;
                let trait_idx = self.regex_fallback_traits[fi];
                if !collect_evidence && matched.contains(&trait_idx) {
                    continue;
                }
                let Some(re) = self.fallback_regex(fi) else {
                    continue;
                };
                if re.min_len() > max_sym_len
                    || group
                        .iter()
                        .all(|&(_, pos)| normalize(symbols[pos as usize]).len() < re.min_len())
                {
                    continue;
                }
                re.with_matcher(|is_match| {
                    for &(_, pos) in group {
                        let symbol = symbols[pos as usize];
                        let normalized = normalize(symbol);
                        if !normalized.is_empty() && is_match(normalized) {
                            matched.insert(trait_idx);
                            if collect_evidence {
                                Self::push_evidence(&mut evidence, trait_idx, symbol);
                            } else {
                                break;
                            }
                        }
                    }
                });
            }
            // 2. Sweep only the truly ungated fallbacks across the symbol list.
            for &fi_u32 in &self.ungated_fallbacks {
                let fi = fi_u32 as usize;
                let trait_idx = self.regex_fallback_traits[fi];
                if !collect_evidence && matched.contains(&trait_idx) {
                    continue;
                }
                let Some(re) = self.fallback_regex(fi) else {
                    continue;
                };
                if re.min_len() > max_sym_len {
                    continue;
                }
                re.with_matcher(|is_match| {
                    for &symbol in symbols {
                        let normalized = normalize(symbol);
                        if !normalized.is_empty() && is_match(normalized) {
                            matched.insert(trait_idx);
                            if collect_evidence {
                                Self::push_evidence(&mut evidence, trait_idx, symbol);
                            } else {
                                break;
                            }
                        }
                    }
                });
            }
        }

        let evidence: FxHashMap<usize, Vec<Evidence>> = if collect_evidence {
            evidence
                .into_iter()
                .map(|(k, v)| (k, deduplicate_evidence(v)))
                .collect()
        } else {
            FxHashMap::default()
        };

        (matched, evidence)
    }

    /// The verifier for regex trait `trait_idx`, compiled on first use.
    fn trait_regex(&self, trait_idx: usize) -> Option<&Arc<TraitRegex>> {
        let (pattern, slot) = self.trait_regex.get(trait_idx)?.as_ref()?;
        compile_once(slot, || cached_regex(pattern))
    }

    /// Fallback pattern `fi`, compiled on first use.
    fn fallback_regex(&self, fi: usize) -> Option<&ScratchRegex> {
        let pattern = self.regex_fallback_patterns.get(fi)?;
        compile_once(self.regex_fallback_regexes.get(fi)?, || {
            ScratchRegex::new(pattern)
                .inspect_err(|e| tracing::warn!(pattern, error = %e, "symbol fallback pattern failed to compile; skipping"))
                .ok()
        })
    }

    /// Parallel scan: chunks the symbol list across rayon workers and merges
    /// per-chunk (matched, evidence) results. Only used when the symbol set is
    /// large enough to amortize the merge cost.
    pub(super) fn find_matches_parallel_inner(
        &self,
        symbols: &[&str],
        collect_evidence: bool,
    ) -> (FxHashSet<usize>, FxHashMap<usize, Vec<Evidence>>) {
        let chunk_size = (symbols.len() / rayon::current_num_threads().max(1)).max(512);
        let results: Vec<(FxHashSet<usize>, FxHashMap<usize, Vec<Evidence>>)> = symbols
            .par_chunks(chunk_size)
            .map(|chunk| self.find_matches_sequential_inner(chunk, collect_evidence))
            .collect();

        let mut merged_matched: FxHashSet<usize> = FxHashSet::default();
        let mut merged_evidence: FxHashMap<usize, Vec<Evidence>> = FxHashMap::default();
        for (m, e) in results {
            merged_matched.extend(m);
            if collect_evidence {
                for (trait_idx, evs) in e {
                    let entry = merged_evidence.entry(trait_idx).or_default();
                    for ev in evs {
                        if entry.len() >= MAX_EVIDENCE_PER_TRAIT {
                            break;
                        }
                        entry.push(ev);
                    }
                }
            }
        }
        let merged_evidence: FxHashMap<usize, Vec<Evidence>> = if collect_evidence {
            merged_evidence
                .into_iter()
                .map(|(k, v)| (k, deduplicate_evidence(v)))
                .collect()
        } else {
            FxHashMap::default()
        };
        (merged_matched, merged_evidence)
    }

    pub(crate) fn is_symbol_trait(&self, trait_idx: usize) -> bool {
        self.symbol_trait_indices.contains(&trait_idx)
    }
}
