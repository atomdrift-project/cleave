//! Raw-content regex index: per-file-type regex sets and the gate that runs them.

// Split out of the parent module for size; it shares the parent's namespace.
use super::raw_atoms::{Atoms, Swept};
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::composite_rules::condition::{Engine, shared_byte_engine};

/// Index for regex patterns from `type: raw` conditions.
/// Builds per-file-type RegexSets to avoid running irrelevant patterns.
#[derive(Clone, Default, Debug)]
pub(crate) struct RawContentRegexIndex {
    /// Per-file-type regex sets for targeted matching, each built on first
    /// use (see [`Self::set`])
    pub(super) by_file_type: FxHashMap<RuleFileType, LazyRegexSet>,
    /// Universal patterns that apply to all file types
    pub(super) universal: Option<FileTypeRegexSet>,
    /// Set of all trait indices that have content regex patterns (for quick lookup)
    pub(super) indexed_traits: FxHashSet<usize>,
}

/// One file type's patterns, and the set built from them on first use.
/// Building every type's set up front -- ~131 of them, mostly Aho-Corasick
/// DFAs -- cost ~0.6 CPU-s and ~0.1 s of wall in every process that
/// evaluated a trait, though a file only ever needs its own type's set and
/// its archive family's.
#[derive(Clone, Debug)]
pub(super) struct LazyRegexSet {
    pub(super) patterns: Vec<(String, usize)>,
    pub(super) words: Vec<WordPattern>,
    pub(super) substr: Vec<WordPattern>,
    pub(super) set: OnceLock<Option<FileTypeRegexSet>>,
}

impl LazyRegexSet {
    fn build(&self, file_type: &RuleFileType) -> Option<FileTypeRegexSet> {
        let t = std::time::Instant::now();
        let set = RawContentRegexIndex::build_regex_set(&self.patterns, &self.words, &self.substr);
        tracing::debug!(
            ?file_type,
            patterns = self.patterns.len(),
            words = self.words.len(),
            atoms = self.substr.len(),
            elapsed_ms = t.elapsed().as_millis() as u64,
            "raw-content regex set built"
        );
        set
    }
}

/// Presence set plus reusable atom-hit offsets from one raw-content gate pass.
///
/// Offsets are complete for a trait only when that trait is in `atom_offsets`.
/// Overflowed / no-literal / unrecorded traits are absent — `eval_raw` must
/// full-scan those. Decoded-layer candidate unions must not write offsets
/// (those positions are not in the raw file).
#[derive(Clone, Debug, Default)]
pub(crate) struct RawGateHits {
    pub traits: FxHashSet<usize>,
    pub atom_offsets: FxHashMap<usize, Vec<u32>>,
    /// Indexed traits whose atoms occur in the member's decoded string
    /// layers (base64/xor/… values). `Some` once the decoded sweep ran, even
    /// when nothing decoded; `eval_text` skips its decoded-layer pass for an
    /// indexed trait absent from this set.
    pub decoded_candidates: Option<FxHashSet<usize>>,
    /// Subset of `decoded_candidates` whose mandatory raw-byte atoms were
    /// absent from `binary_data` before the decoded union: `eval_text` can
    /// skip `eval_raw` for their `if:` pattern and scan only decoded strings.
    pub decoded_only_traits: Option<FxHashSet<usize>>,
}

/// Atom starts a trait may record during a gate scan of a small haystack.
/// Hitting the cap drops the trait (common atoms are cheaper as one full
/// `eval_raw` than as hundreds of windows).
/// 2048, up from 64: on overflow the recorder DROPS the trait's offsets, which
/// forces `eval_raw` back to a full-content scan — and a common atom ("curl",
/// "http") overflows precisely in the large members where the full scan is
/// most expensive. Windows are merged after sorting, so a dense atom degrades toward one big
/// window — i.e. toward today's full scan — never past it.
pub(super) const MAX_ATOM_OFFSETS: usize = 2048;

/// Haystack bytes per atom start a trait may record, above
/// [`MAX_ATOM_OFFSETS`]. What a full scan costs grows with the haystack, so
/// the density at which windows stop paying does not depend on its size, and
/// a fixed count is a density that falls as the file grows: on a 22.8 MB
/// bundle 2048 starts is one per 11 KB, 1,344 traits passed it, and their
/// full scans were 12 of the file's 36 CPU-seconds.
const BYTES_PER_ATOM_OFFSET: usize = 1024;

pub(super) struct OffsetRecorder {
    /// `Some(offsets)` holds recorded atom starts; `None` marks an overflowed
    /// trait so both states live in one hash lookup instead of two tables.
    pub(super) map: FxHashMap<usize, Option<Vec<u32>>>,
    /// Offsets a trait may hold before it is dropped.
    cap: usize,
}

impl OffsetRecorder {
    /// A recorder for a haystack of `len` bytes.
    pub(super) fn for_len(len: usize) -> Self {
        Self::with_cap(MAX_ATOM_OFFSETS.max(len / BYTES_PER_ATOM_OFFSET))
    }

    /// A recorder of at most `cap` offsets a trait.
    pub(super) fn with_cap(cap: usize) -> Self {
        Self {
            map: FxHashMap::default(),
            cap,
        }
    }

    /// The most offsets a trait may hold here.
    pub(super) fn cap(&self) -> usize {
        self.cap
    }

    pub(super) fn hit_traits(&mut self, traits: &[usize], offset: u32) -> bool {
        let mut all_overflowed = true;
        for &t in traits {
            if !self.hit(t, offset) {
                all_overflowed = false;
            }
        }
        all_overflowed
    }

    /// Record `offset` for `trait_idx`. Returns `true` if `trait_idx` is now
    /// overflowed and no longer accepts offsets.
    pub(super) fn hit(&mut self, trait_idx: usize, offset: u32) -> bool {
        let slot = self
            .map
            .entry(trait_idx)
            .or_insert_with(|| Some(Vec::new()));
        let Some(offsets) = slot.as_mut() else {
            return true;
        };
        if offsets.last() == Some(&offset) {
            return false;
        }
        if offsets.len() >= self.cap {
            *slot = None;
            return true;
        }
        offsets.push(offset);
        false
    }

    /// Take what `pass` recorded as if it had recorded here, after
    /// everything this holds.
    pub(super) fn absorb(&mut self, pass: Self) {
        use std::collections::hash_map::Entry;
        for (trait_idx, incoming) in pass.map {
            let Some(offsets) = incoming else {
                self.map.insert(trait_idx, None);
                continue;
            };
            if offsets.is_empty() {
                continue;
            }
            match self.map.entry(trait_idx) {
                Entry::Vacant(v) => {
                    if offsets.len() > self.cap {
                        v.insert(None);
                    } else {
                        v.insert(Some(offsets));
                    }
                }
                Entry::Occupied(mut o) => {
                    let Some(existing) = o.get_mut().as_mut() else {
                        continue;
                    };
                    let mut overflowed = false;
                    for offset in offsets {
                        if existing.last() == Some(&offset) {
                            continue;
                        }
                        if existing.len() >= self.cap {
                            overflowed = true;
                            break;
                        }
                        existing.push(offset);
                    }
                    if overflowed {
                        *o.get_mut() = None;
                    }
                }
            }
        }
    }

    pub(super) fn finish(self) -> FxHashMap<usize, Vec<u32>> {
        let mut out = FxHashMap::with_capacity_and_hasher(self.map.len(), Default::default());
        for (trait_idx, slot) in self.map {
            if let Some(mut v) = slot {
                v.sort_unstable();
                v.dedup();
                out.insert(trait_idx, v);
            }
        }
        out
    }
}

pub(super) fn record_mapped(
    rec: &mut OffsetRecorder,
    mapped: &[usize],
    via_patterns: Option<&[Vec<usize>]>,
    offset: u32,
) -> bool {
    if let Some(pattern_to_traits) = via_patterns {
        let mut all_overflowed = true;
        for &pattern_idx in mapped {
            if let Some(traits) = pattern_to_traits.get(pattern_idx)
                && !rec.hit_traits(traits, offset)
            {
                all_overflowed = false;
            }
        }
        all_overflowed
    } else {
        rec.hit_traits(mapped, offset)
    }
}

/// Regex set for a specific file type
#[derive(Clone)]
pub(super) struct FileTypeRegexSet {
    pub(super) pattern_to_traits: Vec<Vec<usize>>,
    /// Original pattern strings for debugging/profiling
    pub(super) patterns: Vec<String>,
    /// Per-pattern verifier regexes, compiled on first atom hit. Eagerly
    /// compiling every raw pattern cost ~300 ms per process start; only
    /// patterns whose literal atoms actually appear in scanned content are
    /// ever needed. A pattern that fails to compile stays `None` (warned
    /// once) — strictly better than the old behavior, where one bad pattern
    /// discarded the whole index.
    pub(super) individual_regexes: Vec<OnceLock<Option<GateRegex>>>,
    /// Individually-compiled regexes for ONLY patterns without extractable
    /// literals (see `no_literal_pass` for why not one `RegexSet`). Parallel
    /// to `no_literal_to_original`; patterns that fail to compile are dropped
    /// from both (warned once at build).
    pub(super) no_literal_regexes: Vec<GateRegex>,
    /// Maps no_literal_regexes index -> original pattern index
    pub(super) no_literal_to_original: Vec<usize>,
    /// Pattern indices that have no extractable literal prefix
    pub(super) patterns_without_literals: Vec<usize>,
    /// Every atom of the set as one automaton, read once a file: the literal
    /// atoms of the patterns above, the words, and the substring atoms of
    /// `type: text` traits. A literal atom makes its patterns candidates for
    /// `individual_regexes`. A word between word boundaries decides its
    /// traits. A substring atom makes its traits candidates with no regex
    /// here to confirm them: the `PikeVM` in `eval_raw` is the authority, and
    /// runs only where the atom is, with no meta-engine compiled per text
    /// pattern (which made `type: text` the RSS hog).
    pub(super) atoms: Option<Atoms>,
}

impl std::fmt::Debug for FileTypeRegexSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileTypeRegexSet")
            .field("pattern_count", &self.patterns.len())
            .field("patterns", &self.patterns)
            .finish()
    }
}

impl FileTypeRegexSet {
    /// Candidate-only counterpart of [`Self::find_matches_classified`]: the
    /// atom sweep and the no-literal patterns, but literal-bucket candidates
    /// map to their traits without the full-content
    /// `verify_literal_candidates` step. Serves the gate's decoded-layer
    /// union, where over-approximation is sound and verification cost is not
    /// worth paying.
    pub(super) fn find_candidates(&self, content: &[u8]) -> FxHashSet<usize> {
        let swept = self.sweep(content);
        let mut out: FxHashSet<usize> = swept
            .literals
            .iter()
            .filter_map(|&pattern_idx| self.pattern_to_traits.get(pattern_idx))
            .flatten()
            .copied()
            .collect();
        out.extend(swept.words);
        out.extend(swept.substr);
        out.extend(self.no_literal_pass(content));
        out
    }

    /// The atoms of the set in `content`.
    fn sweep(&self, content: &[u8]) -> Swept {
        self.atoms
            .as_ref()
            .map(|atoms| atoms.sweep(content))
            .unwrap_or_default()
    }

    /// Merge word / substr / type:raw verify / no-literal / type:text verify
    /// into `(traits, verified)`. Words and type:raw hits are already decided;
    /// substr atom hits are confirmed or dropped by `verify_text_regex_candidates`.
    pub(super) fn assemble_matches(
        &self,
        words: FxHashSet<usize>,
        substr: FxHashSet<usize>,
        literal_candidates: &FxHashSet<usize>,
        no_lit: &FxHashSet<usize>,
        content: &[u8],
    ) -> (FxHashSet<usize>, FxHashSet<usize>) {
        let verified = words;
        let mut traits = verified.clone();
        traits.extend(substr);

        let mut raw_hits = FxHashSet::default();
        self.verify_literal_candidates(literal_candidates, &mut raw_hits, content);
        traits.extend(&raw_hits);
        // type:raw verifiers use `compile_engine_mirrored`, not LeanRegex+(?m).
        // They stay candidates; marking them verified made `eval_raw` skip a
        // disagreeing second scan.

        traits.extend(no_lit);

        (traits, verified)
    }

    /// Find matching traits by literal pre-filtering:
    /// 1. One Aho-Corasick sweep for every atom of the set (see
    ///    [`Atoms`]): literal atoms, words with their byte boundary checks
    ///    (in place of a `\b` regex), and substring atoms.
    /// 2. The individual regexes of the patterns whose literals occur.
    /// 3. The patterns without literals, each on its own (unavoidable).
    pub(super) fn find_matches_classified(
        &self,
        content: &[u8],
    ) -> (FxHashSet<usize>, FxHashSet<usize>) {
        // Sparse snapshots of >64 MiB data files leave their middle as
        // unbacked zero pages. Scan contiguous non-zero spans so we don't burn
        // seconds sweeping hundreds of MiB of zeros.
        const SPARSE_SCAN_THRESHOLD: usize = 64 << 20;
        const ZERO_BLOCK: usize = 64 * 1024;
        if content.len() >= SPARSE_SCAN_THRESHOLD {
            let mut ranges = Vec::new();
            let mut active_start: Option<usize> = None;
            let mut pos = 0usize;
            while pos < content.len() {
                let end = (pos + ZERO_BLOCK).min(content.len());
                let block = &content[pos..end];
                let is_zero = block.len() == ZERO_BLOCK && block.iter().all(|&b| b == 0);
                if is_zero {
                    if let Some(start) = active_start.take() {
                        ranges.push(start..pos);
                    }
                } else if active_start.is_none() {
                    active_start = Some(pos);
                }
                pos = end;
            }
            if let Some(start) = active_start {
                ranges.push(start..content.len());
            }
            if ranges.len() > 1 || ranges.first().is_some_and(|r| r.len() < content.len()) {
                let mut all_traits = FxHashSet::default();
                let mut all_verified = FxHashSet::default();
                for range in ranges {
                    let (t, v) = self.find_matches_classified_dense(&content[range]);
                    all_traits.extend(t);
                    all_verified.extend(v);
                }
                return (all_traits, all_verified);
            }
        }
        self.find_matches_classified_dense(content)
    }

    fn find_matches_classified_dense(
        &self,
        content: &[u8],
    ) -> (FxHashSet<usize>, FxHashSet<usize>) {
        const PARALLEL_MIN_BYTES: usize = 4 << 20;
        // The sweep and the patterns without a literal are independent full
        // scans of the content: side by side on a large one.
        let (swept, no_lit) =
            if content.len() >= PARALLEL_MIN_BYTES && crate::rayon_nest::inner_work_parallel() {
                rayon::join(|| self.sweep(content), || self.no_literal_pass(content))
            } else {
                (self.sweep(content), self.no_literal_pass(content))
            };
        tracing::trace!(
            "Hybrid prefilter: {} literal candidates, {} no-literal patterns",
            swept.literals.len(),
            self.patterns_without_literals.len()
        );
        self.assemble_matches(swept.words, swept.substr, &swept.literals, &no_lit, content)
    }

    /// Same presence semantics as [`Self::find_matches`], but records every
    /// atom start (up to the cap of `rec` per trait) for windowed
    /// `eval_raw`. Serial only — the gate's 3 MiB cap never hits the 4 MiB
    /// parallel join, and chunked AC would need offset rebasing.
    pub(super) fn find_matches_recording(
        &self,
        content: &[u8],
        rec: &mut OffsetRecorder,
    ) -> (FxHashSet<usize>, FxHashSet<usize>) {
        let swept = self
            .atoms
            .as_ref()
            .map(|atoms| atoms.sweep_recording(content, rec, &self.pattern_to_traits))
            .unwrap_or_default();
        let no_lit = self.no_literal_pass(content);
        self.assemble_matches(swept.words, swept.substr, &swept.literals, &no_lit, content)
    }

    /// Minimum content size for chunk-parallel AC sweeps. Below this a single
    /// serial pass wins; above it the slowest pass otherwise runs alone at one
    /// core for the whole blob (container-scope sweeps over tens of MB were a
    /// measured 1-core wall window).
    pub(super) const AC_CHUNK_BYTES: usize = 8 << 20;

    /// Near-equal chunk ranges over `len` bytes, each extended by `overlap`
    /// (= longest pattern − 1): any match starting inside a chunk lies fully
    /// within that chunk's window, so a presence-only union over chunks is
    /// exact.
    pub(super) fn ac_chunk_ranges(len: usize, overlap: usize) -> Vec<(usize, usize)> {
        let chunks = len.div_ceil(Self::AC_CHUNK_BYTES);
        let base = len.div_ceil(chunks);
        (0..chunks)
            .map(|i| {
                let lo = i * base;
                (lo, ((i + 1) * base + overlap).min(len))
            })
            .collect()
    }

    /// One Aho-Corasick pass collecting the mapped indices of every distinct
    /// automaton pattern that occurs in `content`, with early exit once all
    /// patterns have been seen. Serves the hex index, which has an automaton
    /// of its own.
    pub(super) fn ac_first_occurrence_pass(
        ac: Option<&AhoCorasick>,
        index_map: &[Vec<usize>],
        content: &[u8],
    ) -> FxHashSet<usize> {
        let Some(ac) = ac else {
            return FxHashSet::default();
        };
        if content.len() >= 2 * Self::AC_CHUNK_BYTES && crate::rayon_nest::inner_work_parallel() {
            use rayon::prelude::*;
            return Self::ac_chunk_ranges(content.len(), ac.max_pattern_len().saturating_sub(1))
                .par_iter()
                .map(|&(lo, hi)| Self::ac_first_occurrence_serial(ac, index_map, &content[lo..hi]))
                .reduce(FxHashSet::default, |mut a, b| {
                    a.extend(b);
                    a
                });
        }
        Self::ac_first_occurrence_serial(ac, index_map, content)
    }

    pub(super) fn ac_first_occurrence_serial(
        ac: &AhoCorasick,
        index_map: &[Vec<usize>],
        content: &[u8],
    ) -> FxHashSet<usize> {
        let mut out = FxHashSet::default();
        let total = index_map.len();
        let mut seen = vec![0u64; total.div_ceil(64)];
        let mut seen_count = 0usize;
        // Overlapping iteration is required for correctness: `find_iter` is
        // non-overlapping, so when one pattern's match spans another's (e.g.
        // atoms "fs.readdirSync" and ".readdirSync" from different traits),
        // the contained pattern is silently consumed and its traits never
        // marked — which turns the atom gate into a false-negative machine.
        // The per-pattern bitset plus the all-seen early exit keep the extra
        // match volume bounded.
        for mat in ac.find_overlapping_iter(content) {
            let idx = mat.pattern().as_usize();
            let word = &mut seen[idx >> 6];
            let bit = 1u64 << (idx & 63);
            if *word & bit == 0 {
                *word |= bit;
                seen_count += 1;
                if let Some(mapped) = index_map.get(idx) {
                    out.extend(mapped.iter().copied());
                }
                if seen_count == total {
                    break;
                }
            }
        }
        out
    }

    /// Step 2: run individual regexes for candidate patterns, folding their
    /// traits into `matched_traits`. Candidates whose traits are all already
    /// matched are skipped — a work-saving check only; the result is the same
    /// union either way.
    pub(super) fn verify_literal_candidates(
        &self,
        literal_candidates: &FxHashSet<usize>,
        matched_traits: &mut FxHashSet<usize>,
        content: &[u8],
    ) {
        // Each candidate verifies against the WHOLE content, so on a large
        // input every one is a full scan and they add up to a single-threaded
        // tail. They are independent — the already-matched skip below is a
        // work-saving check, not a dependency (the docstring's "same union
        // either way") — so a read-only snapshot of `matched_traits` is a
        // sound basis for it and the verifies can run concurrently.
        const PARALLEL_MIN_BYTES: usize = 1 << 20;
        let verify = |&pattern_idx: &usize| -> Option<&[usize]> {
            let trait_indices = self.pattern_to_traits.get(pattern_idx)?;
            if trait_indices.iter().all(|t| matched_traits.contains(t)) {
                return None;
            }
            // Race-don't-block: concurrent first users each compile and the
            // first `set` wins. `get_or_init` would serialize the pile-up of
            // rayon workers hitting a popular pattern during warmup — the
            // same idled-cores trap the bytes-regex cache documents (its
            // per-key OnceLock experiment raised wall ~35%).
            let pattern = &self.patterns[pattern_idx];
            let regex = compile_once(&self.individual_regexes[pattern_idx], || {
                compile_engine_mirrored(pattern)
                    .inspect_err(|e| tracing::warn!(pattern, error = %e, "raw content pattern failed to compile; skipping"))
                    .ok()
            });
            match regex {
                Some(regex) if regex.is_match(content) => Some(trait_indices),
                _ => None,
            }
        };

        if content.len() >= PARALLEL_MIN_BYTES
            && literal_candidates.len() > 1
            && crate::rayon_nest::inner_work_parallel()
        {
            use rayon::prelude::*;
            let hits: Vec<&[usize]> = literal_candidates.par_iter().filter_map(verify).collect();
            matched_traits.extend(hits.into_iter().flatten().copied());
        } else {
            let hits: Vec<&[usize]> = literal_candidates.iter().filter_map(verify).collect();
            matched_traits.extend(hits.into_iter().flatten().copied());
        }
    }

    /// Step 3: patterns without extractable literals (unavoidable full scans).
    ///
    /// Evaluated per pattern rather than as one multi-pattern `RegexSet`: the
    /// set's `matches()` runs the PikeVM over every byte with all patterns
    /// live (no prefilters, no early exit) and was the dominant leaf on
    /// many-member archives. Individual `Regex::is_match` gives each pattern
    /// the full meta-engine stack — lazy DFA, regex-automata's own inner
    /// literal prefilters (more permissive than our atom extractor) — plus
    /// first-match early exit, and large content fans the patterns across
    /// the pool. Presence-per-pattern semantics are identical.
    pub(super) fn no_literal_pass(&self, content: &[u8]) -> FxHashSet<usize> {
        const PARALLEL_MIN_BYTES: usize = 1 << 20;
        let mut out = FxHashSet::default();
        if self.no_literal_regexes.is_empty() {
            return out;
        }
        let matched: Vec<usize> = if content.len() >= PARALLEL_MIN_BYTES
            && self.no_literal_regexes.len() > 1
            && crate::rayon_nest::inner_work_parallel()
        {
            use rayon::prelude::*;
            self.no_literal_regexes
                .par_iter()
                .zip(self.no_literal_to_original.par_iter())
                .filter_map(|(re, &idx)| re.is_match(content).then_some(idx))
                .collect()
        } else {
            self.no_literal_regexes
                .iter()
                .zip(self.no_literal_to_original.iter())
                .filter_map(|(re, &idx)| re.is_match(content).then_some(idx))
                .collect()
        };
        for original_idx in matched {
            if let Some(trait_indices) = self.pattern_to_traits.get(original_idx) {
                out.extend(trait_indices.iter().copied());
            }
        }
        out
    }
}

/// The value in `slot`, compiling it with `compile` on first use; `None` is a
/// pattern that failed to compile. Race-don't-block: concurrent first users
/// each compile and the first `set` wins (see `verify_literal_candidates`).
pub(super) fn compile_once<T>(
    slot: &OnceLock<Option<T>>,
    compile: impl FnOnce() -> Option<T>,
) -> Option<&T> {
    if slot.get().is_none() {
        let _ = slot.set(compile());
    }
    slot.get().and_then(Option::as_ref)
}

/// Compile a raw-content pattern with the same parse mode the trait engines
/// use (`condition.rs::TraitRegex::compile`): byte-mode classes for ASCII
/// patterns with a codepoint fallback, codepoint mode for non-ASCII patterns.
/// The gate's verifiers must mirror the
/// engine's parse mode or the two diverge — Unicode-mode verifiers here were
/// also the reason gate sweeps ran the PikeVM (Unicode `\b` quits the lazy
/// DFA on non-ASCII bytes) instead of the DFA the engines use.
fn compile_engine_mirrored(pattern: &str) -> Result<GateRegex, regex::Error> {
    const SIZE_LIMIT: usize = 100 * 1024 * 1024;
    if pattern.is_ascii() {
        // The same raw pattern can appear in several file-type indexes and
        // `eval_raw` (which compiles with `multi_line(true)`). Match its
        // multiline mode so both share one automaton and scratch cache.
        if let Some(engine) = shared_byte_engine(pattern, false, true) {
            return Ok(GateRegex::Shared(engine));
        }
        // The index has a larger historical compile budget.
        if let Ok(re) = regex::bytes::RegexBuilder::new(pattern)
            .size_limit(SIZE_LIMIT)
            .multi_line(true)
            .unicode(false)
            .build()
        {
            return Ok(GateRegex::Fallback(re));
        }
    }
    // `\p{..}` classes are ASCII source but only parse in codepoint mode.
    regex::bytes::RegexBuilder::new(pattern)
        .size_limit(SIZE_LIMIT)
        .multi_line(true)
        .build()
        .map(GateRegex::Fallback)
}

#[derive(Clone)]
pub(super) enum GateRegex {
    Shared(Arc<Engine>),
    Fallback(regex::bytes::Regex),
}

impl GateRegex {
    fn is_match(&self, content: &[u8]) -> bool {
        match self {
            Self::Shared(engine) => engine.is_match(content),
            Self::Fallback(regex) => regex.is_match(content),
        }
    }
}

/// A word pattern: the literal word and whether it's case-insensitive
#[derive(Clone, Debug)]
pub(super) struct WordPattern {
    pub(super) word: String,
    pub(super) case_insensitive: bool,
    pub(super) trait_idx: usize,
}

impl RawContentRegexIndex {
    /// Build index from trait definitions (all platforms).
    #[cfg(test)] // non-filtered convenience; production builds go through build_filtered
    pub(crate) fn build(traits: &[TraitDefinition]) -> Self {
        Self::build_filtered(
            &crate::capabilities::mapper::store::RuleStore::new(traits.to_vec(), Vec::new()),
            &[Platform::All],
        )
    }

    /// Build index, keeping only traits whose platform set intersects `platforms`.
    /// Off-platform traits keep their absolute index slot but contribute no patterns.
    pub(crate) fn build_filtered(
        traits: &crate::capabilities::mapper::store::RuleStore,
        platforms: &[Platform],
    ) -> Self {
        // Group patterns by file type
        let mut by_file_type_patterns: FxHashMap<RuleFileType, Vec<(String, usize)>> =
            FxHashMap::default();
        let mut universal_patterns: Vec<(String, usize)> = Vec::new();
        // Word patterns separated for Aho-Corasick batch matching
        let mut by_file_type_words: FxHashMap<RuleFileType, Vec<WordPattern>> =
            FxHashMap::default();
        let mut universal_words: Vec<WordPattern> = Vec::new();
        // Candidate-only substring atoms from `type: text`-on-source regex traits.
        let mut by_file_type_substr: FxHashMap<RuleFileType, Vec<WordPattern>> =
            FxHashMap::default();
        let mut universal_substr: Vec<WordPattern> = Vec::new();

        for (trait_idx, trait_def) in traits.loaded_traits() {
            if !platforms_intersect(&trait_def.platforms, platforms) {
                continue;
            }
            // Extract regex patterns from Content traits
            // Word patterns are routed to a dedicated Aho-Corasick automaton
            match &trait_def.r#if {
                Condition::Raw(RawQuery {
                    regex: Some(regex_str),
                    case_insensitive,
                    ..
                }) => {
                    let pattern = if *case_insensitive {
                        format!("(?i){}", regex_str)
                    } else {
                        regex_str.clone()
                    };
                    // Derived now although the per-type sets that use it are
                    // built lazily: `MatchIndexes::build` saves new derivations
                    // when it finishes, and one first derived later is never saved.
                    if super::super::derivation_memo::prefix_literal(&pattern).is_none() {
                        let _ = super::super::derivation_memo::shared_atom_set(&pattern);
                    }
                    if trait_def.r#for.contains(&RuleFileType::All) {
                        universal_patterns.push((pattern, trait_idx));
                    } else {
                        for ft in &trait_def.r#for {
                            by_file_type_patterns
                                .entry(*ft)
                                .or_default()
                                .push((pattern.clone(), trait_idx));
                        }
                    }
                }
                Condition::Raw(RawQuery {
                    word: Some(word_str),
                    case_insensitive,
                    ..
                }) => {
                    let wp = WordPattern {
                        word: word_str.clone(),
                        case_insensitive: *case_insensitive,
                        trait_idx,
                    };
                    if trait_def.r#for.contains(&RuleFileType::All) {
                        universal_words.push(wp);
                    } else {
                        for ft in &trait_def.r#for {
                            by_file_type_words
                                .entry(*ft)
                                .or_default()
                                .push(WordPattern {
                                    word: word_str.clone(),
                                    case_insensitive: *case_insensitive,
                                    trait_idx,
                                });
                        }
                    }
                }
                // `type: text` on source delegates to `eval_raw` (raw content);
                // gate it via cheap atom prefilters so its PikeVM runs only when an
                // atom is present — but candidate-only, with no compiled verifier
                // (eval_raw verifies). `word:` reuses the boundary-checked word path;
                // `regex:` contributes its mandatory literal (if extractable) to the
                // substring path. A regex with no extractable literal stays unindexed
                // (ungated; eval_raw scans it as before — correctness over speed).
                Condition::Text(TextQuery {
                    word: Some(word_str),
                    case_insensitive,
                    ..
                }) => {
                    let make = || WordPattern {
                        word: word_str.clone(),
                        case_insensitive: *case_insensitive,
                        trait_idx,
                    };
                    if trait_def.r#for.contains(&RuleFileType::All) {
                        universal_words.push(make());
                    } else {
                        for ft in &trait_def.r#for {
                            by_file_type_words.entry(*ft).or_default().push(make());
                        }
                    }
                }
                Condition::Raw(RawQuery {
                    substr: Some(literal),
                    word: None,
                    regex: None,
                    exact: None,
                    case_insensitive,
                    ..
                })
                | Condition::Raw(RawQuery {
                    exact: Some(literal),
                    word: None,
                    regex: None,
                    substr: None,
                    case_insensitive,
                    ..
                })
                // For these literals the candidate test is just a substring
                // search. Masking comments can synthesize whitespace, so those
                // queries still evaluate their masked source directly.
                | Condition::Text(TextQuery {
                    substr: Some(literal),
                    word: None,
                    regex: None,
                    exact: None,
                    exclude_html_comments: false,
                    exclude_comments: false,
                    case_insensitive,
                    ..
                })
                | Condition::Text(TextQuery {
                    exact: Some(literal),
                    word: None,
                    regex: None,
                    substr: None,
                    exclude_html_comments: false,
                    exclude_comments: false,
                    case_insensitive,
                    ..
                }) if literal.len() >= 3
                    && (literal.is_ascii()
                        || (!*case_insensitive && !literal.contains('\u{fffd}'))) =>
                {
                    let pattern = WordPattern {
                        word: literal.clone(),
                        case_insensitive: *case_insensitive,
                        trait_idx,
                    };
                    if trait_def.r#for.contains(&RuleFileType::All) {
                        universal_substr.push(pattern);
                    } else {
                        for ft in &trait_def.r#for {
                            by_file_type_substr
                                .entry(*ft)
                                .or_default()
                                .push(pattern.clone());
                        }
                    }
                }
                Condition::Text(TextQuery {
                    regex: Some(regex_str),
                    case_insensitive,
                    ..
                }) => {
                    let flagged;
                    let lookup = if *case_insensitive {
                        flagged = format!("(?i){regex_str}");
                        flagged.as_str()
                    } else {
                        regex_str.as_str()
                    };
                    let atoms =
                        super::super::derivation_memo::shared_atom_set(lookup).or_else(|| {
                            super::super::derivation_memo::shared_extended_atom_set(lookup)
                        });
                    if let Some(atoms) = atoms {
                        for (literal, atom_ci) in atoms.iter() {
                            let make = || WordPattern {
                                word: literal.clone(),
                                case_insensitive: *case_insensitive || *atom_ci,
                                trait_idx,
                            };
                            if trait_def.r#for.contains(&RuleFileType::All) {
                                universal_substr.push(make());
                            } else {
                                for ft in &trait_def.r#for {
                                    by_file_type_substr.entry(*ft).or_default().push(make());
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Only the universal set is built here; each file type's is built on
        // first use (see `LazyRegexSet`). The indexed traits are exactly those
        // given a pattern, word or atom below, since a set keeps every one.
        let indexed_traits = by_file_type_patterns
            .values()
            .flatten()
            .chain(&universal_patterns)
            .map(|(_, trait_idx)| *trait_idx)
            .chain(
                by_file_type_words
                    .values()
                    .chain(by_file_type_substr.values())
                    .flatten()
                    .chain(&universal_words)
                    .chain(&universal_substr)
                    .map(|wp| wp.trait_idx),
            )
            .collect();
        let file_types: FxHashSet<RuleFileType> = by_file_type_patterns
            .keys()
            .chain(by_file_type_words.keys())
            .chain(by_file_type_substr.keys())
            .copied()
            .collect();
        let by_file_type: FxHashMap<RuleFileType, LazyRegexSet> = file_types
            .into_iter()
            .map(|ft| {
                let lazy = LazyRegexSet {
                    patterns: by_file_type_patterns.remove(&ft).unwrap_or_default(),
                    words: by_file_type_words.remove(&ft).unwrap_or_default(),
                    substr: by_file_type_substr.remove(&ft).unwrap_or_default(),
                    set: OnceLock::new(),
                };
                (ft, lazy)
            })
            .collect();
        let t_universal = std::time::Instant::now();
        let universal =
            Self::build_regex_set(&universal_patterns, &universal_words, &universal_substr);
        tracing::debug!(
            universal_ms = t_universal.elapsed().as_millis() as u64,
            file_types = by_file_type.len(),
            "raw-content regex index built"
        );

        Self {
            by_file_type,
            universal,
            indexed_traits,
        }
    }

    /// `file_type`'s set, built by its first caller; callers that arrive while
    /// it builds wait for it (see [`crate::build_once`]). They used to build a
    /// copy each: a folder scan's workers met their first Java member together
    /// and built its set 60 times.
    pub(super) fn set(&self, file_type: &RuleFileType) -> Option<&FileTypeRegexSet> {
        let lazy = self.by_file_type.get(file_type)?;
        crate::build_once::get_or_build(&lazy.set, || lazy.build(file_type)).as_ref()
    }

    /// Build every file type's set now, across the shared pool. For callers
    /// that will meet every type (see `CapabilityMapper::warm_every_file_type`),
    /// before they fan out: `validate`'s fixtures otherwise queue behind one
    /// lazy build after another. Each type is built here by one worker, so
    /// nothing waits and the builds need no pool of their own.
    pub(crate) fn warm(&self) {
        self.by_file_type.par_iter().for_each(|(file_type, lazy)| {
            if lazy.set.get().is_none() {
                let _ = lazy.set.set(lazy.build(file_type));
            }
        });
    }

    /// Build `file_type`'s set now, ahead of the analysis that will need it.
    pub(crate) fn warm_type(&self, file_type: &RuleFileType) {
        let _ = self.set(file_type);
    }

    pub(super) fn build_regex_set(
        patterns: &[(String, usize)],
        words: &[WordPattern],
        substr: &[WordPattern],
    ) -> Option<FileTypeRegexSet> {
        if patterns.is_empty() && words.is_empty() && substr.is_empty() {
            return None;
        }

        // Group traits by unique pattern to avoid redundancy
        let (pattern_strs, pattern_to_traits) = group_by_key(
            patterns
                .iter()
                .map(|(pattern, idx)| (pattern.clone(), *idx)),
        );

        // Literal atoms for Aho-Corasick pre-filtering, case-sensitive and
        // case-insensitive (lowercased) apart. Prefer a single prefix literal;
        // when absent, fall back to a mandatory any-of atom set so anchored or
        // alternation `type: raw` patterns leave `no_literal_pass` and record
        // atom offsets for windowed `eval_raw`.
        let mut cs_literals = Vec::new();
        let mut ci_literals = Vec::new();
        let mut patterns_without_literals: Vec<usize> = Vec::new();
        for (pattern_idx, pattern) in pattern_strs.iter().enumerate() {
            let atoms = super::super::derivation_memo::shared_atom_set(pattern)
                .or_else(|| super::super::derivation_memo::shared_extended_atom_set(pattern));
            if let Some(atoms) = atoms
                && !atoms.is_empty()
                && atoms.iter().all(|(a, _)| !a.is_empty())
            {
                let pattern_ci = pattern.starts_with("(?i)");
                for (literal, atom_ci) in atoms.iter() {
                    if pattern_ci || *atom_ci {
                        ci_literals.push((literal.to_ascii_lowercase(), pattern_idx));
                    } else {
                        cs_literals.push((literal.clone(), pattern_idx));
                    }
                }
            } else {
                match super::super::derivation_memo::prefix_literal(pattern) {
                    Some(literal) if pattern.starts_with("(?i)") => {
                        ci_literals.push((literal.to_lowercase(), pattern_idx));
                    }
                    Some(literal) => cs_literals.push((literal, pattern_idx)),
                    None => patterns_without_literals.push(pattern_idx),
                }
            }
        }
        // The automaton and the no-literal regexes are independent, and on a
        // single-file run the analysis waits for this set: build them side
        // by side.
        let (atoms, no_literal) = rayon::join(
            || {
                Atoms::build([
                    group_by_key(cs_literals),
                    group_by_key(ci_literals),
                    group_by_case(words, false),
                    group_by_case(words, true),
                    group_by_case(substr, false),
                    group_by_case(substr, true),
                ])
            },
            || {
                // Compiled individually (see `no_literal_pass`): a
                // pattern that fails to compile is dropped with a
                // warning, where one bad pattern in a single RegexSet
                // discarded every no-literal pattern.
                patterns_without_literals
                    .par_iter()
                    .filter_map(|&idx| {
                        let pattern = pattern_strs.get(idx)?;
                        match compile_engine_mirrored(pattern) {
                            Ok(re) => Some((re, idx)),
                            Err(e) => {
                                tracing::warn!(pattern, error = %e, "no-literal pattern failed to compile; skipping");
                                None
                            }
                        }
                    })
                    .collect::<Vec<_>>()
            },
        );
        let (no_literal_regexes, no_literal_to_original): (Vec<GateRegex>, Vec<usize>) =
            no_literal.into_iter().unzip();

        // Verifier regexes compile lazily on first atom hit (see
        // `verify_literal_candidates`); allocate the empty slots.
        let individual_regexes: Vec<OnceLock<Option<GateRegex>>> =
            (0..pattern_strs.len()).map(|_| OnceLock::new()).collect();

        // If there are no regex patterns (only word/substr patterns), build a minimal set
        if pattern_strs.is_empty() {
            return Some(FileTypeRegexSet {
                pattern_to_traits: Vec::new(),
                patterns: Vec::new(),
                individual_regexes: Vec::new(),
                no_literal_regexes: Vec::new(),
                no_literal_to_original: Vec::new(),
                patterns_without_literals: Vec::new(),
                atoms,
            });
        }

        // Pattern validity is no longer checked here. Verifiers compile
        // lazily; an invalid pattern warns and skips itself at eval time
        // instead of (as before) failing this build and silently degrading
        // the ENTIRE raw-content index to empty. Author-grade validation
        // belongs to `cleave validate`.
        Some(FileTypeRegexSet {
            pattern_to_traits,
            patterns: pattern_strs,
            individual_regexes,
            no_literal_regexes,
            no_literal_to_original,
            patterns_without_literals,
            atoms,
        })
    }

    pub(crate) fn has_patterns(&self) -> bool {
        !self.indexed_traits.is_empty()
    }

    /// Check whether a trait is indexed in a compiled regex set.
    pub(crate) fn is_indexed_trait(&self, trait_idx: usize) -> bool {
        self.indexed_traits.contains(&trait_idx)
    }

    /// Find matches using only patterns applicable to the given file type.
    /// Uses Aho-Corasick literal prefix pre-filtering to skip RegexSet when possible.
    ///
    /// The universal set, the file-type set and the archive-family sets are
    /// independent scans over the same bytes whose results are unioned, so on
    /// large content they run concurrently. Each set already fans its own
    /// sub-passes out (see [`FileTypeRegexSet::find_matches`]), but those
    /// fan-outs were serialized behind one another: a container's raw bytes
    /// (hundreds of MB) paid every set's slowest pass end to end.
    #[cfg(test)]
    pub(crate) fn find_matches(
        &self,
        binary_data: &[u8],
        file_type: &RuleFileType,
    ) -> FxHashSet<usize> {
        self.find_matches_classified(binary_data, file_type).0
    }

    pub(super) fn find_matches_classified(
        &self,
        binary_data: &[u8],
        file_type: &RuleFileType,
    ) -> (FxHashSet<usize>, FxHashSet<usize>) {
        const PARALLEL_MIN_BYTES: usize = 4 << 20;

        let sets: Vec<&FileTypeRegexSet> = self
            .universal
            .iter()
            .chain(self.set(file_type))
            .chain(
                archive_family_types(file_type)
                    .iter()
                    .filter_map(|ft| self.set(ft)),
            )
            .collect();

        if binary_data.len() >= PARALLEL_MIN_BYTES
            && sets.len() > 1
            && crate::rayon_nest::inner_work_parallel()
        {
            use rayon::prelude::*;
            return sets
                .par_iter()
                .map(|set| set.find_matches_classified(binary_data))
                .reduce(
                    || (FxHashSet::default(), FxHashSet::default()),
                    |mut a, b| {
                        a.0.extend(b.0);
                        a.1.extend(b.1);
                        a
                    },
                );
        }

        let mut traits = FxHashSet::default();
        let mut verified = FxHashSet::default();
        for set in sets {
            let (t, v) = set.find_matches_classified(binary_data);
            traits.extend(t);
            verified.extend(v);
        }
        (traits, verified)
    }

    /// Like [`Self::find_matches`], optionally recording atom-hit offsets for
    /// source-only windowed `eval_raw`. Presence semantics are identical.
    pub(crate) fn find_matches_detailed(
        &self,
        binary_data: &[u8],
        file_type: &RuleFileType,
        record_offsets: bool,
    ) -> RawGateHits {
        // Windowing is disabled below [`MIN_HAYSTACK_TO_WINDOW`]. Recording
        // every atom occurrence on sub-floor stubs is extra gate work that
        // `eval_raw` would never use. The floor is 256 B so 256 B–1 KiB
        // source members can window bounded regexes.
        if !record_offsets || binary_data.len() < MIN_HAYSTACK_TO_WINDOW {
            let (traits, _) = self.find_matches_classified(binary_data, file_type);
            return RawGateHits {
                traits,
                atom_offsets: FxHashMap::default(),
                decoded_candidates: None,
                decoded_only_traits: None,
            };
        }
        let sets: Vec<&FileTypeRegexSet> = self
            .universal
            .iter()
            .chain(self.set(file_type))
            .chain(
                archive_family_types(file_type)
                    .iter()
                    .filter_map(|ft| self.set(ft)),
            )
            .collect();
        let mut rec = OffsetRecorder::for_len(binary_data.len());
        let mut traits = FxHashSet::default();
        for set in sets {
            let (t, _) = set.find_matches_recording(binary_data, &mut rec);
            traits.extend(t);
        }
        RawGateHits {
            traits,
            atom_offsets: rec.finish(),
            decoded_candidates: None,
            decoded_only_traits: None,
        }
    }

    /// Candidate-only sweep for small secondary haystacks (the decoded string
    /// layers unioned into the gate). Unlike [`Self::find_matches`], the
    /// pattern-bucket literal candidates map straight to their traits without
    /// full-content regex verification — an over-approximation, which is
    /// exactly what a gate union wants (the trait evaluator verifies for
    /// real), and it keeps this pass cheap on decode-heavy members where the
    /// verify step measured as a wall regression.
    pub(crate) fn find_candidates(
        &self,
        content: &[u8],
        file_type: &RuleFileType,
    ) -> FxHashSet<usize> {
        let mut out = FxHashSet::default();
        for set in self.universal.iter().chain(self.set(file_type)).chain(
            archive_family_types(file_type)
                .iter()
                .filter_map(|ft| self.set(ft)),
        ) {
            out.extend(set.find_candidates(content));
        }
        out
    }
}

/// `items` grouped by key: the distinct keys in first-seen order, and each
/// key's values.
fn group_by_key(
    items: impl IntoIterator<Item = (String, usize)>,
) -> (Vec<String>, Vec<Vec<usize>>) {
    let mut keys = Vec::new();
    let mut values: Vec<Vec<usize>> = Vec::new();
    let mut index: FxHashMap<String, usize> = FxHashMap::default();
    for (key, value) in items {
        if let Some(&at) = index.get(&key) {
            values[at].push(value);
        } else {
            index.insert(key.clone(), keys.len());
            keys.push(key);
            values.push(vec![value]);
        }
    }
    (keys, values)
}

/// The words of `patterns` with the given case sensitivity (case-insensitive
/// ones lowercased), grouped to the traits that use each.
fn group_by_case(
    patterns: &[WordPattern],
    case_insensitive: bool,
) -> (Vec<String>, Vec<Vec<usize>>) {
    group_by_key(
        patterns
            .iter()
            .filter(|p| p.case_insensitive == case_insensitive)
            .map(|p| {
                let word = if case_insensitive {
                    p.word.to_lowercase()
                } else {
                    p.word.clone()
                };
                (word, p.trait_idx)
            }),
    )
}

#[cfg(test)]
mod group_tests {
    use super::*;

    #[test]
    fn group_by_key_keeps_first_seen_order() {
        let (keys, values) = group_by_key(
            [("b", 1), ("a", 2), ("b", 3), ("c", 4), ("a", 5)]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v)),
        );
        assert_eq!(keys, ["b", "a", "c"]);
        assert_eq!(values, [vec![1, 3], vec![2, 5], vec![4]]);
    }
}
