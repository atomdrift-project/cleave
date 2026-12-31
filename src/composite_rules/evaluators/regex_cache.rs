//! Global and thread-local regex compilation caches and [`LeanRegex`] search helpers.

use parking_lot::RwLock;
use regex::Regex;
use std::num::NonZeroUsize;
use std::sync::{Arc, OnceLock};

/// Entry limit for the legacy string-regex cache used by lint and auxiliary matchers.
const REGEX_CACHE_MAX_SIZE: usize = 1_024;

/// Per-regex lazy-DFA scratch budget in bytes (`RegexBuilder::dfa_size_limit`,
/// i.e. regex-automata's `hybrid_cache_capacity`). The default is 2 MiB per
/// compiled regex *per thread that searches with it*; scanning one large
/// high-entropy input (a 24 MB Go binary) fills thousands of trait-regex
/// caches to that budget, and because the compiled regexes live in the LRU
/// caches above, the scratch never shrinks — measured at ~4.2 GB live heap of
/// a ~5 GB peak RSS. The lazy DFA is purely an optimization: when its cache is
/// too small it evicts states or the meta engine falls back to another
/// match-equivalent engine, so results are identical by construction — only
/// speed is at stake. 256 KiB measured wall-neutral on the trait corpus at
/// the time; on a corpus (many small text members) it
/// forced measurable PikeVM fallback, and 1 MiB bought −8.5% total CPU for
/// +8% RSS. 2 MiB added RSS without further CPU gain.
pub(crate) const REGEX_DFA_CACHE_BYTES: usize = 1 << 20;

/// Compiled-program ceiling for every rule regex engine, the `regex` facade's
/// default. Validation rejects patterns over it (`validation::patterns`), since
/// at evaluation time they would fail to compile and never match.
pub(crate) const REGEX_SIZE_LIMIT: usize = 10 << 20;

/// Global bounded LRU cache for compiled regex patterns to avoid repeated compilation.
/// Key is (pattern, case_insensitive), value is compiled Regex.
/// Bounded to prevent unbounded memory growth in long-running processes.
static REGEX_CACHE: OnceLock<
    RwLock<lru::LruCache<(String, bool), Regex, rustc_hash::FxBuildHasher>>,
> = OnceLock::new();

const REGEX_CACHE_SIZE: NonZeroUsize = match NonZeroUsize::new(REGEX_CACHE_MAX_SIZE) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

/// Access the global regex cache, initializing it on first call
fn regex_cache() -> &'static RwLock<lru::LruCache<(String, bool), Regex, rustc_hash::FxBuildHasher>>
{
    REGEX_CACHE.get_or_init(|| {
        RwLock::new(lru::LruCache::with_hasher(
            REGEX_CACHE_SIZE,
            rustc_hash::FxBuildHasher,
        ))
    })
}

/// Raw and extracted-string matchers share the compiled engine and scratch pool.
pub(crate) use crate::composite_rules::condition::Engine as LeanRegex;

impl LeanRegex {
    /// Iterate non-overlapping leftmost-first matches over `haystack`, invoking
    /// `f(start, end)` (byte offsets); `f` returns `false` to stop early.
    pub(crate) fn for_each_match(&self, haystack: &[u8], mut f: impl FnMut(usize, usize) -> bool) {
        if haystack.len() < self.min_len {
            return;
        }
        crate::composite_rules::regex_scratch::with_cache(self.id, &self.re, |cache| {
            // `Searcher` reproduces `find_iter`'s exact iteration protocol,
            // including the empty-match advancement rules.
            let mut it =
                regex_automata::util::iter::Searcher::new(regex_automata::Input::new(haystack));
            loop {
                let m = it.advance(|input| Ok(self.search(cache, input)));
                let Some(m) = m else { return };
                if !f(m.start(), m.end()) {
                    return;
                }
            }
        });
    }

    /// Search only `spans` (byte ranges in `haystack`). Offsets passed to `f`
    /// stay haystack-absolute. `Input::span` keeps `\A`/`\b`/`^` relative to
    /// the full haystack, not the window — no second memmem, no new haystack.
    pub(crate) fn for_each_match_spans(
        &self,
        haystack: &[u8],
        spans: &[(usize, usize)],
        mut f: impl FnMut(usize, usize) -> bool,
    ) {
        if haystack.len() < self.min_len
            || !spans
                .iter()
                .any(|&(lo, hi)| lo < hi && hi <= haystack.len() && hi - lo >= self.min_len)
        {
            return;
        }
        crate::composite_rules::regex_scratch::with_cache(self.id, &self.re, |cache| {
            for &(lo, hi) in spans {
                if lo >= hi || hi > haystack.len() || hi - lo < self.min_len {
                    continue;
                }
                let input = regex_automata::Input::new(haystack).span(lo..hi);
                let mut it = regex_automata::util::iter::Searcher::new(input);
                loop {
                    let m = it.advance(|input| Ok(self.search(cache, input)));
                    let Some(m) = m else { break };
                    if !f(m.start(), m.end()) {
                        return;
                    }
                }
            }
        });
    }

    /// Heap footprint of the compiled engine, for the byte-budgeted store.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.re.memory_usage() + std::mem::size_of::<Self>()
    }

    /// Whether the pattern matches anywhere in `haystack`.
    pub(crate) fn is_match(&self, haystack: &[u8]) -> bool {
        if haystack.len() < self.min_len {
            return false;
        }
        crate::composite_rules::regex_scratch::with_cache(self.id, &self.re, |cache| {
            self.has_match(cache, haystack)
        })
    }
}

/// Byte-budgeted LRU cache for ASCII byte-regex engines ([`LeanRegex`]) —
/// matches directly against raw file bytes, skipping UTF-8 validation. Only
/// ASCII callers populate it; callers gate on `can_use_byte_matching` before
/// requesting one.
type BytesRegexCache =
    crate::composite_rules::regex_store::BudgetedStore<(String, bool), LeanRegex>;
static BYTES_REGEX_CACHE: OnceLock<RwLock<BytesRegexCache>> = OnceLock::new();

/// Default entry cap of the raw-bytes store: comfortably above the ~17,000
/// byte-mode trait patterns. The byte budget
/// ([`crate::composite_rules::regex_store::raw_budget_bytes`])
/// is the real bound; this count is a backstop, and it only has to sit above
/// the pattern set to stop being one. At [`REGEX_CACHE_MAX_SIZE`] it sat
/// *below* that set, so a 10 MB bundle evicted and recompiled ~3,100 engines
/// per member and the 510-archive npm corpus 7,344 per run. Raising it costs
/// ~17 MB and removes all of them.
const BYTES_REGEX_CACHE_ENTRIES: NonZeroUsize = match NonZeroUsize::new(65_536) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

/// Access the bytes regex cache.
pub(crate) fn bytes_regex_cache() -> &'static RwLock<BytesRegexCache> {
    BYTES_REGEX_CACHE.get_or_init(|| {
        RwLock::new(crate::composite_rules::regex_store::BudgetedStore::new(
            BYTES_REGEX_CACHE_ENTRIES,
            crate::composite_rules::regex_store::raw_budget_bytes(),
        ))
    })
}

/// Compile an ASCII-only pattern into a lean [`LeanRegex`] for
/// zero-UTF-8-validation matching against raw file bytes. Returns `None` if the
/// pattern uses features both engines reject (e.g. backreferences) — callers must
/// gate on `can_use_byte_matching` first.
/// Thread-local front cache over [`bytes_regex_cache`], keyed by the raw
/// pattern text. The shared store is an RwLock'd LRU probed with an owned
/// `(String, bool)` key — one allocation plus a lock per raw evaluation, on
/// a path that runs once per (text rule x file). Slots hold `Weak` handles so
/// the store's budget still decides what stays compiled: an evicted engine
/// simply misses here and takes the shared path again.
const BYTES_REGEX_TLS_SLOTS: usize = 65_536;

// Most slots stay empty. Keep the direct lookup but pay one pointer per
// empty slot instead of reserving the pattern and engine tuple on every thread.
type BytesRegexTlsSlot = Option<Box<(Box<str>, bool, std::sync::Weak<LeanRegex>)>>;

thread_local! {
    static BYTES_REGEX_TLS: std::cell::RefCell<Vec<BytesRegexTlsSlot>> =
        std::cell::RefCell::new((0..BYTES_REGEX_TLS_SLOTS).map(|_| None).collect());
}

fn bytes_regex_tls_index(pattern: &str, case_insensitive: bool) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    pattern.hash(&mut h);
    case_insensitive.hash(&mut h);
    (h.finish() as usize) % BYTES_REGEX_TLS_SLOTS
}

pub(crate) fn bytes_regex_tls_get(
    pattern: &str,
    case_insensitive: bool,
) -> Option<std::sync::Arc<LeanRegex>> {
    let idx = bytes_regex_tls_index(pattern, case_insensitive);
    BYTES_REGEX_TLS.with(|slots| {
        let slots = slots.borrow();
        let (pat, ci, weak) = slots[idx].as_deref()?;
        if *ci == case_insensitive && &**pat == pattern {
            weak.upgrade()
        } else {
            None
        }
    })
}

pub(crate) fn bytes_regex_tls_put(
    pattern: &str,
    case_insensitive: bool,
    re: &std::sync::Arc<LeanRegex>,
) {
    let idx = bytes_regex_tls_index(pattern, case_insensitive);
    BYTES_REGEX_TLS.with(|slots| {
        slots.borrow_mut()[idx] = Some(Box::new((
            Box::from(pattern),
            case_insensitive,
            std::sync::Arc::downgrade(re),
        )));
    });
}

pub(crate) fn compile_bytes_regex(pattern: &str, case_insensitive: bool) -> Option<Arc<LeanRegex>> {
    if let Some(engine) =
        crate::composite_rules::condition::shared_byte_engine(pattern, case_insensitive, true)
    {
        return Some(engine);
    }
    // Preserve the raw matcher's Unicode fallback, which permits invalid UTF-8
    // in its haystack and treats line anchors as multiline.
    let re = regex_automata::meta::Regex::builder()
        .configure(crate::composite_rules::condition::engine_config().utf8_empty(false))
        .syntax(
            regex_automata::util::syntax::Config::new()
                .case_insensitive(case_insensitive)
                .multi_line(true)
                .utf8(false),
        )
        .build(pattern)
        .ok()?;
    Some(Arc::new(LeanRegex::new(re)))
}

/// Batch-compile `type: raw` / `type: text` regexes into the process-wide byte
/// (or Unicode fallback) regex cache in parallel during server warmup so the
/// first burst of requests skips cold Thompson-NFA construction.
pub(crate) fn warm_raw_regexes(patterns: &[(&str, bool)]) {
    use rayon::prelude::*;
    let mut unique: rustc_hash::FxHashSet<(&str, bool)> =
        rustc_hash::FxHashSet::with_capacity_and_hasher(patterns.len(), Default::default());
    let mut fallback: Vec<String> = Vec::new();
    for &(pat, ci) in patterns {
        if super::symbol_string::can_use_byte_matching(pat) {
            unique.insert((pat, ci));
        } else {
            fallback.push(crate::composite_rules::condition::raw_regex_pattern(
                pat, ci,
            ));
        }
    }
    let cache = bytes_regex_cache();
    let missing: Vec<(&str, bool)> = {
        let guard = cache.read();
        unique
            .into_iter()
            .filter(|&(pat, ci)| guard.peek(&(pat.to_string(), ci)).is_none())
            .collect()
    };
    let compiled: Vec<((String, bool), Arc<LeanRegex>, usize)> = missing
        .into_par_iter()
        .filter_map(|(pat, ci)| {
            let arc = compile_bytes_regex(pat, ci)?;
            let size = arc.heap_bytes();
            Some(((pat.to_string(), ci), arc, size))
        })
        .collect();
    if !compiled.is_empty() {
        let mut guard = cache.write();
        for (key, arc, size) in compiled {
            if guard.peek(&key).is_none() {
                guard.put(key, arc, size);
            }
        }
    }
    if !fallback.is_empty() {
        let refs: Vec<(&str, bool)> = fallback.iter().map(|s| (s.as_str(), false)).collect();
        crate::composite_rules::condition::warm_str_regexes(&refs);
    }
}

/// `(entries, bytes, evictions, budget_bytes)` of the raw-bytes regex store.
pub(crate) fn bytes_regex_store_stats() -> (usize, usize, u64, usize) {
    BYTES_REGEX_CACHE.get().map_or((0, 0, 0, 0), |c| {
        let c = c.read();
        (c.len(), c.bytes(), c.evictions(), c.budget())
    })
}

/// Log compiled-regex store occupancy and churn. `*_evictions` near
/// `*_inserts` means the working set exceeds that store's byte budget and
/// engines recompile per use instead of being reused — the signature of
/// budget thrash on archive scans.
pub(crate) fn log_regex_cache_stats() {
    let uni = REGEX_CACHE.get().map_or(0, |c| c.read().len());
    let (bytes_len, bytes_bytes, bytes_inserts, bytes_evictions, bytes_replacements, bytes_budget) =
        BYTES_REGEX_CACHE.get().map_or((0, 0, 0, 0, 0, 0), |c| {
            let c = c.read();
            (
                c.len(),
                c.bytes(),
                c.inserts(),
                c.evictions(),
                c.replacements(),
                c.budget(),
            )
        });
    let (str_len, str_bytes, str_inserts, str_evictions, str_replacements, str_budget) =
        crate::composite_rules::condition::regex_store_stats();
    let scratch = crate::composite_rules::regex_scratch::duplication();
    let (scratch_bytes, scratch_budget) = crate::composite_rules::regex_scratch::usage();
    tracing::info!(
        retained_mb = scratch_bytes / (1 << 20),
        budget_mb = scratch_budget / (1 << 20),
        parked_regexes = scratch.regexes,
        parked_caches = scratch.caches,
        parked_mb = scratch.bytes / (1 << 20),
        one_each_mb = scratch.largest_bytes / (1 << 20),
        shared_regexes = scratch.shared_regexes,
        shared_caches = scratch.shared_caches,
        shared_mb = scratch.shared_bytes / (1 << 20),
        full_caches = scratch.full_caches,
        measured_mb = scratch.measured_bytes / (1 << 20),
        built = crate::composite_rules::regex_scratch::built(),
        "regex scratch stats"
    );
    tracing::info!(
        legacy_unicode_entries = uni,
        bytes_entries = bytes_len,
        bytes_mb = bytes_bytes / (1 << 20),
        bytes_budget_mb = bytes_budget / (1 << 20),
        bytes_inserts,
        bytes_evictions,
        bytes_replacements,
        str_entries = str_len,
        str_mb = str_bytes / (1 << 20),
        str_budget_mb = str_budget / (1 << 20),
        str_inserts,
        str_evictions,
        str_replacements,
        "regex cache stats"
    );
}

/// Clear the process-global regex caches.
///
/// These caches are shared across all threads and can grow up to
/// `REGEX_CACHE_MAX_SIZE` entries (string mode) and 32,768 (raw-bytes mode;
/// see `BYTES_REGEX_CACHE_ENTRIES`) (compiled `Regex` / `regex::bytes::Regex`
/// values can run several MB apiece for complex patterns, putting the cap in the
/// tens of GB range). Once populated by a diverse pattern set they stay at the
/// cap indefinitely, which is the dominant steady-state leak for long-running
/// workers.
///
/// Call this from a single thread under memory pressure — other workers will
/// simply repopulate entries they still need on their next access.
pub fn clear_regex_caches() {
    if let Some(cache) = REGEX_CACHE.get() {
        cache.write().clear();
    }
    if let Some(cache) = BYTES_REGEX_CACHE.get() {
        cache.write().clear();
    }
    crate::composite_rules::condition::clear_cached_regex();
    crate::composite_rules::regex_scratch::clear_parked();
}

/// Build a regex with optional case insensitivity.
/// Results are cached globally for reuse across files.
pub(crate) fn build_regex(pattern: &str, case_insensitive: bool) -> anyhow::Result<Regex> {
    let cache = regex_cache();
    let key = (pattern.to_string(), case_insensitive);

    // Check cache with read lock using peek (no LRU promotion, no write needed)
    {
        let cache_guard = cache.read();
        if let Some(re) = cache_guard.peek(&key) {
            return Ok(re.clone());
        }
    }

    // Compile outside the lock. Multi-line is enabled so `^` / `$` line-anchor in
    // raw-text mode (source/manifests), matching the per-line semantic of
    // `text exact:`. Strings extracted from binaries contain no `\n`, so the
    // alternate anchors have nothing extra to match — behavior is unchanged there.
    let regex = {
        let mut builder = regex::RegexBuilder::new(pattern);
        builder.case_insensitive(case_insensitive);
        builder.multi_line(true);
        builder.dfa_size_limit(REGEX_DFA_CACHE_BYTES);
        builder.build()?
    };

    // Insert with write lock (LRU will evict oldest if at capacity)
    {
        let mut cache_guard = cache.write();
        cache_guard.put(key, regex.clone());
    }
    Ok(regex)
}
