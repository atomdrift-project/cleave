//! Compiled trait regexes, word matching and their process-wide caches.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

impl Engine {
    pub(crate) fn new(re: regex_automata::meta::Regex) -> Engine {
        Engine {
            re,
            id: super::super::regex_scratch::next_regex_id(),
            run: None,
        }
    }

    /// An engine for the pattern `hir` was parsed to, which `re` compiles.
    fn of_hir(re: regex_automata::meta::Regex, hir: &regex_syntax::hir::Hir) -> Engine {
        let mut engine = Engine::new(re);
        engine.run = class_run::ClassRun::of(hir);
        engine
    }

    /// The run to search `input` by in place of the automaton: none for a
    /// search that is anchored or wants its earliest end, which a run does
    /// not answer.
    fn run_for(&self, input: &regex_automata::Input<'_>) -> Option<&class_run::ClassRun> {
        self.run.as_ref().filter(|_| {
            !input.get_earliest() && matches!(input.get_anchored(), regex_automata::Anchored::No)
        })
    }

    /// The leftmost-first match in `input`.
    pub(crate) fn search(
        &self,
        cache: &mut regex_automata::meta::Cache,
        input: &regex_automata::Input<'_>,
    ) -> Option<regex_automata::Match> {
        let Some(run) = self.run_for(input) else {
            return self.re.search_with(cache, input);
        };
        let (start, end) = run.find(input.haystack(), input.get_range())?;
        Some(regex_automata::Match::new(
            regex_automata::PatternID::ZERO,
            regex_automata::Span { start, end },
        ))
    }

    /// Whether the pattern matches anywhere in the span of `haystack`: the
    /// first proof of a match ends the search.
    pub(crate) fn has_match(
        &self,
        cache: &mut regex_automata::meta::Cache,
        haystack: &[u8],
    ) -> bool {
        match &self.run {
            Some(run) => run.find(haystack, 0..haystack.len()).is_some(),
            None => self
                .re
                .search_half_with(cache, &regex_automata::Input::new(haystack).earliest(true))
                .is_some(),
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // The scratch pool keys parked caches by this id; once the engine is
        // gone nothing can take them again, so return their bytes now rather
        // than at the next pressure-driven `clear_parked`.
        super::super::regex_scratch::forget(self.id);
    }
}

/// A compiled trait regex, held as a **single byte-searching engine**.
///
/// `regex_automata` always searches bytes; `unicode` is a parse-time flag, not
/// a second implementation. So one engine serves every haystack and there is no
/// per-search dispatch — [`Self::compile`] picks the syntax config once.
///
/// Byte semantics are the default, matching YARA (yara-x parses every rule with
/// `unicode(false).utf8(false)`): the automata skip UTF-8 sub-automaton
/// expansion, which made Unicode NFAs 5-10x larger and dominated peak RSS. The
/// cost is that `\w`, `.`, `\s` and `\b` are ASCII-only against non-ASCII
/// content — a deliberate trade, and the one YARA rules have
/// always lived with.
#[derive(Debug)]
pub(crate) struct TraitRegex {
    /// The one compiled engine, byte-searching in either syntax mode.
    pub(super) engine: Arc<Engine>,
    /// The source pattern, kept for diagnostics (`as_str` parity).
    pub(super) pattern: Box<str>,
    /// Minimum haystack length that can possibly match — shorter inputs
    /// return without touching the scratch pool, mirroring the facade's
    /// `is_impossible` pre-check (which it performs before its own pool
    /// access; most candidate strings are shorter than most patterns'
    /// literals, so this skips the majority of pool roundtrips). A property
    /// of the pattern, identical for both engines.
    pub(super) min_len: usize,
}

/// Shared meta-engine options: no onepass DFA (capture extraction only —
/// trait evaluation is bounds-only), implicit-only capture states (smaller
/// NFAs), the shared `REGEX_SIZE_LIMIT`, and the tunable lazy-DFA budget.
pub(crate) fn engine_config() -> regex_automata::meta::Config {
    regex_automata::meta::Regex::config()
        .pool_capacity(1) // Searches lease scratch from our shared pool.
        .onepass(false)
        // The full DFA with the automatic prefilter misses byte-mode matches
        // in regex-automata 0.4.18 (for example, a negated bracket class
        // followed by optional whitespace). Use the lazy DFA instead.
        .dfa(false)
        .which_captures(regex_automata::nfa::thompson::WhichCaptures::Implicit)
        .nfa_size_limit(Some(super::super::evaluators::REGEX_SIZE_LIMIT))
        .hybrid_cache_capacity(super::super::evaluators::REGEX_DFA_CACHE_BYTES)
}

impl TraitRegex {
    /// Compile `pattern` into one byte-searching engine.
    ///
    /// Byte semantics first: those automata are far smaller, and non-ASCII
    /// literals still work because `unicode(false)` compiles them to their
    /// UTF-8 bytes. `unicode(true)` is the fallback for the patterns that
    /// genuinely need codepoint semantics — `\p{..}` classes and non-ASCII
    /// ranges, which fail to parse in byte mode — and it also yields a
    /// byte-searching engine, so nothing downstream changes.
    pub(super) fn compile(pattern: &str) -> Option<TraitRegex> {
        // Non-ASCII patterns keep codepoint semantics. Byte mode matches their
        // literals fine (they compile to UTF-8 bytes) but silently stops folding
        // their case under `(?i)`, and the corpus relies on that for
        // impersonation traits — `(?i)…Майкрософт` must still match
        // `майкрософт`. At 69 of 30,817 patterns this is free: one flag at
        // compile time, no runtime branch, no second engine.
        //
        // The `\p{..}`-and-ranges patterns are ASCII *source* but cannot parse
        // in byte mode at all, so they take the same fallback below.
        if pattern.is_ascii()
            && let Some((engine, min_len)) = shared_byte_engine_with_min_len(pattern, false, false)
        {
            return Some(TraitRegex {
                engine,
                pattern: pattern.into(),
                min_len,
            });
        }
        let min_len = regex_syntax::parse(pattern)
            .ok()?
            .properties()
            .minimum_len()
            .unwrap_or(0);
        let engine = Arc::new(Engine::new(compile_codepoint(pattern)?));
        Some(TraitRegex {
            engine,
            pattern: pattern.into(),
            min_len,
        })
    }

    /// Heap footprint of the engine, for the byte-budgeted store.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.engine.re.memory_usage() + self.pattern.len() + std::mem::size_of::<Self>()
    }

    /// Whether the pattern matches anywhere in `haystack`. `earliest(true)`
    /// mirrors the facade's `is_match`: stop at the first proof of a match
    /// instead of running the leftmost-first match to completion.
    pub(crate) fn is_match(&self, haystack: &str) -> bool {
        if haystack.len() < self.min_len {
            return false;
        }
        let engine = &self.engine;
        super::super::regex_scratch::with_cache(engine.id, &engine.re, |cache| {
            engine.has_match(cache, haystack.as_bytes())
        })
    }

    /// [`Self::is_match`] with caller-held scratch (see [`Self::with_scratch`]):
    /// batch callers verify many haystacks against one regex without the
    /// per-call scratch checkout.
    pub(crate) fn is_match_cached(
        &self,
        haystack: &str,
        cache: &mut regex_automata::meta::Cache,
    ) -> bool {
        if haystack.len() < self.min_len {
            return false;
        }
        self.engine.has_match(cache, haystack.as_bytes())
    }

    /// Leftmost-first match, returned as a borrow of `haystack`.
    ///
    /// A byte-mode engine can in principle end a match mid-codepoint (`.` and
    /// negated classes match single bytes), so the span is taken with `get`
    /// rather than indexing: a match that does not land on char boundaries
    /// yields `None` instead of panicking. Pure-ASCII haystacks — nearly all
    /// extracted strings — can never hit that case.
    pub(crate) fn find_str<'v>(&self, haystack: &'v str) -> Option<&'v str> {
        if haystack.len() < self.min_len {
            return None;
        }
        let engine = &self.engine;
        super::super::regex_scratch::with_cache(engine.id, &engine.re, |cache| {
            self.find_str_cached(haystack, cache)
        })
    }

    /// What `is:` judges in `matched`, a match borrowed from `haystack`: the
    /// first capture group when the pattern has one and it took part,
    /// otherwise the whole match (see [`is_subject`]).
    pub(crate) fn is_subject<'h>(&self, haystack: &'h str, matched: &'h str) -> &'h str {
        is_subject(&self.pattern, haystack, matched)
    }

    /// Batch callers keep this engine's scratch storage across independent inputs.
    pub(crate) fn with_scratch<R>(
        &self,
        f: impl FnOnce(&mut regex_automata::meta::Cache) -> R,
    ) -> R {
        super::super::regex_scratch::with_batch_cache(self.engine.id, &self.engine.re, f)
    }

    pub(crate) fn find_str_cached<'v>(
        &self,
        haystack: &'v str,
        cache: &mut regex_automata::meta::Cache,
    ) -> Option<&'v str> {
        if haystack.len() < self.min_len {
            return None;
        }
        self.engine
            .search(cache, &regex_automata::Input::new(haystack))
            .and_then(|m| haystack.get(m.start()..m.end()))
    }

    /// Iterate non-overlapping leftmost-first matches, invoking
    /// `f(start_offset, matched_span)`; `f` returns `false` to stop early.
    /// Iteration protocol (including empty-match advancement) matches the
    /// facade's `find_iter` — both are built on `util::iter::Searcher`.
    ///
    /// Spans are taken with `get`; see [`Self::find_str`] on char boundaries.
    pub(crate) fn for_each_find<'v>(
        &self,
        haystack: &'v str,
        mut f: impl FnMut(usize, &'v str) -> bool,
    ) {
        if haystack.len() < self.min_len {
            return;
        }
        let engine = &self.engine;
        super::super::regex_scratch::with_cache(engine.id, &engine.re, |cache| {
            self.for_each_find_cached(haystack, cache, &mut f)
        });
    }

    pub(crate) fn for_each_find_cached<'v>(
        &self,
        haystack: &'v str,
        cache: &mut regex_automata::meta::Cache,
        mut f: impl FnMut(usize, &'v str) -> bool,
    ) {
        if haystack.len() < self.min_len {
            return;
        }
        let mut it =
            regex_automata::util::iter::Searcher::new(regex_automata::Input::new(haystack));
        loop {
            let m = it.advance(|input| Ok(self.engine.search(cache, input)));
            let Some(m) = m else { return };
            let Some(span) = haystack.get(m.start()..m.end()) else {
                continue;
            };
            if !f(m.start(), span) {
                return;
            }
        }
    }
}

/// Byte-mode compile: byte-level classes (`unicode(false)`) avoid the UTF-8
/// sub-automaton expansion entirely. Nearly every pattern gets this, and it is
/// the semantics YARA itself uses. `None` means the pattern cannot be expressed
/// in byte mode (`\p{..}` classes, non-ASCII ranges) — the signal for
/// [`TraitRegex::compile`] to fall back to [`compile_codepoint`].
pub(crate) fn shared_byte_engine(
    pattern: &str,
    insensitive: bool,
    multiline: bool,
) -> Option<Arc<Engine>> {
    shared_byte_engine_with_min_len(pattern, insensitive, multiline).map(|(engine, _)| engine)
}

fn shared_byte_engine_with_min_len(
    mut pattern: &str,
    mut insensitive: bool,
    mut multiline: bool,
) -> Option<(Arc<Engine>, usize)> {
    // Both matchers add leading flags. Normalize those flags in the cache
    // key, preserving all scoped flags and the order of subsequent overrides.
    loop {
        if let Some(rest) = pattern.strip_prefix("(?i)") {
            insensitive = true;
            pattern = rest;
        } else if let Some(rest) = pattern.strip_prefix("(?m)") {
            multiline = true;
            pattern = rest;
        } else if let Some(rest) = pattern.strip_prefix("(?im)") {
            multiline = true;
            insensitive = true;
            pattern = rest;
        } else {
            break;
        }
    }
    multiline &= memchr::memchr2(b'^', b'$', pattern.as_bytes()).is_some();
    type Key = (Box<str>, bool, bool);
    type Entry = (std::sync::Weak<Engine>, usize);
    type Engines = lru::LruCache<Key, Entry, rustc_hash::FxBuildHasher>;
    static ENGINES: std::sync::LazyLock<parking_lot::Mutex<Engines>> =
        std::sync::LazyLock::new(|| {
            parking_lot::Mutex::new(Engines::with_hasher(REGEX_CACHE_CAP, Default::default()))
        });
    let mut key = (Box::from(pattern), insensitive, multiline);
    let existing = ENGINES
        .lock()
        .peek(&key)
        .and_then(|(weak, min_len)| Some((weak.upgrade()?, *min_len)));
    if let Some(existing) = existing {
        return Some(existing);
    }
    let hir = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .case_insensitive(insensitive)
        .multi_line(multiline)
        .build()
        .parse(pattern)
        .ok()?;
    let min_len = hir.properties().minimum_len().unwrap_or(0);
    // A caret in a negated character class and a literal dollar do not
    // change meaning in multiline mode. Share the byte matcher across both
    // modes whenever the translated expression has no line anchors.
    if multiline && !hir.properties().look_set().contains_anchor_line() {
        key.2 = false;
        let existing = ENGINES
            .lock()
            .peek(&key)
            .and_then(|(weak, min_len)| Some((weak.upgrade()?, *min_len)));
        if let Some(existing) = existing {
            return Some(existing);
        }
    }
    let re = regex_automata::meta::Regex::builder()
        .configure(engine_config().utf8_empty(false))
        .build_from_hir(&hir)
        .ok()?;
    let engine = Arc::new(Engine::of_hir(re, &hir));
    let mut engines = ENGINES.lock();
    if let Some(existing) = engines
        .peek(&key)
        .and_then(|(weak, min_len)| Some((weak.upgrade()?, *min_len)))
    {
        return Some(existing);
    }
    engines.put(key, (Arc::downgrade(&engine), min_len));
    drop(engines);
    Some((engine, min_len))
}

/// The span of `pattern`'s first capture group in the match at `span` of
/// `haystack`, or `None` when the pattern has no capture group or the group
/// took no part in this match.
///
/// This is what `is:` judges when a regex has a group; see [`is_subject`].
/// The search engines discard explicit groups (`WhichCaptures::Implicit`
/// keeps their NFAs small), so a pattern with groups gets a second,
/// capture-tracking engine, built on first use and cached. Only a match that
/// already passed pays for it: the group is read by re-running that match
/// anchored at its own start, with the whole haystack as context so `^`, `$`
/// and `\b` see what the original search saw.
pub(crate) fn first_group_span(
    pattern: &str,
    haystack: &[u8],
    span: std::ops::Range<usize>,
) -> Option<std::ops::Range<usize>> {
    let engine = group_engine(pattern)?;
    let input = regex_automata::Input::new(haystack)
        .range(span)
        .anchored(regex_automata::Anchored::Yes);
    let mut caps = engine.create_captures();
    engine.search_captures(&input, &mut caps);
    caps.get_group(1).map(|group| group.range())
}

/// What `is:` judges in `matched`, a match of `pattern` borrowed from
/// `haystack`: the pattern's first capture group when it has one and the
/// group took part, otherwise the whole match.
pub(crate) fn is_subject<'h>(pattern: &str, haystack: &'h str, matched: &'h str) -> &'h str {
    let start = (matched.as_ptr() as usize).wrapping_sub(haystack.as_ptr() as usize);
    if start
        .checked_add(matched.len())
        .is_none_or(|end| end > haystack.len())
    {
        return matched;
    }
    first_group_span(pattern, haystack.as_bytes(), start..start + matched.len())
        .and_then(|group| haystack.get(group))
        .unwrap_or(matched)
}

/// The capture-tracking engine for `pattern`, compiled with the semantics
/// [`TraitRegex::compile`] picks (bytes for ASCII, codepoints otherwise), or
/// `None` when the pattern has no explicit group or does not compile.
fn group_engine(pattern: &str) -> Option<Arc<regex_automata::meta::Regex>> {
    use std::sync::{LazyLock, RwLock};
    type Engines = rustc_hash::FxHashMap<Box<str>, Option<Arc<regex_automata::meta::Regex>>>;
    static ENGINES: LazyLock<RwLock<Engines>> = LazyLock::new(|| RwLock::new(Engines::default()));
    if let Some(found) = ENGINES.read().ok()?.get(pattern) {
        return found.clone();
    }
    let has_group =
        regex_syntax::parse(pattern).is_ok_and(|hir| hir.properties().explicit_captures_len() > 0);
    let engine = has_group
        .then(|| compile_with_groups(pattern))
        .flatten()
        .map(Arc::new);
    ENGINES
        .write()
        .ok()?
        .entry(pattern.into())
        .or_insert(engine)
        .clone()
}

fn compile_with_groups(pattern: &str) -> Option<regex_automata::meta::Regex> {
    let config = engine_config()
        .which_captures(regex_automata::nfa::thompson::WhichCaptures::All)
        .onepass(true);
    let bytes = regex_automata::util::syntax::Config::new()
        .unicode(false)
        .utf8(false);
    if pattern.is_ascii()
        && let Ok(re) = regex_automata::meta::Regex::builder()
            .configure(config.clone().utf8_empty(false))
            .syntax(bytes)
            .build(pattern)
    {
        return Some(re);
    }
    regex_automata::meta::Regex::builder()
        .configure(config.utf8_empty(true))
        .build(pattern)
        .ok()
}

/// What `is:` judges in a match `m` of the facade regex `re` over `haystack`:
/// its first capture group when it has one and the group took part,
/// otherwise the whole match. See [`is_subject`].
pub(crate) fn facade_is_subject<'h>(
    re: &regex::Regex,
    haystack: &'h str,
    m: regex::Match<'h>,
) -> &'h str {
    if re.captures_len() < 2 {
        return m.as_str();
    }
    re.captures_at(haystack, m.start())
        .and_then(|caps| caps.get(1))
        .map_or(m.as_str(), |group| group.as_str())
}

/// Codepoint-mode compile: exact `regex::Regex::new` semantics. Still searches
/// bytes — only the *parsing* differs — so callers are identical either way.
pub(super) fn compile_codepoint(pattern: &str) -> Option<regex_automata::meta::Regex> {
    regex_automata::meta::Regex::builder()
        .configure(engine_config().utf8_empty(true))
        .build(pattern)
        .ok()
}

/// The engine of a tree-sitter `#match?` pattern, with the semantics of the
/// `regex::bytes::Regex::new` its Rust binding compiles: Unicode classes over
/// arbitrary bytes, and the same program ceiling. Built like every other rule
/// regex, so it leases scratch from the shared pool and carries no one-pass
/// DFA.
///
/// Tree-sitter compiles its own copy of every pattern to evaluate the query;
/// this one prunes queries that cannot match, and one engine serves every
/// query that names the pattern: a folder scan asked for 1,623 engines of 742
/// patterns, 65 MiB where 29 do. Entries are weak, so dropping the last query
/// that uses an engine frees it.
///
/// The 8% of patterns whose programs pass 16 KiB hold most of those bytes,
/// but the queries they prune run past validation's cost fence without them.
pub(crate) fn shared_node_match(pattern: &str) -> Option<Arc<Engine>> {
    type Engines = rustc_hash::FxHashMap<Box<str>, std::sync::Weak<Engine>>;
    static ENGINES: parking_lot::Mutex<Engines> =
        parking_lot::Mutex::new(Engines::with_hasher(rustc_hash::FxBuildHasher));
    let live = |engines: &Engines| engines.get(pattern).and_then(std::sync::Weak::upgrade);

    let held = live(&ENGINES.lock());
    if held.is_some() {
        return held;
    }
    // Compiled outside the lock: queries are built on many threads at once.
    let re = regex_automata::meta::Regex::builder()
        .syntax(regex_automata::util::syntax::Config::new().utf8(false))
        .configure(engine_config().utf8_empty(false))
        .build(pattern)
        .ok()?;
    let engine = Arc::new(Engine::new(re));
    let mut engines = ENGINES.lock();
    if let Some(raced) = live(&engines) {
        return Some(raced);
    }
    // Dead entries are swept as the table doubles, so it tracks live engines.
    if engines.len() == engines.capacity() {
        engines.retain(|_, engine| engine.strong_count() > 0);
    }
    engines.insert(pattern.into(), Arc::downgrade(&engine));
    drop(engines);
    Some(engine)
}

/// Per-thread memo in front of [`REGEX_CACHE`].
///
/// [`cached_regex`] runs once per regex condition per evaluation, and the store
/// behind it is a single `RwLock`. Even the read path is a shared atomic RMW on
/// one cache line, so on a 128-core host the uncontended CAS keeps losing and
/// readers fall through to the futex path. Measured on uruk-hai analyzing one
/// 112 MB PE with a flat profile: 664k of ~1.15M samples in
/// `RwLock::read_contended` and another 337k inside this function, against
/// 7.2k in the actual substring searcher — the pool spent roughly 87% of its
/// cycles arbitrating access to a cache instead of matching bytes.
///
/// A thread re-evaluates the same rule set against member after member, so a
/// small per-thread memo answers nearly every call without touching the global
/// lock. Direct-mapped rather than an LRU: one probe, no recency bookkeeping
/// (the global store already learned that recency updates dominate under
/// contention), and a colliding pattern just replaces the slot. The stored
/// pattern is compared on hit, so a hash collision cannot return the wrong
/// regex — only cost a miss.
///
/// Workers keep weak references so a budget eviction can actually release the engine.
pub(super) const LOCAL_REGEX_SLOTS: usize = 65_536;

thread_local! {
    static LOCAL_REGEX: std::cell::RefCell<Vec<std::sync::Weak<TraitRegex>>> = {
        // An empty Weak has no allocation, so cloning it only fills the slots.
        let empty = std::sync::Weak::new();
        std::cell::RefCell::new(vec![empty; LOCAL_REGEX_SLOTS])
    };
}

/// Direct-mapped slot for `pattern` under `case_insensitive`. The flag is
/// part of the key so [`lazy_regex`] can answer from the memo without first
/// building the `(?i)`-prefixed pattern string.
pub(super) fn local_regex_slot(pattern: &str, case_insensitive: bool) -> usize {
    use std::hash::{Hash, Hasher};
    let mut hasher = rustc_hash::FxHasher::default();
    pattern.hash(&mut hasher);
    case_insensitive.hash(&mut hasher);
    (hasher.finish() as usize) % LOCAL_REGEX_SLOTS
}

/// Look up `pattern` in this thread's memo, verifying the stored key.
pub(super) fn local_regex_get(
    slot: usize,
    pattern: &str,
    case_insensitive: bool,
) -> Option<Arc<TraitRegex>> {
    LOCAL_REGEX.with(|cache| {
        let cache = cache.borrow();
        let regex = cache.get(slot)?.upgrade()?;
        let spelling = if case_insensitive {
            regex.pattern.strip_prefix("(?i)")?
        } else {
            &regex.pattern
        };
        (spelling == pattern).then_some(regex)
    })
}

/// Publish `regex` into this thread's memo, replacing any colliding entry.
pub(super) fn local_regex_put(slot: usize, regex: &Arc<TraitRegex>) {
    LOCAL_REGEX.with(|cache| {
        if let Some(entry) = cache.borrow_mut().get_mut(slot) {
            *entry = Arc::downgrade(regex);
        }
    });
}

#[cfg(test)]
#[test]
fn memo_slot_verifies_the_compiled_pattern_and_flags() -> anyhow::Result<()> {
    use anyhow::Context;

    let regex = Arc::new(TraitRegex::compile("(?i)sample").context("compile test regex")?);
    // Force the requests into the same slot.
    local_regex_put(0, &regex);
    assert!(local_regex_get(0, "sample", false).is_none());
    assert!(local_regex_get(0, "other", true).is_none());
    assert!(local_regex_get(0, "sample", true).is_some());
    assert!(local_regex_get(0, "(?i)sample", false).is_some());
    drop(regex);
    assert!(local_regex_get(0, "sample", true).is_none());
    Ok(())
}

pub(crate) fn cached_regex(pattern: &str) -> Option<Arc<TraitRegex>> {
    // Hottest path: this thread's own memo, no shared state touched at all.
    let slot = local_regex_slot(pattern, false);
    if let Some(arc) = local_regex_get(slot, pattern, false) {
        return Some(arc);
    }
    // Warm path: `peek` under a read lock — it doesn't bump LRU recency, so warm
    // evals never serialize on the write lock (the bytes cache learned this the
    // hard way: `get`'s &mut recency update cost ~25% CPU in lock wait).
    if let Some(arc) = REGEX_CACHE
        .read()
        .ok()
        .and_then(|c| c.peek(pattern).cloned())
    {
        local_regex_put(slot, &arc);
        return Some(arc);
    }
    // Miss: claim the key so racing workers pick up one compile instead of
    // each duplicating it; bounded fallback compiles independently if the
    // claimant is slow (see `compile_claim`).
    static CLAIMS: super::super::compile_claim::ClaimSet =
        super::super::compile_claim::ClaimSet::new();
    let compile_and_put = || {
        let arc = Arc::new(TraitRegex::compile(pattern)?);
        let size = arc.heap_bytes();
        if let Ok(mut cache) = REGEX_CACHE.write() {
            cache.put(pattern.to_string(), Arc::clone(&arc), size);
        }
        Some(arc)
    };
    let kh = super::super::compile_claim::ClaimSet::hash_key(&pattern);
    let compiled = if let Some(_guard) = CLAIMS.try_claim(kh) {
        // Another compiler may have published between our first lookup and
        // claiming the key. Recheck before doing that work again.
        let hit = REGEX_CACHE
            .read()
            .ok()
            .and_then(|c| c.peek(pattern).cloned());
        hit.or_else(compile_and_put)
    } else if let Some(hit) = CLAIMS.wait_for(kh, || {
        REGEX_CACHE
            .read()
            .ok()
            .and_then(|c| c.peek(pattern).cloned())
    }) {
        Some(hit)
    } else {
        compile_and_put()
    };
    if let Some(arc) = compiled.as_ref() {
        local_regex_put(slot, arc);
    }
    compiled
}

/// Occupancy and churn stats for the condition-level `TraitRegex` store, for
/// the end-of-scan cache log: (entries, bytes, inserts, evictions,
/// replacements, budget).
pub(crate) fn regex_store_stats() -> (usize, usize, u64, u64, u64, usize) {
    REGEX_CACHE
        .read()
        .map(|c| {
            (
                c.len(),
                c.bytes(),
                c.inserts(),
                c.evictions(),
                c.replacements(),
                c.budget(),
            )
        })
        .unwrap_or_default()
}

/// Clear the process-global lazy regex cache (see [`cached_regex`]). Shared
/// across all threads; call from a single thread under memory pressure.
pub(crate) fn clear_cached_regex() {
    if let Ok(mut cache) = REGEX_CACHE.write() {
        cache.clear();
    }
}

/// Resolve a `regex:` pattern through [`cached_regex`], applying the `(?i)`
/// prefix for case-insensitivity. This is the **only** place the extracted-
/// string path builds a `regex::Regex`: `word:`/`substr:`/`exact:` are literal
/// matches (see [`word_match_start`]) and never touch the regex engine.
pub(crate) fn lazy_regex(regex: Option<&str>, case_insensitive: bool) -> Option<Arc<TraitRegex>> {
    let raw = regex?;
    if !case_insensitive {
        return cached_regex(raw);
    }
    // Memo on the *raw* pattern plus the flag, so a warm case-insensitive
    // condition never rebuilds its `(?i)`-prefixed key: that `format!` ran
    // once per evaluation of every CI regex condition.
    let slot = local_regex_slot(raw, true);
    if let Some(arc) = local_regex_get(slot, raw, true) {
        return Some(arc);
    }
    let compiled = cached_regex(&format!("(?i){raw}"));
    if let Some(ref arc) = compiled {
        local_regex_put(slot, arc);
    }
    compiled
}

/// Spell the raw matcher's builder flags explicitly for window analysis and
/// Unicode searches. The byte matcher takes the same flags directly.
pub(crate) fn raw_regex_pattern(pattern: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        format!("(?im){pattern}")
    } else {
        format!("(?m){pattern}")
    }
}

/// Shared, lazy, leaked case-sensitive substring searcher per unique needle.
/// `memchr::memmem::Finder` (SIMD + Two-Way + prefilter) is the right tool for
/// a single needle; caching it means we build the searcher once and reuse it
/// across evals instead of rebuilding per call, with no per-condition storage.
pub(crate) fn cached_finder(needle: &str) -> &'static memchr::memmem::Finder<'static> {
    // Thread-local front cache of the leaked `'static` refs. The global map
    // below is one RwLock cache line shared by every worker, probed once per
    // (condition x member) — measured as a hot leaf on member-heavy archives
    // purely from cross-core contention. Needles are a bounded set (the trait
    // corpus), so each thread converges to an uncontended local hit.
    thread_local! {
        static TLS_FINDERS: std::cell::RefCell<
            rustc_hash::FxHashMap<&'static [u8], &'static memchr::memmem::Finder<'static>>,
        > = std::cell::RefCell::new(rustc_hash::FxHashMap::default());
    }
    if let Some(f) = TLS_FINDERS.with(|m| m.borrow().get(needle.as_bytes()).copied()) {
        return f;
    }
    let resolved = cached_finder_shared(needle);
    TLS_FINDERS.with(|m| m.borrow_mut().insert(resolved.needle(), resolved));
    resolved
}

pub(super) fn cached_finder_shared(needle: &str) -> &'static memchr::memmem::Finder<'static> {
    use std::sync::{LazyLock, RwLock};
    // FxHashMap: keyed by the needle string and hit on every eval; SipHash on
    // string keys showed up as a hot frame, FxHash is far cheaper.
    static CACHE: LazyLock<
        RwLock<rustc_hash::FxHashMap<String, &'static memchr::memmem::Finder<'static>>>,
    > = LazyLock::new(|| RwLock::new(rustc_hash::FxHashMap::default()));
    // Hot path is a concurrent read lock; only first build of each needle writes.
    if let Ok(cache) = CACHE.read()
        && let Some(&f) = cache.get(needle)
    {
        return f;
    }
    let finder = memchr::memmem::Finder::new(needle).into_owned();
    if let Ok(mut cache) = CACHE.write() {
        return cache
            .entry(needle.to_string())
            .or_insert_with(|| Box::leak(Box::new(finder)));
    }
    Box::leak(Box::new(finder))
}

/// Shared, lazy, leaked single-pattern ASCII-case-insensitive Aho-Corasick
/// searcher per unique needle. For CI single-needle matching, AC's built-in
/// case folding beats lowercasing the haystack on every eval.
pub(crate) fn cached_ci_searcher(needle: &str) -> Option<&'static aho_corasick::AhoCorasick> {
    // Same thread-local front as `cached_finder` — see the rationale there.
    // Build failures (`None`) are cached too so a bad needle doesn't retry.
    thread_local! {
        static TLS_CI: std::cell::RefCell<
            rustc_hash::FxHashMap<Box<str>, Option<&'static aho_corasick::AhoCorasick>>,
        > = std::cell::RefCell::new(rustc_hash::FxHashMap::default());
    }
    if let Some(hit) = TLS_CI.with(|m| m.borrow().get(needle).copied()) {
        return hit;
    }
    let resolved = cached_ci_searcher_shared(needle);
    TLS_CI.with(|m| m.borrow_mut().insert(Box::from(needle), resolved));
    resolved
}

pub(super) fn cached_ci_searcher_shared(
    needle: &str,
) -> Option<&'static aho_corasick::AhoCorasick> {
    use std::sync::{LazyLock, RwLock};
    static CACHE: LazyLock<
        RwLock<rustc_hash::FxHashMap<String, &'static aho_corasick::AhoCorasick>>,
    > = LazyLock::new(|| RwLock::new(rustc_hash::FxHashMap::default()));
    // Hot path is a concurrent read lock; only first build of each needle writes.
    if let Ok(cache) = CACHE.read()
        && let Some(&ac) = cache.get(needle)
    {
        return Some(ac);
    }
    let ac = aho_corasick::AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build([needle])
        .ok()?;
    if let Ok(mut cache) = CACHE.write() {
        return Some(
            *cache
                .entry(needle.to_string())
                .or_insert_with(|| Box::leak(Box::new(ac))),
        );
    }
    Some(Box::leak(Box::new(ac)))
}

#[inline]
pub(super) fn is_word_byte(b: u8) -> bool {
    // ASCII word chars plus any non-ASCII byte (UTF-8 lead/continuation bytes
    // of multi-byte chars, ~all of which are Unicode word/letter chars). This
    // approximates the regex crate's Unicode-aware `\b` so a `word:` keyword
    // sitting against a non-ASCII letter (`ñeval`) doesn't spuriously match.
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// `\bneedle\b` boundary test at `[start, end)` in `haystack`. A `\b` exists
/// where word-ness *transitions*, which depends on whether the needle's own
/// first/last byte is a word char (so punctuation-edged patterns behave like
/// the regex did), and at text start/end `\b` holds iff the adjacent needle
/// byte is a word char.
#[inline]
pub(super) fn word_boundary_ok(hb: &[u8], nb: &[u8], start: usize, end: usize) -> bool {
    let (Some(&first), Some(&last)) = (nb.first(), nb.last()) else {
        return false;
    };
    let first_word = is_word_byte(first);
    let last_word = is_word_byte(last);
    let left = if start == 0 {
        first_word
    } else {
        is_word_byte(hb[start - 1]) != first_word
    };
    let right = if end == hb.len() {
        last_word
    } else {
        is_word_byte(hb[end]) != last_word
    };
    left && right
}

/// Byte offsets of every `\bneedle\b` match in raw `haystack` bytes, capped at
/// `cap`. The literal-scan equivalent of the `\bneedle\b` regex the raw content
/// matcher used to compile — memmem (or ASCII-case-insensitive Aho-Corasick) for
/// the literal, then the same `\b` boundary rule (`word_boundary_ok`), so it
/// matches what the regex did without building a regex engine. `\bword\b` matches
/// can't overlap (they're bounded by non-word bytes), so the offsets are the same
/// set the regex's `find_iter` would yield.
#[must_use]
pub(crate) fn raw_word_match_offsets(
    haystack: &[u8],
    needle: &str,
    case_insensitive: bool,
    cap: usize,
) -> Vec<usize> {
    let nb = needle.as_bytes();
    let mut out = Vec::new();
    if nb.is_empty() || nb.len() > haystack.len() {
        return out;
    }
    if case_insensitive {
        let Some(ac) = cached_ci_searcher(needle) else {
            return out;
        };
        for m in ac.find_iter(haystack) {
            if word_boundary_ok(haystack, nb, m.start(), m.end()) {
                out.push(m.start());
                if out.len() >= cap {
                    break;
                }
            }
        }
    } else {
        let finder = cached_finder(needle);
        let mut from = 0;
        while let Some(rel) = finder.find(&haystack[from..]) {
            let start = from + rel;
            if word_boundary_ok(haystack, nb, start, start + nb.len()) {
                out.push(start);
                if out.len() >= cap {
                    break;
                }
            }
            from = start + 1;
        }
    }
    out
}

/// Case-sensitive `word:` match using a pre-resolved `Finder`. Returns the byte
/// offset of the first occurrence whose neighbours satisfy `\bneedle\b`.
#[must_use]
pub(crate) fn word_match_cs(
    haystack: &str,
    needle: &str,
    finder: &memchr::memmem::Finder<'static>,
) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    let mut from = 0;
    while let Some(rel) = finder.find(&hb[from..]) {
        let start = from + rel;
        if word_boundary_ok(hb, nb, start, start + nb.len()) {
            return Some(start);
        }
        from = start + 1;
    }
    None
}

/// Case-insensitive `word:` match using a pre-resolved Aho-Corasick searcher.
#[must_use]
pub(crate) fn word_match_ci(
    haystack: &str,
    needle: &str,
    ac: &aho_corasick::AhoCorasick,
) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    ac.find_iter(haystack)
        .find(|m| word_boundary_ok(hb, nb, m.start(), m.end()))
        .map(|m| m.start())
}

/// Literal word-boundary match — the `word:` matcher, **no regex engine**.
/// Resolves the shared searcher then delegates to [`word_match_cs`] /
/// [`word_match_ci`]. Production resolves the searcher once per condition (see
/// `StringMatcher`) and calls those directly; this single-shot convenience is
/// used only by the boundary-semantics unit tests.
#[cfg(test)]
#[must_use]
pub(crate) fn word_match_start(
    haystack: &str,
    needle: &str,
    case_insensitive: bool,
) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    if case_insensitive {
        word_match_ci(haystack, needle, cached_ci_searcher(needle)?)
    } else {
        word_match_cs(haystack, needle, cached_finder(needle))
    }
}
