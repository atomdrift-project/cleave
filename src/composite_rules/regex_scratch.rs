//! Byte-budgeted regex scratch caches: a lock-free per-thread hot slot over a
//! global, sharded parking pool. Both tiers share one process-wide byte budget.
//!
//! The `regex` crate keeps one lazily-created `Cache` per regex *per thread
//! that ever searched with it*, inside a pool owned by the `Regex` — so a
//! process-global LRU of thousands of compiled trait regexes retains
//! `threads × regexes` caches forever. A cache is worst-case O(NFA states)
//! (the PikeVM's sparse sets plus the lazy DFA's eager minimum), which
//! measured in the gigabytes on binary-heavy scans.
//!
//! An earlier revision inverted that ownership into a per-thread byte-budgeted
//! LRU. That bounded memory, but kept creation per *(thread, regex)*: on a
//! 64-thread pool evaluating thousands of trait regexes, `create_cache` alone
//! measured 16% of a JS-heavy scan's CPU, and no per-thread budget helps —
//! each thread's working set is the whole trait corpus, while the
//! *simultaneous* demand for any one regex is a handful of threads.
//!
//! So the pool is global: each thread keeps only a one-entry hot slot (repeat
//! searches with the same regex stay lock-free), and on a regex switch the
//! demoted cache parks in a sharded global pool keyed by regex identity. A
//! thread that needs a regex steals a parked cache before creating one, so
//! live cache count tracks concurrent use, not thread count. Shard locks are
//! held for a hash probe plus a `Vec` push/pop; threads contend only when
//! they switch onto the same shard at the same instant. Nested use of the
//! same regex on one thread — e.g. a `not:` exception evaluated inside a
//! match callback — simply builds a second transient cache for the inner
//! call and keeps the newer one.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use regex_automata::meta;
use rustc_hash::FxBuildHasher;

/// Global pool budget in bytes: 16 MiB per hardware thread, clamped to
/// 256 MiB..=1 GiB on 64-bit hosts (64 MiB on a 32-bit address space, where
/// scratch must not crowd the scanner's working set).
///
/// The caches a budget admits occupy nearly twice its bytes in the heap. It was 32 MiB per thread;
/// 16 cut a 16-thread folder scan's peak from 4.5 GB to 4.0 GB at no cost in
/// time or instructions, and a 16 GB sample corpus ran 1% more instructions
/// (8 MiB: 2.5% more, for another 0.2 GB). An earlier engine measured 16 at
/// ~3.5% wall on a 1.1 GB corpus of large archives, whose caches it dropped
/// were rebuilt on big files; operators who see that set
/// `CLEAVE_REGEX_SCRATCH_MB=32`. An explicit
/// `CLEAVE_REGEX_SCRATCH_MB` (per-thread MiB, times available parallelism) is
/// honored literally.
///
/// The budget follows parallel demand rather than physical RAM, up to the
/// 1 GiB clamp, which a host of more than 64 threads meets. It was 4 GiB,
/// so a 128-thread host had 2 GiB: an 11 GB, 342-file scan there filled it
/// with 58,000 caches for 36,000 regexes and ended holding 7.1 GB. With
/// 1 GiB it ended holding 5.5 GB and averaged 1 GB less resident, for 0.4%
/// more instructions (0.27 M caches built against 0.18 M); 512 MiB held
/// 4.6 GB for 1.6% more. Three quarters of what the pool holds is one cache
/// each for that many regexes, so capping the copies a regex may park
/// ([`PER_REGEX_CAP`]) frees nothing the budget does not: one copy built
/// seventeen times the caches for the same memory.
///
/// Validation gets 16 MiB per thread, and no less than 128 MiB: its fixtures
/// are mostly short, but each lane meets every regex in the corpus. It was
/// once 128 MiB flat, which a 16-thread host spread to 8 MiB per thread. Swept there
/// over the 26,619 fixtures, per-thread MiB against caches built and wall:
/// 8 built 1.48M (58 s), 12 0.99M, 16 0.69M, 24 0.42M, 32 0.30M (all 54 to
/// 55 s). Past 12 the rebuilding no longer shows in the wall time, and each
/// further step only adds resident memory (5.4 GB at 16, 5.9 GB at 32).
fn global_budget_bytes() -> usize {
    static BYTES: OnceLock<(usize, usize)> = OnceLock::new();
    let &(scans, fixtures) = BYTES.get_or_init(|| {
        const MIB: usize = 1024 * 1024;
        const MOST: usize = 1024 * MIB;
        let threads = std::thread::available_parallelism().map_or(8, std::num::NonZero::get);
        match crate::env::parse::<usize>("CLEAVE_REGEX_SCRATCH_MB") {
            Some(mb) => {
                let bytes = mb.saturating_mul(MIB).saturating_mul(threads);
                (bytes, bytes)
            }
            None if usize::BITS >= 64 => {
                let scans = threads.saturating_mul(16 * MIB).clamp(256 * MIB, MOST);
                let fixtures = threads.saturating_mul(16 * MIB).clamp(128 * MIB, scans);
                (scans, fixtures)
            }
            None => (64 * MIB, 64 * MIB),
        }
    });
    if crate::validation_performance::running_fixtures() {
        fixtures
    } else {
        scans
    }
}

/// Allocate a process-unique identity for one compiled regex, used as the
/// scratch-pool key.
pub(crate) fn next_regex_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A cached regex scratch allocation. `size` is refreshed whenever the cache
/// returns from a search, before either the hot slot or global pool retains it.
/// This is deliberately exact: lazy DFAs can grow substantially while staying
/// on one thread, which made the old unmeasured hot tier an unbounded
/// `rayon_threads × cache_size` retention path.
/// Always handled as `Box<Entry>`: `meta::Cache` is a large inline struct,
/// and the hot-slot/pool choreography moves an entry several times per
/// checkout — by-value moves measured as the process's hottest memmove
/// (~8% of total CPU on the 34-archive mix). Boxing makes every move
/// pointer-sized.
struct Entry {
    cache: meta::Cache,
    size: usize,
    /// Returns since checkout-creation; schedules size remeasurement.
    uses: u32,
}

/// Releases a checked-out entry's retained-byte reservation if its search
/// unwinds. Archive member analysis catches panics at its boundary, so without
/// this guard one bad evaluator could leave a phantom reservation behind for
/// the lifetime of the worker.
struct CheckoutReservation<'a> {
    bytes: usize,
    counter: &'a AtomicUsize,
}

impl CheckoutReservation<'_> {
    fn disarm(&mut self) {
        self.bytes = 0;
    }
}

impl Drop for CheckoutReservation<'_> {
    fn drop(&mut self) {
        release_counter(self.counter, self.bytes);
    }
}

/// Shard count for the global pool: enough that a wide rayon pool rarely
/// collides on one lock.
const GLOBAL_SHARDS: usize = 256;

/// Parked caches one regex may hold. Live cache count per regex tracks its
/// peak concurrent use; beyond this cap a returning cache is dropped rather
/// than parked (creation covers the rare wider burst). Capping at 8 dropped
/// warm DFAs whenever >8 server lane threads hit the same common trait regex
/// concurrently (rebuilding >330k caches in an 18-package burst while retained
/// bytes sat below half the global budget); 32 covers typical concurrent lane
/// width while the global byte budget remains the memory ceiling.
const PER_REGEX_CAP: usize = 32;

/// Caches built since the process began.
static BUILT: AtomicU64 = AtomicU64::new(0);

/// Caches built so far, for the end-of-scan statistics.
pub(crate) fn built() -> u64 {
    BUILT.load(Ordering::Relaxed)
}

/// Bytes retained in both cache tiers, including caches temporarily checked
/// out for a search. A checked-out cache keeps its existing reservation; on
/// return only growth or shrinkage adjusts this counter. This avoids two
/// globally-contended atomic updates on every hot-cache search while keeping
/// the retained-memory bound exact after each search.
static CACHED_BYTES: AtomicUsize = AtomicUsize::new(0);

fn reserve_cached(bytes: usize) -> bool {
    let budget = global_budget_bytes();
    let mut used = CACHED_BYTES.load(Ordering::Acquire);
    loop {
        let Some(next) = used.checked_add(bytes) else {
            return false;
        };
        if next > budget {
            return false;
        }
        match CACHED_BYTES.compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => used = actual,
        }
    }
}

// Once the pool is full, make room for the newly used matcher by evicting
// the least recently used parked matcher from its shard. Never evict an
// active checkout or inspect another shard while holding a lock.
fn admit(id: u64, bytes: usize) -> bool {
    if reserve_cached(bytes) {
        return true;
    }
    if bytes > global_budget_bytes() / GLOBAL_SHARDS {
        return false;
    }
    let retired = lock(shard_for(id)).pop_lru();
    if let Some((_, entries)) = retired {
        release_cached(entries.iter().map(|e| e.size).sum());
        reserve_cached(bytes)
    } else {
        false
    }
}

fn release_cached(bytes: usize) {
    release_counter(&CACHED_BYTES, bytes);
}

fn release_counter(counter: &AtomicUsize, bytes: usize) {
    if bytes == 0 {
        return;
    }
    let previous = counter.fetch_sub(bytes, Ordering::AcqRel);
    debug_assert!(previous >= bytes, "regex scratch byte accounting underflow");
}

type Parked = lru::LruCache<u64, smallvec::SmallVec<[Box<Entry>; 1]>, FxBuildHasher>;
type Shard = Mutex<Parked>;

fn shards() -> &'static [Shard; GLOBAL_SHARDS] {
    static SHARDS: OnceLock<[Shard; GLOBAL_SHARDS]> = OnceLock::new();
    SHARDS.get_or_init(|| {
        std::array::from_fn(|_| {
            Mutex::new(lru::LruCache::unbounded_with_hasher(Default::default()))
        })
    })
}

/// Lock a shard, with the standard mutex and not parking_lot's: a contended
/// parking_lot lock yields the processor before it sleeps, and on a busy
/// pool a yield hands the core to whatever else is runnable. Every regex
/// switch takes two of these locks, so sixteen workers spent 4.7% of their
/// time inside that yield on a folder scan; the standard mutex sleeps until
/// it is woken, which halved the scan's involuntary context switches.
fn lock(shard: &Shard) -> MutexGuard<'_, Parked> {
    shard.lock().unwrap_or_else(PoisonError::into_inner)
}

#[allow(clippy::cast_possible_truncation)]
fn shard_for(id: u64) -> &'static Shard {
    &shards()[id as usize % GLOBAL_SHARDS]
}

/// Steal a parked cache for `id`, if any thread left one.
fn global_take(id: u64) -> Option<Box<Entry>> {
    // A checked-out entry keeps its byte reservation, so the common
    // take/search/return path does not bounce the process-wide counter's cache
    // line between every Rayon worker.
    let mut shard = lock(shard_for(id));
    let stack = shard.get_mut(&id)?;
    let entry = stack.pop();
    if stack.is_empty() {
        // Do not leave an empty stack behind: ids are minted per compiled
        // engine, so over a long run the key set only ever grows.
        shard.pop(&id);
    }
    entry
}

/// Maximum byte size of a single cache eligible for the secondary per-thread
/// small-cache ring. Large DFA caches (`> 128 KiB`) still demote immediately
/// to the global pool on regex switch so they can never be pinned across
/// threads.
const SMALL_HOT_MAX_ENTRY_BYTES: usize = 128 * 1024;

/// Maximum aggregate bytes retained in one thread's secondary small-cache ring
/// (`16 threads × 1 MiB = 16 MiB`, ~6% of the 256 MiB global budget).
const SMALL_HOT_MAX_TOTAL_BYTES: usize = 1024 * 1024;

/// Maximum entries retained in one thread's secondary small-cache ring.
const SMALL_HOT_MAX_ENTRIES: usize = 32;

/// Drop parked caches and this thread's hot cache for `id`, releasing their
/// bytes. Called when the
/// engine that owns `id` is dropped: without this, a regex evicted from its
/// budgeted store and later recompiled (under a fresh id) leaves its old parked
/// caches unreachable — nobody holds the dead id — yet still counted against
/// the budget. Over a long run those orphans fill the pool, live regexes then
/// fail `reserve_cached` and churn on cache creation while retained bytes sit
/// pinned at the ceiling.
pub(crate) fn forget(id: u64) {
    // Deallocate outside the shard lock: other threads may be searching
    // unrelated engines in this shard while a retired engine releases bytes.
    let removed = lock(shard_for(id)).pop(&id);
    let parked_bytes = removed
        .as_ref()
        .map_or(0, |stack| stack.iter().map(|e| e.size).sum::<usize>());
    // Engine owners can also be destroyed during TLS teardown, after HOT
    // itself has gone away. try_with keeps that cleanup order harmless.
    let hot_freed = HOT
        .try_with(|slot| {
            let mut slot = slot.try_borrow_mut().ok()?;
            let mut freed = 0usize;
            if slot.id == id
                && let Some(entry) = slot.entry.take()
            {
                freed += entry.size;
            }
            if let Some(pos) = slot.small.iter().position(|(k, _)| *k == id) {
                let (_, entry) = slot.small.swap_remove(pos);
                slot.small_bytes = slot.small_bytes.saturating_sub(entry.size);
                freed += entry.size;
            }
            Some(freed)
        })
        .ok()
        .flatten()
        .unwrap_or(0);
    release_cached(parked_bytes + hot_freed);
}

/// Park an already-reserved cache for other threads. The byte budget was
/// settled by [`finish`] (or retained across checkout); only the per-regex cap
/// can reject it here.
fn global_park(id: u64, entry: Box<Entry>) {
    let size = entry.size;
    let mut shard = lock(shard_for(id));
    let stack = shard.get_or_insert_mut(id, Default::default);
    let parked = stack.len() < PER_REGEX_CAP;
    if parked {
        stack.push(entry);
    }
    drop(shard);
    if !parked {
        release_cached(size);
    }
}

/// Drop the globally parked tier. Thread-local hot slots cannot be reached
/// from an arbitrary pressure-monitor thread, but they are included in the
/// shared budget and are evicted naturally on their next regex switch.
pub(crate) fn clear_parked() {
    let mut freed = 0usize;
    for shard in shards() {
        let mut shard = lock(shard);
        for (_, entries) in shard.iter() {
            freed = freed.saturating_add(entries.iter().map(|entry| entry.size).sum::<usize>());
        }
        shard.clear();
    }
    release_cached(freed);
}

/// How the parked caches divide among regexes: what a scan could save if one
/// regex never held more than one cache.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Duplication {
    /// Regexes with a parked cache, and the caches parked for them.
    pub(crate) regexes: usize,
    pub(crate) caches: usize,
    /// Bytes in every parked cache, and in the largest cache of each regex.
    pub(crate) bytes: usize,
    pub(crate) largest_bytes: usize,
    /// Regexes holding two caches or more, their caches and those caches' bytes.
    pub(crate) shared_regexes: usize,
    pub(crate) shared_caches: usize,
    pub(crate) shared_bytes: usize,
    /// Caches within an eighth of the lazy DFA's capacity: full ones.
    pub(crate) full_caches: usize,
    /// What the parked caches hold when measured now, where `bytes` is what
    /// each held when it was last measured.
    pub(crate) measured_bytes: usize,
}

/// Walk the parked tier and total it by regex. For the end-of-scan statistics:
/// it takes every shard's lock in turn.
pub(crate) fn duplication() -> Duplication {
    let full = super::evaluators::REGEX_DFA_CACHE_BYTES / 8 * 7;
    let mut seen = Duplication::default();
    for shard in shards() {
        for (_, entries) in lock(shard).iter() {
            let bytes: usize = entries.iter().map(|entry| entry.size).sum();
            seen.regexes += 1;
            seen.caches += entries.len();
            seen.bytes += bytes;
            seen.largest_bytes += entries.iter().map(|entry| entry.size).max().unwrap_or(0);
            seen.full_caches += entries.iter().filter(|entry| entry.size >= full).count();
            seen.measured_bytes += entries
                .iter()
                .map(|entry| entry.cache.memory_usage())
                .sum::<usize>();
            if entries.len() > 1 {
                seen.shared_regexes += 1;
                seen.shared_caches += entries.len();
                seen.shared_bytes += bytes;
            }
        }
    }
    seen
}

/// Live retained scratch bytes and the configured process-wide budget.
/// Reading this is one atomic load and is intended for worker heartbeats.
pub(crate) fn usage() -> (usize, usize) {
    (CACHED_BYTES.load(Ordering::Acquire), global_budget_bytes())
}

/// This thread's most recent (regex id, cache) plus a byte-capped ring of
/// recent small caches (`<= 32 KiB`, total `<= 512 KiB/thread`): repeat
/// searches and hot small regexes across traits/symbols stay lock-free without
/// pinning large DFA caches out of the shared global budget.
struct HotSlot {
    id: u64,
    entry: Option<Box<Entry>>,
    small: Vec<(u64, Box<Entry>)>,
    small_bytes: usize,
}

impl HotSlot {
    /// Demote `(id, entry)` into the small-cache ring if it fits the per-entry
    /// cap; returns any entries evicted (or `(id, entry)` itself if too large)
    /// for the caller to park in the global pool outside the TLS borrow.
    fn demote_into_small(
        &mut self,
        id: u64,
        entry: Box<Entry>,
    ) -> smallvec::SmallVec<[(u64, Box<Entry>); 2]> {
        let mut to_park = smallvec::SmallVec::new();
        if entry.size > SMALL_HOT_MAX_ENTRY_BYTES || self.small.iter().any(|(k, _)| *k == id) {
            to_park.push((id, entry));
            return to_park;
        }
        while !self.small.is_empty()
            && (self.small.len() >= SMALL_HOT_MAX_ENTRIES
                || self.small_bytes + entry.size > SMALL_HOT_MAX_TOTAL_BYTES)
        {
            let (ev_id, ev_entry) = self.small.remove(0);
            self.small_bytes = self.small_bytes.saturating_sub(ev_entry.size);
            to_park.push((ev_id, ev_entry));
        }
        self.small_bytes += entry.size;
        self.small.push((id, entry));
        to_park
    }
}

impl Drop for HotSlot {
    fn drop(&mut self) {
        // TLS destruction frees the cache too. Leaving its reservation behind
        // eventually fills the pool with phantom bytes as workers come and go.
        let mut freed = self.entry.take().map_or(0, |entry| entry.size);
        for (_, entry) in self.small.drain(..) {
            freed += entry.size;
        }
        self.small_bytes = 0;
        release_cached(freed);
    }
}

thread_local! {
    static HOT: RefCell<HotSlot> = const {
        RefCell::new(HotSlot {
            id: u64::MAX,
            entry: None,
            small: Vec::new(),
            small_bytes: 0,
        })
    };
}

/// Run `f` with a scratch cache for regex `id`: this thread's hot cache when
/// the id matches, else a cache stolen from the global pool, else a fresh one.
/// The demoted hot cache parks globally so another thread can steal it.
pub(crate) fn with_cache<R>(id: u64, re: &meta::Regex, f: impl FnOnce(&mut meta::Cache) -> R) -> R {
    with_cache_inner(id, re, false, f)
}

/// Lease one regex's scratch storage for a batch of independent searches.
/// Always account for growth when returning a batch, regardless of its length.
pub(crate) fn with_batch_cache<R>(
    id: u64,
    re: &meta::Regex,
    f: impl FnOnce(&mut meta::Cache) -> R,
) -> R {
    with_cache_inner(id, re, true, f)
}

fn with_cache_inner<R>(
    id: u64,
    re: &meta::Regex,
    batch: bool,
    f: impl FnOnce(&mut meta::Cache) -> R,
) -> R {
    // Fast path: repeat use of this thread's most recent regex, or a hit in
    // this thread's byte-capped small-cache ring.
    let (local_hit, to_park) = HOT.with(|h| {
        let mut h = h.borrow_mut();
        if h.id == id
            && let Some(entry) = h.entry.take()
        {
            return (Some(entry), smallvec::SmallVec::new());
        }
        if let Some(pos) = h.small.iter().position(|(k, _)| *k == id) {
            let (_, entry) = h.small.remove(pos);
            h.small_bytes = h.small_bytes.saturating_sub(entry.size);
            let prev = h.entry.take().map(|e| (h.id, e));
            h.id = id;
            let evicted = match prev {
                Some((prev_id, prev_entry)) => h.demote_into_small(prev_id, prev_entry),
                None => smallvec::SmallVec::new(),
            };
            return (Some(entry), evicted);
        }
        let prev = h.entry.take().map(|e| (h.id, e));
        h.id = id;
        let evicted = match prev {
            Some((prev_id, prev_entry)) => h.demote_into_small(prev_id, prev_entry),
            None => smallvec::SmallVec::new(),
        };
        (None, evicted)
    });
    for (ev_id, ev_entry) in to_park {
        global_park(ev_id, ev_entry);
    }
    if let Some(mut entry) = local_hit {
        let mut reservation = CheckoutReservation {
            bytes: entry.size,
            counter: &CACHED_BYTES,
        };
        let result = f(&mut entry.cache);
        reservation.disarm();
        finish(id, entry, true, batch);
        return result;
    }
    // Slow path: steal from the global pool or create a fresh cache.
    let stolen = global_take(id);
    let was_reserved = stolen.is_some();
    let mut entry = stolen.unwrap_or_else(|| {
        BUILT.fetch_add(1, Ordering::Relaxed);
        Box::new(Entry {
            cache: re.create_cache(),
            size: 0,
            uses: 0,
        })
    });
    let mut reservation = CheckoutReservation {
        bytes: if was_reserved { entry.size } else { 0 },
        counter: &CACHED_BYTES,
    };
    let result = f(&mut entry.cache);
    reservation.disarm();
    finish(id, entry, was_reserved, batch);
    result
}

/// Return a finished cache: back into the hot slot when it is still ours and
/// free, otherwise into the global pool (nested/interleaved use of the same
/// regex on one thread built a transient second cache; the newer one wins
/// the slot).
fn finish(id: u64, mut entry: Box<Entry>, was_reserved: bool, batch: bool) {
    let old_size = entry.size;
    // `meta::Cache::memory_usage` walks the cache's internal structures and
    // measured 0.7% of whole-run CPU when taken on every return. A cache only
    // grows meaningfully while the lazy DFA is learning new states, so remeasure
    // on a coarse schedule: every 16th return (plus the first, when `size` is
    // still the insert-time estimate).
    entry.uses = entry.uses.wrapping_add(1);
    let new_size = if batch || entry.uses % 16 == 1 {
        entry.cache.memory_usage()
    } else {
        old_size
    };
    let retained = if was_reserved && new_size > old_size {
        admit(id, new_size - old_size)
    } else if was_reserved {
        if new_size < old_size {
            release_cached(old_size - new_size);
        }
        true
    } else {
        admit(id, new_size)
    };
    if !retained {
        // A previously-reserved cache still owns its old-size reservation when
        // charging growth fails. Release that reservation before dropping it.
        if was_reserved {
            release_cached(old_size);
        }
        return;
    }
    entry.size = new_size;
    let parked = HOT.with(|h| {
        let mut h = h.borrow_mut();
        if h.id == id && h.entry.is_none() {
            h.entry = Some(entry);
            None
        } else {
            Some(entry)
        }
    });
    if let Some(entry) = parked {
        global_park(id, entry);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn engine(pattern: &str) -> meta::Regex {
        meta::Regex::new(pattern).unwrap()
    }

    // Global byte accounting must be measured without unrelated regex tests
    // allocating concurrently. A fresh test process also starts with empty TLS.
    fn isolated_lifetime_test(name: &str) -> bool {
        const CHILD: &str = "CLEAVE_SCRATCH_LIFETIME_TEST_CHILD";
        if std::env::var(CHILD).as_deref() == Ok(name) {
            return false;
        }
        let test = format!("composite_rules::regex_scratch::tests::{name}");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env(CHILD, name)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        true
    }

    #[test]
    fn exiting_thread_releases_hot_scratch_reservation() {
        if isolated_lifetime_test("exiting_thread_releases_hot_scratch_reservation") {
            return;
        }
        assert_eq!(CACHED_BYTES.load(Ordering::Acquire), 0);
        std::thread::spawn(|| {
            let re = meta::Regex::builder()
                .configure(
                    meta::Config::new()
                        .dfa(false)
                        .onepass(false)
                        .backtrack(false),
                )
                .build(r"(?:[A-Za-z0-9_]{1,32}[./:-]){4,16}(?:powershell|cmd|https?)")
                .unwrap();
            with_cache(next_regex_id(), &re, |cache| {
                assert!(
                    re.search_with(cache, &regex_automata::Input::new("abc/def/ghi/jkl/cmd"))
                        .is_some()
                );
            });
            assert!(CACHED_BYTES.load(Ordering::Acquire) > 0);
        })
        .join()
        .unwrap();
        assert_eq!(
            CACHED_BYTES.load(Ordering::Acquire),
            0,
            "thread exit freed the cache but left a phantom reservation",
        );
    }

    #[test]
    fn dropping_raw_regex_reclaims_parked_scratch() {
        if isolated_lifetime_test("dropping_raw_regex_reclaims_parked_scratch") {
            return;
        }
        let re = super::super::evaluators::compile_bytes_regex(
            r"(?:[A-Za-z0-9_]{1,32}[./:-]){4,16}(?:powershell|cmd|https?)",
            false,
        )
        .unwrap();
        assert!(re.is_match(b"abc/def/ghi/jkl/cmd"));
        let id = HOT.with(|hot| {
            let hot = hot.borrow();
            assert!(hot.entry.as_ref().unwrap().size > 0);
            hot.id
        });
        // Switching through enough distinct regexes evicts the original cache
        // out of the per-thread small ring into the global shard for reuse.
        let filler = engine("literal");
        let mut fids = Vec::with_capacity(SMALL_HOT_MAX_ENTRIES + 1);
        for _ in 0..=SMALL_HOT_MAX_ENTRIES {
            let fid = next_regex_id();
            with_cache(fid, &filler, |_| {});
            fids.push(fid);
        }
        assert!(lock(shard_for(id)).contains(&id));
        drop(re);
        assert!(
            !lock(shard_for(id)).contains(&id),
            "the dead engine's ID can never retrieve this parked cache",
        );
        for fid in fids {
            forget(fid);
        }
    }

    #[test]
    fn dropping_raw_regex_reclaims_current_hot_scratch() {
        if isolated_lifetime_test("dropping_raw_regex_reclaims_current_hot_scratch") {
            return;
        }
        let re = super::super::evaluators::compile_bytes_regex(
            r"(?:[A-Za-z0-9_]{1,32}[./:-]){4,16}(?:powershell|cmd|https?)",
            false,
        )
        .unwrap();
        assert!(re.is_match(b"abc/def/ghi/jkl/cmd"));
        assert!(CACHED_BYTES.load(Ordering::Acquire) > 0);
        drop(re);
        assert!(HOT.with(|hot| hot.borrow().entry.is_none()));
        assert_eq!(CACHED_BYTES.load(Ordering::Acquire), 0);
    }

    #[test]
    fn batch_return_accounts_for_growth_on_every_return() {
        let _lock = test_lock();
        let re = engine("[a-z]+[0-9]+");
        let id = next_regex_id();
        for value in ["abc123", "abcdefghijklmnop123456789"] {
            with_batch_cache(id, &re, |cache| {
                assert!(
                    re.search_with(cache, &regex_automata::Input::new(value))
                        .is_some()
                );
            });
            HOT.with(|hot| {
                let hot = hot.borrow();
                assert_eq!(hot.id, id);
                let entry = hot.entry.as_ref().unwrap();
                assert_eq!(entry.size, entry.cache.memory_usage());
            });
        }
        forget(id);
    }

    #[test]
    fn hot_slot_reuses_and_switch_parks_globally() {
        let _lock = test_lock();
        let a = engine("foo[a-z]+");
        let b = engine("bar[0-9]+");
        let (ida, idb) = (next_regex_id(), next_regex_id());
        // Repeat use of one regex, then a switch, then back: every call must
        // see a working cache regardless of which layer supplied it.
        assert!(with_cache(ida, &a, |c| a
            .search_half_with(c, &regex_automata::Input::new("foobar"))
            .is_some()));
        assert!(with_cache(ida, &a, |c| a
            .search_half_with(c, &regex_automata::Input::new("foox"))
            .is_some()));
        assert!(with_cache(idb, &b, |c| b
            .search_half_with(c, &regex_automata::Input::new("bar12"))
            .is_some()));
        assert!(with_cache(ida, &a, |c| a
            .search_half_with(c, &regex_automata::Input::new("fooy"))
            .is_some()));
        // Switching through more than SMALL_HOT_MAX_ENTRIES distinct regexes
        // evicts `idb` from the thread-local small ring into the global pool.
        let filler = engine("baz[0-9]+");
        let mut fids = Vec::with_capacity(SMALL_HOT_MAX_ENTRIES + 1);
        for _ in 0..=SMALL_HOT_MAX_ENTRIES {
            let fid = next_regex_id();
            with_cache(fid, &filler, |c| {
                let _ = filler.search_half_with(c, &regex_automata::Input::new("baz1"));
            });
            fids.push(fid);
        }
        assert!(global_take(idb).is_some());
        for fid in fids {
            forget(fid);
        }
    }

    #[test]
    fn nested_same_regex_use_builds_a_transient_cache() {
        let _lock = test_lock();
        let a = engine("qu+x");
        let id = next_regex_id();
        let hit = with_cache(id, &a, |outer| {
            let outer_hit = a
                .search_half_with(outer, &regex_automata::Input::new("quux"))
                .is_some();
            // Nested call with the hot slot's cache checked out.
            let inner_hit = with_cache(id, &a, |inner| {
                a.search_half_with(inner, &regex_automata::Input::new("qux"))
                    .is_some()
            });
            outer_hit && inner_hit
        });
        assert!(hit);
    }

    #[test]
    fn panicking_hot_search_drops_the_checkout_and_its_reservation() {
        let _lock = test_lock();
        clear_parked();
        HOT.with(|h| {
            if let Some(entry) = h.borrow_mut().entry.take() {
                release_cached(entry.size);
            }
        });
        let re = engine("panic-[a-z]{8,64}");
        let id = next_regex_id();
        let _ = with_cache(id, &re, |cache| {
            re.search_half_with(cache, &regex_automata::Input::new("panic-abcdefgh"))
        });
        let reserved = HOT.with(|h| h.borrow().entry.as_ref().unwrap().size);
        assert!(reserved > 0);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_cache(id, &re, |_cache| panic!("synthetic evaluator panic"));
        }));
        assert!(panic.is_err());
        assert!(HOT.with(|h| h.borrow().entry.is_none()));

        // Verify the reservation guard's accounting against a private counter,
        // not the process-global total that unrelated regex tests legitimately
        // mutate in parallel.
        let counter = AtomicUsize::new(reserved);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _reservation = CheckoutReservation {
                bytes: reserved,
                counter: &counter,
            };
            panic!("synthetic checkout panic");
        }));
        assert!(panic.is_err());
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn parked_cache_preserves_the_hot_cache_reservation() {
        let _lock = test_lock();
        clear_parked();
        HOT.with(|h| {
            if let Some(entry) = h.borrow_mut().entry.take() {
                release_cached(entry.size);
            }
        });
        // Force the lazy hybrid DFA path; simple literal-heavy patterns can
        // complete through a zero-heap strategy and legitimately report a
        // zero-byte cache, which would make this accounting test vacuous.
        let re = meta::Regex::builder()
            .configure(
                meta::Config::new()
                    .dfa(false)
                    .onepass(false)
                    .backtrack(false),
            )
            .build(r"(?:[A-Za-z0-9_]{1,32}[./:-]){4,16}(?:powershell|cmd|https?)")
            .unwrap();
        let id = next_regex_id();
        assert!(with_cache(id, &re, |cache| re
            .search_half_with(
                cache,
                &regex_automata::Input::new("abc/def/ghi/jkl/powershell"),
            )
            .is_some()));
        let hot_bytes = HOT.with(|h| h.borrow().entry.as_ref().unwrap().size);
        assert!(hot_bytes > 0);
        HOT.with(|h| {
            let mut h = h.borrow_mut();
            let entry = h.entry.take().unwrap();
            global_park(h.id, entry);
        });
        let parked = global_take(id).expect("demoted hot cache should be parked");
        assert_eq!(parked.size, hot_bytes);
        // Return the still-reserved entry before clearing it so this test leaves
        // the global accounting balanced.
        global_park(id, parked);
        clear_parked();
    }
}
