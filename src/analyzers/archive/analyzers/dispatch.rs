//! How an archive's members are dispatched: which start first, how many run
//! at once, how much memory the scripts among them may hold together, and in
//! what order their results fold.

use super::{MemoryArchiveMember, member_window_count};
use crate::analyzers::FileType;
use anyhow::Result;
use rayon::prelude::*;

// Member analyses currently on this thread's stack (see
// `ArchiveAnalyzer::member_may_wait`).

/// Members at or above the single-flight wait floor stay on their lane
/// thread in a parallel member window (see `par_filter_fold_members`).
/// How many heavy members one archive analyzes at a time
/// (`CLEAVE_HEAVY_MEMBER_PARALLEL`, default 32; 1 restores the serial walk).
/// Wider is faster on archives of many large bundles, at a modest cost in
/// peak RSS.
pub(super) fn heavy_member_parallelism() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        crate::env::parse::<usize>("CLEAVE_HEAVY_MEMBER_PARALLEL")
            .filter(|&n| n > 0)
            .unwrap_or(32)
    })
}

/// Whether an archive's heavy members start largest-first, native ones ahead
/// of the rest (`CLEAVE_PRIORITY_HEAVY_MEMBERS=0` restores archive order). In
/// archive order a large member near the end of the central directory starts
/// last and runs on alone after the pool has drained: a wheel whose 42 MB
/// extension module is its final member spent its last 5 s on one thread.
pub(super) fn prioritized_heavy_members() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| crate::env::bool_var("CLEAVE_PRIORITY_HEAVY_MEMBERS").unwrap_or(true))
}

/// Native analysis includes a long external disassembly pass. Start those
/// members before source bundles, then prefer larger members in each class.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum MemberDispatch {
    WholeMember(usize),
    // Claim or wait for the member flight off-pool, then enter the source
    // pool inside analyze_extracted_member_with_flight. Entering it earlier
    // would disable safe duplicate waits and repeat identical large bundles.
    SourceAnalysis,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct MemberPriority {
    pub(super) native: bool,
    pub(super) bytes: usize,
    pub(super) dispatch: Option<MemberDispatch>,
    /// The memory the member is expected to hold while analysed, when that is
    /// worth counting ([`source_working_set`]).
    pub(super) working_set: u64,
}

/// The size from which a source member is heavy, half that of any other:
/// a script is parsed, walked and queried, at many times the cost a byte of
/// data is read. A 212 KB Python source was 1.7 s on a light member's one
/// thread, and the last member of its archive to end.
const SOURCE_HEAVY_MIN_BYTES: usize = FLIGHT_WAIT_MIN_BYTES / 2;

pub(super) fn member_priority(member: &MemoryArchiveMember) -> Option<MemberPriority> {
    let heavy_from = if member.file_type.is_source_code() {
        SOURCE_HEAVY_MIN_BYTES
    } else {
        FLIGHT_WAIT_MIN_BYTES
    };
    if member.data.len() < heavy_from {
        return None;
    }
    let native = matches!(member.file_type, FileType::Elf | FileType::Pe);
    let dispatch = if native && member.data.len() >= 16 * 1024 * 1024 {
        native_member_threads()
            .or_else(heavy_member_threads)
            .map(MemberDispatch::WholeMember)
    } else if member.file_type.is_source_code()
        && member.data.len() >= source_leaf_min_bytes()
        && source_early_dispatch()
    {
        source_leaf_threads().map(|_| MemberDispatch::SourceAnalysis)
    } else if member.file_type.is_archive() {
        // An archive fans its own members across the scan pool.
        None
    } else {
        heavy_member_threads().map(MemberDispatch::WholeMember)
    };
    Some(MemberPriority {
        native,
        bytes: member.data.len(),
        dispatch,
        working_set: source_working_set(
            member.file_type.is_source_code(),
            member.data.len() as u64,
        ),
    })
}

/// Bytes of memory a script holds per byte of source while it is analysed:
/// its parse tree above all, the facts read from the tree, its strings and
/// the state of the patterns run over it. Minified JavaScript measured 55.
pub(super) const SOURCE_WORKING_SET_PER_BYTE: u64 = 64;

/// The same for a script too large to be parsed, which holds no tree.
pub(super) const UNPARSED_WORKING_SET_PER_BYTE: u64 = 16;

/// The largest source filefacts parses (its `MAX_AST_FILE_BYTES`).
pub(super) const PARSED_SOURCE_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// The working set expected of a member of `bytes`: nothing unless it is a
/// script, whose analysis holds many times its size.
pub(super) fn source_working_set(script: bool, bytes: u64) -> u64 {
    if !script {
        0
    } else if bytes <= PARSED_SOURCE_MAX_BYTES {
        bytes.saturating_mul(SOURCE_WORKING_SET_PER_BYTE)
    } else {
        bytes.saturating_mul(UNPARSED_WORKING_SET_PER_BYTE)
    }
}

/// The expected working set of the scripts being analysed, process-wide.
pub(super) static SOURCE_WORKING_SET: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// How much script working set the process holds at once: a sixteenth of
/// the machine's memory and 1 GiB at least, or `CLEAVE_SOURCE_WORKING_SET_MB`.
/// Past it a queue starts its other members first and comes back to the
/// script when one it runs has finished. An app bundle's sixteen largest
/// scripts, started together, held 6 GiB between them and filled the pool
/// twice over.
///
/// The budget trades the bundle's peak for its wall time, since its largest
/// scripts are what it ends on. On a 64 GiB host that bundle took 44.5 s and
/// peaked at 11.9 GiB with a tenth of memory, 47.9 s and 9.0 GiB with a
/// sixteenth, 49.8 s and 7.7 GiB with 3 GiB.
pub(super) fn source_working_set_budget() -> u64 {
    const MIB: u64 = 1024 * 1024;
    static BUDGET: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BUDGET.get_or_init(|| {
        crate::env::parse::<u64>("CLEAVE_SOURCE_WORKING_SET_MB")
            .filter(|&mb| mb > 0)
            .map_or_else(
                || (sysmem::total_memory().unwrap_or(0) / 16).max(1024 * MIB),
                |mb| mb.saturating_mul(MIB),
            )
    })
}

/// Run `f` on every member of the ranked queue `indices`, `at_once` at most
/// in flight, each taken when a worker is free to start it. Parallel iterator
/// splitting alone can admit a low-priority half before the second expensive
/// member. Each invocation still belongs to its original index, so callers
/// can deliver results in archive order.
///
/// A member is skipped over, for the next in rank that fits, while its
/// `working_set` would take the process past
/// [`source_working_set_budget`]; a queue running nothing starts its first
/// member whatever it holds. No worker waits for room: the queue comes back
/// to what it skipped each time one of its members finishes.
///
/// One member is one job. A worker that pulled members in a loop was one
/// long job, and a thread waiting on a short join of its own that stole it
/// was held until the queue ran dry, its own member and that member's memory
/// with it.
pub(super) fn for_each_priority_member(
    indices: &[usize],
    at_once: usize,
    working_set: &(dyn Fn(usize) -> u64 + Sync),
    f: impl Fn(usize) + Sync + Send,
) {
    let queue = PriorityQueue {
        state: parking_lot::Mutex::new(QueueState {
            pending: indices.iter().copied().collect(),
            running: 0,
            idle: 0,
        }),
        working_set,
        run: &f,
    };
    let slots = indices.len().min(rayon::current_num_threads()).min(at_once);
    rayon::scope(|scope| {
        for _ in 0..slots {
            scope.spawn(|scope| queue.run_next(scope));
        }
    });
}

pub(super) struct PriorityQueue<'a> {
    state: parking_lot::Mutex<QueueState>,
    working_set: &'a (dyn Fn(usize) -> u64 + Sync),
    run: &'a (dyn Fn(usize) + Sync),
}

pub(super) struct QueueState {
    /// Members not yet started, in rank order.
    pending: std::collections::VecDeque<usize>,
    /// Members being run.
    running: usize,
    /// Slots that found nothing to start and are owed another look.
    idle: usize,
}

impl PriorityQueue<'_> {
    /// Run the first pending member that fits, then give its slot, and the
    /// slots that found nothing since, another turn each.
    fn run_next<'scope>(&'scope self, scope: &rayon::Scope<'scope>) {
        use std::sync::atomic::Ordering;
        let (index, weight) = {
            let mut state = self.state.lock();
            let held = SOURCE_WORKING_SET.load(Ordering::Relaxed);
            let budget = source_working_set_budget();
            let fits = |&index: &usize| {
                let weight = (self.working_set)(index);
                weight == 0 || held.saturating_add(weight) <= budget
            };
            let at = if state.running == 0 {
                (!state.pending.is_empty()).then_some(0)
            } else {
                state.pending.iter().position(fits)
            };
            let Some(index) = at.and_then(|at| state.pending.remove(at)) else {
                if !state.pending.is_empty() {
                    state.idle += 1;
                }
                return;
            };
            state.running += 1;
            let weight = (self.working_set)(index);
            SOURCE_WORKING_SET.fetch_add(weight, Ordering::Relaxed);
            drop(state);
            (index, weight)
        };
        (self.run)(index);
        SOURCE_WORKING_SET.fetch_sub(weight, Ordering::Relaxed);
        let turns = {
            let mut state = self.state.lock();
            state.running -= 1;
            1 + std::mem::take(&mut state.idle)
        };
        for _ in 0..turns {
            scope.spawn(|scope| self.run_next(scope));
        }
    }
}

fn source_early_dispatch() -> bool {
    static EARLY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *EARLY.get_or_init(|| crate::env::flag("CLEAVE_SOURCE_EARLY_DISPATCH"))
}

/// Threads of the pool a heavy member that is no archive is analysed on,
/// apart from the scan pool (`CLEAVE_HEAVY_MEMBER_THREADS`; 0 keeps such
/// members on the scan pool). A heavy member is many joins deep, and on the
/// scan pool each join it waits on steals whatever is nearest, a whole other
/// member as readily as its own work: the DEX and native libraries of a
/// 9,600-member APK each ran 0.6-1.6 s alone and 4.0-4.5 s in the archive,
/// which waited on them. On four threads of their own the same scan took
/// 5.6-5.9 s where it had taken 6.3-6.6 s. A small machine has no cores to
/// spare for threads beside its pool, and a member already on a pool of its
/// own is not moved again.
pub(super) fn heavy_member_threads() -> Option<usize> {
    static ASKED: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    match *ASKED.get_or_init(|| crate::env::parse::<usize>("CLEAVE_HEAVY_MEMBER_THREADS")) {
        Some(threads) => (threads > 0).then_some(threads),
        None => (!crate::rayon_nest::on_isolated_leaf_pool() && rayon::current_num_threads() >= 32)
            .then_some(4),
    }
}

pub(super) fn native_member_threads() -> Option<usize> {
    static THREADS: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *THREADS.get_or_init(|| {
        crate::env::parse::<usize>("CLEAVE_NATIVE_MEMBER_THREADS").filter(|&n| n > 0)
    })
}

pub(super) fn source_leaf_threads() -> Option<usize> {
    static THREADS: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *THREADS
        .get_or_init(|| crate::env::parse::<usize>("CLEAVE_SOURCE_LEAF_THREADS").filter(|&n| n > 0))
}

/// Minimum source member size for the optional private leaf pool. Medium
/// bundles can also spend most of their wall time waiting on unrelated work
/// stolen by nested joins; allow measuring that boundary independently of
/// the number of workers in the private pool.
pub(super) fn source_leaf_min_bytes() -> usize {
    static MIN: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MIN.get_or_init(|| {
        crate::env::parse::<usize>("CLEAVE_SOURCE_LEAF_MIN_KB")
            .filter(|&kb| kb > 0)
            .unwrap_or(4096)
            .saturating_mul(1024)
    })
}

/// Run `f` on every member of the ranked queue `indices`: those `dispatch`
/// names on threads outside the scan pool, `at_once` at most in flight, and
/// the rest across the pool ([`for_each_priority_member`]). A member that
/// waited for a free scan worker started behind every light member queued
/// before it, and it is the heavy ones the archive ends on. Each invocation
/// still belongs to its original index.
///
/// The members apart are held to [`source_working_set_budget`] as the pooled
/// ones are: one that does not fit is passed over for the next in rank that
/// does, and a queue running nothing starts its first member whatever it
/// holds.
pub(super) fn for_each_heavy_member(
    indices: &[usize],
    at_once: usize,
    dispatch: impl Fn(usize) -> Option<MemberDispatch> + Sync,
    working_set: &(dyn Fn(usize) -> u64 + Sync),
    f: impl Fn(usize) + Sync + Send,
) {
    let (apart, pooled): (Vec<usize>, Vec<usize>) = indices
        .iter()
        .partition(|&&index| dispatch(index).is_some());
    if apart.is_empty() {
        for_each_priority_member(indices, at_once, working_set, f);
        return;
    }
    let slots = apart.len().min(at_once);
    let queue = ApartQueue {
        state: std::sync::Mutex::new(ApartState {
            pending: apart.into(),
            running: 0,
        }),
        finished: std::sync::Condvar::new(),
        working_set,
    };
    std::thread::scope(|scope| {
        for _ in 0..slots {
            scope.spawn(|| {
                while let Some((index, weight)) = queue.take() {
                    match dispatch(index) {
                        Some(MemberDispatch::WholeMember(threads)) => {
                            crate::rayon_nest::with_isolated_leaf_pool(threads, || f(index));
                        }
                        Some(MemberDispatch::SourceAnalysis) | None => f(index),
                    }
                    queue.finish(weight);
                }
            });
        }
        for_each_priority_member(&pooled, at_once, working_set, &f);
    });
}

/// Run `f` for each of `light`, members of a container nested `depth` deep,
/// on a solo pool, `crew` of them at a time while pools are free, and
/// `beside` on this thread meanwhile.
///
/// The crew are threads of this call because `f` borrows from it; each only
/// hands a member to a pool and sleeps until it is done. A member no thread
/// could be had for is analysed here.
pub(super) fn for_each_solo(
    light: &[usize],
    depth: usize,
    crew: usize,
    f: &(dyn Fn(usize) + Sync),
    beside: impl FnOnce(),
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let take = || light.get(next.fetch_add(1, Ordering::Relaxed)).copied();
    std::thread::scope(|scope| {
        for _ in 0..crew {
            let hand_over = || {
                while let Some(index) = take() {
                    crate::rayon_nest::on_solo_pool(depth, || f(index));
                }
            };
            let spawned = std::thread::Builder::new()
                .name("member-crew".into())
                .spawn_scoped(scope, hand_over);
            if let Err(error) = spawned {
                tracing::debug!(%error, "no thread for a member crew");
                break;
            }
        }
        beside();
    });
    while let Some(index) = take() {
        f(index);
    }
}

/// The members [`for_each_heavy_member`] runs apart from the scan pool.
struct ApartQueue<'a> {
    state: std::sync::Mutex<ApartState>,
    /// Signalled as each member finishes.
    finished: std::sync::Condvar,
    working_set: &'a (dyn Fn(usize) -> u64 + Sync),
}

struct ApartState {
    /// Members not yet started, in rank order.
    pending: std::collections::VecDeque<usize>,
    /// Members being run.
    running: usize,
}

impl ApartQueue<'_> {
    /// The next member to run and the memory counted for it, once one fits;
    /// `None` when none is left.
    fn take(&self) -> Option<(usize, u64)> {
        use std::sync::atomic::Ordering;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if state.pending.is_empty() {
                return None;
            }
            let held = SOURCE_WORKING_SET.load(Ordering::Relaxed);
            let budget = source_working_set_budget();
            let fits = |&index: &usize| {
                let weight = (self.working_set)(index);
                weight == 0 || held.saturating_add(weight) <= budget
            };
            let at = if state.running == 0 {
                Some(0)
            } else {
                state.pending.iter().position(fits)
            };
            if let Some(index) = at.and_then(|at| state.pending.remove(at)) {
                state.running += 1;
                let weight = (self.working_set)(index);
                SOURCE_WORKING_SET.fetch_add(weight, Ordering::Relaxed);
                return Some((index, weight));
            }
            // Members of this queue are running, so one will finish.
            state = self
                .finished
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn finish(&self, weight: u64) {
        SOURCE_WORKING_SET.fetch_sub(weight, std::sync::atomic::Ordering::Relaxed);
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .running -= 1;
        self.finished.notify_all();
    }
}

/// Smallest member a busy single-flight is worth waiting for; smaller
/// duplicates are analyzed independently.
pub(super) const FLIGHT_WAIT_MIN_BYTES: usize = 256 << 10;

/// How many heavy members a serial walk analyses ahead of archive order. Each
/// one's report is held until the walk reaches its place.
pub(super) const SERIAL_HEAVY_FIRST: usize = 8;

/// The priority of a member on disk, known only by its size and whether it
/// is named like a script.
pub(super) fn disk_member_priority(bytes: u64, script: bool) -> Option<MemberPriority> {
    let working_set = source_working_set(script, bytes);
    let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
    (bytes >= FLIGHT_WAIT_MIN_BYTES).then_some(MemberPriority {
        native: false,
        bytes,
        dispatch: None,
        working_set,
    })
}
thread_local! {
    pub(super) static MEMBER_ANALYSIS_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Retain the caller's bounded Rayon ownership while providing stack headroom.
/// A joined std::thread lost that thread-local context, leaving nested archives
/// serial while multiple top-level reports remained resident. Stack growth
/// stays on the same thread and cannot create an extra parallel owner.
pub(super) fn with_nested_archive_stack<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    const RED_ZONE: usize = 8 * 1024 * 1024;
    const STACK_SIZE: usize = 16 * 1024 * 1024;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stacker::maybe_grow(RED_ZONE, STACK_SIZE, work)
    }))
    .map_err(|error| {
        let message = error
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| error.downcast_ref::<&str>().copied())
            .unwrap_or("unknown panic payload");
        anyhow::anyhow!("Nested archive analysis panicked: {message}")
    })?
}

/// Filter-map `items` in parallel for the top archive, sequentially for nested
/// archives.
///
/// `parallel` is [`ArchiveAnalyzer::members_run_parallel`]. The top archive fans its
/// members across the rayon pool so an idle worker can steal member work via
/// rayon's work-stealing — that is "parallel when slots are free, serial when
/// they're not", and it fills the long tail of a directory scan when only one
/// big archive remains (the other scan threads would otherwise sit idle). It
/// does *not* depend on being the outermost rayon context: under `cleave scan`'s
/// `par_bridge` walk (or an embedding host's slot pool) the top archive is already inside a
/// rayon thread, yet still benefits from fanning members out to drain the tail.
///
/// Nested archives (`depth >= 1`) stay serial: their members already run inside
/// a parallel member task, so a second fan-out level only deepens rayon nesting
/// — extra deadlock pressure on small pools (an embedding host runs 4-thread slots sized
/// precisely for the recursion chain) — without exposing usable parallelism.
pub(in super::super) fn par_filter_map_members<T, U, F>(items: &[T], parallel: bool, f: F) -> Vec<U>
where
    T: Sync,
    U: Send,
    F: Fn(&T) -> Option<U> + Sync + Send,
{
    // Stack-overflow guard: a rayon worker blocked in a nested join (e.g. a
    // member's scan_bytes par_iter) steals whatever task is pending — on a
    // shared pool that includes *other* in-flight analyses' member tasks — and
    // runs it on top of its current stack. Each stolen task can block and
    // steal again, so frames from independent deep analyses compound without
    // bound; no fixed thread stack survives that (an embedding host overflowed 64 MB
    // with 4 large archives in flight). maybe_grow moves the member task onto
    // a fresh heap-allocated stack segment whenever headroom is low, making
    // the compounding harmless. The red zone must cover one member's full
    // sequential chain (including in-place nested-archive recursion, capped at
    // depth 3) since the next check only happens at the next member boundary.
    // When headroom is fine the call is a thread-local read and a compare.
    const MEMBER_RED_ZONE: usize = 64 * 1024 * 1024;
    const MEMBER_GROWN_STACK: usize = 128 * 1024 * 1024;
    let f = |item: &T| stacker::maybe_grow(MEMBER_RED_ZONE, MEMBER_GROWN_STACK, || f(item));
    if !parallel {
        return items.iter().filter_map(f).collect();
    }
    // One window at a time. A rayon worker drains its own deque before it
    // looks at the shared injector, so one unbounded `par_iter` over tens of
    // thousands of members keeps every worker until it finishes, and every
    // other analysis's join waits behind it — h2o.jar's 70k classes held the
    // whole pool for 34 minutes. Windows the size the fold path already uses
    // bound that wait to one window.
    items
        .chunks(member_window_count().max(1))
        .flat_map(|window| window.par_iter().filter_map(&f).collect::<Vec<_>>())
        .collect()
}

/// Streaming sibling of [`par_filter_map_members`]: fold each produced value
/// into the accumulator the moment its producer finishes, instead of
/// collecting the whole batch first. On member-heavy windows the collect held
/// every member's full pre-fold report co-resident until the serial fold loop
/// drained it — several hundred MB to ~1 GB of pure peak on a big window
/// (memprofile: 1.9 GB net-live in the analyze phase). With streaming, at
/// at most one bounded scheduling window of reports in flight. The fold is
/// orders of magnitude cheaper than the analysis that feeds it, so lock
/// contention is noise.
// The state lock intentionally remains held while folding the contiguous
// prefix: releasing it would let another producer advance and fold a later
// item concurrently, breaking the input-order guarantee.
#[allow(clippy::significant_drop_tightening)]
///
/// `priority` classifies heavy members and ranks them when prioritized
/// admission is enabled. Heavy members run in bounded groups; light members
/// can run concurrently with that group. Folding always follows input order.
///
/// `depth` is how deeply nested the container of `items` is, 0 for a file's
/// outermost: the deeper one's light members are first to the solo pools.
///
/// An analysis that may not fan out (`parallel` false) walks its members on
/// this thread, the [`SERIAL_HEAVY_FIRST`] heaviest ahead of the rest, and
/// asks again before each one: once it may fan out, the members left do.
pub(super) fn par_filter_fold_members<T, U, F>(
    items: &[T],
    parallel: bool,
    depth: usize,
    priority: impl Fn(&T) -> Option<MemberPriority> + Sync,
    bytes: impl Fn(&T) -> usize + Sync,
    f: F,
    fold: impl FnMut(U) + Send,
) where
    T: Sync,
    U: Send,
    F: Fn(&T) -> Option<U> + Sync + Send,
{
    const MEMBER_RED_ZONE: usize = 64 * 1024 * 1024;
    const MEMBER_GROWN_STACK: usize = 128 * 1024 * 1024;
    let f = |item: &T| stacker::maybe_grow(MEMBER_RED_ZONE, MEMBER_GROWN_STACK, || f(item));
    let mut parallel = parallel;
    let mut walked = 0;
    // Ordered streaming fold: results are folded in ITEM order (identical to
    // the old collect-then-fold — member record order, rollup tie-breaks and
    // YARA dedup order are all arrival-order-sensitive), but each result is
    // folded as soon as the order allows instead of after the whole batch.
    // Out-of-order completions buffer until their predecessors fold, so the
    // co-resident set is bounded by completion skew (typically ~#threads)
    // rather than the window size.
    struct Ordered<U> {
        next: usize,
        pending: std::collections::BTreeMap<usize, Option<U>>,
    }
    let fold = std::sync::Mutex::new(fold);
    let state = std::sync::Mutex::new(Ordered {
        next: 0,
        pending: std::collections::BTreeMap::new(),
    });
    let deliver = |i: usize, u: Option<U>| {
        let mut st = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.pending.insert(i, u);
        // Drain the contiguous prefix. Holding `state` while folding
        // keeps drains single-threaded; producers only block here when
        // they have nothing left to analyze anyway.
        loop {
            let next = st.next;
            match st.pending.first_entry() {
                Some(entry) if *entry.key() == next => {
                    let (_, u) = entry.remove_entry();
                    st.next += 1;
                    if let Some(u) = u {
                        let mut g = fold
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        g(u);
                    }
                }
                _ => break,
            }
        }
    };
    let prioritized = prioritized_heavy_members();
    // The heavy members of a chunk, heaviest first when prioritized, and
    // its light ones, largest first. A light member can still be seconds
    // on its one thread: a 212 KB Python source was 1.7 s, and met half
    // a second into its archive's order it was the last of the archive to
    // end, with the archive's own passes and its container's waiting on it.
    let split = |chunk: std::ops::Range<usize>| -> (Vec<usize>, Vec<usize>) {
        let (mut heavy, mut light): (Vec<usize>, Vec<usize>) =
            chunk.partition(|&i| priority(&items[i]).is_some());
        if prioritized {
            heavy.sort_by_key(|&i| std::cmp::Reverse(priority(&items[i])));
        }
        light.sort_by_key(|&i| std::cmp::Reverse(bytes(&items[i])));
        (heavy, light)
    };
    // Analyse `heavy` and `light` across the pool, telling `done` of each
    // member as it is delivered.
    let fan_out = |heavy: &[usize], light: &[usize], done: &(dyn Fn() + Sync)| {
        let analyze = |i: usize| {
            deliver(i, f(&items[i]));
            done();
        };
        // `join`'s left side runs here; the right side is the only stealable
        // job. Heavy members run a bounded number at a time rather than one
        // after another: an archive of dozens of multi-MB minified bundles
        // otherwise spends most of its wall on one thread while the pool
        // idles. The bound keeps the concurrent working set of big
        // members — each holds its strings, parse tree and regex scratch —
        // from multiplying across every archive in flight.
        let heavy_part = || {
            let dispatch = |i: usize| priority(&items[i]).and_then(|p| p.dispatch);
            let working_set = |i: usize| priority(&items[i]).map_or(0, |p| p.working_set);
            // One ranked queue, the bound kept by how many pull from it.
            // Taken a group of that many at a time, each group ended by
            // waiting on its slowest member: 42 heavy members of an app
            // bundle's first 2,048 files ran as 32 and then 10, and the
            // 10 waited 11 s for one 11 MB bundle among the 32.
            if prioritized || heavy.iter().any(|&i| dispatch(i).is_some()) {
                for_each_heavy_member(
                    heavy,
                    heavy_member_parallelism(),
                    dispatch,
                    &working_set,
                    analyze,
                );
                return;
            }
            for group in heavy.chunks(heavy_member_parallelism()) {
                group.par_iter().with_max_len(1).for_each(|&i| analyze(i));
            }
        };
        // The light members each on a pool of one thread, where none waits
        // under another job (see `rayon_nest::SoloPools`), with the heavy
        // ones started from here meanwhile.
        let crew = crate::rayon_nest::solo_crew(light.len());
        if crew > 0 {
            for_each_solo(light, depth, crew, &analyze, heavy_part);
            return;
        }
        rayon::join(
            heavy_part,
            // One member to a job. Rayon otherwise cuts the list into a few
            // runs per thread and a run is walked by the thread that took it:
            // members are far from equal, and a run of large ones (a
            // toolchain's compiler binaries sit side by side in a tarball)
            // kept one thread busy for 20 s while the rest had nothing left
            // to steal.
            || {
                light.par_iter().with_max_len(1).for_each(|&i| analyze(i));
            },
        );
    };
    // A single early straggler can otherwise let every later completion pile
    // into `pending`; on the generic disk-walk path that means up to 100,000
    // full member reports despite the function being described as streaming.
    // Bounded chunks, at most two of them in flight, preserve exact item
    // order while retaining the measured 2,048-member scheduling window.
    // Under live host-memory pressure (see `mem_pressure`) a chunk runs
    // serially on one thread instead of fanning out — no new member working
    // set stacks onto a host with no room for it — and the walk resumes
    // parallel on the next chunk once memory frees. Pressured chunks are
    // short so that re-check comes quickly. Deliberately not a lock: a member
    // that is itself an archive waits on its own nested walk, and a
    // process-wide mutex held across that wait would deadlock the pool.
    const PRESSURED_CHUNK: usize = 16;
    let mut start = 0;
    while start < items.len() {
        let pressured = crate::mem_pressure::under_pressure();
        if parallel && !pressured {
            // The rest of the walk fans out, each chunk begun beside the
            // stragglers of the one before it (see `roll_batches`).
            let cursor = std::sync::atomic::AtomicUsize::new(start);
            roll_batches(
                |ahead| {
                    use std::sync::atomic::Ordering;
                    let at = cursor.load(Ordering::Relaxed);
                    if at >= items.len() {
                        return NextBatch::Done;
                    }
                    let pressured = crate::mem_pressure::under_pressure();
                    if pressured && ahead.items > 0 {
                        return NextBatch::Wait;
                    }
                    let len = if pressured {
                        PRESSURED_CHUNK
                    } else {
                        member_window_count().max(1)
                    };
                    let end = at.saturating_add(len).min(items.len());
                    cursor.store(end, Ordering::Relaxed);
                    NextBatch::Start {
                        batch: (at..end, pressured),
                        items: end - at,
                        bytes: 0,
                    }
                },
                |(chunk, serial): (std::ops::Range<usize>, bool), finished| {
                    if serial {
                        for i in chunk {
                            deliver(i, f(&items[i]));
                            finished(0);
                        }
                    } else {
                        let (heavy, light) = split(chunk);
                        fan_out(&heavy, &light, &|| finished(0));
                    }
                },
            );
            break;
        }
        let len = if pressured {
            PRESSURED_CHUNK
        } else {
            member_window_count().max(1)
        };
        let end = start.saturating_add(len).min(items.len());
        let chunk = start..end;
        start = end;
        if pressured {
            for i in chunk {
                deliver(i, f(&items[i]));
            }
            continue;
        }
        // Serial walk, re-checked per member: the scan may enter its drain
        // phase (see `rayon_nest::toplevel_draining`) while a whale is
        // still walking, at which point the remaining members fan out
        // instead of finishing one by one on an otherwise idle pool. The
        // heaviest go first: a member analysed for seconds on one thread
        // cannot fan out, and met last in archive order it ran on alone
        // after everything else had finished.
        let (mut heavy, mut light) = split(chunk.clone());
        let ahead = if prioritized {
            &heavy[..heavy.len().min(SERIAL_HEAVY_FIRST)]
        } else {
            &[]
        };
        let in_order = chunk.clone().filter(|i| !ahead.contains(i));
        let mut left = vec![true; chunk.len()];
        for i in ahead.iter().copied().chain(in_order) {
            if walked > 0 && items.len() - walked > 1 && crate::rayon_nest::inner_work_parallel() {
                parallel = true;
                break;
            }
            deliver(i, f(&items[i]));
            left[i - chunk.start] = false;
            walked += 1;
        }
        if parallel {
            heavy.retain(|&i| left[i - chunk.start]);
            light.retain(|&i| left[i - chunk.start]);
            fan_out(&heavy, &light, &|| {});
        }
    }
    // Filtered items (f returned None) still advance `next` via the None
    // entries above, so every Some folds exactly once, in order.
}

/// What a rolling walk still has in flight: members started and not finished.
#[derive(Clone, Copy, Default)]
pub(super) struct InFlight {
    pub(super) items: usize,
    pub(super) bytes: u64,
}

/// The answer to a rolling walk asking for its next batch.
pub(super) enum NextBatch<B> {
    /// A batch of `items` members holding `bytes` between them.
    Start { batch: B, items: usize, bytes: u64 },
    /// Nothing may start beside what is in flight; ask again when a member
    /// finishes. Never the answer when nothing is in flight.
    Wait,
    /// The walk has no members left.
    Done,
}

/// Run the batches of a walk in order, each begun when the one before it is
/// down to its last members rather than when it ends.
///
/// A batch that ends before the next begins ends by waiting on its slowest
/// member, with the pool idle behind it. An app bundle of 5,200 files spent
/// 20 s of a 62 s scan that way, three chunks each closed by one minified
/// bundle; a toolkit of static libraries, four byte-bounded windows in a
/// row, had 2.4 of 16 cores busy for 40 s behind one 834 MB library while a
/// 99 s source tarball waited for the window after it.
///
/// `form` is asked for the next batch and told what the batch before it has
/// in flight; it is asked again as each member finishes. `run` analyses a
/// batch to its end, and calls its second argument with each member's bytes
/// as the member finishes. At most two batches run at once, so what a walk
/// holds stays within twice what one batch does.
pub(super) fn roll_batches<B: Send>(
    form: impl Fn(InFlight) -> NextBatch<B> + Sync,
    run: impl Fn(B, &(dyn Fn(u64) + Sync)) + Sync,
) {
    struct Running {
        id: usize,
        left: InFlight,
    }
    #[derive(Default)]
    struct State {
        started: usize,
        running: Vec<Running>,
        done: bool,
    }
    struct Rolling<F, R> {
        form: F,
        run: R,
        /// The members a batch may have left when the next begins: fewer
        /// than the pool has threads, so some of them are already idle.
        low: usize,
        state: parking_lot::Mutex<State>,
    }
    impl<B, F, R> Rolling<F, R>
    where
        B: Send,
        F: Fn(InFlight) -> NextBatch<B> + Sync,
        R: Fn(B, &(dyn Fn(u64) + Sync)) + Sync,
    {
        fn advance<'scope>(&'scope self, scope: &rayon::Scope<'scope>)
        where
            B: 'scope,
        {
            let mut state = self.state.lock();
            if state.done || state.running.len() > 1 {
                return;
            }
            let ahead = state
                .running
                .first()
                .map_or_else(InFlight::default, |r| r.left);
            if ahead.items > self.low {
                return;
            }
            match (self.form)(ahead) {
                NextBatch::Done => state.done = true,
                NextBatch::Wait => {}
                NextBatch::Start {
                    batch,
                    items,
                    bytes,
                } => {
                    let id = state.started;
                    state.started += 1;
                    tracing::debug!(
                        batch = id,
                        items,
                        bytes,
                        ahead_items = ahead.items,
                        ahead_bytes = ahead.bytes,
                        "rolling batch started"
                    );
                    state.running.push(Running {
                        id,
                        left: InFlight { items, bytes },
                    });
                    drop(state);
                    scope.spawn(move |scope| {
                        (self.run)(batch, &|bytes| {
                            if let Some(running) =
                                self.state.lock().running.iter_mut().find(|r| r.id == id)
                            {
                                running.left.items = running.left.items.saturating_sub(1);
                                running.left.bytes = running.left.bytes.saturating_sub(bytes);
                            }
                            self.advance(scope);
                        });
                        self.state.lock().running.retain(|r| r.id != id);
                        self.advance(scope);
                    });
                }
            }
        }
    }
    let rolling = Rolling {
        form,
        run,
        low: (rayon::current_num_threads() / 2).max(1),
        state: parking_lot::Mutex::new(State::default()),
    };
    rayon::scope(|scope| rolling.advance(scope));
}

/// Consume member buffers as each analysis finishes, before ordered result
/// delivery can wait for a slower predecessor. Scheduling and fold order are
/// shared with the borrowed path; only the input lifetime differs.
pub(super) fn par_filter_fold_owned_members<T, U>(
    items: impl IntoIterator<Item = T>,
    parallel: bool,
    depth: usize,
    priority: impl Fn(&T) -> Option<MemberPriority>,
    bytes: impl Fn(&T) -> usize,
    analyze: impl Fn(&T) -> Option<U> + Sync + Send,
    fold: impl FnMut(U) + Send,
) where
    T: Send,
    U: Send,
{
    // The scheduler borrows its input slice. Each slot transfers ownership to
    // its one analysis invocation; the lock is released before analysis (and
    // any recursive archive work), and is never contended.
    let slots: Vec<_> = items
        .into_iter()
        .map(|item| {
            let (priority, bytes) = (priority(&item), bytes(&item));
            (priority, parking_lot::Mutex::new(Some(item)), bytes)
        })
        .collect();
    par_filter_fold_members(
        &slots,
        parallel,
        depth,
        |slot| slot.0,
        |slot| slot.2,
        |slot| {
            let item = slot.1.lock().take()?;
            analyze(&item)
        },
        fold,
    );
}
