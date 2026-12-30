//! Adaptive nested Rayon: bound how many analyses may fan out at each level.
//!
//! Archive analysis fans members out at depth 0 (that is how a lone zip
//! finishes in ~66 s). Each member then nests again — Aho-Corasick chunks,
//! YARA buckets, trait eval, composite rules. Under a directory scan those
//! inner joins steal workers from sibling archives and inflate member wall
//! several-fold. A bounded number of top-level
//! owners retain member fan-out while their siblings make serial progress on
//! independent blocking threads. Nested Rayon workers do not inherit
//! ownership, so one tree cannot multiply recursively. All public single-file
//! entry points enter the counter at their shared resource-aware boundary;
//! this is essential for long-lived workers whose independent callers do not
//! pass through the directory-scan wrappers.
//!
//! `CLEAVE_SERIAL_TRAITS=1` still forces the old always-serial inner path.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static TOPLEVEL_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
/// Ordered scans running, and the top-level paths they have not yet admitted
/// between them. Once fewer remain than there are pool threads the lanes are
/// about to idle, and the bounded-owner rule that keeps sibling archives
/// serial no longer buys anything: every in-flight analysis may fan out.
/// Without this the scan's tail is one whale walking its members one by one
/// on one thread while the other workers sleep. Summed across scans so
/// concurrent scans in one process neither reset nor hide each other's queues.
static ORDERED_SCANS: AtomicUsize = AtomicUsize::new(0);
static TOPLEVEL_PENDING: AtomicUsize = AtomicUsize::new(0);
/// Active full-pool `rayon::broadcast` scans where every Rayon worker already
/// owns an independent top-level fixture lane. While non-zero and not draining,
/// inner parallelism is suppressed so workers do not spin on `rayon::join`
/// against sibling lanes that are busy with their own fixtures; once
/// [`toplevel_draining`] becomes true, finished lanes return into Rayon's
/// work-stealing loop and inner fan-out resumes for the tail.
static SATURATED_BROADCASTS: AtomicUsize = AtomicUsize::new(0);

/// Guard marking a full-pool `rayon::broadcast` scan as saturated.
#[cfg(feature = "lint")]
pub(crate) struct SaturatedBroadcastGuard;

#[cfg(feature = "lint")]
impl SaturatedBroadcastGuard {
    pub(crate) fn enter() -> Self {
        SATURATED_BROADCASTS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

#[cfg(feature = "lint")]
impl Drop for SaturatedBroadcastGuard {
    fn drop(&mut self) {
        SATURATED_BROADCASTS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn saturated_broadcast_active() -> bool {
    SATURATED_BROADCASTS.load(Ordering::Acquire) > 0 && !toplevel_draining()
}

/// An ordered scan's share of [`TOPLEVEL_PENDING`], returned when dropped.
pub(crate) struct PendingPaths(AtomicUsize);

impl PendingPaths {
    pub(crate) fn new(n: usize) -> Self {
        TOPLEVEL_PENDING.fetch_add(n, Ordering::AcqRel);
        ORDERED_SCANS.fetch_add(1, Ordering::AcqRel);
        Self(AtomicUsize::new(n))
    }

    /// One path admitted; called at most once per path.
    pub(crate) fn admit(&self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
        TOPLEVEL_PENDING.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for PendingPaths {
    fn drop(&mut self) {
        TOPLEVEL_PENDING.fetch_sub(*self.0.get_mut(), Ordering::AcqRel);
        ORDERED_SCANS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// An ordered scan is draining: too few top-level paths remain to keep
/// every pool thread busy at the top level.
pub(crate) fn toplevel_draining() -> bool {
    ORDERED_SCANS.load(Ordering::Acquire) > 0
        && TOPLEVEL_PENDING.load(Ordering::Acquire) < rayon::current_num_threads()
}
static NEXT_TOPLEVEL_ID: AtomicU64 = AtomicU64::new(1);

/// The in-flight counter for the calling thread.
///
/// Production always reads the process-global one. Tests may install a
/// private set (see [`isolate_counters`]) so their assertions are not moved
/// by an unrelated test that happens to be running an analysis: these
/// counters are global by design — every analysis in the process shares them
/// — so a unit test asserting `TOPLEVEL_IN_FLIGHT == 0` was really asserting
/// something about the whole test binary.
#[inline]
fn toplevel_in_flight() -> &'static AtomicUsize {
    #[cfg(test)]
    {
        if let Some(counters) = ISOLATED_COUNTERS.with(Cell::get) {
            return &counters.toplevel_in_flight;
        }
    }
    &TOPLEVEL_IN_FLIGHT
}

#[inline]
fn foreground_inner_owners() -> &'static AtomicUsize {
    #[cfg(test)]
    {
        if let Some(counters) = ISOLATED_COUNTERS.with(Cell::get) {
            return &counters.inner_owners;
        }
    }
    &INNER_PARALLEL_OWNERS
}

#[inline]
fn background_inner_owners() -> &'static AtomicUsize {
    #[cfg(test)]
    {
        if let Some(counters) = ISOLATED_COUNTERS.with(Cell::get) {
            return &counters.background_inner_owners;
        }
    }
    &BACKGROUND_INNER_PARALLEL_OWNERS
}

/// A private counter set for one test.
#[cfg(test)]
pub(crate) struct IsolatedCounters {
    toplevel_in_flight: AtomicUsize,
    inner_owners: AtomicUsize,
    background_inner_owners: AtomicUsize,
}

#[cfg(test)]
impl IsolatedCounters {
    pub(crate) fn toplevel_in_flight(&self) -> usize {
        self.toplevel_in_flight.load(Ordering::Acquire)
    }
    pub(crate) fn inner_owners(&self) -> usize {
        self.inner_owners.load(Ordering::Acquire)
    }
    pub(crate) fn background_inner_owners(&self) -> usize {
        self.background_inner_owners.load(Ordering::Acquire)
    }
}

#[cfg(test)]
thread_local! {
    static ISOLATED_COUNTERS: Cell<Option<&'static IsolatedCounters>> = const { Cell::new(None) };
}

/// Install a fresh private counter set on this thread and return it.
///
/// Leaked on purpose: the handle is `'static` so a test can hand it to the
/// threads it spawns (via [`adopt_isolation`]), and a test binary exits long
/// before a few dozen leaked triples matter.
#[cfg(test)]
pub(crate) fn isolate_counters() -> &'static IsolatedCounters {
    let counters: &'static IsolatedCounters = Box::leak(Box::new(IsolatedCounters {
        toplevel_in_flight: AtomicUsize::new(0),
        inner_owners: AtomicUsize::new(0),
        background_inner_owners: AtomicUsize::new(0),
    }));
    adopt_isolation(counters);
    counters
}

/// Join a thread to a test's private counter set. Every thread a test spawns
/// must call this, or it will fall through to the process-global counters.
#[cfg(test)]
pub(crate) fn adopt_isolation(counters: &'static IsolatedCounters) {
    ISOLATED_COUNTERS.with(|slot| slot.set(Some(counters)));
}

/// Work a lane can do instead of idling in a single-flight wait: the next
/// top-level path of the ordered scan this thread is a lane of. Per thread,
/// so concurrent scans each pull only from their own queue.
#[derive(Clone, Copy)]
struct WaitWork {
    hook: *const (),
    call: unsafe fn(*const ()) -> bool,
}

thread_local! {
    static WAIT_WORK: Cell<Option<WaitWork>> = const { Cell::new(None) };
    /// Depth of scan paths this thread is analyzing *inside* a single-flight
    /// wait. A nested path never pulls further work (bounded stack, no wait
    /// chains through this thread).
    static WAIT_WORK_DEPTH: Cell<usize> = const { Cell::new(0) };
}

static WAIT_WORK_RUNS: AtomicUsize = AtomicUsize::new(0);

/// Run `body` on this thread with `hook` as its wait-time work source.
///
/// `hook` returns `true` when it ran a job (the caller re-checks its wait
/// condition) and `false` when the queue is exhausted. The previous source,
/// if any, is restored afterwards, so scans nest.
pub(crate) fn with_wait_work<F, R>(hook: &F, body: impl FnOnce() -> R) -> R
where
    F: Fn() -> bool + Sync,
{
    /// # Safety
    /// `hook` must point to a live `F`.
    unsafe fn call<F: Fn() -> bool>(hook: *const ()) -> bool {
        // SAFETY: guaranteed by the caller (see `run_wait_work`).
        unsafe { (*hook.cast::<F>())() }
    }
    struct Restore(Option<WaitWork>);
    impl Drop for Restore {
        fn drop(&mut self) {
            WAIT_WORK.with(|slot| slot.set(self.0));
        }
    }
    let installed = WaitWork {
        hook: std::ptr::from_ref(hook).cast(),
        call: call::<F>,
    };
    let _restore = Restore(WAIT_WORK.with(|slot| slot.replace(Some(installed))));
    body()
}

/// Run one queued scan path on this thread, if this thread is a scan lane and
/// not already inside such a job. Returns whether a job ran.
pub(crate) fn run_wait_work() -> bool {
    if WAIT_WORK_DEPTH.with(Cell::get) > 0 {
        return false;
    }
    let Some(work) = WAIT_WORK.with(Cell::get) else {
        return false;
    };
    struct Active;
    impl Drop for Active {
        fn drop(&mut self) {
            WAIT_WORK_DEPTH.with(|d| d.set(d.get() - 1));
        }
    }
    WAIT_WORK_DEPTH.with(|d| d.set(d.get() + 1));
    let _active = Active;
    // SAFETY: `WAIT_WORK` holds `work` only inside `with_wait_work`'s frame on
    // this thread, which borrows the hook for its whole duration and restores
    // the slot before returning or unwinding; this call runs within it.
    let ran = unsafe { (work.call)(work.hook) };
    if ran {
        WAIT_WORK_RUNS.fetch_add(1, Ordering::Relaxed);
    }
    ran
}

/// Whether this thread is analyzing a scan path pulled during a
/// single-flight wait.
pub(crate) fn in_wait_work() -> bool {
    WAIT_WORK_DEPTH.with(Cell::get) > 0
}

/// Archive members analyzed independently because their single-flight was
/// busy and this thread could not wait (scan statistics).
static INDEPENDENT_MEMBER_ANALYSES: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn note_independent_member_analysis() {
    INDEPENDENT_MEMBER_ANALYSES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn independent_member_analyses() -> usize {
    INDEPENDENT_MEMBER_ANALYSES.load(Ordering::Relaxed)
}

/// Scan paths analyzed by lanes that would otherwise have idled in a
/// single-flight wait (scan statistics).
pub(crate) fn wait_work_runs() -> usize {
    WAIT_WORK_RUNS.load(Ordering::Relaxed)
}
// Owner slots come in two classes, foreground and background, with a counter
// and a cap each. A thread marked background — a host's idle pull worker, see
// [`mark_thread_background`] — claims from the background pair only, so pull
// work can never hold the slots an interactive analysis needs. Before this
// split there was one pair for the whole process, and on a 16-thread server
// the inner-parallel cap is one: the idle worker held it, and the server's
// own archive analyses ran serial behind it (measured: 173s waits
// on the gate; a 341s interactive analysis of a repository that took 30s on
// an idle host).
static INNER_PARALLEL_OWNERS: AtomicUsize = AtomicUsize::new(0);
static NESTED_MEMBER_OWNERS: AtomicUsize = AtomicUsize::new(0);
static BACKGROUND_INNER_PARALLEL_OWNERS: AtomicUsize = AtomicUsize::new(0);
static BACKGROUND_NESTED_MEMBER_OWNERS: AtomicUsize = AtomicUsize::new(0);
/// Explicit caps, set by [`set_parallel_owner_caps`]; zero means "not set",
/// and the lazy defaults below apply.
static FOREGROUND_INNER_CAP: AtomicUsize = AtomicUsize::new(0);
static FOREGROUND_NESTED_CAP: AtomicUsize = AtomicUsize::new(0);
static BACKGROUND_INNER_CAP: AtomicUsize = AtomicUsize::new(0);
static BACKGROUND_NESTED_CAP: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static TOPLEVEL_ID: Cell<u64> = const { Cell::new(0) };
    static OWNS_INNER_PARALLELISM: Cell<bool> = const { Cell::new(false) };
    static NESTED_MEMBER_PARALLELISM: Cell<bool> = const { Cell::new(false) };
    /// The top-level analysis on this thread runs on a pool of its own
    /// (`AnalysisOptions::dedicated_pool`): exempt from the shared-pool
    /// bounded-owner rule, and invisible to it.
    static DEDICATED_POOL: Cell<bool> = const { Cell::new(false) };
    /// Stronger than a caller's dedicated archive pool: these workers run
    /// only one leaf and cannot wait for flights on another pool.
    static ISOLATED_LEAF_POOL: Cell<bool> = const { Cell::new(false) };
    static BACKGROUND_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// Mark the calling thread as background work: every owner slot it claims from
/// here on comes from the background class. Meant for a rayon pool's start
/// handler, so a host's pull-queue analyses fan out on their own pool and
/// draw on their own slots, leaving the foreground caps whole for the
/// analyses a caller is waiting on. Rayon children do not inherit the mark
/// and do not need to: a pool's workers are all marked at start.
pub fn mark_thread_background() {
    BACKGROUND_THREAD.with(|value| value.set(true));
}

/// Size the owner caps for each class from the thread count of the pool it
/// runs on: the same formulas the lazy defaults use (`threads / 3` inner
/// owners, `threads / 8` nested-member owners, each clamped to 1..=16), but
/// per pool rather than from whichever pool happened to call first. A host
/// with two pools must call this, or the foreground cap may be derived from
/// the background pool's size. The `CLEAVE_*_OWNERS` environment overrides
/// still win for the foreground class.
pub fn set_parallel_owner_caps(foreground_threads: usize, background_threads: usize) {
    FOREGROUND_INNER_CAP.store(inner_cap_for(foreground_threads), Ordering::Release);
    FOREGROUND_NESTED_CAP.store(nested_cap_for(foreground_threads), Ordering::Release);
    BACKGROUND_INNER_CAP.store(inner_cap_for(background_threads), Ordering::Release);
    BACKGROUND_NESTED_CAP.store(nested_cap_for(background_threads), Ordering::Release);
}

/// A third of the pool may fan out at once (8 owners on the 24-thread pool
/// of a 16c/32t host). Measured 2026-11-01 on that host, interleaved runs,
/// identical output: a 2,454-file hostile corpus 86-87 s wall at one owner,
/// 83 s at 4, 79-82 s at 8, 83 s at 12, 86 s at 32; a 672-file benign corpus
/// 134 s at one owner, 123 s at 4, 125-126 s at 6-8, 128 s at 12, 134 s at
/// 32. Total CPU fell 5-8 % alongside. At one owner every whale walked its
/// members and trait chunks serially for the whole scan (a 90 CPU-second
/// bundle took 90 s of wall while a third of the pool idled); with every
/// analysis an owner the ordered member fan-outs of two dozen archives
/// contend for the same workers and the gain is gone again.
fn inner_cap_for(threads: usize) -> usize {
    (threads / 3).clamp(1, 16)
}

fn nested_cap_for(threads: usize) -> usize {
    (threads / 8).clamp(1, 16)
}

fn background_thread() -> bool {
    BACKGROUND_THREAD.with(Cell::get)
}

/// The inner-parallel owner counter and cap for the calling thread's class.
fn inner_owner_slots() -> (&'static AtomicUsize, usize) {
    if background_thread() {
        let cap = match BACKGROUND_INNER_CAP.load(Ordering::Acquire) {
            0 => 1,
            cap => cap,
        };
        (background_inner_owners(), cap)
    } else {
        (foreground_inner_owners(), max_inner_parallel_owners())
    }
}

/// The nested-member owner counter and cap for the calling thread's class.
fn nested_owner_slots() -> (&'static AtomicUsize, usize) {
    if background_thread() {
        let cap = match BACKGROUND_NESTED_CAP.load(Ordering::Acquire) {
            0 => 1,
            cap => cap,
        };
        (&BACKGROUND_NESTED_MEMBER_OWNERS, cap)
    } else {
        (&NESTED_MEMBER_OWNERS, max_nested_member_owners())
    }
}

pub(crate) struct ToplevelInFlightGuard {
    previous_id: u64,
    previous_owned: bool,
    previous_dedicated: bool,
    dedicated: bool,
    /// Which class's counter an owned slot came from. Recorded at entry so the
    /// release matches the claim even if the mark were to change underneath.
    background: bool,
}

impl Drop for ToplevelInFlightGuard {
    fn drop(&mut self) {
        let owned = OWNS_INNER_PARALLELISM.with(|value| value.replace(self.previous_owned));
        if owned {
            let owners = if self.background {
                background_inner_owners()
            } else {
                foreground_inner_owners()
            };
            owners.fetch_sub(1, Ordering::Release);
        }
        TOPLEVEL_ID.with(|value| value.set(self.previous_id));
        DEDICATED_POOL.with(|value| value.set(self.previous_dedicated));
        if !self.dedicated {
            toplevel_in_flight().fetch_sub(1, Ordering::Release);
        }
    }
}

/// Register a top-level analysis. `dedicated_pool` says the caller runs it on
/// a rayon pool of its own: it then always gets inner parallelism (its pool
/// has nobody else to starve) and is not counted among the shared pool's
/// in-flight analyses, so a long whale on a private pool neither takes one of
/// the bounded owner slots nor makes the shared pool's small analyses go
/// serial for its duration. Measured on a 128-thread scan server:
/// four 36–254 MB wheels on private pools held all four owner slots for
/// 30 s each, and every 1–5 MB package that arrived meanwhile analyzed its
/// members serially, 2.5× slower than alone.
pub(crate) fn enter_toplevel_analysis_on(dedicated_pool: bool) -> ToplevelInFlightGuard {
    let id = NEXT_TOPLEVEL_ID.fetch_add(1, Ordering::Relaxed);
    let previous_id = TOPLEVEL_ID.with(|value| value.replace(id));
    let previous_owned = OWNS_INNER_PARALLELISM.with(|value| value.replace(false));
    let previous_dedicated = DEDICATED_POOL.with(|value| value.replace(dedicated_pool));
    if !dedicated_pool {
        toplevel_in_flight().fetch_add(1, Ordering::AcqRel);
    }
    ToplevelInFlightGuard {
        previous_id,
        previous_owned,
        previous_dedicated,
        dedicated: dedicated_pool,
        background: background_thread(),
    }
}

pub(crate) fn on_dedicated_pool() -> bool {
    DEDICATED_POOL.with(Cell::get)
}

/// Mark the calling thread as a worker of a pool that serves one top-level
/// analysis: every thread of such a pool may fan out, since all of the
/// pool's work is that analysis's. Meant for the pool's start handler.
pub(crate) fn mark_dedicated_pool_thread() {
    DEDICATED_POOL.with(|flag| flag.set(true));
}

pub(crate) fn on_isolated_leaf_pool() -> bool {
    ISOLATED_LEAF_POOL.with(Cell::get)
}

/// Bounded recycle cache for [`with_isolated_leaf_pool`] pools. Keeping up
/// to a few idle pools avoids per-member OS thread spawn/teardown and retains
/// warm per-thread YARA scanners, regex scratch, and tree-sitter parsers.
const MAX_WARM_LEAF_POOLS: usize = 4;

static WARM_LEAF_POOLS: std::sync::Mutex<Vec<(usize, rayon::ThreadPool)>> =
    std::sync::Mutex::new(Vec::new());

fn take_warm_leaf_pool(threads: usize) -> Option<rayon::ThreadPool> {
    let mut pools = WARM_LEAF_POOLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let pos = pools.iter().rposition(|(n, _)| *n == threads)?;
    Some(pools.swap_remove(pos).1)
}

fn return_warm_leaf_pool(threads: usize, pool: rayon::ThreadPool) {
    let evicted = {
        let mut pools = WARM_LEAF_POOLS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let evicted = (pools.len() >= MAX_WARM_LEAF_POOLS).then(|| pools.remove(0));
        pools.push((threads, pool));
        evicted
    };
    drop(evicted);
}

struct LeafPoolLease {
    threads: usize,
    pool: Option<rayon::ThreadPool>,
}

impl Drop for LeafPoolLease {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            return_warm_leaf_pool(self.threads, pool);
        }
    }
}

/// Complete a large leaf on an exclusive pool. A blocking handoff prevents
/// its caller from stealing an unrelated file before consuming the result.
/// All workers belong to this leaf, including nested Rayon jobs.
pub(crate) fn with_isolated_leaf_pool<T: Send>(
    threads: usize,
    work: impl FnOnce() -> T + Send,
) -> T {
    if on_isolated_leaf_pool() {
        return work();
    }
    let run = move || {
        let pool = take_warm_leaf_pool(threads).or_else(|| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .stack_size(8 * 1024 * 1024)
                .thread_name(|i| format!("isolated-leaf-{i}"))
                .start_handler(|_| {
                    crate::leaf_affinity::apply();
                    DEDICATED_POOL.with(|flag| flag.set(true));
                    ISOLATED_LEAF_POOL.with(|flag| flag.set(true));
                })
                .build()
                .inspect_err(|error| {
                    tracing::warn!(%error, "isolated leaf pool unavailable; using scan pool");
                })
                .ok()
        });
        match pool {
            Some(pool) => {
                let lease = LeafPoolLease {
                    threads,
                    pool: Some(pool),
                };
                match lease.pool.as_ref() {
                    Some(pool) => pool.install(work),
                    None => work(),
                }
            }
            None => work(),
        }
    };
    // Callers already off Rayon (e.g. `ApartQueue` / `archive-ahead` threads)
    // do not need an extra relay thread just to avoid stealing from a pool.
    if rayon::current_thread_index().is_none() {
        return run();
    }
    std::thread::scope(|scope| {
        let result = scope.spawn(run).join();
        match result {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
}

/// The single-thread pools a container's light members are analysed on, one
/// member to a pool.
///
/// On the scan pool a member waiting in one of its own `join`s takes whatever
/// job is at hand and cannot return to its own work until that job ends. A
/// 9 KB script of an APK was 2.8 s under a nested bundle's walk, twelve such
/// waits deep on one worker's stack, and the archive's last members began
/// only as that stack unwound, 1 s after the pool had gone idle. A pool of
/// one thread runs a member to its end, its `join`s plain calls.
///
/// A pool is held for one member at a time, which shares the pools among the
/// containers walked at once and bounds the light members in analysis by the
/// pools there are. They are kept for the process: a thread's regex scratch
/// and compiled queries are warm for the next member.
///
/// A pool coming back goes to whoever has waited longest. Left for the
/// first to ask, it went back to the thread returning it, which asks again
/// at once for its container's next member: a bundle met while two larger
/// containers held every pool had none until one of them ran out of
/// members, a third of a second later, and its largest member, begun then,
/// was the last of the whole file to end.
///
/// Among those waiting, the member of the most deeply nested container goes
/// first. A container is not done with its members:
/// its own passes over them follow on one thread, and then its parent's
/// over everything. Served in turn with its parent's 9,600 members, a
/// bundle inside an APK ended its 5,000 last of all, and its passes (0.2 s)
/// and then the APK's (1.2 s) ran one after the other with the pool idle;
/// served first, a nested container's passes run while its parent still
/// has members to analyse.
struct SoloPools {
    state: std::sync::Mutex<SoloState>,
    /// The most pools there may be.
    cap: usize,
}

#[derive(Default)]
struct SoloState {
    /// Empty while anyone waits.
    idle: Vec<rayon::ThreadPool>,
    /// Pools there are, idle or lent.
    built: usize,
    /// Those waiting for a pool, the longest first, each with the depth of
    /// the container whose member it holds.
    waiting: std::collections::VecDeque<(usize, std::sync::mpsc::SyncSender<rayon::ThreadPool>)>,
}

impl SoloState {
    /// Whoever is next in line: the deepest, and of those the one that has
    /// waited longest.
    fn next_waiting(&mut self) -> Option<std::sync::mpsc::SyncSender<rayon::ThreadPool>> {
        let deepest = self.waiting.iter().map(|&(depth, _)| depth).max()?;
        let at = self
            .waiting
            .iter()
            .position(|&(depth, _)| depth == deepest)?;
        self.waiting.remove(at).map(|(_, give)| give)
    }
}

/// A pool lent to one member, returned when dropped.
struct Solo<'a> {
    pool: Option<rayon::ThreadPool>,
    pools: &'a SoloPools,
}

impl Drop for Solo<'_> {
    fn drop(&mut self) {
        let Some(mut pool) = self.pool.take() else {
            return;
        };
        let mut state = self.pools.lock();
        // A waiter's channel has room for the one pool it is sent, so
        // nothing blocks under the lock.
        while let Some(next) = state.next_waiting() {
            match next.send(pool) {
                Ok(()) => return,
                // It stopped waiting.
                Err(std::sync::mpsc::SendError(back)) => pool = back,
            }
        }
        state.idle.push(pool);
    }
}

impl SoloPools {
    fn new(cap: usize) -> Self {
        Self {
            state: std::sync::Mutex::default(),
            cap,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SoloState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// An idle pool, a new one while there is room, or else one that comes
    /// back, in turn among the members of containers nested `depth` deep.
    /// `None` when one had to be built and could not be.
    fn take(&self, depth: usize) -> Option<Solo<'_>> {
        let lent = |pool| Solo {
            pool: Some(pool),
            pools: self,
        };
        let mut state = self.lock();
        if let Some(pool) = state.idle.pop() {
            return Some(lent(pool));
        }
        if state.built >= self.cap {
            let (give, given) = std::sync::mpsc::sync_channel(1);
            state.waiting.push_back((depth, give));
            drop(state);
            return given.recv().ok().map(lent);
        }
        state.built += 1;
        drop(state);
        // The stack of a scan pool thread, so that a member has the room
        // here it has there.
        let built = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .stack_size(256 * 1024 * 1024)
            .thread_name(|_| "member-solo".into())
            .start_handler(|_| {
                crate::leaf_affinity::apply();
                DEDICATED_POOL.with(|flag| flag.set(true));
                ISOLATED_LEAF_POOL.with(|flag| flag.set(true));
            })
            .build();
        match built {
            Ok(pool) => Some(lent(pool)),
            Err(error) => {
                tracing::warn!(%error, "no thread for a member's pool; analysed without one");
                let mut state = self.lock();
                state.built -= 1;
                // Those who wait counted on this pool among the ones to
                // come back: they go without, as this member does.
                let waiting = std::mem::take(&mut state.waiting);
                drop(state);
                drop(waiting);
                None
            }
        }
    }

    /// Run `work`, a member of a container nested `depth` deep, on one of
    /// the pools, or here when none can be had.
    fn run<T: Send>(&self, depth: usize, work: impl FnOnce() -> T + Send) -> T {
        match self.take(depth) {
            Some(solo) => match &solo.pool {
                Some(pool) => pool.install(work),
                None => work(),
            },
            None => work(),
        }
    }
}

/// The process's solo pools (`CLEAVE_MEMBER_SOLO_POOLS`, 0 for none), as
/// many as the pool first asked from has threads: the members they take are
/// the ones that pool would have run.
fn solo_pools() -> Option<&'static SoloPools> {
    static POOLS: std::sync::OnceLock<Option<SoloPools>> = std::sync::OnceLock::new();
    POOLS
        .get_or_init(|| {
            let cap = crate::env::parse::<usize>("CLEAVE_MEMBER_SOLO_POOLS")
                .unwrap_or_else(rayon::current_num_threads);
            (cap > 0).then(|| SoloPools::new(cap))
        })
        .as_ref()
}

/// How many threads should hand `members` light members to the solo pools,
/// or 0 to leave them on this pool: a leaf's pool is its own already, and on
/// a small pool the extra threads cost more than a member's wait does.
pub(crate) fn solo_crew(members: usize) -> usize {
    if members == 0 || on_isolated_leaf_pool() || rayon::current_num_threads() < 32 {
        return 0;
    }
    solo_pools().map_or(0, |pools| members.min(pools.cap))
}

/// Analyse one light member of a container nested `depth` deep on a solo
/// pool (see [`SoloPools`]), waiting for one to be free. Not for a pool's
/// worker, which would wait asleep.
pub(crate) fn on_solo_pool<T: Send>(depth: usize, work: impl FnOnce() -> T + Send) -> T {
    match solo_pools() {
        Some(pools) => pools.run(depth, work),
        None => work(),
    }
}

fn serial_traits_forced() -> bool {
    static FLAG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FLAG.get_or_init(|| crate::env::flag("CLEAVE_SERIAL_TRAITS"))
}

/// Parallelism for a short list of known-heavy jobs: AST queries the shared
/// batch abandoned, each worth up to a full per-query CPU budget. Unlike
/// [`inner_work_parallel`], this ignores the owner-slot cap. A handful of
/// multi-second jobs is exactly what idle workers should take, and a pool
/// with no idle worker runs them on the caller's thread as before. Only
/// `CLEAVE_SERIAL_TRAITS` keeps them serial.
pub(crate) fn heavy_tail_parallel() -> bool {
    !serial_traits_forced() && !saturated_broadcast_active()
}

fn max_inner_parallel_owners() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        crate::env::parse("CLEAVE_INNER_PARALLEL_OWNERS").unwrap_or_else(|| {
            match FOREGROUND_INNER_CAP.load(Ordering::Acquire) {
                0 => inner_cap_for(rayon::current_num_threads()),
                cap => cap,
            }
        })
    })
}

fn max_nested_member_owners() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| match FOREGROUND_NESTED_CAP.load(Ordering::Acquire) {
        0 => nested_cap_for(rayon::current_num_threads()),
        cap => cap,
    })
}

pub(crate) struct NestedMemberParallelGuard {
    previous: bool,
    background: bool,
}

impl Drop for NestedMemberParallelGuard {
    fn drop(&mut self) {
        let owned = NESTED_MEMBER_PARALLELISM.with(|value| value.replace(self.previous));
        if owned && !self.previous {
            let owners = if self.background {
                &BACKGROUND_NESTED_MEMBER_OWNERS
            } else {
                &NESTED_MEMBER_OWNERS
            };
            owners.fetch_sub(1, Ordering::Release);
        }
    }
}

fn try_claim_nested_member_owner() -> bool {
    if NESTED_MEMBER_PARALLELISM.with(Cell::get) {
        return true;
    }
    let (owners, limit) = nested_owner_slots();
    let mut current = owners.load(Ordering::Acquire);
    while current < limit {
        match owners.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                NESTED_MEMBER_PARALLELISM.with(|value| value.set(true));
                return true;
            }
            Err(observed) => current = observed,
        }
    }
    false
}

/// Give a bounded number of archive members access to nested Rayon work.
///
/// The member itself must already be running on a Rayon worker. Its children
/// do not inherit this thread-local flag, so this permits one extra level of
/// fan-out without recreating unbounded recursive trees.
pub(crate) fn try_enter_nested_member_parallelism() -> Option<NestedMemberParallelGuard> {
    if rayon::current_thread_index().is_none()
        || serial_traits_forced()
        || saturated_broadcast_active()
    {
        return None;
    }
    let previous = NESTED_MEMBER_PARALLELISM.with(Cell::get);
    let background = background_thread();
    if previous {
        return Some(NestedMemberParallelGuard {
            previous,
            background,
        });
    }
    if try_claim_nested_member_owner() {
        return Some(NestedMemberParallelGuard {
            previous,
            background,
        });
    }
    None
}

/// Whether the pool has room for a caller's *own* fan-out of top-level
/// analyses.
///
/// This is the same headroom test `inner_work_parallel` opens with, exposed
/// for callers outside this crate that dispatch cleave analyses themselves.
/// The bounded-owner rule below assumes non-owner analyses make serial
/// progress **on their own blocking threads** — a caller that instead fans
/// them across the Rayon pool defeats it, because a throttled analysis then
/// occupies a pool worker rather than freeing one, and the `par_iter` that
/// dispatched it leaves its caller blocked-and-stealing. Such a caller should
/// fan out only while this returns true, and run its analyses inline
/// otherwise.
pub(crate) fn pool_has_headroom() -> bool {
    toplevel_in_flight().load(Ordering::Acquire) <= 1 || toplevel_draining()
}

/// Whether this top-level analysis owns one of the bounded inner-parallel slots.
///
/// With sibling files in flight, the first analysis to reach parallel work
/// claims an owner slot for the rest of its analysis. Other top-level files
/// keep making serial progress on their own blocking threads. Rayon children
/// deliberately do not inherit the thread-local ownership, preventing a
/// parallel member walk from recursively multiplying into another tree.
pub(crate) fn inner_work_parallel() -> bool {
    if serial_traits_forced() {
        return false;
    }
    if DEDICATED_POOL.with(Cell::get) {
        return true;
    }
    if saturated_broadcast_active() {
        return false;
    }
    if toplevel_in_flight().load(Ordering::Acquire) <= 1 || toplevel_draining() {
        return true;
    }
    if NESTED_MEMBER_PARALLELISM.with(Cell::get) {
        return true;
    }
    if TOPLEVEL_ID.with(Cell::get) == 0 {
        return false;
    }
    if OWNS_INNER_PARALLELISM.with(Cell::get) {
        return true;
    }

    let (owners, limit) = inner_owner_slots();
    let mut current = owners.load(Ordering::Acquire);
    while current < limit {
        match owners.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                OWNS_INNER_PARALLELISM.with(|value| value.set(true));
                return true;
            }
            Err(observed) => current = observed,
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A member on a solo pool has the pool's one thread to itself, and the
    /// pool goes to the next member: with one pool, two members sent at
    /// once run one after the other on the same thread.
    #[test]
    fn a_solo_pool_runs_one_member_at_a_time_and_is_lent_again() {
        let pools = SoloPools::new(1);
        let running = std::sync::atomic::AtomicUsize::new(0);
        let member = || {
            pools.run(0, || {
                assert!(on_isolated_leaf_pool());
                assert_eq!(rayon::current_num_threads(), 1);
                assert_eq!(running.fetch_add(1, Ordering::SeqCst), 0, "one at a time");
                let (a, b) = rayon::join(
                    || std::thread::current().id(),
                    || std::thread::current().id(),
                );
                assert_eq!(a, b, "a join here is two calls");
                std::thread::sleep(std::time::Duration::from_millis(5));
                running.fetch_sub(1, Ordering::SeqCst);
                a
            })
        };
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(member);
            let second = scope.spawn(member);
            (first.join().unwrap(), second.join().unwrap())
        });
        assert_eq!(first, second, "the one pool served both");
        assert_ne!(first, std::thread::current().id());
        assert_eq!(pools.lock().built, 1);
        assert_eq!(pools.lock().idle.len(), 1);
    }

    /// A member's panic leaves its pool for the next.
    #[test]
    #[allow(clippy::panic)] // The panic is the case.
    fn a_solo_pool_comes_back_from_a_panic() {
        let pools = SoloPools::new(1);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pools.run(0, || panic!("member"));
        }));
        assert!(panicked.is_err());
        assert_eq!(pools.run(0, || 7), 7);
    }

    /// A pool coming back goes to the one waiting for it, not to the next
    /// to ask: the thread returning it asks again at once.
    #[test]
    fn a_solo_pool_coming_back_goes_to_the_longest_waiter() {
        let pools = SoloPools::new(1);
        let order = std::sync::Mutex::new(Vec::new());
        let held = pools.take(0);
        assert!(held.is_some());
        std::thread::scope(|scope| {
            scope.spawn(|| pools.run(0, || order.lock().unwrap().push("waited")));
            while pools.lock().waiting.is_empty() {
                std::thread::yield_now();
            }
            drop(held);
            pools.run(0, || order.lock().unwrap().push("asked after"));
        });
        assert_eq!(*order.lock().unwrap(), ["waited", "asked after"]);
        assert_eq!(pools.lock().idle.len(), 1);
    }

    /// Among those waiting, a member of the more deeply nested container
    /// is served first, however long the others have waited; those of one
    /// depth keep their turn.
    #[test]
    fn a_solo_pool_coming_back_goes_to_the_deepest_waiter() {
        let pools = SoloPools::new(1);
        let order = std::sync::Mutex::new(Vec::new());
        let held = pools.take(0);
        assert!(held.is_some());
        std::thread::scope(|scope| {
            for (waiters, depth, name) in [
                (1, 0, "outer"),
                (2, 2, "inner"),
                (3, 1, "middle"),
                (4, 2, "inner, later"),
            ] {
                let (pools, order) = (&pools, &order);
                scope.spawn(move || pools.run(depth, || order.lock().unwrap().push(name)));
                while pools.lock().waiting.len() < waiters {
                    std::thread::yield_now();
                }
            }
            drop(held);
        });
        assert_eq!(
            *order.lock().unwrap(),
            ["inner", "inner, later", "middle", "outer"]
        );
    }

    #[test]
    fn isolated_leaf_workers_keep_nested_work_on_the_same_pool() {
        let borrowed = String::from("borrowed result");
        let caller = std::thread::current().id();
        let result = with_isolated_leaf_pool(2, || {
            assert_ne!(std::thread::current().id(), caller);
            let (nested_threads, sibling_dedicated) = rayon::join(
                || with_isolated_leaf_pool(8, rayon::current_num_threads),
                inner_work_parallel,
            );
            assert_eq!(nested_threads, 2, "nested work must reuse the leaf pool");
            assert!(sibling_dedicated, "all leaf workers may parallelize");
            borrowed.as_str()
        });
        assert_eq!(result, "borrowed result");
        assert!(
            !DEDICATED_POOL.with(Cell::get),
            "caller remains on its original pool"
        );
    }

    #[test]
    #[allow(clippy::expect_used, clippy::panic)] // Exercise panic propagation and inspect its payload.
    fn isolated_leaf_panic_reaches_the_callers_recovery_boundary() {
        let panic = std::panic::catch_unwind(|| {
            with_isolated_leaf_pool(2, || panic!("leaf failed"));
        })
        .expect_err("the failed member must not look successful");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"leaf failed"));
        assert!(!DEDICATED_POOL.with(Cell::get));
    }

    /// A dedicated-pool analysis is parallel regardless of the owner cap and
    /// does not count as in flight for the shared pool.
    #[test]
    fn dedicated_pool_analysis_is_exempt_and_invisible() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counters = isolate_counters();
        let _shared_a = enter_toplevel_analysis_on(false);
        let shared_b = std::thread::spawn(move || {
            adopt_isolation(counters);
            let _g = enter_toplevel_analysis_on(false);
            std::thread::sleep(std::time::Duration::from_millis(30));
        });
        let dedicated = std::thread::spawn(move || {
            adopt_isolation(counters);
            let _g = enter_toplevel_analysis_on(true);
            assert!(inner_work_parallel(), "dedicated pool always parallel");
            counters.toplevel_in_flight()
        })
        .join()
        .unwrap();
        assert!(
            dedicated <= 2,
            "dedicated analysis must not count as in flight"
        );
        shared_b.join().unwrap();
        drop(_shared_a);
        assert_eq!(counters.toplevel_in_flight(), 0);
        assert!(!DEDICATED_POOL.with(Cell::get));
    }

    /// The counters these tests assert on are process-global: every analysis
    /// in the binary moves them. Before the tests took a private set, an
    /// unrelated test running an analysis at the wrong moment made them fail
    /// — the observed symptom was `assert_eq!(TOPLEVEL_IN_FLIGHT, before)`
    /// reporting 1, and `inner_work_parallel()` returning false at what the
    /// test believed was zero in-flight. This reproduces that interference
    /// deliberately and shows isolation holds against it.
    #[test]
    fn isolated_counters_ignore_concurrent_global_analyses() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counters = isolate_counters();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_writer = std::sync::Arc::clone(&stop);
        // A stand-in for any other test in this binary running an analysis:
        // it enters and leaves the *global* counter continuously.
        let noise = std::thread::spawn(move || {
            while !stop_writer.load(Ordering::Acquire) {
                let _g = enter_toplevel_analysis_on(false);
                std::thread::yield_now();
            }
        });
        for _ in 0..2000 {
            assert_eq!(counters.toplevel_in_flight(), 0);
            assert!(inner_work_parallel(), "no analysis in flight on this set");
            let one = enter_toplevel_analysis_on(false);
            assert_eq!(counters.toplevel_in_flight(), 1);
            drop(one);
        }
        stop.store(true, Ordering::Release);
        noise.join().unwrap();
        // Only the private set is asserted on. The guard's `Drop` is one code
        // path whichever set it resolves, so this proves the balance the noise
        // thread relies on too — whereas reading `TOPLEVEL_IN_FLIGHT` here
        // would reintroduce exactly the dependency this test exists to remove:
        // the global belongs to the whole binary, and any sibling test holding
        // an analysis at this instant makes it non-zero through no fault of
        // this one.
        assert_eq!(counters.toplevel_in_flight(), 0);
    }

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn inner_parallel_with_zero_or_one_toplevel() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _counters = isolate_counters();
        assert!(inner_work_parallel());
        let one = enter_toplevel_analysis_on(false);
        assert!(inner_work_parallel());
        drop(one);
        assert!(inner_work_parallel());
    }

    #[test]
    fn one_of_two_toplevels_owns_inner_parallelism() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counters = isolate_counters();
        let a = enter_toplevel_analysis_on(false);
        let b = enter_toplevel_analysis_on(false);
        assert!(inner_work_parallel());
        assert!(
            !std::thread::spawn(move || {
                adopt_isolation(counters);
                inner_work_parallel()
            })
            .join()
            .unwrap()
        );
        drop(b);
        assert!(inner_work_parallel());
        drop(a);
        assert!(inner_work_parallel());
    }

    /// A background thread's owner slot is not the foreground's. With one
    /// foreground slot and a background analysis holding a background one,
    /// a foreground analysis beside another still gets its own.
    #[test]
    fn background_owners_never_take_foreground_slots() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counters = isolate_counters();
        set_parallel_owner_caps(16, 8);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let background = std::thread::spawn(move || {
            adopt_isolation(counters);
            mark_thread_background();
            let _a = enter_toplevel_analysis_on(false);
            let _b = enter_toplevel_analysis_on(false);
            assert!(inner_work_parallel(), "background claims its own slot");
            assert_eq!(counters.background_inner_owners(), 1);
            ready_tx.send(()).unwrap();
            done_rx.recv().unwrap();
        });
        ready_rx.recv().unwrap();
        // Two foreground top-levels beside the two background ones: the
        // foreground slot is untouched, so the first foreground claim wins.
        let a = enter_toplevel_analysis_on(false);
        let b = enter_toplevel_analysis_on(false);
        assert_eq!(counters.inner_owners(), 0);
        assert!(
            inner_work_parallel(),
            "foreground slot was not consumed by background work"
        );
        assert_eq!(counters.inner_owners(), 1);
        drop(b);
        drop(a);
        done_tx.send(()).unwrap();
        background.join().unwrap();
        assert_eq!(counters.background_inner_owners(), 0);
        assert_eq!(counters.inner_owners(), 0);
    }

    #[test]
    fn wait_work_runs_queued_jobs_once_each_and_never_nests() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!run_wait_work(), "nothing installed");
        let queue = AtomicUsize::new(0);
        let nested_ran = AtomicUsize::new(0);
        let hook = || -> bool {
            if queue.fetch_add(1, Ordering::Relaxed) >= 3 {
                return false;
            }
            // A job that itself waits must not pull another job.
            if run_wait_work() {
                nested_ran.fetch_add(1, Ordering::Relaxed);
            }
            true
        };
        with_wait_work(&hook, || {
            let before = wait_work_runs();
            assert!(run_wait_work());
            assert!(run_wait_work());
            assert!(run_wait_work());
            assert!(!run_wait_work(), "queue exhausted");
            assert_eq!(wait_work_runs() - before, 3);
            assert_eq!(nested_ran.load(Ordering::Relaxed), 0);
        });
        assert!(!run_wait_work(), "uninstalled");
    }

    #[test]
    fn wait_work_is_per_thread_and_nested_scans_restore_the_outer_queue() {
        let outer_ran = AtomicUsize::new(0);
        let outer = || {
            outer_ran.fetch_add(1, Ordering::Relaxed);
            true
        };
        let inner = || false;
        with_wait_work(&outer, || {
            std::thread::scope(|s| {
                s.spawn(|| assert!(!run_wait_work(), "another thread sees no queue"));
            });
            with_wait_work(&inner, || assert!(!run_wait_work(), "inner queue is empty"));
            assert!(run_wait_work(), "outer queue restored");
        });
        assert_eq!(outer_ran.load(Ordering::Relaxed), 1);
        assert!(!run_wait_work());
    }

    #[test]
    fn concurrent_scans_share_one_pending_total() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let threads = rayon::current_num_threads();
        let a = PendingPaths::new(threads);
        let b = PendingPaths::new(threads);
        assert!(!toplevel_draining());
        for _ in 0..threads {
            a.admit();
        }
        assert!(!toplevel_draining(), "b still holds a full queue");
        drop(b);
        assert!(toplevel_draining(), "a has nothing left to admit");
        drop(a);
        assert!(!toplevel_draining(), "no ordered scan running");
    }
}
