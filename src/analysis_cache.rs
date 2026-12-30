//! SQLite-based analysis result cache.
//!
//! Caches `AnalysisReport` results keyed by `(file SHA256, options hash, traits revision)`.
//! Reports are stored as zstd-compressed JSON blobs in a SQLite database with WAL mode.
//!
//! # Concurrency
//!
//! Each thread holds its own `Connection` to the database. WAL mode allows all reader
//! threads to proceed concurrently without blocking each other. A bounded writer queues
//! disk persistence and batches transactions; analysis threads never wait on write locks.
//!
//! # Cache Invalidation
//!
//! Cache entries are automatically invalidated when:
//! - The file content changes (different SHA256)
//! - Trait definitions are modified (different content digest, see
//!   `cache::traits_revision_fingerprint_for`)
//! - The cleave binary is updated (different ELF build-id)
//! - Analysis options change (different options hash)
//!
//! # Eviction
//!
//! When the cache exceeds its entry cap, eviction runs down to 90% of the cap
//! (sorted by last-access time). A store samples the eviction point 1-in-100
//! and, when it fires, hands the work to a background thread with its own
//! connection — the `SELECT COUNT(*)` gate and `DELETE` never block the
//! storing thread. A per-table guard keeps at most one eviction in flight, so
//! the cache stays close to the ceiling on long-running scans (10M+ files over
//! multiple days) without ever stalling the hot path.

mod writer;

pub(crate) fn flush_pending() {
    writer::flush();
}

use crate::AnalysisOptions;
use crate::cache::cache_dir;
use crate::capabilities::CapabilityMapper;
use crate::engine::Settings;
use crate::types::AnalysisReport;
use crate::types::FileAnalysis;
use rusqlite::Connection;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::SystemTime;

/// Maximum number of toplevel report cache entries before eviction triggers.
const MAX_REPORT_ENTRIES: i64 = 100_000;

/// Maximum number of file analysis cache entries before eviction triggers.
const MAX_FILE_ANALYSIS_ENTRIES: i64 = 500_000;

/// Reciprocal probability of running eviction on each store (1-in-N).
///
/// With cache caps in the 100k-entry range and a few dozen concurrent writers,
/// `interval = 100` keeps overshoot under ~2.5 % of cap (at most
/// `threads * (interval-1)` entries between checks). The eviction itself is
/// cheap — an indexed range scan — but the `SELECT COUNT(*)` that gates it is
/// O(n) on the table; running it once per 100 stores instead of once per 10
/// cuts that gate cost by 10× on the cache-store hot path.
const EVICTION_CHECK_INTERVAL: u64 = 100;

/// After eviction, target this fraction of the cap. Bringing the cache down to
/// 90% avoids oscillation where each eviction only shaves 10% of *current*
/// size (which, when current > cap, leaves us still above cap).
const EVICTION_TARGET_NUMERATOR: i64 = 9;
const EVICTION_TARGET_DENOMINATOR: i64 = 10;

/// Evict entries idle longer than this regardless of the count cap, so nothing
/// lingers indefinitely. Keyed on `last_accessed`, so a still-used entry is
/// never dropped for age alone. 30 days.
const MAX_IDLE_SECS: i64 = 30 * 24 * 60 * 60;

/// Byte ceiling for the cache DB's live data. Enforced by evicting the
/// least-recently-used rows once a table's blobs exceed its share — not by
/// VACUUM (which can't delete live rows, and stalls concurrent writers while it
/// rewrites a multi-GB WAL DB). SQLite reuses the pages freed by eviction, so
/// the file stops growing even though it isn't shrunk back on disk. 2 GiB.
const MAX_DB_BYTES: i64 = 2 * 1024 * 1024 * 1024;

/// Each of the two cache tables is bounded to half of [`MAX_DB_BYTES`], so their
/// combined live data stays within the ceiling.
const MAX_TABLE_BYTES: i64 = MAX_DB_BYTES / 2;

/// Global store counter for report cache eviction scheduling, shared across all threads.
static REPORT_STORE_COUNT: AtomicU64 = AtomicU64::new(0);

/// Global store counter for file analysis cache eviction scheduling.
static FILE_ANALYSIS_STORE_COUNT: AtomicU64 = AtomicU64::new(0);

/// Bytes a table takes on between size checks. A check leaves a table at or
/// under nine tenths of its cap, so it cannot pass the cap before another
/// tenth is stored; half of that covers an eviction that stopped short of its
/// target. Summing a full table's blob lengths on every eviction pass cost a
/// cold dependency scan ~37 core-seconds.
const SIZE_CHECK_BYTES: u64 = MAX_TABLE_BYTES.unsigned_abs() / 20;

/// Bytes stored to each table since its last size check. Each starts at the
/// threshold so a process's first eviction pass measures the table.
static REPORT_BYTES_UNCHECKED: AtomicU64 = AtomicU64::new(SIZE_CHECK_BYTES);
static FILE_ANALYSIS_BYTES_UNCHECKED: AtomicU64 = AtomicU64::new(SIZE_CHECK_BYTES);

/// Database path, resolved once at first use. `None` means no cache directory.
static DB_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

/// A report analysis can be expensive enough that two sides of a diff reach
/// the persistent cache miss at the same time. Keep those callers in one
/// in-process "single flight": one runs the pipeline, the others wait for
/// its report instead of analyzing identical bytes a second time.
///
/// Weak values are intentional. Completed flights remain discoverable while a
/// waiter is still holding the result, but the map does not retain reports or
/// flight state after the last caller releases it.
#[derive(Clone, Hash, PartialEq, Eq)]
struct FlightKey {
    kind: String,
    sha256: String,
    options_hash: String,
    traits_revision: i64,
}

struct FlightResult {
    done: bool,
    report: Option<Arc<AnalysisReport>>,
}

struct FlightState {
    result: Mutex<FlightResult>,
    wake: Condvar,
    /// Diagnostics for a wait that overruns: who owns this flight.
    owner_thread: Option<usize>,
    owner_label: Mutex<String>,
    /// The owner executes on an exclusive pool and its scan caller blocks
    /// without stealing. Publishing its result needs no scan-pool worker.
    isolated_owner: std::sync::atomic::AtomicBool,
}

static IN_FLIGHT: OnceLock<Mutex<HashMap<FlightKey, Weak<FlightState>>>> = OnceLock::new();

/// Notices, during a wait, that nothing in the process is computing.
///
/// A wait is for an owner that is working. Rayon lets a thread blocked in a
/// `join` run any pending job on top of it, a whole analysis included; when
/// that analysis waits for an owner whose own `join` needs the frame
/// underneath, neither can move, every thread sleeps, and the wait ran to
/// its deadline: 180 s, once in some 30 scans of a folder whose packages
/// fetch one wheel twice. Which frames a thread holds is rayon's to know, so
/// the cycle is recognised by its effect: a working thread uses a whole
/// processor, and a waiter polling some 0.3% of one.
///
/// An owner waiting on a child process or a slow disk looks idle too. Giving
/// up there costs a second analysis, on processors nothing else wanted.
struct IdleWatch {
    /// When the current window began, and the process's CPU time then.
    window: (std::time::Instant, std::time::Duration),
    /// How long the windows before it have been idle, back to the last busy one.
    idle: std::time::Duration,
}

impl IdleWatch {
    /// The shortest stretch judged busy or idle.
    const WINDOW: std::time::Duration = std::time::Duration::from_millis(250);
    /// The idle stretch that ends a wait.
    const GIVE_UP: std::time::Duration = std::time::Duration::from_secs(1);

    /// `None` where the platform does not report the process's CPU time: a
    /// wait there ends only at its deadline.
    fn start() -> Option<Self> {
        Some(Self {
            window: (std::time::Instant::now(), process_cpu_time()?),
            idle: std::time::Duration::ZERO,
        })
    }

    /// Whether the process has now been idle for [`Self::GIVE_UP`].
    fn idle_too_long(&mut self) -> bool {
        let now = std::time::Instant::now();
        if now.saturating_duration_since(self.window.0) < Self::WINDOW {
            return false;
        }
        process_cpu_time().is_some_and(|cpu| self.observe(now, cpu))
    }

    /// Close the window at `now`, when the process had used `cpu`, and say
    /// whether the idle stretch has reached [`Self::GIVE_UP`]. A window is
    /// busy when the process used a quarter of one processor through it.
    fn observe(&mut self, now: std::time::Instant, cpu: std::time::Duration) -> bool {
        let elapsed = now.saturating_duration_since(self.window.0);
        let busy = cpu.saturating_sub(self.window.1) >= elapsed / 4;
        self.idle = if busy {
            std::time::Duration::ZERO
        } else {
            self.idle + elapsed
        };
        self.window = (now, cpu);
        self.idle >= Self::GIVE_UP
    }
}

/// The user and system CPU time this process has used.
#[cfg(unix)]
fn process_cpu_time() -> Option<std::time::Duration> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: `usage` is valid and writable for the call.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: `getrusage` returned 0, so it filled `usage`.
    let usage = unsafe { usage.assume_init() };
    let time = |t: libc::timeval| {
        let nanos = u32::try_from(t.tv_usec).ok()?.checked_mul(1000)?;
        Some(std::time::Duration::new(
            u64::try_from(t.tv_sec).ok()?,
            nanos,
        ))
    };
    Some(time(usage.ru_utime)? + time(usage.ru_stime)?)
}

#[cfg(not(unix))]
fn process_cpu_time() -> Option<std::time::Duration> {
    None
}

/// The role a caller holds while analyzing one content hash.
pub(crate) struct ReportFlight {
    key: FlightKey,
    state: Arc<FlightState>,
    owner: bool,
    completed: bool,
}

impl ReportFlight {
    pub(crate) fn is_owner(&self) -> bool {
        self.owner
    }

    pub(crate) fn mark_isolated_owner(&self) {
        if self.owner && crate::rayon_nest::on_isolated_leaf_pool() {
            self.state.isolated_owner.store(true, Ordering::Release);
        }
    }

    pub(crate) fn can_wait_for_isolated_owner(&self) -> bool {
        !self.owner
            && !owns_any_flight()
            && !crate::rayon_nest::on_dedicated_pool()
            && !crate::rayon_nest::on_isolated_leaf_pool()
            && self.state.isolated_owner.load(Ordering::Acquire)
    }

    /// Only scan workers that own no member may wait here. Private workers
    /// never wait for another pool, so isolated owners cannot form cycles.
    pub(crate) fn wait_isolated(
        &self,
        deadline: std::time::Duration,
    ) -> Option<Option<AnalysisReport>> {
        if !self.can_wait_for_isolated_owner() {
            return None;
        }
        self.wait_completed_bounded(deadline)
    }

    /// Wait for the owner and clone its report. Returns `None` when this
    /// caller is the owner, when the owner failed, or when waiting would block
    /// a Rayon worker. In the latter case the caller must analyze independently
    /// so nested work in the same pool can always make progress.
    pub(crate) fn wait(&self) -> Option<AnalysisReport> {
        if self.owner {
            return None;
        }

        // A follower may be running inside the same Rayon pool as its owner,
        // and archive/member/trait analysis all create nested Rayon work.
        // Neither parking nor `rayon::yield_now` is safe here: parking can
        // exhaust the pool, while yielding can recursively execute more
        // followers of this same flight and never unwind to the owner. Do not
        // wait on a Rayon worker. Callers fall back to independent analysis;
        // archive diffs avoid that work in the common case by collecting the
        // old archive first and serving unchanged new members from SHA cache.
        if rayon::current_thread_index().is_some() {
            let result = self
                .state
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return result
                .done
                .then(|| result.report.as_deref().cloned())
                .flatten();
        }

        let mut result = self
            .state
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !result.done {
            result = self
                .state
                .wake
                .wait(result)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        result.report.as_deref().cloned()
    }

    /// [`Self::wait`] with a deadline, for a caller off the rayon pool that
    /// would rather duplicate the work than wait indefinitely: `None` when
    /// `deadline` passes first, otherwise what [`Self::wait`] returns. The
    /// owner may be a worker in another pool that is saturated with its own
    /// heavy members (a whale on its private pool), and then a small member
    /// it shares with everyone can take it tens of seconds to reach; a
    /// serial analysis parked on it for that long is a stall, not a saving.
    pub(crate) fn wait_bounded(
        &self,
        deadline: std::time::Duration,
    ) -> Option<Option<AnalysisReport>> {
        if self.owner || rayon::current_thread_index().is_some() {
            return Some(self.wait());
        }
        self.wait_completed_bounded(deadline)
    }

    fn wait_completed_bounded(
        &self,
        deadline: std::time::Duration,
    ) -> Option<Option<AnalysisReport>> {
        let started = std::time::Instant::now();
        let mut result = self
            .state
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !result.done {
            let Some(remaining) = deadline.checked_sub(started.elapsed()) else {
                tracing::debug!(
                    sha256 = %self.key.sha256,
                    owner = %self.owner_label(),
                    "single-flight wait exceeded its deadline; analyzing independently"
                );
                return None;
            };
            result = self
                .state
                .wake
                .wait_timeout(result, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        Some(result.report.as_deref().cloned())
    }

    /// [`Self::wait`] for a rayon worker: while the owner works, run this
    /// worker's *own* pending jobs (its archive's other members) instead of
    /// parking or re-analyzing.
    ///
    /// A worker that re-analyzes the bytes itself (the previous behaviour)
    /// doubles the work — measured on an npm corpus where seven archives
    /// carrying one identical 10 MB bundle all began in the same scheduling
    /// wave and each paid the full ~33 CPU-seconds. Only the local deque is
    /// drained (`rayon::yield_local`), never stolen work: a waiter that
    /// steals a foreign job can nest into another wait, or hold a half of
    /// the very join the owner is blocked in — both observed as multi-minute
    /// stalls. Owners themselves never wait (see `owns_any_flight`), and a
    /// waiter is meant to hold nothing another thread's join depends on, so
    /// the owner makes progress and the wait resolves.
    ///
    /// Returns `None` when `deadline` passes first, or once the process has
    /// stopped computing (see [`IdleWatch`]): the caller then analyzes on its
    /// own, so any wait cycle this design has not foreseen degrades into
    /// duplicated work rather than a wedged scan.
    pub(crate) fn wait_yielding(
        &self,
        deadline: std::time::Duration,
    ) -> Option<Option<AnalysisReport>> {
        if self.owner {
            return Some(self.wait());
        }
        // `waited` excludes time spent on queued scan paths pulled through
        // `rayon_nest::run_wait_work`: that is useful work, not a wait, and
        // must not trip the deadline.
        let mut waited = std::time::Duration::ZERO;
        let mut mark = std::time::Instant::now();
        let mut idle = IdleWatch::start();
        loop {
            waited += mark.elapsed();
            mark = std::time::Instant::now();
            {
                let result = self
                    .state
                    .result
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if result.done {
                    return Some(result.report.as_deref().cloned());
                }
            }
            if waited > deadline {
                tracing::warn!(
                    waited_s = waited.as_secs(),
                    sha256 = %self.key.sha256,
                    owner_thread = ?self.state.owner_thread,
                    owner = %self.owner_label(),
                    "single-flight wait exceeded its deadline; analyzing independently"
                );
                return None;
            }
            if idle.as_mut().is_some_and(IdleWatch::idle_too_long) {
                tracing::warn!(
                    waited_ms = waited.as_millis() as u64,
                    sha256 = %self.key.sha256,
                    owner_thread = ?self.state.owner_thread,
                    owner = %self.owner_label(),
                    "single-flight wait found the process idle; analyzing independently"
                );
                return None;
            }
            if waited.as_secs() >= 30 && waited.as_millis() % 30_000 < 3 {
                tracing::info!(
                    waited_s = waited.as_secs(),
                    sha256 = %self.key.sha256,
                    owner_thread = ?self.state.owner_thread,
                    owner = %self.owner_label(),
                    "single-flight wait still pending"
                );
            }
            match rayon::yield_local() {
                Some(rayon::Yield::Executed) => {}
                _ => {
                    if crate::rayon_nest::run_wait_work() {
                        mark = std::time::Instant::now();
                        continue;
                    }
                    let result = self
                        .state
                        .result
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !result.done {
                        let _ = self
                            .state
                            .wake
                            .wait_timeout(result, std::time::Duration::from_millis(2))
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                }
            }
        }
    }

    /// Name the analysis this flight stands for (the owner's member path),
    /// for wait diagnostics.
    pub(crate) fn set_label(&self, label: &str) {
        if self.owner
            && let Ok(mut l) = self.state.owner_label.lock()
        {
            *l = label.to_string();
        }
    }

    fn owner_label(&self) -> String {
        self.state
            .owner_label
            .lock()
            .map(|l| l.clone())
            .unwrap_or_default()
    }

    /// Release an unused observer before running an independent fallback.
    /// Keeping it alive through that work makes the owner copy and retain a
    /// report that this caller will never consume.
    pub(crate) fn run_independently<T>(self, work: impl FnOnce() -> T) -> T {
        drop(self);
        work()
    }

    /// Publish the completed report to waiters and release the flight. The
    /// report is copied once into an Arc when waiters exist; otherwise the
    /// flight retires without copying any report storage.
    pub(crate) fn complete(mut self, report: Option<&AnalysisReport>) {
        if !self.owner || self.completed {
            return;
        }
        if release_unobserved_flight(&self.key, &self.state) {
            self.completed = true;
            release_owned(&self.key);
            return;
        }
        {
            let mut result = self
                .state
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            result.report = report.map(|r| Arc::new(r.clone()));
            result.done = true;
            drop(result);
            self.state.wake.notify_all();
        }
        remove_flight(&self.key, &self.state);
        self.completed = true;
        release_owned(&self.key);
    }
}

/// Remove an owner-only flight atomically with respect to new followers.
/// Every follower obtains its strong reference under this same map lock in
/// `acquire_flight`. With the lock held, a count of one means nobody can read
/// a published result, and removing the weak entry prevents a later caller
/// from joining this retired state. Flights with waiters keep the existing
/// publish-then-remove path, including callers arriving during the copy.
fn release_unobserved_flight(key: &FlightKey, state: &Arc<FlightState>) -> bool {
    let flights = IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
    let mut flights = flights
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if Arc::strong_count(state) == 1
        && flights
            .get(key)
            .is_some_and(|current| std::ptr::eq(current.as_ptr(), Arc::as_ptr(state)))
    {
        flights.remove(key);
        true
    } else {
        false
    }
}

fn release_owned(key: &FlightKey) {
    if key.kind == "member" {
        OWNED_FLIGHTS.with(|c| c.set(c.get().saturating_sub(1)));
    }
}

impl Drop for ReportFlight {
    fn drop(&mut self) {
        if !self.owner || self.completed {
            return;
        }
        let mut result = self
            .state
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        result.done = true;
        self.state.wake.notify_all();
        drop(result);
        remove_flight(&self.key, &self.state);
        release_owned(&self.key);
    }
}

fn remove_flight(key: &FlightKey, state: &Arc<FlightState>) {
    let flights = IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
    let mut flights = flights
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if flights
        .get(key)
        .and_then(Weak::upgrade)
        .is_some_and(|current| Arc::ptr_eq(&current, state))
    {
        flights.remove(key);
    }
}

/// Acquire the in-process single-flight slot for a content hash.
pub(crate) fn acquire_report_flight(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
) -> ReportFlight {
    acquire_flight("report", sha256, file_type, options, settings)
}

/// A member walk has no container findings yet. Keep it separate from both
/// complete reports and individual members in the flight table.
pub(crate) fn acquire_archive_flight(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
) -> ReportFlight {
    acquire_flight("archive", sha256, file_type, options, settings)
}

/// Acquire a single-flight slot for an archive member. Identical bytes share
/// analysis only when they have the same detected type: a path-derived type is
/// part of the analyzer input, so sharing across types can change both trait
/// evaluation and whether an archive member is analyzed at all.
pub(crate) fn acquire_member_flight(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
) -> ReportFlight {
    acquire_flight("member", sha256, file_type, options, settings)
}

thread_local! {
    /// Flights this thread currently owns (nested: an archive member whose
    /// analysis is in progress on this stack). See [`ReportFlight::owns_any`].
    static OWNED_FLIGHTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether the calling thread is inside an analysis it owns a flight for.
///
/// Such a thread must never block on another flight: rayon lets an owner
/// stuck in a `join` steal arbitrary pending jobs, including a duplicate
/// of the very member it owns, and a wait there — or a longer cycle through
/// two owners each stealing the other's duplicate — can never complete
/// because completion needs the owner's stack to unwind. Threads that own
/// nothing may wait: the owner they wait on never blocks, so it finishes.
pub(crate) fn owns_any_flight() -> bool {
    OWNED_FLIGHTS.with(|c| c.get() > 0)
}

fn acquire_flight(
    kind: &str,
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
) -> ReportFlight {
    let key = FlightKey {
        kind: kind.to_string(),
        sha256: sha256.to_string(),
        options_hash: typed_options_hash(options, settings, file_type),
        traits_revision: ambient_traits_revision(),
    };
    let flights = IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
    let mut flights = flights
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(state) = flights.get(&key).and_then(Weak::upgrade) {
        return ReportFlight {
            key,
            state,
            owner: false,
            completed: false,
        };
    }
    let state = Arc::new(FlightState {
        result: Mutex::new(FlightResult {
            done: false,
            report: None,
        }),
        wake: Condvar::new(),
        owner_thread: rayon::current_thread_index(),
        owner_label: Mutex::new(String::new()),
        isolated_owner: std::sync::atomic::AtomicBool::new(false),
    });
    flights.insert(key.clone(), Arc::downgrade(&state));
    drop(flights);
    // Only member flights count: every top-level path owns its report
    // flight for the whole analysis, which would otherwise mark all of its
    // member waits as "owning" and disable waiting entirely.
    if key.kind == "member" {
        OWNED_FLIGHTS.with(|c| c.set(c.get() + 1));
    }
    ReportFlight {
        key,
        state,
        owner: true,
        completed: false,
    }
}

// Per-thread SQLite connection. Initialized lazily on first use.
thread_local! {
    static CONN: RefCell<Option<Connection>> = const { RefCell::new(None) };
}

/// Resolve the database path, or `None` if caching is disabled or unavailable.
/// The skip setting is read on every call, so an override set after the
/// first lookup still takes effect.
fn db_path() -> Option<&'static Path> {
    if crate::cache::skip_cache() {
        return None;
    }
    DB_PATH
        .get_or_init(|| match cache_dir() {
            Ok(dir) => Some(dir.join("analysis-cache.db")),
            Err(e) => {
                tracing::warn!("Cache directory unavailable: {}", e);
                None
            }
        })
        .as_deref()
}

/// The longest a new connection waits on another's lock while it sets up.
const SETUP_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

/// Open a new connection to `path` with WAL mode and the cache schema.
fn open_connection(path: &Path) -> Result<Connection, rusqlite::Error> {
    let started = std::time::Instant::now();
    let conn = Connection::open(path)?;
    // Setup gets a short, bounded wait rather than none: when a process starts,
    // each analysis thread opens a connection at once, and the first one
    // rebuilds the WAL index under an exclusive lock held for a few
    // milliseconds. With no wait every other thread failed and ran uncached.
    // It must still never inherit rusqlite's five-second default.
    conn.busy_timeout(SETUP_BUSY_TIMEOUT)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    // No fsync, ever: this is a cache, rebuilt from the files it describes,
    // and a database the OS lost writes to is deleted and recreated on first
    // read (see `is_corruption_error`). With fsync, the WAL checkpoint
    // every few runs inherit at exit cost ~25 ms, almost all of it flushing.
    conn.pragma_update(None, "synchronous", "OFF")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS toplevel_report_cache (
            sha256 TEXT NOT NULL,
            options_hash TEXT NOT NULL,
            traits_timestamp INTEGER NOT NULL,
            report BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            last_accessed INTEGER NOT NULL,
            PRIMARY KEY (sha256, options_hash, traits_timestamp)
        );
        CREATE INDEX IF NOT EXISTS idx_toplevel_report_last_accessed
            ON toplevel_report_cache(last_accessed);
        CREATE TABLE IF NOT EXISTS file_analysis_cache (
            sha256 TEXT NOT NULL,
            options_hash TEXT NOT NULL,
            traits_timestamp INTEGER NOT NULL,
            file_analysis BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            last_accessed INTEGER NOT NULL,
            PRIMARY KEY (sha256, options_hash, traits_timestamp)
        );
        CREATE INDEX IF NOT EXISTS idx_file_analysis_last_accessed
            ON file_analysis_cache(last_accessed);",
    )?;
    // Lookups are optional work and must never park an analysis worker.
    conn.busy_timeout(std::time::Duration::ZERO)?;
    tracing::debug!(path = %path.display(), open_ms = started.elapsed().as_millis() as u64,
        "Analysis cache connection opened");
    Ok(conn)
}

/// Whether `err` reflects the *database file itself* being unreadable
/// (corrupt header, wrong magic, wrong page size, …) rather than a busy or
/// locked file. Only this class justifies deleting and recreating the file
/// in [`with_conn`]'s recovery path — `SQLITE_BUSY`/`SQLITE_LOCKED` mean a
/// concurrent writer (this process's own other threads, or an entirely
/// different `cleave` process sharing the same cache directory) briefly held
/// the file, which `busy_timeout` already retries around; treating that as
/// "corrupt" and deleting the shared DB out from under a live sibling
/// process would be a self-inflicted data-loss bug, not a repair.
fn is_corruption_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase,
                ..
            },
            _
        )
    )
}

/// Whether `err` is another connection holding a lock (`SQLITE_BUSY` or
/// `SQLITE_LOCKED`): transient, and retried on this thread's next lookup.
fn is_busy_error(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

/// Execute `f` with this thread's SQLite connection, initializing it if needed.
/// Returns `None` if caching is disabled or the connection cannot be established.
fn with_conn<T>(f: impl FnOnce(&Connection) -> T) -> Option<T> {
    let path = db_path()?;
    CONN.with(|cell| {
        let mut opt = cell.borrow_mut();
        if opt.is_none() {
            *opt = open_connection(path)
                .or_else(|e| {
                    if !is_corruption_error(&e) {
                        // Busy/locked (or any other transient failure): another
                        // connection — possibly a different process — holds the
                        // file right now. Leave it alone; this call just runs
                        // without a cache, and a later call retries afresh.
                        tracing::debug!("Cache open failed (transient, not recreating): {}", e);
                        return Err(e);
                    }
                    // The database file itself is corrupt — delete and recreate.
                    tracing::debug!("Cache open failed, recreating: {}", e);
                    if let Err(e) = std::fs::remove_file(path) {
                        tracing::debug!("Failed to remove corrupt cache db: {}", e);
                    }
                    if let Err(e) = std::fs::remove_file(path.with_extension("db-wal")) {
                        tracing::debug!("Failed to remove corrupt cache WAL: {}", e);
                    }
                    if let Err(e) = std::fs::remove_file(path.with_extension("db-shm")) {
                        tracing::debug!("Failed to remove corrupt cache SHM: {}", e);
                    }
                    open_connection(path)
                })
                .map_err(|e| {
                    // Contention outlasting the setup wait is expected under a
                    // sibling process and costs only this one lookup. Anything
                    // else (permissions, a full disk) persists, so say it once
                    // rather than on every lookup of every thread.
                    static WARNED: AtomicBool = AtomicBool::new(false);
                    if is_busy_error(&e) || WARNED.swap(true, Ordering::Relaxed) {
                        tracing::debug!("Analysis cache unavailable: {}", e);
                    } else {
                        tracing::warn!("Analysis cache unavailable: {}", e);
                    }
                })
                .ok();
        }
        opt.as_ref().map(f)
    })
}

/// SQL for one cache table: (lookup, touch, store).
fn table_sql(kind: memo::Kind) -> [&'static str; 3] {
    match kind {
        memo::Kind::Report => [
            "SELECT report, last_accessed FROM toplevel_report_cache
             WHERE sha256 = ?1 AND options_hash = ?2 AND traits_timestamp = ?3",
            "UPDATE toplevel_report_cache SET last_accessed = ?1
             WHERE sha256 = ?2 AND options_hash = ?3 AND traits_timestamp = ?4",
            "INSERT OR REPLACE INTO toplevel_report_cache
             (sha256, options_hash, traits_timestamp, report, created_at, last_accessed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
        ],
        memo::Kind::FileAnalysis => [
            "SELECT file_analysis, last_accessed FROM file_analysis_cache
             WHERE sha256 = ?1 AND options_hash = ?2 AND traits_timestamp = ?3",
            "UPDATE file_analysis_cache SET last_accessed = ?1
             WHERE sha256 = ?2 AND options_hash = ?3 AND traits_timestamp = ?4",
            "INSERT OR REPLACE INTO file_analysis_cache
             (sha256, options_hash, traits_timestamp, file_analysis, created_at, last_accessed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
        ],
    }
}

/// Look up the serialized JSON of a cached entry in `conn`. Returns `None` on
/// a miss or an undecodable blob.
fn cache_lookup_conn(
    conn: &Connection,
    kind: memo::Kind,
    sha256: &str,
    opts_hash: &str,
    traits_ts: i64,
) -> Option<Vec<u8>> {
    let [lookup, touch, _] = table_sql(kind);
    let (compressed, last_accessed): (Vec<u8>, i64) = conn
        .prepare_cached(lookup)
        .ok()?
        .query_row(rusqlite::params![sha256, opts_hash, traits_ts], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .ok()?;

    // Update last_accessed best-effort; may lose the race with another writer, that's fine.
    let now = unix_timestamp();
    if now.saturating_sub(last_accessed) >= 600 {
        let _ = conn.execute(touch, rusqlite::params![now, sha256, opts_hash, traits_ts]);
    }

    crate::cache::decode_cached_zstd(compressed.as_slice()).ok()
}

/// Store serialized JSON in `conn` for cache round-trip tests.
#[cfg(test)]
fn cache_store_conn(
    conn: &Connection,
    kind: memo::Kind,
    sha256: &str,
    opts_hash: &str,
    traits_ts: i64,
    json: &[u8],
) {
    let Ok(compressed) = zstd::encode_all(json, 3) else {
        return;
    };
    let [_, _, store] = table_sql(kind);
    let now = unix_timestamp();
    let _ = conn.execute(
        store,
        rusqlite::params![sha256, opts_hash, traits_ts, compressed, now],
    );
}

/// Guards so at most one background eviction per table runs at a time; a
/// store that samples the eviction point while one is in flight skips it.
static REPORT_EVICTING: AtomicBool = AtomicBool::new(false);
static FILE_ANALYSIS_EVICTING: AtomicBool = AtomicBool::new(false);

/// Run a table eviction on a background thread with its own connection, so
/// the `SELECT COUNT(*)` gate and `DELETE` never block the storing thread.
/// No-op if an eviction for this table is already running, caching is
/// disabled, or the thread/connection cannot be created.
fn spawn_eviction(guard: &'static AtomicBool, evict: fn(&Connection)) {
    if guard
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let Some(path) = db_path().map(Path::to_path_buf) else {
        guard.store(false, Ordering::Release);
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("cleave-cache-evict".into())
        .spawn(move || {
            if let Ok(conn) = open_connection(&path) {
                evict(&conn);
            }
            guard.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        guard.store(false, Ordering::Release);
    }
}

/// Delete entries in `table` not accessed within [`MAX_IDLE_SECS`] (the 30-day
/// TTL). Best-effort; `table` is a trusted literal from this module, never user
/// input, so the interpolation is safe.
fn evict_idle(conn: &Connection, table: &str) {
    let cutoff = unix_timestamp() - MAX_IDLE_SECS;
    if let Ok(n) = conn.execute(
        &format!("DELETE FROM {table} WHERE last_accessed < ?1"),
        rusqlite::params![cutoff],
    ) && n > 0
    {
        tracing::info!(deleted = n, table, "Evicted cache entries past 30d TTL");
    }
}

/// [`enforce_table_bytes`], once [`SIZE_CHECK_BYTES`] have been stored to the
/// table since its last check.
fn enforce_table_bytes_when_due(
    conn: &Connection,
    table: &str,
    blob: &str,
    max_bytes: i64,
    unchecked: &AtomicU64,
) {
    if unchecked.load(Ordering::Relaxed) < SIZE_CHECK_BYTES {
        return;
    }
    unchecked.store(0, Ordering::Relaxed);
    enforce_table_bytes(conn, table, blob, max_bytes);
}

/// Keep `table`'s live data within its byte share ([`MAX_TABLE_BYTES`]) by
/// deleting the least-recently-used rows (by `last_accessed`). The row count to
/// delete is estimated from the mean entry size — approximate, but eviction is
/// sampled repeatedly and converges. `blob` is the size-bearing column;
/// `table`/`blob` are trusted module literals, never user input. Best-effort.
fn enforce_table_bytes(conn: &Connection, table: &str, blob: &str, max_bytes: i64) {
    let used: i64 = conn
        .query_row(
            &format!("SELECT COALESCE(SUM(LENGTH({blob})), 0) FROM {table}"),
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let target = max_bytes / 10 * 9;
    if used <= target {
        return;
    }
    let count: i64 = conn
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap_or(0);
    let avg = used.checked_div(count).unwrap_or(0).max(1);
    let to_delete = (used - target) / avg;
    if to_delete <= 0 {
        return;
    }
    if let Ok(n) = conn.execute(
        &format!(
            "DELETE FROM {table} WHERE rowid IN
             (SELECT rowid FROM {table} ORDER BY last_accessed ASC LIMIT ?1)"
        ),
        rusqlite::params![to_delete],
    ) && n > 0
    {
        tracing::info!(
            deleted = n,
            table,
            "Evicted cache entries over the byte cap"
        );
    }
}

/// Evict oldest entries from the toplevel report cache when over
/// `MAX_REPORT_ENTRIES`, down to 90% of the cap so the cache doesn't
/// re-trigger eviction immediately. Runs on a background thread.
fn evict_report_cache(conn: &Connection) {
    evict_idle(conn, "toplevel_report_cache");

    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM toplevel_report_cache", [], |row| {
            row.get(0)
        })
        .unwrap_or(0);

    if total > MAX_REPORT_ENTRIES {
        let target = MAX_REPORT_ENTRIES * EVICTION_TARGET_NUMERATOR / EVICTION_TARGET_DENOMINATOR;
        let to_delete = total - target;
        if let Ok(n) = conn.execute(
            "DELETE FROM toplevel_report_cache WHERE rowid IN
             (SELECT rowid FROM toplevel_report_cache ORDER BY last_accessed ASC LIMIT ?1)",
            rusqlite::params![to_delete],
        ) {
            tracing::info!(
                deleted = n,
                remaining = total - n as i64,
                "Evicted old toplevel report cache entries"
            );
        }
    }

    enforce_table_bytes_when_due(
        conn,
        "toplevel_report_cache",
        "report",
        MAX_TABLE_BYTES,
        &REPORT_BYTES_UNCHECKED,
    );
}

/// Compute a short deterministic hash of the result-affecting analysis options.
///
/// Engine-level inputs come from `settings` (what the engine analyzing this
/// call was built for); only per-call inputs come from `options`.
fn options_hash(options: &AnalysisOptions, settings: &Settings) -> String {
    options_hash_with(
        options,
        settings,
        crate::yara_engine::result_affecting_overrides(),
    )
}

/// [`options_hash`] with the process-wide YARA overrides passed in.
fn options_hash_with(
    options: &AnalysisOptions,
    settings: &Settings,
    yara: crate::yara_engine::YaraOverrides,
) -> String {
    use sha2::{Digest, Sha256};

    // Sort so the key is independent of the order platforms were supplied on the
    // command line: platform filters `linux,macos` and `macos,linux` share cache entries.
    let mut platform_names: Vec<String> = settings
        .platforms
        .iter()
        .map(|p| format!("{p:?}"))
        .collect();
    platform_names.sort_unstable();
    let platforms_str = platform_names.join(",");
    // Cache version bumped v=5 → v=6 for the filefacts v6 schema cut
    // (Symbol enum collapse, Text/Literals split). Cached reports from
    // older binaries deserialize via `serde_json::Value` flexibility,
    // but the underlying field semantics differ — force re-analysis.
    //
    // `recovery=` folds in filefacts' recovery fingerprint (the binform
    // recovery policy). This lookup short-circuits *before* filefacts runs, so
    // without it a report built under an older recovery policy would be served
    // to a run with a newer one, hiding newly recovered symbols. filefacts' own
    // cache uses the same fingerprint; this keeps the report layer in step.
    // v=6 → v=7: the raw report now serializes the transient fields the cache
    // round-trip needs — context-line `notes`, finding `evidence` (compact
    // `spans`), and `composite_sources` (compact `from`). Older entries lack
    // them and would render anchorless, so force a re-analysis.
    // v=8 → v=9: reports now carry `suppressions` — the notable-or-above traits
    // that matched but were withheld or demoted by their own `unless:`/
    // `downgrade:` legs. A cache hit skips evaluation, which is the only place
    // they are produced, so an older entry would render a file as having
    // suppressed nothing when it suppressed something.
    // v=7 → v=8: `ContextLine` is now uniformly byte-addressed — `loc` is always a
    // byte offset (never a line number), `addr` is gone, and textual chunks carry
    // derived `line`/`col`. Older entries encode `loc` as a line number, which the
    // new renderer would misread as an offset, so force a re-analysis.
    // `cm=` separates compact-member-retention entries: the two modes fold
    // members with different retained fields (`kv`, `filefacts.values`), so
    // an entry written in one mode would change the other mode's output.
    // v=10: the per-file cache now stores only complete leaf reports. Older
    // entries may be root-only projections of archives or decoded trees;
    // falling back to one after full-report eviction silently loses children.
    // v=11: AST literals above 10 KB are retained under aggregate string
    // budgets; old reports omit that evidence even for unchanged rule packs.
    // v=12: per-query flow diagnostics and contextual field/literal traversal.
    // Older reports cannot distinguish unresolved evidence from a non-match.
    // v=13: cached verdicts retain and validate their originating path,
    // including negative path matches. Older entries may contain findings
    // inherited from a non-equivalent filename or parent directory.
    // v=14: risk aggregation is order-independent. Cached per-file scores
    // from older builds may have rounded differently for identical findings.
    // v=15: format-declared run bodies are separate analyzed source members;
    // older manifest reports omit their findings and analysis limitations.
    // v=16: CPIO entries consume alignment padding and reject malformed data;
    // older RPM reports may silently omit later members or extraction errors.
    // v=18: RPM header scriptlets are independently analyzed declared sources.
    // v=19: compound assignment flow retains both the old value and RHS;
    // cached verdicts may omit or misattribute those source relationships.
    // v=20: the key covers every input that changes a report: the YARA
    // overrides outside `AnalysisOptions` (`CLEAVE_SKIP_YARA`, builtin-only)
    // and the zip passwords, which decide whether encrypted members are read.
    // v=21: filefacts 2.0 renamed 75 fact keys (schema v9); older reports carry
    // the old names, which no rule reads any more. `recovery=` is the
    // fingerprint of the options the analysis opened files with.
    // v=22: compact members retain npm identity and install hooks for dependency
    // discovery. Historical compact reports discarded them before scan ran.
    // v=23: context windows store bytes as byte text (`s`) and no notes; notes
    // are derived from findings when a report renders.
    // v=27: combine the context-byte schema with packed binary extraction.
    // v=29: compact members retain bounded Yarn workspace declarations.
    // v=28: rizin severed — recovery is now unconditional binform, so the
    // standalone `rizin` on/off flag is gone and `recovery=` carries the policy.
    // v=30: filefacts 3.0 renamed people, hash, summary and archive-member keys
    // (schema v11); older reports carry the old names.
    // v=31: engine-emitted ids follow the taxonomy (`metadata/encoding::
    // base64-decoded-<type>`, `metadata/installer/layout::inno-setup-*`),
    // `structure` is no longer populated and partial extraction is the
    // `extraction-partial` analysis gap; older reports carry the old ids.
    // v=32: canonical child containment and universal child-composite evaluation.
    // Older reports can omit inherited findings and carrier composites.
    // `af=`/`mm=`: `all_files` decides which archive members are analyzed and
    // `max_memory_file_size` which .NET bundle members are skipped, so a
    // report from a run with other values lists different members.
    // v=33: `tools=` is gone. Which extractors a host has mattered only to
    // the few files that need one, yet finding out cost every process a
    // `PATH` search (~40 ms where `PATH` crosses an automounted `/home`). A
    // file that needed a missing tool now carries `AnalysisGap::ToolMissing`
    // and is not cached, so every cached report was made with the tools it
    // needed.
    // v=34: UPX-unpacked children capture their own evidence windows.
    // v=35: analyze archives after SFX configuration and at their exact span.
    // v=36: archive metadata no longer includes fallback text truncation.
    let zip_passwords = Sha256::digest(options.zip_passwords.join("\0").as_bytes());
    let key = format!(
        "v=36,cm={},3p={},yara={},yskip={},ybuiltin={},zpw={},upx={},plat={},hp={},sp={},ps={},fv={},af={},mm={},recovery={}",
        settings.compact_members,
        settings.third_party_yara,
        settings.yara,
        yara.skip,
        yara.builtin_only,
        hex::encode(&zip_passwords[..8]),
        settings.upx,
        platforms_str,
        settings.min_hostile_precision,
        settings.min_suspicious_precision,
        settings.precision_scoring,
        settings.full_validation,
        options.all_files,
        options.max_memory_file_size,
        filefacts::RECOVERY_FINGERPRINT,
    );
    let hash = Sha256::digest(key.as_bytes());
    // First 16 hex chars is plenty for a small option space
    hex::encode(hash)[..16].to_string()
}

/// Add the detected file type to the analysis key. Detection may depend on a
/// member's logical path when content is ambiguous, so SHA equality alone does
/// not guarantee that two paths have the same analysis semantics.
fn typed_options_hash(options: &AnalysisOptions, settings: &Settings, file_type: &str) -> String {
    use sha2::{Digest, Sha256};

    let key = format!("{},type={file_type}", options_hash(options, settings));
    let hash = Sha256::digest(key.as_bytes());
    hex::encode(hash)[..16].to_string()
}

/// An archive member's report cache type key: the detected type plus the
/// member's name. A file named for analysis is keyed by its type alone
/// (see [`named_file_report_lookup`]).
///
/// The table holds one row per key, and a row serves another path only when
/// the path guard finds the two equivalent. So byte-identical files whose
/// names the traits read differently -- `sample.cmd` beside `sample.bat`, two
/// same-bytes zips named for different payloads -- replaced each other's row
/// on every store, and every scan that met both re-analyzed one of them,
/// paying for the match indexes on the way: `cleave validate` spent 2.7 of
/// its 4.9 seconds on one such fixture. Keying on the name gives each its own
/// row. Same-named files in different directories still share one, which is
/// what callers scanning temporary copies rely on, and the path guard still
/// checks them. A finer key only ever turns a hit into a miss, never into a
/// wrong hit.
pub(crate) fn report_type_key(file_type: &str, path: &std::path::Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    format!("{file_type}/{name}")
}

/// The ambient analysis-cache revision: the fingerprint of the traits a fresh
/// analysis would use *right now*.
///
/// Correct for a cache *lookup*, which asks "is there a result for the rules I
/// am about to run?". A *store* must not use it — see
/// [`crate::capabilities::CapabilityMapper::traits_revision`]; it passes the
/// revision the analysis actually ran under.
fn ambient_traits_revision() -> i64 {
    // `0` is the "no traits" revision that `CapabilityMapper::empty()` pins,
    // so a skip-traits run reuses its own entries and never exchanges them
    // with a run that has rules. Nothing else in the key encodes the flag:
    // invalidating the traits scan on a flag flip only forces a re-walk of the
    // same directory, which yields the same fingerprint.
    if crate::shared_resources::skip_traits_requested() {
        return 0;
    }
    crate::cache::traits_revision_fingerprint()
}

/// Current time as Unix seconds.
fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// In-process memo in front of the SQLite caches.
///
/// Identical bytes recur constantly within one run — a corpus of npm packages
/// carrying the same worm payload, a vsix shipping per-language copies of every
/// DLL — and each copy re-ran the full analysis whenever the persistent cache
/// was disabled (`CLEAVE_SKIP_CACHE=1`, every benchmark and the worker) or
/// simply not yet written by a concurrent sibling on another thread. Measured
/// on a 510-package npm corpus: seven byte-identical 10 MB `bun_environment.js`
/// members cost ~33 CPU-seconds each, a quarter of the whole scan.
///
/// The memo mirrors the persistent cache exactly — same keys (sha256, typed
/// options hash, traits revision), same serialized `FileAnalysis`/report
/// values, same path guards applied by the callers — so a memo hit is
/// indistinguishable from a warm-cache hit. It lives and dies with the process,
/// so it never reuses a previous run's results. Byte-budgeted LRU
/// (`CLEAVE_ANALYSIS_MEMO_MB`, default 64; `0` disables).
///
/// 64, not 256: on the npm corpus the memo held 254 MB to serve 1,447 hits
/// against 17,844 misses, and at 64 MB it holds 63 MB and still serves 1,472 —
/// the duplicates that matter are the seven 10 MB `bun_environment.js` copies,
/// so the rest was retention with no hit behind it.
mod memo {
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    pub(super) enum Kind {
        Report,
        FileAnalysis,
    }

    struct Memo {
        entries: lru::LruCache<(Kind, String), Arc<[u8]>>,
        bytes: usize,
        budget: usize,
        hits: u64,
        misses: u64,
    }

    impl Memo {
        /// Insert `value`, then evict least-recently-used entries until the
        /// byte budget holds. Values over a quarter of the budget are skipped
        /// so one giant report cannot flush the whole cache.
        fn insert(&mut self, kind: Kind, key: String, value: Vec<u8>) {
            let len = value.len();
            if len > self.budget / 4 {
                return;
            }
            if let Some(old) = self.entries.push((kind, key), Arc::from(value)) {
                self.bytes = self.bytes.saturating_sub(old.1.len());
            }
            self.bytes += len;
            while self.bytes > self.budget {
                let Some((_, evicted)) = self.entries.pop_lru() else {
                    break;
                };
                self.bytes = self.bytes.saturating_sub(evicted.len());
            }
        }
    }

    static MEMO: OnceLock<Option<Mutex<Memo>>> = OnceLock::new();

    pub(super) fn max_entry() -> usize {
        static LIMIT: OnceLock<usize> = OnceLock::new();
        *LIMIT.get_or_init(|| {
            crate::env::parse::<usize>("CLEAVE_ANALYSIS_MEMO_MB")
                .unwrap_or(192)
                .saturating_mul(1024 * 1024)
                / 4
        })
    }

    fn memo() -> Option<&'static Mutex<Memo>> {
        MEMO.get_or_init(|| {
            let budget = max_entry() * 4;
            (budget > 0).then(|| {
                Mutex::new(Memo {
                    entries: lru::LruCache::unbounded(),
                    bytes: 0,
                    budget,
                    hits: 0,
                    misses: 0,
                })
            })
        })
        .as_ref()
    }

    pub(super) fn get(kind: Kind, key: &str) -> Option<Arc<[u8]>> {
        let m = memo()?;
        let mut m = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let hit = m.entries.get(&(kind, key.to_string())).cloned();
        if hit.is_some() {
            m.hits += 1;
        } else {
            m.misses += 1;
        }
        hit
    }

    // The whole body is one read-modify-evict sequence against the memo: the
    // budget check, the insert and the LRU drain have to see the same state,
    // so the guard is held to the end by design. Clippy's suggestion here is
    // to drop it inside the eviction loop, which would not compile.
    #[allow(clippy::significant_drop_tightening)]
    pub(super) fn put(kind: Kind, key: String, value: Vec<u8>) {
        let Some(m) = memo() else { return };
        m.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(kind, key, value);
    }

    /// `(entries, bytes, hits, misses)` for end-of-scan logging.
    pub(crate) fn stats() -> (usize, usize, u64, u64) {
        memo().map_or((0, 0, 0, 0), |m| {
            let m = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            (m.entries.len(), m.bytes, m.hits, m.misses)
        })
    }

    #[cfg(test)]
    mod tests {
        use super::{Kind, get, put};
        use crate::types::{Evidence, FileAnalysis, Finding, traits_findings::finding_spans};

        #[test]
        fn file_analysis_memo_roundtrip_preserves_nul_match_span()
        -> Result<(), Box<dyn std::error::Error>> {
            let value = "parseInt\0\u{1}\u{16}(Ljava/lang/String;I)I";
            let finding = Finding {
                id: "test/java-parse-int".into(),
                evidence: vec![Evidence {
                    method: "hex".into(),
                    value: value.into(),
                    offsets: vec![4243],
                    ..Default::default()
                }],
                ..Default::default()
            };
            let file = FileAnalysis {
                sha256: "b292-nul-span-memo-regression".into(),
                findings: vec![finding],
                ..Default::default()
            };

            let key = "b292-nul-span-memo-regression";
            let bytes = serde_json::to_vec(&file)?;
            put(Kind::FileAnalysis, key.to_string(), bytes);
            let cached = get(Kind::FileAnalysis, key)
                .ok_or_else(|| std::io::Error::other("memo contains the entry"))?;
            let restored: FileAnalysis = serde_json::from_slice(&cached)?;

            let evidence = &restored.findings[0].evidence[0];
            assert!(!evidence.value.contains('\0'));
            assert_eq!(evidence.value.len(), 32);
            assert_eq!(evidence.match_len, Some(33));
            assert_eq!(finding_spans(&restored.findings[0]), [[4243, 33]]);
            Ok(())
        }
    }
}

/// Log the in-process analysis memo's occupancy and hit rate at `info`.
pub(crate) fn log_analysis_memo_stats() {
    tracing::info!(
        paths = crate::rayon_nest::wait_work_runs(),
        independent_members = crate::rayon_nest::independent_member_analyses(),
        "scan paths analyzed by lanes during single-flight waits"
    );
    let (entries, bytes, hits, misses) = memo::stats();
    if hits + misses == 0 {
        return;
    }
    tracing::info!(
        entries,
        mb = bytes / (1024 * 1024),
        hits,
        misses,
        "analysis memo stats"
    );
}

/// Memo key. Mirrors the persistent cache's key exactly, `traits_revision`
/// included — a store passes the revision its analysis ran under, a lookup the
/// ambient one, so the in-process memo can never serve a result across a
/// traits reload either.
fn memo_key(sha256: &str, opts_hash: &str, traits_revision: i64) -> String {
    format!("{sha256}:{opts_hash}:{traits_revision}")
}

/// Look up an archive member's cached report for the given file hash and
/// options.
///
/// Returns `Some(report)` on cache hit, `None` on miss or if caching is unavailable.
///
/// `rules` decide whether a hit cached under another path can be adopted for
/// `path` (see [`cached_report_under`]); pass the rules this caller analyzes
/// under. They are asked only about such a hit: a miss must not wait for
/// rules that are still loading (see [`named_file_report_lookup`]), or an
/// archive's first members wait for them before they are read at all.
pub(crate) fn report_cache_lookup<'r>(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<AnalysisReport> {
    cached_report_under(
        stored_report(sha256, file_type, options, settings)?,
        path,
        rules,
    )
}

/// Look up the cached report of a file named for analysis, for the same
/// bytes at `path`.
///
/// A content match can be reused under a different name only if the rules
/// read equivalent path inputs. Without rules, accept only the original path.
///
/// `rules` is asked only about a match stored under another name. A miss,
/// which is every lookup of a first scan, must not wait for rules that are
/// still loading: the analysis reads and unpacks the file meanwhile.
pub(crate) fn named_file_report_lookup<'r>(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<AnalysisReport> {
    cached_report_under(
        stored_report(sha256, file_type, options, settings)?,
        path,
        rules,
    )
}

/// The report stored for these bytes, type and options, as it was stored.
fn stored_report(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
) -> Option<AnalysisReport> {
    let opts_hash = typed_options_hash(options, settings, file_type);
    if crate::validation_performance::active() {
        return crate::validation_performance::lookup_session_report(sha256, &opts_hash);
    }
    // A lookup keys on the ambient revision: it asks for a result computed
    // under the rules this caller is about to run.
    let traits_ts = ambient_traits_revision();
    let key = memo_key(sha256, &opts_hash, traits_ts);
    if let Some(bytes) = memo::get(memo::Kind::Report, &key)
        && let Ok(report) = serde_json::from_slice::<AnalysisReport>(&bytes)
    {
        return Some(report);
    }
    let bytes = with_conn(|conn| {
        cache_lookup_conn(conn, memo::Kind::Report, sha256, &opts_hash, traits_ts)
    })
    .flatten()?;
    let report = serde_json::from_slice::<AnalysisReport>(&bytes).ok()?;
    memo::put(memo::Kind::Report, key, bytes);
    Some(report)
}

/// A content hit is not a verdict hit until every path input agrees. Reuse
/// the same check as single-flight sharing, including decoded child paths.
/// Without `rules` there is no way to tell, so only a same-path hit is used.
fn cached_report_under<'r>(
    mut report: AnalysisReport,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<AnalysisReport> {
    if report.target.path.is_empty()
        || !(report.target.path == path
            || rules().is_some_and(|rules| {
                crate::shared_resources::adopt_report_under(&mut report, path, rules)
            }))
    {
        return None;
    }
    crate::restamp_path_derived_values(&mut report, Path::new(path));
    Some(report)
}

fn cached_file_under<'r>(
    mut file: FileAnalysis,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<FileAnalysis> {
    // No findings under one path does not prove independence from that path.
    // In particular, lib.rs cannot donate a negative build.rs-name result.
    if file.path.is_empty()
        || (file.path != path
            && !rules().is_some_and(|rules| {
                rules.paths_equivalent_for_type(&file.path, path, &file.file_type)
            }))
    {
        return None;
    }
    file.path = path.to_string();
    Some(file)
}

/// Whether the report cache holds any entry under the revision a lookup would
/// use right now. False for a revision new to this cache (edited traits, or a
/// new build) and when caching is unavailable: then every lookup will miss.
#[cfg(feature = "lint")]
pub(crate) fn has_reports_for_current_traits() -> bool {
    with_conn(|conn| has_reports_conn(conn, ambient_traits_revision())).unwrap_or(false)
}

/// Whether `conn` holds any report under `traits_ts`. Without an index on the
/// revision this scans the primary-key index: ~12 ms at the 100k-entry cap.
#[cfg(feature = "lint")]
fn has_reports_conn(conn: &Connection, traits_ts: i64) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM toplevel_report_cache WHERE traits_timestamp = ?1)",
        [traits_ts],
        |row| row.get(0),
    )
    .unwrap_or(false)
}

/// Whether YARA is scanning with less than its full rule set in this process
/// (a tripped panic breaker, or rules that failed to compile). Reports from
/// such a run lack findings an intact run would have; caching them would
/// serve the degraded verdict to every later run.
fn yara_degraded() -> bool {
    crate::yara_engine::yara_degradation().is_some()
}

/// Whether `report` or any file in it is missing results another analysis of
/// the same bytes would produce: rule evaluation ran out of time (findings
/// depend on how loaded the machine was), a source parse was cut short, a
/// YARA scan failed, a child's temporary file could not be written, or
/// decoding stopped at a nesting limit that counts from where this analysis
/// started. The cache keys on content, so caching it
/// would serve the shortfall to every later analysis of those bytes.
pub(crate) fn evaluation_incomplete(report: &AnalysisReport) -> bool {
    let incomplete = |gaps: &crate::types::AnalysisGaps| {
        INCOMPLETE_GAPS.into_iter().any(|gap| gaps.contains(gap))
    };
    incomplete(&report.analysis_gaps) || report.files.iter().any(|f| incomplete(&f.analysis_gaps))
}

/// The gaps [`evaluation_incomplete`] refuses to cache.
const INCOMPLETE_GAPS: [crate::types::AnalysisGap; 6] = [
    crate::types::AnalysisGap::EvaluationDeadline,
    crate::types::AnalysisGap::SourceParseIncomplete,
    crate::types::AnalysisGap::NestingLimit,
    crate::types::AnalysisGap::YaraIncomplete,
    crate::types::AnalysisGap::IoFailure,
    crate::types::AnalysisGap::ToolMissing,
];

/// Store a toplevel analysis report in the cache.
///
/// Silently does nothing if caching is unavailable or any error occurs.
pub(crate) fn report_cache_store(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
    report: &mut AnalysisReport,
    traits_revision: i64,
) {
    // Validation never touches the persistent cross-run cache, so storing to
    // SQLite or serializing JSON is skipped; retain only an unserialized
    // session-scoped reference so identical bytes within this run share their
    // freshly measured report under `cached_report_under`.
    if yara_degraded() || evaluation_incomplete(report) {
        return;
    }
    let opts_hash = typed_options_hash(options, settings, file_type);
    if crate::validation_performance::active() {
        crate::validation_performance::store_session_report(sha256, &opts_hash, report);
        return;
    }
    let path = db_path();
    let json = if path.is_none() && report.files.len() >= PARALLEL_JSON_FILES {
        if files_exceed(report, memo::max_entry()) {
            return;
        }
        let Some(bytes) = bounded_json(report, memo::max_entry()) else {
            return;
        };
        bytes
    } else {
        let Ok(bytes) = report_json(report) else {
            return;
        };
        bytes
    };
    if let Some(path) = path {
        writer::store(
            path,
            memo::Kind::Report,
            sha256,
            &opts_hash,
            traits_revision,
            &json,
        );
        REPORT_BYTES_UNCHECKED.fetch_add(json.len() as u64, Ordering::Relaxed);
        let count = REPORT_STORE_COUNT.fetch_add(1, Ordering::Relaxed);
        if count.is_multiple_of(EVICTION_CHECK_INTERVAL) {
            spawn_eviction(&REPORT_EVICTING, evict_report_cache);
        }
    }
    memo::put(
        memo::Kind::Report,
        memo_key(sha256, &opts_hash, traits_revision),
        json,
    );
}

/// A report too large for the process memo has no consumer when disk
/// caching is off. Serialize directly into a bounded buffer so the member
/// JSON and the assembled report never need to coexist. A full buffer only
/// stops the cache write, after the complete analysis is available.
fn bounded_json(report: &AnalysisReport, limit: usize) -> Option<Vec<u8>> {
    struct Buffer {
        data: Vec<u8>,
        limit: usize,
    }
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.limit - self.data.len() {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            self.data.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut buffer = Buffer {
        data: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut buffer, report).ok()?;
    Some(buffer.data)
}

/// Whether the files of `report` alone serialize to more than `limit` bytes,
/// measured across the pool and kept nowhere. [`bounded_json`] learns the
/// same one thread and `limit` bytes later: 16 MB of a 10,400-member APK's
/// report, written for 40 ms and thrown away.
fn files_exceed(report: &AnalysisReport, limit: usize) -> bool {
    use rayon::prelude::*;
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    if !crate::rayon_nest::inner_work_parallel() {
        return false;
    }
    let total = std::sync::atomic::AtomicUsize::new(0);
    report.files.par_iter().any(|file| {
        let mut count = Count(0);
        serde_json::to_writer(&mut count, file).is_ok()
            && total
                .fetch_add(count.0, Ordering::Relaxed)
                .saturating_add(count.0)
                > limit
    })
}

/// Reports with at least this many files serialize them across the pool.
const PARALLEL_JSON_FILES: usize = 64;

/// `report` as JSON, a large report's files serialized across the pool.
///
/// A whole archive's report is stored on the thread that analyzed it, once
/// every member has finished and before anything can render it, and nearly
/// all of it is `files`: for an npm package's 1,500 members, ~170 MB of JSON
/// that took ~0.2 s to serialize on one thread. The files are spliced into
/// the rest of the object, whose keys serde reads in any order; `files` is
/// back in `report` when this returns.
fn report_json(report: &mut AnalysisReport) -> serde_json::Result<Vec<u8>> {
    use rayon::prelude::*;
    if report.files.len() < PARALLEL_JSON_FILES {
        return serde_json::to_vec(report);
    }
    let files = std::mem::take(&mut report.files);
    // Without its files the report is an object with no `files` key: the
    // field is skipped when empty.
    let rest = serde_json::to_vec(report);
    let parts: serde_json::Result<Vec<Vec<u8>>> =
        files.par_iter().map(serde_json::to_vec).collect();
    report.files = files;
    let (mut json, parts) = (rest?, parts?);
    if json.pop() != Some(b'}') {
        return serde_json::to_vec(report);
    }
    json.reserve(parts.iter().map(|part| part.len() + 1).sum::<usize>() + 12);
    if json.len() > 1 {
        json.push(b',');
    }
    json.extend_from_slice(br#""files":["#);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            json.push(b',');
        }
        json.extend_from_slice(part);
    }
    json.extend_from_slice(b"]}");
    Ok(json)
}

/// Look up a cached `FileAnalysis` for the given file hash and options.
///
/// Returns `Some(fa)` on cache hit, `None` on miss or if caching is unavailable.
/// `rules` is asked only about a match stored under another path (see
/// [`named_file_report_lookup`]).
pub(crate) fn file_analysis_cache_lookup<'r>(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<FileAnalysis> {
    // FileAnalysis has no child inventory. An archive must use a full report
    // cache hit or be analyzed again, never be reconstructed as a leaf.
    if archive_file_type(file_type) {
        return None;
    }
    let opts_hash = typed_options_hash(options, settings, file_type);
    if crate::validation_performance::active() {
        let fa = crate::validation_performance::lookup_session_file_analysis(sha256, &opts_hash)?;
        return cached_file_under(fa, path, rules);
    }
    // See `report_cache_lookup`: ambient revision, not a pinned one.
    let traits_ts = ambient_traits_revision();
    let key = memo_key(sha256, &opts_hash, traits_ts);
    if let Some(bytes) = memo::get(memo::Kind::FileAnalysis, &key)
        && let Ok(fa) = serde_json::from_slice::<FileAnalysis>(&bytes)
    {
        return cached_file_under(fa, path, rules);
    }
    let bytes = with_conn(|conn| {
        cache_lookup_conn(
            conn,
            memo::Kind::FileAnalysis,
            sha256,
            &opts_hash,
            traits_ts,
        )
    })
    .flatten()?;
    let fa = serde_json::from_slice::<FileAnalysis>(&bytes).ok()?;
    memo::put(memo::Kind::FileAnalysis, key, bytes);
    cached_file_under(fa, path, rules)
}

fn archive_file_type(file_type: &str) -> bool {
    // A leaf's key carries its lineage after `<` (`Lineage::cache_key`).
    let label = file_type
        .split_once('<')
        .map_or(file_type, |(label, _)| label);
    filefacts::FileType::from_label(label).is_some_and(|kind| kind.is_archive())
}

/// Whether projecting this report to one FileAnalysis preserves its tree.
/// This also excludes source files with decoded children, not just archives.
fn complete_leaf_report(report: &AnalysisReport) -> bool {
    !archive_file_type(&report.target.file_type)
        && report.files.is_empty()
        && report.archive_contents.is_empty()
}

/// Store a `FileAnalysis` only when it represents a complete leaf report.
///
/// Silently does nothing if caching is unavailable or any error occurs.
pub(crate) fn file_analysis_cache_store(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    engine: &crate::Engine,
    origin: &Path,
    report: &AnalysisReport,
    traits_revision: i64,
) {
    if archive_file_type(file_type)
        || !complete_leaf_report(report)
        || yara_degraded()
        || evaluation_incomplete(report)
    {
        return;
    }
    // Materialize the projection only for a report the store will accept.
    let mut fa = report.to_file_analysis(0, engine);
    // Negative path matches depend on the origin too.
    fa.path = origin.display().to_string();
    if crate::validation_performance::active() {
        let opts_hash = typed_options_hash(options, engine.settings(), file_type);
        crate::validation_performance::store_session_file_analysis(sha256, &opts_hash, fa);
        return;
    }
    let Ok(json) = serde_json::to_vec(&fa) else {
        return;
    };
    let opts_hash = typed_options_hash(options, engine.settings(), file_type);
    if let Some(path) = db_path() {
        writer::store(
            path,
            memo::Kind::FileAnalysis,
            sha256,
            &opts_hash,
            traits_revision,
            &json,
        );
        FILE_ANALYSIS_BYTES_UNCHECKED.fetch_add(json.len() as u64, Ordering::Relaxed);
        let count = FILE_ANALYSIS_STORE_COUNT.fetch_add(1, Ordering::Relaxed);
        if count.is_multiple_of(EVICTION_CHECK_INTERVAL) {
            spawn_eviction(&FILE_ANALYSIS_EVICTING, evict_file_analysis_cache);
        }
    }
    memo::put(
        memo::Kind::FileAnalysis,
        memo_key(sha256, &opts_hash, traits_revision),
        json,
    );
}

/// Evict oldest entries from the file analysis cache when over
/// `MAX_FILE_ANALYSIS_ENTRIES`, down to 90% of the cap. Runs on a
/// background thread.
fn evict_file_analysis_cache(conn: &Connection) {
    evict_idle(conn, "file_analysis_cache");

    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM file_analysis_cache", [], |row| {
            row.get(0)
        })
        .unwrap_or(0);

    if total > MAX_FILE_ANALYSIS_ENTRIES {
        let target =
            MAX_FILE_ANALYSIS_ENTRIES * EVICTION_TARGET_NUMERATOR / EVICTION_TARGET_DENOMINATOR;
        let to_delete = total - target;
        if let Ok(n) = conn.execute(
            "DELETE FROM file_analysis_cache WHERE rowid IN
             (SELECT rowid FROM file_analysis_cache ORDER BY last_accessed ASC LIMIT ?1)",
            rusqlite::params![to_delete],
        ) {
            tracing::info!(
                deleted = n,
                remaining = total - n as i64,
                "Evicted old file cache entries"
            );
        }
    }

    enforce_table_bytes_when_due(
        conn,
        "file_analysis_cache",
        "file_analysis",
        MAX_TABLE_BYTES,
        &FILE_ANALYSIS_BYTES_UNCHECKED,
    );
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
