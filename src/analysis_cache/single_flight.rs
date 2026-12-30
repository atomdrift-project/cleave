//! In-process single-flight deduplication for concurrent analyses.
//!
//! A report analysis can be expensive enough that two sides of a diff reach
//! the persistent cache miss at the same time. Keep those callers in one
//! in-process "single flight": one runs the pipeline, the others wait for
//! its report instead of analyzing identical bytes a second time.

use super::{ambient_traits_revision, typed_options_hash};
use crate::AnalysisOptions;
use crate::engine::Settings;
use crate::types::AnalysisReport;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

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

pub(super) struct FlightState {
    result: Mutex<FlightResult>,
    wake: Condvar,
    /// Diagnostics for a wait that overruns: who owns this flight.
    owner_thread: Option<usize>,
    owner_label: Mutex<String>,
    /// The owner executes on an exclusive pool and its scan caller blocks
    /// without stealing. Publishing its result needs no scan-pool worker.
    pub(super) isolated_owner: std::sync::atomic::AtomicBool,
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
pub(super) struct IdleWatch {
    /// When the current window began, and the process's CPU time then.
    pub(super) window: (std::time::Instant, std::time::Duration),
    /// How long the windows before it have been idle, back to the last busy one.
    pub(super) idle: std::time::Duration,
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
    pub(super) fn observe(&mut self, now: std::time::Instant, cpu: std::time::Duration) -> bool {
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
pub(super) fn process_cpu_time() -> Option<std::time::Duration> {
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
pub(super) fn process_cpu_time() -> Option<std::time::Duration> {
    None
}

/// The role a caller holds while analyzing one content hash.
pub(crate) struct ReportFlight {
    key: FlightKey,
    pub(super) state: Arc<FlightState>,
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
    /// analysis is in progress on this stack). See [`owns_any_flight`].
    pub(super) static OWNED_FLIGHTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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
