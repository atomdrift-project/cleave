//! Scanning many paths: directory walks, file lists and their scheduling.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;

/// An event emitted during [`scan_directory`].
#[derive(Debug)]
pub enum ScanEvent {
    /// Emitted exactly once before analysis begins.
    ///
    /// `total` is `None` because the scan streams the directory walk: analysis
    /// starts as soon as the first path is yielded, so the final count is not
    /// known upfront. The final count is available on `ScanSummary.total`
    /// returned from [`scan_directory`] once the scan completes.
    Start {
        /// Total number of files that will be analyzed, if known upfront.
        total: Option<usize>,
    },
    /// Emitted for each file as its analysis completes. May arrive from any rayon worker thread.
    File {
        /// Path to the analyzed file.
        path: std::path::PathBuf,
        /// Analysis result, or an error if analysis failed.
        result: Box<Result<AnalysisReport>>,
    },
}

/// Summary returned by [`scan_directory`] after all files have been processed.
#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    /// Total files submitted for analysis (passed the type filter).
    pub total: usize,
    /// Files successfully analyzed.
    pub analyzed: usize,
    /// Files that failed analysis.
    pub errors: usize,
}

/// Load the CapabilityMapper and YARA engine once for a parallel scan.
///
/// Both are wrapped in `Arc` so every rayon worker shares a single instance via
/// cheap clones rather than reloading per file. Shared by [`scan_directory`]
/// and [`scan_files`].
pub(super) fn load_scan_resources(options: &AnalysisOptions) -> Result<Engine> {
    // Surface this pre-pipeline step in the phase tracker. It runs before
    // `analyze_file_with_resources_at_depth` reaches its first `set_phase`.
    if let Some(ref tracker) = options.phase {
        tracker.set("cleave:resources");
    }
    // Both are process-wide caches after the first load: a warm call is a
    // lock read. This used to hand the two lookups to `rayon::join`, which
    // put the start of every analysis behind whatever the pool was busy with
    // — thirty-minute `cleave:resources` phases while one jar held every
    // worker. A cold load runs here, on the caller's own thread.
    shared_resources::engine_for_options(options)
}

/// [`analyze_file_with_engine`], failing when the engine's rules did not
/// load: a scan's rules load while it starts, and a report made without
/// them must not pass for one made with them.
fn analyze_with_rules(
    path: &std::path::Path,
    options: &AnalysisOptions,
    engine: &Engine,
    data: Option<file_io::FileData>,
) -> Result<AnalysisReport> {
    let report = analyze_file_with_engine(path, options, engine, data, None);
    if let Some(error) = engine.rules_error() {
        anyhow::bail!("failed to initialize capability mapper: {error}");
    }
    report
}

/// Above this file count the work-list is left in directory order and the
/// largest-first sort is skipped: the sort needs one upfront `stat` per file
/// (the walk only yields `d_type`, not size), and on huge trees that serial
/// stat storm costs more than the tail-latency win it buys.
pub(super) const MAX_SORT_FILES: usize = 50_000;

/// Order a work-list largest-file-first for longest-processing-time-first
/// scheduling: per-file analysis cost rises with size, so dispatching the
/// largest binaries first overlaps them with the long tail of small files
/// instead of leaving one giant binary running alone on a single core at the
/// end of the scan. A no-op above [`MAX_SORT_FILES`] (see its rationale).
pub(super) fn sort_largest_first(paths: &mut [std::path::PathBuf]) {
    if paths.len() <= MAX_SORT_FILES {
        paths.sort_by_cached_key(|p| std::cmp::Reverse(scheduling_size(p)));
    }
}

/// The size that predicts a path's analysis cost: its length on disk, or
/// for a compressed container the larger of that and what it inflates to.
/// A 100 KB `.tgz` holding a 5 MB single-expression JavaScript bundle is
/// the most expensive path in a QA corpus by far, yet its compressed size
/// queued it behind 400 smaller files, so it started at t=50 s of a 100 s
/// scan and was the last to finish; an 18 KB zip around a 2.2 MB script did
/// the same at t=39 s of 52 s. gzip reports its uncompressed size in the
/// trailer (`ISIZE`, modulo 2^32); zip in each central-directory entry.
/// Only paths small enough to be worth the question are opened: a file this
/// size is cheap to inflate-probe, and above the cap the on-disk length
/// already ranks it near the front.
pub(super) fn scheduling_size(path: &std::path::Path) -> u64 {
    const PROBE_MAX_BYTES: u64 = 16 << 20;
    let on_disk = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if !(22..=PROBE_MAX_BYTES).contains(&on_disk) {
        return on_disk;
    }
    std::fs::File::open(path)
        .ok()
        .and_then(|mut file| filefacts::size_probe::inflated_size(&mut file, on_disk))
        .map_or(on_disk, |n| n.max(on_disk))
}

/// What the memory gate can learn about `path` from its magic alone: that
/// it is a flat image — an executable (PE, ELF, Mach-O) or an OLE compound
/// file (MSI) — whose footprint tracks its own size rather than an unknown
/// container expansion. Anything else, an unreadable file included, stays
/// `Unknown`.
pub(super) fn footprint_hint(path: &std::path::Path) -> scan_mem_gate::FootprintHint {
    use scan_mem_gate::FootprintHint;
    use std::io::Read;
    let mut magic = [0u8; 8];
    let read = std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic));
    if read.is_err() {
        return FootprintHint::Unknown;
    }
    if filefacts::size_probe::is_flat_image(&magic) {
        FootprintHint::Flat
    } else {
        FootprintHint::Unknown
    }
}

/// On archive-heavy scans an inner join can steal another archive's work,
/// leaving the first archive waiting for unrelated files. Keep each lane
/// and its nested joins together for the duration of the batch.
fn for_each_path<F>(paths: &[std::path::PathBuf], f: &F)
where
    F: Fn(&std::path::PathBuf) + Sync,
{
    let Some(width) = crate::env::parse::<usize>("CLEAVE_LANE_THREADS")
        .filter(|&n| n > 0 && paths.len() > 1 && rayon::current_thread_index().is_none())
    else {
        return for_each_ordered(paths, f);
    };
    let workers = rayon::current_num_threads();
    let width = width.min(workers);
    let lanes = crate::env::parse::<usize>("CLEAVE_SCAN_LANES")
        .filter(|&n| n > 0)
        .unwrap_or(workers / width)
        .min(paths.len())
        .min(workers / width);
    let large_lanes = crate::env::parse::<usize>("CLEAVE_LARGE_SCAN_LANES")
        .unwrap_or(lanes.div_ceil(2))
        .clamp(1, lanes);
    // Use on-disk bytes here: every open archive needs its own stable
    // snapshot, including while its members are being processed.
    let (large, small): (Vec<_>, Vec<_>) = paths
        .iter()
        .partition(|p| std::fs::metadata(p).is_ok_and(|m| m.len() >= 64 * 1024 * 1024));
    let active = lanes.min(small.len() + large_lanes.min(large.len()));
    let pending = crate::rayon_nest::PendingPaths::new(paths.len());
    run_lanes(&large, &small, active, large_lanes, width, &|path| {
        pending.admit();
        f(path);
    });
}

fn run_lanes<T: Sync>(
    large: &[&T],
    small: &[&T],
    lanes: usize,
    large_lanes: usize,
    width: usize,
    f: &(impl Fn(&T) + Sync),
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next_large = AtomicUsize::new(0);
    let next_small = AtomicUsize::new(0);
    let take = |items: &[&T], next: &AtomicUsize| {
        while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
            f(item);
        }
    };
    // Large-file lanes help with the rest as soon as that queue is empty.
    // A small file can start without waiting for a large one's memory permit.
    let worker = |i: usize| {
        let drain = || {
            if i < large_lanes {
                take(large, &next_large);
            }
            take(small, &next_small);
        };
        match rayon::ThreadPoolBuilder::new()
            .num_threads(width)
            .stack_size(256 * 1024 * 1024)
            .thread_name(move |j| format!("archive-{i}-{j}"))
            .build()
        {
            Ok(pool) => pool.install(drain),
            Err(error) => {
                tracing::warn!(%error, "archive lane unavailable, using shared pool");
                drain();
            }
        }
    };
    std::thread::scope(|scope| {
        let worker = &worker;
        for i in 1..lanes {
            if std::thread::Builder::new()
                .stack_size(256 * 1024 * 1024)
                .spawn_scoped(scope, move || worker(i))
                .is_err()
            {
                break;
            }
        }
        // Lane zero always runs, even if the host has no spare threads.
        worker(0);
    });
}

/// Run `f` over `paths` on the rayon pool, admitting them strictly in
/// order: one worker per pool thread pulls the next index from a shared
/// counter.
///
/// `paths.into_par_iter().for_each` looks like the same thing but is not:
/// rayon splits the vector in halves as work is stolen, so the sixteen
/// jobs that start first are indices 0, 256, 128, 384, … and index 2 — the
/// third-largest archive after `sort_largest_first` — waits behind a
/// sequential run of its first-half chunk. Measured on a 510-archive npm
/// corpus: an 11 MB installer that costs 40 CPU-seconds began at t=42 s of
/// a 55 s scan and was the last file to finish. Nested member parallelism
/// is unaffected: it is stolen by whichever pull-loop thread is idle
/// exactly as before.
pub(super) fn for_each_ordered<T, F>(items: &[T], f: &F)
where
    T: Sync,
    F: Fn(&T) + Sync,
{
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    if items.len() <= 1 {
        for item in items {
            f(item);
        }
        return;
    }
    let next = AtomicUsize::new(0);
    // `CLEAVE_SCAN_LANES=N` (experiment): admit paths on N lanes and leave
    // the other pool threads free to steal inner work (whale member and
    // trait chunks) for the whole scan.
    let lanes = crate::env::parse::<usize>("CLEAVE_SCAN_LANES")
        .filter(|&n| n > 0)
        .unwrap_or_else(rayon::current_num_threads)
        .max(1)
        .min(items.len());
    let pending = crate::rayon_nest::PendingPaths::new(items.len());
    let pull = || -> bool {
        let i = next.fetch_add(1, Ordering::Relaxed);
        let Some(item) = items.get(i) else {
            return false;
        };
        pending.admit();
        f(item);
        true
    };
    let started = AtomicUsize::new(0);
    (0..lanes).into_par_iter().for_each(|_| {
        // A lane that finds a member's analysis already in flight on another
        // thread (seven archives carrying one 10 MB bundle start in the same
        // wave) pulls the next path from this queue instead of idling until
        // the owner finishes — see `ReportFlight::wait_yielding`.
        crate::rayon_nest::with_wait_work(&pull, || {
            started.fetch_add(1, Ordering::AcqRel);
            loop {
                // Once every lane runs (no lane job is left in any queue to be
                // stolen and nested), finish inner work already in flight — a
                // whale's member and trait chunks — before admitting another
                // path. A 45 CPU-second bundle otherwise runs on its lane alone
                // while sixteen lanes stay busy with paths that could wait.
                if started.load(Ordering::Acquire) >= lanes {
                    while rayon::yield_now() == Some(rayon::Yield::Executed) {}
                }
                if !pull() {
                    break;
                }
            }
        });
    });
}

/// On-disk size from which a scan's file is a whale, analyzed on a rayon
/// pool of its own.
///
/// A rayon worker waiting in a join runs whatever job it can steal, and
/// cannot return to its own work until that job returns. On one pool, the
/// members of a large archive are what every other file's worker steals
/// while it waits for its own strings or traits, and each stolen run of
/// members waits and steals in turn. Scanning 327 files (229 MB) with a
/// 10,400-member APK among them, twenty files under 1 MB each (one of 761
/// bytes) took 10 s apiece, until the APK's members ran out, and a 60 MB PE
/// took 15 s where it takes 5 s alone: its thread came back from the APK's
/// members to find its own work still ahead of it. A whale's work on a pool
/// of its own is nobody else's to steal, and its threads steal nobody
/// else's.
const WHALE_BYTES: u64 = 16 << 20;

/// Whale pools in use, across every scan in the process.
static WHALE_POOLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A rayon pool for one whale ([`WHALE_BYTES`]), counted while held.
struct WhalePool(rayon::ThreadPool);

impl WhalePool {
    /// A pool for a file of `file_len` bytes, when it is a whale on a shared
    /// pool and a pool is to be had. `None` leaves the file on the pool it
    /// is on, as every file was before.
    fn claim(file_len: u64) -> Option<Self> {
        use std::sync::atomic::Ordering;
        // A file analyzed off the pool (the only path of its scan) or on a
        // pool already its own has nobody to be kept apart from.
        if file_len < WHALE_BYTES
            || rayon::current_thread_index().is_none()
            || crate::rayon_nest::on_dedicated_pool()
        {
            return None;
        }
        let threads = rayon::current_num_threads();
        // Each pool is as wide as the shared one, since a whale alone uses
        // all of it; so few of them, or the threads outnumber the cores many
        // times over while several whales and the small files overlap.
        // Whales past the cap share the pool as before.
        let most = (threads / 16).clamp(1, 4);
        let mut held = WHALE_POOLS.load(Ordering::Acquire);
        loop {
            if held >= most {
                return None;
            }
            match WHALE_POOLS.compare_exchange_weak(
                held,
                held + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(now) => held = now,
            }
        }
        let built = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            // As deep as the shared pool's: nested member analyses stack up
            // on a waiting worker here too.
            .stack_size(256 * 1024 * 1024)
            .thread_name(|i| format!("whale-{i}"))
            .start_handler(|_| crate::rayon_nest::mark_dedicated_pool_thread())
            .build();
        match built {
            Ok(pool) => Some(Self(pool)),
            Err(error) => {
                WHALE_POOLS.fetch_sub(1, Ordering::AcqRel);
                tracing::warn!(%error, "no pool for a large file; it shares the scan's");
                None
            }
        }
    }

    /// Run `work` on the pool and wait for it without stealing: the calling
    /// lane must not start another file's work on top of this one's, nor
    /// hold up this file's result for it. A blocking handoff, as
    /// `rayon_nest::with_isolated_leaf_pool` makes for a leaf.
    fn run<T: Send>(&self, work: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            scope
                .spawn(|| self.0.install(work))
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }
}

impl Drop for WhalePool {
    fn drop(&mut self) {
        WHALE_POOLS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Analyze a single already-discovered file under the shared scan pipeline:
/// honor cancellation, gate concurrent memory, apply the size and program-type
/// filters (unless `all_files`), then analyze and deliver the result through
/// `callback`. A caught analyzer panic surfaces as a [`ScanEvent::File`] with an
/// `Err` rather than poisoning the rayon pool.
///
/// Shared by [`scan_directory`], [`scan_paths`] and [`scan_files`] so all three
/// tally and report identically — they differ only in how the path list is
/// produced and whether the filters apply.
#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_one_path<F>(
    file_path: &Path,
    options: &AnalysisOptions,
    engine: &Engine,
    all_files: bool,
    max_scan_size: u64,
    mem_gate: &scan_mem_gate::ScanMemGate,
    analyzed: &std::sync::atomic::AtomicUsize,
    skipped: &std::sync::atomic::AtomicUsize,
    errors: &std::sync::atomic::AtomicUsize,
    callback: &F,
) where
    F: Fn(ScanEvent) + Sync,
{
    use std::sync::atomic::Ordering;

    // Cancellation fast path: once SIGINT has flipped the flag, every remaining
    // slot returns instantly so the scan drains work already in-flight rather
    // than starting new files. Inner analyzers (YARA, tree-sitter) also
    // observe the flag via options.cancellation for sub-file granularity.
    if options
        .cancellation
        .as_ref()
        .is_some_and(|c| c.load(Ordering::Relaxed))
    {
        skipped.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // Bound concurrent memory: a burst of large archives serialises instead of
    // co-residing and OOM-killing the host. Held until this file is done.
    let file_len = std::fs::metadata(file_path).map(|m| m.len()).unwrap_or(0);
    // A path outside the directory limit can otherwise reserve the entire
    // memory gate and wait behind the rest of the scan just to be skipped.
    // Named files pass a zero limit and still receive full analysis.
    let oversized = |size: u64| {
        if max_scan_size > 0 && size > max_scan_size {
            tracing::debug!(
                path = %file_path.display(),
                size_mb = size / (1024 * 1024),
                limit_mb = max_scan_size / (1024 * 1024),
                "skipping file exceeding the directory-scan size limit"
            );
            skipped.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    };
    if oversized(file_len) {
        return;
    }
    // Name this file among the analyses in flight (`crate::in_flight`), stage
    // by stage, unless the caller tracks the scan as one request: of a
    // directory scan that seems stuck, the first question is on which file.
    let mut options = options.clone();
    if options.phase.is_none() {
        options.phase = Some(crate::PhaseTracker::with_label(
            file_path.display().to_string(),
        ));
    }
    let set_phase = |tracker: &Option<crate::PhaseTracker>, phase: &str| {
        if let Some(tracker) = tracker {
            tracker.set(phase);
        }
    };
    set_phase(&options.phase, "cleave:memory_gate");
    let gate_wait = std::time::Instant::now();
    let _mem_permit = mem_gate.acquire_hinted(file_len, footprint_hint(file_path));
    set_phase(&options.phase, "cleave:read");
    // Once admitted: a whale waiting for memory holds no pool.
    let whale = WhalePool::claim(file_len);
    // On a pool of its own the analysis always fans out, and the shared
    // pool's files are not throttled for it.
    options.dedicated_pool |= whale.is_some();
    let options = &options;
    let set_phase = |phase: &str| set_phase(&options.phase, phase);
    let gate_wait_ms = gate_wait.elapsed().as_millis() as u64;
    let started = std::time::Instant::now();

    // Catch panics from any analyzer so one malformed file doesn't poison the
    // rayon thread pool and kill the entire scan.
    let analyze = || {
        // On the thread the analysis and its callback run on, which for a
        // whale is not this one.
        let _current = options.phase.clone().map(crate::CurrentPhase::enter);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Recheck in case the file grew while waiting for admission.
            if max_scan_size > 0 && std::fs::metadata(file_path).is_ok_and(|m| oversized(m.len())) {
                return;
            }

            // File-type filtering: read the file once and check type from loaded
            // data, then hand the same bytes to the analyzer to avoid a second read.
            if !all_files {
                let Ok(file_data) = file_io::read_file_smart(file_path) else {
                    tracing::debug!(path = %file_path.display(), "Skipping unreadable file");
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let ft = analyzers::detect_file_type_from_data(file_path, file_data.as_slice());
                if !analyzers::is_analyzable(file_path, &ft) {
                    tracing::debug!(path = %file_path.display(), file_type = ?ft, "Skipping non-analyzable file");
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let result = analyze_with_rules(file_path, options, engine, Some(file_data));
                match &result {
                    Ok(_) => {
                        analyzed.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                set_phase("report");
                callback(ScanEvent::File {
                    path: file_path.to_path_buf(),
                    result: Box::new(result),
                });
                // Release wasmtime Scanner VMs on this thread to prevent non-jemalloc
                // memory accumulation. Each Scanner holds mmap'd VM regions
                // (~50-100MB) that macOS keeps resident even after munmap (MADV_FREE).
                composite_rules::evaluators::clear_thread_local_caches();
                return;
            }

            let result = analyze_with_rules(file_path, options, engine, None);
            match &result {
                Ok(_) => {
                    analyzed.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            set_phase("report");
            callback(ScanEvent::File {
                path: file_path.to_path_buf(),
                result: Box::new(result),
            });
            composite_rules::evaluators::clear_thread_local_caches();
        }))
    };
    let panic_result = match &whale {
        Some(whale) => whale.run(analyze),
        None => analyze(),
    };
    drop(whale);
    // One line per top-level path: where a directory scan's wall clock went
    // (`RUST_LOG=cleave=info`). `gate_wait_ms` is time spent queued on the
    // memory gate before analysis began.
    static SCAN_EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let epoch = *SCAN_EPOCH.get_or_init(|| started);
    tracing::info!(
        path = %file_path.display(),
        size = file_len,
        gate_wait_ms,
        start_ms = started.duration_since(epoch).as_millis() as u64,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "path analyzed"
    );
    if panic_result.is_err() {
        tracing::error!(path = %file_path.display(), "panic during file analysis (caught)");
        errors.fetch_add(1, Ordering::Relaxed);
        callback(ScanEvent::File {
            path: file_path.to_path_buf(),
            result: Box::new(Err(anyhow::anyhow!("analysis panicked"))),
        });
    }
}

/// Scan a directory, invoking `callback` for each file as its analysis completes.
///
/// Results stream out of the parallel workers as they finish rather than being
/// collected into a `Vec`. This makes it suitable for progress reporting,
/// streaming output, and processing large directories without accumulating all
/// results in memory — the only viable entry point at 10M-file scale.
///
/// The callback first receives a [`ScanEvent::Start`] with the total file count,
/// then a [`ScanEvent::File`] for every file attempted, including failures. The
/// `Start` event is always delivered before any `File` events.
///
/// Resources (CapabilityMapper and YARA engine) are loaded once and shared across
/// all parallel workers, avoiding the per-file reload overhead of calling
/// [`analyze_file`] in a loop.
///
/// Hidden files and non-program file types are silently skipped unless
/// `options.all_files` is set.
///
/// # Errors
///
/// Returns `Err` only for setup failures (path is not a directory, resource load
/// failure). Per-file errors are delivered through the callback as
/// [`ScanEvent::File`] with an `Err` result.
pub fn scan_directory<P, F>(path: P, options: &AnalysisOptions, callback: F) -> Result<ScanSummary>
where
    P: AsRef<Path>,
    F: Fn(ScanEvent) + Sync,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    use walkdir::WalkDir;

    let path = path.as_ref();
    if !path.is_dir() {
        anyhow::bail!("path is not a directory: {}", path.display());
    }

    // Maintain the filefacts disk cache (which holds binform's recovery) in
    // the background: prune old schema versions, evict past the item cap,
    // and retire the legacy `re/` tree. Self-detaching, so it never blocks
    // startup.
    cache::maintain_filefacts_cache();

    // Load shared resources once; all rayon workers share them via cheap Arc
    // clones. The rules load while the walk starts (see
    // `engine_for_scan_overlapped`).
    let engine = shared_resources::engine_for_scan_overlapped(options)?;

    let all_files_flag = options.all_files;

    // Counters shared across the walk producer and analyzer consumers.
    // The walk runs inside `par_bridge`, which serializes `next()` across
    // worker threads, so these are touched from multiple threads (one at a
    // time inside the bridge's mutex). Atomic fetch_add is still the right
    // primitive — it's what the Drop-time summary and ScanSummary read.
    let walked = AtomicUsize::new(0);
    let walk_errors = AtomicUsize::new(0);
    let dirs_entered = AtomicUsize::new(0);

    // Total is not known until the walk finishes. Downstream progress UIs
    // should listen for the final count on the returned ScanSummary.
    callback(ScanEvent::Start { total: None });

    let analyzed = AtomicUsize::new(0);
    let skipped = AtomicUsize::new(0);
    let errors = AtomicUsize::new(0);

    let max_scan_size = options.max_scan_file_size;

    let analyze_files = || {
        // Collect the work-list up front, then dispatch with indexed
        // work-stealing (`into_par_iter`). The previous `par_bridge()` drove
        // `next()` from worker threads behind an internal mutex; profiling a
        // directory of binaries showed rayon workers parked ~1/3 of wall time
        // (`Sleep::sleep <- WorkerThread::wait_until_cold <- bridge_unindexed`)
        // because that mutex serialized hand-off faster than workers drained
        // it. A materialized Vec removes the mutex and, for trees small enough
        // to sort, lets us order work largest-first. Collecting the paths costs
        // ~100 bytes each — negligible even for the 200k-file trees — so the
        // streaming-to-bound-memory rationale no longer outweighs the stall.
        let mut paths: Vec<std::path::PathBuf> = WalkDir::new(path)
            .follow_links(false)
            .into_iter()
            // Skip only the object store, a directory named exactly `.git`. A
            // `.git` prefix also hid `.github/workflows`, `.gitlab-ci.yml`,
            // `.gitmodules` and `.gitattributes` (filter drivers), which is
            // where a supply-chain change to CI lands.
            .filter_entry(|e| {
                let object_store = e.file_type().is_dir() && e.file_name() == ".git";
                if object_store {
                    tracing::debug!(path = %e.path().display(), "Skipping .git directory");
                }
                !object_store
            })
            .filter_map(|entry| match entry {
                Ok(e) => Some(e),
                Err(e) => {
                    walk_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %e, "Failed to read directory entry");
                    None
                }
            })
            .filter(|e| {
                if e.file_type().is_dir() {
                    dirs_entered.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                if !e.file_type().is_file() {
                    tracing::debug!(path = %e.path().display(), "Skipping non-file entry");
                    return false;
                }
                walked.fetch_add(1, Ordering::Relaxed);
                true
            })
            .map(|e| e.path().to_path_buf())
            .collect();

        sort_largest_first(&mut paths);

        let mem_gate = scan_mem_gate::ScanMemGate::new();
        for_each_path(&paths, &|file_path: &std::path::PathBuf| {
            analyze_one_path(
                file_path,
                options,
                &engine,
                all_files_flag,
                max_scan_size,
                &mem_gate,
                &analyzed,
                &skipped,
                &errors,
                &callback,
            );
        });
    };

    crate::mem_profile::start_sampler();
    analyze_files();

    crate::mem_profile::report_scan_stats();
    crate::composite_rules::evaluators::log_regex_cache_stats();
    crate::analysis_cache::log_analysis_memo_stats();

    let total = walked.load(Ordering::Relaxed);
    let final_analyzed = analyzed.load(Ordering::Relaxed);
    let final_skipped = skipped.load(Ordering::Relaxed);
    let final_errors = errors.load(Ordering::Relaxed);
    tracing::info!(
        walked = total,
        dirs = dirs_entered.load(Ordering::Relaxed),
        walk_errors = walk_errors.load(Ordering::Relaxed),
        analyzed = final_analyzed,
        skipped = final_skipped,
        errors = final_errors,
        "Directory scan complete"
    );
    if let Some(error) = engine.rules_error() {
        anyhow::bail!("failed to initialize capability mapper: {error}");
    }

    Ok(ScanSummary {
        total,
        analyzed: final_analyzed,
        errors: final_errors,
    })
}

/// Analyze a caller-supplied list of already-discovered file paths under the
/// same pipeline as [`scan_directory`] — the program-type and size filters are
/// applied and non-analyzable files are silently skipped — but without walking a
/// directory. The caller owns discovery (typically its own `walkdir` pass),
/// which lets it report the total file count to a progress UI before analysis
/// starts: `ScanEvent::Start` carries `Some(paths.len())`, whereas the streamed
/// [`scan_directory`] walk reports `None` because its total is known only once
/// the walk finishes.
///
/// This is distinct from [`scan_files`], which analyzes every path exactly as
/// given (no program-type or size filter) for explicitly-named files. Use
/// `scan_paths` when the paths came from a directory traversal and should be
/// filtered as if `scan_directory` had walked them itself.
///
/// Resources (CapabilityMapper and YARA engine) are loaded once and shared
/// across workers; results stream through `callback` as each file completes, in
/// size-descending order (longest-processing-time-first scheduling).
///
/// # Errors
///
/// Returns `Err` only for setup failures (resource load). Per-file errors,
/// including caught panics, are delivered through the callback as a
/// [`ScanEvent::File`] carrying an `Err` result.
pub fn scan_paths<F>(
    paths: Vec<std::path::PathBuf>,
    options: &AnalysisOptions,
    callback: F,
) -> Result<ScanSummary>
where
    F: Fn(ScanEvent) + Sync,
{
    scan_list(paths, options, true, callback)
}

/// Analyze an explicit set of file paths in parallel, invoking `callback` for
/// each as its analysis completes.
///
/// This is the multi-file analog of [`scan_directory`]: the CapabilityMapper and
/// YARA engine are loaded once and shared across all rayon workers, and results
/// stream out through the callback under the same [`ScanEvent`] contract — minus
/// the directory walk. `ScanEvent::Start` carries the path count, which is known
/// upfront here (unlike the streamed directory walk).
///
/// Unlike [`scan_directory`], paths are analyzed exactly as given: directories
/// are not recursed (a directory path surfaces as a `ScanEvent::File` error),
/// and the program-type and size filters are not applied — an explicitly named
/// file is always analyzed. Use [`scan_directory`] to recurse a tree. Otherwise
/// it is [`scan_paths`]: same ordering, memory gate, and cache maintenance.
///
/// # Errors
///
/// Returns `Err` only for setup failures (resource load). Per-file errors,
/// including caught panics, are delivered through the callback as a
/// [`ScanEvent::File`] carrying an `Err` result.
pub fn scan_files<F>(
    paths: &[std::path::PathBuf],
    options: &AnalysisOptions,
    callback: F,
) -> Result<ScanSummary>
where
    F: Fn(ScanEvent) + Sync,
{
    scan_list(paths.to_vec(), options, false, callback)
}

/// The pipeline behind [`scan_paths`] and [`scan_files`]. `filtered` applies
/// the size and program-type filters a directory walk would (honoring
/// `options.all_files`); unfiltered lists analyze every path as given.
pub(super) fn scan_list<F>(
    mut paths: Vec<std::path::PathBuf>,
    options: &AnalysisOptions,
    filtered: bool,
    callback: F,
) -> Result<ScanSummary>
where
    F: Fn(ScanEvent) + Sync,
{
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Maintain the filefacts disk cache in the background, exactly as
    // scan_directory does.
    cache::maintain_filefacts_cache();

    let engine = shared_resources::engine_for_scan_overlapped(options)?;

    let total = paths.len();
    // Total is known upfront here (the caller already enumerated the paths), so
    // a progress UI can render a determinate bar from the first File event.
    callback(ScanEvent::Start { total: Some(total) });

    let analyzed = AtomicUsize::new(0);
    let skipped = AtomicUsize::new(0);
    let errors = AtomicUsize::new(0);
    let (all_files, max_scan_size) = if filtered {
        (options.all_files, options.max_scan_file_size)
    } else {
        (true, 0)
    };

    sort_largest_first(&mut paths);

    crate::mem_profile::start_sampler();
    let mem_gate = scan_mem_gate::ScanMemGate::new();
    for_each_path(&paths, &|file_path: &std::path::PathBuf| {
        analyze_one_path(
            file_path,
            options,
            &engine,
            all_files,
            max_scan_size,
            &mem_gate,
            &analyzed,
            &skipped,
            &errors,
            &callback,
        );
    });
    crate::mem_profile::report_scan_stats();
    crate::composite_rules::evaluators::log_regex_cache_stats();
    crate::analysis_cache::log_analysis_memo_stats();

    let final_analyzed = analyzed.load(Ordering::Relaxed);
    let final_skipped = skipped.load(Ordering::Relaxed);
    let final_errors = errors.load(Ordering::Relaxed);
    tracing::info!(
        provided = total,
        filtered,
        analyzed = final_analyzed,
        skipped = final_skipped,
        errors = final_errors,
        "Path-list scan complete"
    );
    if let Some(error) = engine.rules_error() {
        anyhow::bail!("failed to initialize capability mapper: {error}");
    }

    Ok(ScanSummary {
        total,
        analyzed: final_analyzed,
        errors: final_errors,
    })
}

#[cfg(test)]
mod whale_tests {
    use super::{WHALE_BYTES, WhalePool};

    /// One test, since the count of pools in use is the process's.
    #[test]
    fn a_whale_on_a_shared_pool_gets_one_of_its_own() {
        assert!(
            WhalePool::claim(WHALE_BYTES).is_none(),
            "off the pool there is nobody to keep apart from"
        );
        let shared = rayon::ThreadPoolBuilder::new().num_threads(2).build();
        let Ok(shared) = shared else {
            return;
        };
        shared.install(|| {
            assert!(WhalePool::claim(WHALE_BYTES - 1).is_none(), "a small file");
            let Some(whale) = WhalePool::claim(WHALE_BYTES) else {
                // Another test holds the one pool a two-thread scan may have.
                return;
            };
            assert!(
                WhalePool::claim(WHALE_BYTES).is_none(),
                "two threads leave room for one whale pool"
            );
            let lane = std::thread::current().id();
            let (width, apart, fans_out, nested) = whale.run(|| {
                (
                    rayon::current_num_threads(),
                    std::thread::current().id() != lane,
                    rayon::join(
                        crate::rayon_nest::inner_work_parallel,
                        crate::rayon_nest::inner_work_parallel,
                    ),
                    WhalePool::claim(WHALE_BYTES).is_none(),
                )
            });
            assert_eq!(width, 2, "as wide as the shared pool");
            assert!(apart, "not on the lane's thread");
            assert_eq!(fans_out, (true, true), "every worker may fan out");
            assert!(nested, "a whale's own work claims no second pool");
            drop(whale);
            assert!(
                WhalePool::claim(WHALE_BYTES).is_some(),
                "a finished whale frees its place"
            );
        });
    }
}

#[cfg(test)]
mod lane_tests {
    use super::run_lanes;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn independent_lanes_visit_each_item_once() {
        for (split, lanes, wide) in [(0, 4, 1), (3, 4, 2), (9, 4, 2), (9, 1, 1)] {
            let entries: Vec<_> = (0..9).collect();
            let items: Vec<_> = entries.iter().collect();
            let seen: Vec<_> = (0..9).map(|_| AtomicUsize::new(0)).collect();
            let active = AtomicUsize::new(0);
            run_lanes(&items[..split], &items[split..], lanes, wide, 2, &|&i| {
                if i < split {
                    assert!(active.fetch_add(1, Ordering::SeqCst) < wide);
                }
                rayon::join(
                    || {
                        seen[i].fetch_add(1, Ordering::Relaxed);
                    },
                    || {},
                );
                if i < split {
                    active.fetch_sub(1, Ordering::SeqCst);
                }
            });
            assert!(seen.iter().all(|n| n.load(Ordering::Relaxed) == 1));
        }
    }
}
