//! Building YARA buckets ahead of the scans that need them, and the pool
//! they compile on.

// Split out of the parent module for size.
use super::{
    Arc, IntoParallelRefIterator, OnceLock, Ordering, ParallelIterator, WHOLE_AFTER_SHARD_SCANS,
    YaraEngine, sources,
};

/// The pool YARA buckets compile on. wasmtime compiles a module's functions
/// across the current rayon pool, and a bucket compiles inside its tier's
/// `OnceLock`: on the analysis pool, the workers parked on that cell could be
/// the very ones the compile waits for. `None` if the pool cannot be built;
/// the compile then runs on the caller.
pub(super) fn compile_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(crate::memory_tracker::cpu_count().unwrap_or(4))
            .thread_name(|i| format!("yara-compile-{i}"))
            .build()
            .inspect_err(|error| tracing::warn!(%error, "no YARA compile pool; compiling in line"))
            .ok()
    })
    .as_ref()
}

impl YaraEngine {
    /// Count the scans in `buckets` that use a large bucket's shards, and
    /// start building that bucket whole once there have been
    /// [`WHOLE_AFTER_SHARD_SCANS`] of them.
    pub(super) fn note_shard_scans(&self, buckets: &[String]) {
        for (bucket, whole) in &self.wholes {
            if whole
                .shards
                .first()
                .is_some_and(|first| buckets.contains(first))
                && whole.shard_scans.fetch_add(1, Ordering::Relaxed) + 1 == WHOLE_AFTER_SHARD_SCANS
            {
                self.build_whole_in_background(bucket);
            }
        }
    }

    /// Build `bucket` whole on a plain thread; scans switch to it from its
    /// shards once it is built (see `whole_ready`), and it is cached for
    /// later runs.
    fn build_whole_in_background(&self, bucket: &str) {
        let Some(engine) = self.this.get().and_then(std::sync::Weak::upgrade) else {
            return;
        };
        let bucket = bucket.to_string();
        let spawned = std::thread::Builder::new()
            .name("yara-whole".into())
            .spawn(move || {
                let started = std::time::Instant::now();
                let built = engine.tier_rules(&bucket).is_some();
                tracing::debug!(
                    bucket = %bucket,
                    built,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "built a sharded YARA bucket whole; scans use it from now on"
                );
            });
        if let Err(error) = spawned {
            tracing::debug!(%error, "could not spawn the whole-bucket build; scans keep the shards");
        }
    }

    /// Build, on plain threads, the cold buckets a scan with
    /// `file_type_filter` will need, and return at once. A one-file analysis
    /// calls this as soon as it knows the file's type: a bucket that must
    /// compile (a first run, or the first after a rule update) then compiles
    /// while the rest of the analysis runs, and the scan waits on the
    /// bucket's cell only for what is left.
    pub(crate) fn warm_in_background(self: &Arc<Self>, file_type_filter: &[&str]) {
        let cold: Vec<String> = self
            .buckets_to_scan(Some(file_type_filter))
            .into_iter()
            .filter(|bucket| {
                self.tiers
                    .get(bucket)
                    .is_some_and(|cell| cell.get().is_none())
            })
            .collect();
        if cold.is_empty() {
            return;
        }
        let engine = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("yara-warm".into())
            .spawn(move || {
                let started = std::time::Instant::now();
                std::thread::scope(|scope| {
                    for bucket in &cold {
                        let engine = &engine;
                        scope.spawn(move || {
                            let _ = engine.tier_rules(bucket);
                        });
                    }
                });
                tracing::debug!(
                    buckets = ?cold,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "warmed YARA buckets beside the analysis"
                );
            });
        if let Err(error) = spawned {
            tracing::debug!(%error, "could not spawn YARA bucket warm-up; the scan builds them");
        }
    }

    /// Approximate compile weight for `bucket` when lazy sources are resident
    /// in memory; `None` when backed only by `.yrc` cache files. Loop-heavy
    /// inline rules (`for any` / `for all`) generate large Cranelift WASM
    /// functions, so weight each loop alongside raw source bytes.
    fn bucket_compile_weight(&self, bucket: &str) -> Option<usize> {
        let super::TierSource::Lazy { sources, .. } = &self.source else {
            return None;
        };
        let bucket_sources = sources.get()?.by_tier.get(bucket)?;
        Some(
            bucket_sources
                .lock()
                .iter()
                .map(|(_, src)| {
                    let loops = src.matches("for any").count() + src.matches("for all").count();
                    src.len() + loops * 4096
                })
                .sum(),
        )
    }

    /// Build every populated bucket that is still cold, on `threads` plain
    /// (non-rayon) threads. For a long-lived worker
    /// this is the startup counterpart of lazy bucket loading: the buckets
    /// get built either way, but here it happens on otherwise idle cores
    /// while the first jobs are still being fetched, instead of inside the
    /// first archive that needs them, where one builder holds a pool thread
    /// and every member needing that bucket queues behind it.
    ///
    /// Plain threads, not the rayon pool: the pool is the analysis engine's
    /// and a 77-job fan-out there would sit in front of the first jobs. A
    /// member that needs a bucket mid-build parks on its `OnceLock` until the
    /// builder thread finishes — bounded, and the same wait it would have had
    /// behind a sibling member building it.
    pub(crate) fn prewarm_all_cold_buckets(&self, threads: usize) {
        // A long-lived worker scans many files: it wants large buckets whole
        // (see `Whole`), and builds a shard only if a scan asks first.
        let mut cold: Vec<&str> = self
            .populated_tiers
            .iter()
            .map(String::as_str)
            .filter(|bucket| sources::bucket_base(bucket) == *bucket)
            .filter(|bucket| {
                self.tiers
                    .get(*bucket)
                    .is_some_and(|cell| cell.get().is_none())
            })
            .collect();
        if cold.is_empty() {
            return;
        }
        cold.sort_unstable();
        // Pick one small bucket first to pay yara-x's one-time `quanta` clock
        // calibration (~200 ms) before heavy compiles fan out.
        let calib = cold
            .iter()
            .copied()
            .min_by_key(|b| self.bucket_compile_weight(b).unwrap_or(usize::MAX));
        if crate::validation_performance::running_fixtures() {
            cold.retain(|&b| {
                b == super::FALLBACK_BUCKET
                    || b == super::INLINE_FALLBACK_BUCKET
                    || Some(b) == calib
                    || self.bucket_compile_weight(b).is_none_or(|w| w >= 48 * 1024)
            });
        }
        // Compile heaviest buckets (`pe`, `fallback`, `elf`, `html`, `macho`,
        // ...) first so multi-second `yara_x::Compiler` + Cranelift builds do
        // not start late in alphabetical order, and warm every populated whole
        // bucket so no Rayon analysis worker blocks on a cold `OnceLock`.
        cold.sort_by(|&a, &b| {
            if Some(a) == calib && Some(b) != calib {
                return std::cmp::Ordering::Less;
            }
            if Some(b) == calib && Some(a) != calib {
                return std::cmp::Ordering::Greater;
            }
            let weight_a = self.bucket_compile_weight(a).unwrap_or(0);
            let weight_b = self.bucket_compile_weight(b).unwrap_or(0);
            weight_b.cmp(&weight_a).then_with(|| a.cmp(b))
        });
        let started = std::time::Instant::now();
        let next = std::sync::atomic::AtomicUsize::new(1);
        let max_threads = if crate::validation_performance::running_fixtures() {
            threads.min(6)
        } else {
            threads
        };
        let threads = max_threads.clamp(1, cold.len());
        std::thread::scope(|scope| {
            // First the process-global scanner one-time init: `yara_x`'s
            // first `Scanner` calibrates a `quanta` clock (~200 ms of
            // spinning) — pay it here on the smallest bucket, before the
            // heavy builds, instead of inside the first member that scans.
            if let Some(first) = cold.first().copied() {
                let _ = self.tier_rules(first);
                let _ = self.scan_bytes(b"prewarm", Some(&[sources::bucket_base(first)]));
            }
            for _ in 0..threads {
                scope.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(bucket) = cold.get(i) else { break };
                        let _ = self.tier_rules(bucket);
                    }
                });
            }
        });
        tracing::info!(
            buckets = cold.len(),
            threads,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "prewarmed YARA buckets in the background"
        );
    }

    /// Eagerly materialize the buckets a scan with `file_type_filter` would use.
    ///
    /// This only fills cold `OnceLock`s; already-materialized buckets return
    /// immediately. Callers use this to overlap cache deserialization with other
    /// structural analysis before the actual YARA scan reaches the same buckets.
    pub(crate) fn prewarm_filetypes(&self, file_type_filter: Option<&[&str]>) {
        let buckets_to_warm: Vec<String> = self
            .buckets_to_scan(file_type_filter)
            .into_iter()
            .filter(|bucket| {
                self.tiers
                    .get(bucket)
                    .is_some_and(|cell| cell.get().is_none())
            })
            .collect();
        if buckets_to_warm.is_empty() {
            return;
        }

        let started = std::time::Instant::now();
        // Build the cold buckets SEQUENTIALLY when called from a rayon worker.
        //
        // `tier_rules` materializes a bucket through its `OnceLock::get_or_init`,
        // which parks contending callers on a futex — OUTSIDE rayon's cooperative
        // scheduler. A nested `par_iter` here spawns the per-bucket builds as
        // separate rayon jobs, then blocks the caller in the par_iter join waiting
        // for them; but archive-member analysis already calls in here from the
        // pool, so under a cold-start burst every worker ends up parked on a cold
        // cell or in a join, and the spawned builds have no thread left to run on
        // — a permanent wedge. Sequential warming has no such jobs: each
        // `get_or_init` winner builds inline on its own live thread and always
        // completes, so waiters are guaranteed to be released. Lazy per-filetype
        // loading is unchanged — only the buckets this scan needs are touched.
        //
        // Off the pool (no rayon worker context) the nested fan-out is safe, so a
        // bulk warm there may still parallelize.
        if buckets_to_warm.len() == 1 || rayon::current_thread_index().is_some() {
            for bucket in &buckets_to_warm {
                let _ = self.tier_rules(bucket);
            }
        } else {
            buckets_to_warm.par_iter().for_each(|bucket| {
                let _ = self.tier_rules(bucket);
            });
        }
        tracing::debug!(
            buckets = ?buckets_to_warm,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "prewarmed YARA buckets"
        );
    }
}
