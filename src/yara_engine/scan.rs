//! Scanning bytes against compiled YARA buckets, thread-local scanner caching,
//! and optional per-rule timing aggregation.

// Split out of the parent module for size; it shares the parent's namespace.
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::types::deduplicate_evidence;
use std::cell::RefCell;

/// Maximum pattern match ranges to collect per pattern.
///
/// Both consumers of these ranges (`build_yara_match` and the inline-trait
/// evidence builder) cap their output at `MAX_EVIDENCE_PER_TRAIT` (=16). The
/// total match count is captured separately via `pat.matches().count()`, so
/// density information is preserved regardless of this cap. Keeping the Vec
/// itself small avoids holding 100k × 16-byte tuples per high-match pattern
/// when only the first ~16 are ever read; on 16 rayon workers the savings
/// add up to GBs of in-flight memory during heavy YARA-density runs.
// Evidence is a presentation budget. Rule conditions need a separate,
// bounded candidate budget: @a[n], #a and offset loops can depend on
// occurrences after the first eight.
pub(super) const MAX_PATTERN_MATCHES: usize = 8;
pub(crate) const MAX_SCANNER_PATTERN_MATCHES: usize = 4096;
/// Longest a single YARA scan may run.
pub(crate) const SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1200);

/// Maximum scanners to cache per thread in the engine tier cache.
///
/// Sized for the *thread's* working set, not one file's: a rayon worker
/// interleaves scans from many files (archive-member fan-out, fetched
/// dependencies) plus tier scans stolen from large payloads' parallel tier
/// fan-out, so it cycles through most of the tier universe (~75 buckets), not
/// the 1-3 tiers one file touches. Each scanner is a wasmtime store + linker
/// instantiation, so too small a cache re-instantiates constantly; 64 covers
/// every tier a thread realistically touches.
const ENGINE_SCANNER_CACHE_SIZE: usize = 64;

/// Inputs at or above this size evict their scanner from the per-thread cache
/// after the scan (see the eviction site in `run_scanner`), returning the
/// module state a large input leaves behind. Evicting after every input saves
/// no more memory and costs re-instantiation on small files.
const YARA_EVICT_ABOVE_BYTES: usize = 1 << 20;

/// Payloads at least this large scan their YARA tiers in parallel; smaller ones
/// scan sequentially (the rayon task overhead exceeds a tiny scan, and avoids a
/// third nesting level under archive member fan-out).
const TIER_PARALLEL_MIN_BYTES: usize = 256 << 10;

// Thread-local LRU cache for YARA scanners keyed by `Rules` allocation address.
// Avoids expensive `Scanner::new()` on every file (wasmtime VM instantiation).
// Each rayon worker thread caches its own scanners (one per filetype bucket it
// touches). Every entry co-owns its `Rules` (see `CachedScanner`), so a cached
// scanner never outlives its rules and no other rules can be allocated at a
// key's address while that key is cached. The LRU bound is the only thing
// keeping this from growing without limit, so the cache is never cleared.
thread_local! {
    static ENGINE_SCANNER_CACHE: RefCell<lru::LruCache<usize, cached_scanner::CachedScanner>> = {
        use std::num::NonZeroUsize;
        let cache_size =
            NonZeroUsize::new(ENGINE_SCANNER_CACHE_SIZE).unwrap_or(NonZeroUsize::MIN);
        RefCell::new(lru::LruCache::new(cache_size))
    };
}

mod cached_scanner {
    use std::sync::Arc;

    /// A cached `yara_x::Scanner` together with the `Rules` it borrows.
    ///
    /// The thread-local scanner cache outlives any one engine (rayon workers
    /// keep it across scans, and tests and `test-rules` drop their engines),
    /// so each entry co-owns its rules instead of assuming they live forever.
    /// The scanner is reachable only through [`Self::with`], whose callback
    /// cannot name the borrow's lifetime: it can neither move the scanner out
    /// nor swap in another entry's.
    pub(super) struct CachedScanner {
        // Declared before `_rules` so it drops first: fields drop in
        // declaration order, so the borrow ends before the rules can be freed.
        scanner: yara_x::Scanner<'static>,
        _rules: Arc<yara_x::Rules>,
    }

    impl CachedScanner {
        pub(super) fn new(rules: Arc<yara_x::Rules>) -> Self {
            // SAFETY: the reference points into `rules`' heap allocation, which
            // an `Arc` never moves or mutates. `_rules` keeps that allocation
            // alive for as long as `scanner` exists (see the field order), and
            // `with` never lets the `'static` borrow escape.
            let borrowed: &'static yara_x::Rules = unsafe { &*Arc::as_ptr(&rules) };
            Self {
                scanner: yara_x::Scanner::new(borrowed),
                _rules: rules,
            }
        }

        /// Run `f` on the scanner. `f` is generic over the borrow's lifetime,
        /// so nothing it returns can hold the scanner or its borrow.
        pub(super) fn with<R>(
            &mut self,
            f: impl for<'r> FnOnce(&mut yara_x::Scanner<'r>) -> R,
        ) -> R {
            f(&mut self.scanner)
        }
    }
}

/// Raw match data collected from a YARA scan before processing into `YaraMatch`.
pub(super) struct RawRule {
    name: String,
    namespace: String,
    tags: Vec<String>,
    metadata: Vec<(String, String)>,
    pub(super) patterns: Vec<(String, Vec<(usize, usize)>)>,
}

impl YaraEngine {
    /// Scan bytes, preserving both reportable matches and inline-trait evidence.
    ///
    /// Scanners are cached per-thread to avoid expensive re-creation.
    ///
    /// A concrete filter scans the named file-type buckets plus the fallback
    /// bucket; `None` scans every populated bucket. Filtering applies to both
    /// result channels and never discards inline evidence.
    pub(crate) fn scan_bytes(
        &self,
        data: &[u8],
        file_type_filter: Option<&[&str]>,
    ) -> Result<YaraScan> {
        let scan_start = std::time::Instant::now();
        if YARA_SCANS_DISABLED_AFTER_PANIC.load(Ordering::Relaxed) {
            anyhow::bail!(
                "YARA disabled after a prior panic; reload rules or restart to re-enable"
            );
        }
        if self.populated_tiers.is_empty() {
            return Err(NoYaraRules.into());
        }

        // Determine which buckets to scan. A concrete file-type filter loads the
        // buckets named by its filetype strings plus the always-on fallback
        // bucket; an unfiltered scan (unknown/untyped input, and the test path)
        // scans every populated bucket — bucket-agnostic, so it does not depend
        // on how rules are routed.
        let buckets_to_scan = self.buckets_to_scan(file_type_filter);
        self.note_shard_scans(&buckets_to_scan);

        let inline_ns_set = self
            .inline_ns_set
            .get_or_init(|| self.compiled_inline_namespaces.iter().cloned().collect());

        tracing::debug!(buckets = buckets_to_scan.len(), "YARA scan starting");

        // Each bucket has its own compiled Rules, and Scanner only borrows
        // &Rules + &[u8], so buckets can scan concurrently on the same data
        // without contention. `tier_rules` materializes any not-yet-built bucket
        // on first touch (the common cache-hit path); the per-bucket `OnceLock`
        // makes that safe under this `par_iter` and across concurrent scans on
        // other workers.
        //
        // Small payloads scan their buckets sequentially. A tiny member's bucket
        // scan costs less than a rayon task's scheduling + steal exposure: under
        // member-level fan-out this is a third nesting level that floods a
        // saturated pool with micro-tasks, and any bucket task that blocks in a
        // join can steal an unrelated multi-second chunk onto its stack (observed:
        // 2 KB members "taking" seconds of wall under load). Sequential buckets
        // also keep one file's scans on one thread, so its scanner cache serves
        // every bucket without cross-thread churn.
        let scan_one = |bucket: &String| {
            self.tier_rules(bucket).map(|rules| {
                let started = std::time::Instant::now();
                let result = Self::run_scanner(rules, data);
                (bucket.clone(), started.elapsed().as_millis() as u64, result)
            })
        };
        let all_raw: Vec<(String, u64, Result<Vec<RawRule>>)> =
            if data.len() < TIER_PARALLEL_MIN_BYTES || !crate::rayon_nest::inner_work_parallel() {
                buckets_to_scan.iter().filter_map(scan_one).collect()
            } else {
                buckets_to_scan.par_iter().filter_map(scan_one).collect()
            };

        let mut yara_matches = Vec::new();
        let mut inline_results: HashMap<String, Vec<Evidence>> = HashMap::new();

        // Warn threshold: a single YARA bucket taking >30 s is beyond "large file, expected slow"
        // and enters "likely stuck in a pathological regex" territory. The 321 s .bat case fires
        // here per offending bucket, making it possible to attribute time without per-rule tracing.
        const SLOW_YARA_TIER_WARN_MS: u64 = 30_000;

        for (bucket, elapsed_ms, result) in all_raw {
            if elapsed_ms >= SLOW_YARA_TIER_WARN_MS {
                tracing::warn!(
                    bucket = %bucket,
                    elapsed_ms,
                    data_bytes = data.len(),
                    "YARA bucket scan exceeded slow threshold; \
                     set CLEAVE_BUILTIN_YARA_ONLY=1 to isolate third-party rules"
                );
            } else {
                tracing::debug!(bucket = %bucket, elapsed_ms, "YARA bucket scan finished");
            }
            let raw_rules = match result {
                Ok(rules) => rules,
                Err(e) => {
                    tracing::error!(bucket = %bucket, error = %e, "YARA bucket scan failed, skipping bucket");
                    continue;
                }
            };
            for raw in raw_rules {
                if inline_ns_set.contains(raw.namespace.as_str()) {
                    Self::collect_inline_evidence(&raw, data, &mut inline_results);
                    continue;
                }

                let yara_match = self.build_yara_match(
                    raw.name,
                    raw.namespace,
                    &raw.tags,
                    &raw.metadata,
                    &raw.patterns,
                    data,
                    file_type_filter,
                );
                if let Some(m) = yara_match {
                    yara_matches.push(m);
                }
            }
        }

        // Deduplicate evidence in inline results
        let inline_results: HashMap<String, Vec<Evidence>> = inline_results
            .into_iter()
            .map(|(k, v)| (k, deduplicate_evidence(v)))
            .collect();

        // Log bucket-level scan summary (rule count per bucket, not individual rules)
        if tracing::enabled!(tracing::Level::DEBUG) {
            for bucket in &buckets_to_scan {
                if let Some(rules) = self.tier_rules(bucket) {
                    tracing::debug!(
                        bucket = %bucket,
                        rules = rules.iter().count(),
                        "YARA scan set",
                    );
                }
            }
        }
        tracing::debug!(
            elapsed_ms = scan_start.elapsed().as_millis() as u64,
            buckets = buckets_to_scan.len(),
            matches = yara_matches.len(),
            inline_traits = inline_results.len(),
            "YARA scan complete",
        );

        Ok(YaraScan {
            matches: yara_matches,
            inline_traits: inline_results,
        })
    }

    /// Hard wall-clock limit for a single YARA scan. If yara-x's internal
    /// timeout fails to fire (e.g. stuck in a tight matching loop), this
    /// outer guard ensures the rayon thread is freed. Must be longer than the
    /// yara-x `set_timeout` value (20 min) to let the cooperative timeout fire
    /// first in normal cases.
    const YARA_WALL_CLOCK_LIMIT: std::time::Duration = std::time::Duration::from_secs(1260);

    /// Run a YARA scanner against data and collect raw match results.
    ///
    /// Scanners are cached per-thread to avoid expensive `Scanner::new()` calls.
    /// The cache is keyed by the address of the `Rules` allocation; each entry
    /// holds a clone of `rules`, so that address cannot be reused by other
    /// rules while it is cached.
    pub(super) fn run_scanner(rules: &Arc<yara_x::Rules>, data: &[u8]) -> Result<Vec<RawRule>> {
        let key = Arc::as_ptr(rules) as usize;

        // Scan and collect results inside the thread-local borrow so ScanResults
        // (which borrows the Scanner) is consumed before the RefCell is released.
        ENGINE_SCANNER_CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            // Fixture lanes cover the entire type catalog (~91 buckets). On
            // 16+ GiB hosts keep every bucket's scanner hot per worker; on
            // low-memory hosts cap at 16 to bound Wasm instance memory.
            let limit = if crate::validation_performance::running_fixtures() {
                if crate::memory_tracker::total_memory().is_some_and(|b| b >= 16 << 30) {
                    96
                } else {
                    16
                }
            } else {
                ENGINE_SCANNER_CACHE_SIZE
            };
            if let Some(cap) = std::num::NonZeroUsize::new(limit)
                && cache.cap() != cap
            {
                cache.resize(cap);
            }
            if cache.get(&key).is_none() {
                let mut entry = cached_scanner::CachedScanner::new(Arc::clone(rules));
                entry.with(|s| {
                    s.set_timeout(SCAN_TIMEOUT);
                    // Keep candidate evaluation bounded without truncating it to
                    // the eight ranges retained for display. Native decoder rules
                    // routinely inspect dozens of sites before a target matches.
                    s.max_matches_per_pattern(MAX_SCANNER_PATTERN_MATCHES);
                });
                tracing::debug!("Created new YARA scanner for tier (ptr={:#x})", key);
                cache.put(key, entry);
            }
            let Some(entry) = cache.get_mut(&key) else {
                anyhow::bail!("scanner cache entry missing after insertion");
            };

            let (raw_rules_result, scan_elapsed) = entry.with(|scanner| {
                let scan_start = std::time::Instant::now();

                // Wrap the scan + result collection in catch_unwind so a panic
                // inside yara-x (e.g. deserialization bugs) becomes an Err
                // instead of poisoning the rayon thread pool.
                let raw_rules_result: Result<Vec<RawRule>> =
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let scan_result = scanner.scan(data);
                        match scan_result {
                            Err(e) => Err(anyhow::anyhow!("YARA scan failed: {:?}", e)),
                            Ok(scan_results) => {
                                let raw_rules: Vec<RawRule> = scan_results
                                    .matching_rules()
                                    .map(|rule| {
                                        let patterns: Vec<_> = rule
                                            .patterns()
                                            .map(|pat| {
                                                let total_matches = pat.matches().count();
                                                if total_matches > MAX_PATTERN_MATCHES {
                                                    let inline_trait_id =
                                                        rule.namespace().strip_prefix("inline.");
                                                    tracing::info!(
                                                        rule = %rule.identifier(),
                                                        namespace = %rule.namespace(),
                                                        pattern = %pat.identifier(),
                                                        matches = total_matches,
                                                        limit = MAX_PATTERN_MATCHES,
                                                        inline_trait_id,
                                                        "Hit YARA-pattern match limit; stopping early"
                                                    );
                                                }
                                                let ranges: Vec<_> = pat
                                                    .matches()
                                                    .take(MAX_PATTERN_MATCHES)
                                                    .map(|m| (m.range().start, m.range().end))
                                                    .collect();
                                                (pat.identifier().to_string(), ranges)
                                            })
                                            .collect();
                                        RawRule {
                                            name: rule.identifier().to_string(),
                                            namespace: rule.namespace().to_string(),
                                            tags: rule
                                                .tags()
                                                .map(|t| t.identifier().to_string())
                                                .collect(),
                                            metadata: rule
                                                .metadata()
                                                .map(|(k, v)| (k.to_string(), meta_text(&v)))
                                                .collect(),
                                            patterns,
                                        }
                                    })
                                    .collect();
                                Ok(raw_rules)
                            }
                        }
                    })) {
                        Ok(result) => result,
                        Err(panic_payload) => {
                            let msg = crate::panic_payload_message(&panic_payload);
                            YARA_SCANS_DISABLED_AFTER_PANIC.store(true, Ordering::Relaxed);
                            tracing::error!(error = %msg, "YARA scan panicked");
                            Err(anyhow::anyhow!("YARA scan panicked: {}", msg))
                        }
                    };
                let scan_elapsed = scan_start.elapsed();

                // Log any rule that exceeded 1s using yara-x's profiling.
                #[cfg(feature = "yara-profiling")]
                if raw_rules_result.is_ok() {
                    let aggregate = yara_rule_timing::enabled();
                    for pd in scanner.slowest_rules(20) {
                        if aggregate {
                            yara_rule_timing::record(
                                pd.namespace,
                                pd.rule,
                                pd.pattern_matching_time,
                                pd.condition_exec_time,
                            );
                        }
                        let condition_ms = pd.condition_exec_time.as_millis() as u64;
                        let pattern_ms = pd.pattern_matching_time.as_millis() as u64;
                        if condition_ms + pattern_ms >= 1_000 {
                            let trait_id =
                                crate::third_party_yara::derive_trait_id(pd.namespace, pd.rule);
                            let disable_snippet = format!(
                                "- id: {trait_id}\n  disable: true\n  reason: \"Slow rule ({}ms)\"",
                                condition_ms + pattern_ms
                            );
                            tracing::warn!(
                                rule = pd.rule,
                                namespace = pd.namespace,
                                condition_ms,
                                pattern_ms,
                                disable_snippet,
                                "Slow YARA rule",
                            );
                        }
                    }
                    scanner.clear_profiling_data();
                }
                (raw_rules_result, scan_elapsed)
            });

            // Scanner/ScanResults borrow is now released. Evict the cached
            // scanner if the scan failed or took unreasonably long — yara-x may
            // not cleanly reset internal state after a timeout.
            // A cached scanner keeps the module structs (`pe`, `elf`, `dotnet`, …)
            // parsed from its *last* input until its next scan replaces them —
            // yara-x resets the context at scan start, never at scan end. With
            // 64 scanners per thread over 8 threads that idle state measured
            // ~380–440 MB of a 4.2 GB worker heap. Above this input size the
            // scanner is dropped after use; re-instantiating one is cheap
            // next to a scan of that size.
            let evict_for_size = data.len() >= YARA_EVICT_ABOVE_BYTES;
            if evict_for_size {
                cache.pop(&key);
            }
            if raw_rules_result.is_err() || scan_elapsed > Self::YARA_WALL_CLOCK_LIMIT {
                if scan_elapsed > Self::YARA_WALL_CLOCK_LIMIT {
                    tracing::error!(
                        elapsed_secs = scan_elapsed.as_secs(),
                        data_len = data.len(),
                        "YARA scan exceeded wall-clock limit; evicting cached scanner",
                    );
                } else if let Err(ref e) = raw_rules_result {
                    tracing::warn!(
                        elapsed_ms = scan_elapsed.as_millis() as u64,
                        data_len = data.len(),
                        error = %e,
                        "YARA scan failed; evicting cached scanner to prevent state corruption",
                    );
                }
                cache.pop(&key);
            }

            raw_rules_result
        })
    }

    /// Collect inline evidence from a raw rule match into the results map.
    fn collect_inline_evidence(
        raw: &RawRule,
        data: &[u8],
        inline_results: &mut HashMap<String, Vec<Evidence>>,
    ) {
        let evidence: Vec<Evidence> = raw
            .patterns
            .iter()
            .flat_map(|(_pattern_id, ranges)| {
                ranges.iter().map(|(start, end)| {
                    let match_len = end - start;
                    let value = if match_len <= 100 {
                        String::from_utf8_lossy(&data[*start..*end]).to_string()
                    } else {
                        format!("<{} bytes>", match_len)
                    };
                    Evidence {
                        method: "yara".to_string(),
                        source: "yara-x".to_string(),
                        value,
                        location: Some(format!("offset:0x{:x}", start)),
                        ..Default::default()
                    }
                })
            })
            .take(MAX_EVIDENCE_PER_TRAIT)
            .collect();
        // YARA reported the rule as matched; a condition satisfied without
        // string hits (no `strings:`, `not $x`, pure `uint32(...)` checks) is
        // still a match, so record it by rule name.
        let evidence = if evidence.is_empty() {
            vec![rule_level_evidence(&raw.name)]
        } else {
            evidence
        };
        let entry = inline_results.entry(raw.namespace.clone()).or_default();
        let remaining = MAX_EVIDENCE_PER_TRAIT.saturating_sub(entry.len());
        entry.extend(evidence.into_iter().take(remaining));
    }
}

/// A rule's metadata value as plain text: strings verbatim, numbers and
/// booleans in their usual spelling.
pub(super) fn meta_text(value: &yara_x::MetaValue<'_>) -> String {
    match value {
        yara_x::MetaValue::String(s) => (*s).to_string(),
        yara_x::MetaValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        yara_x::MetaValue::Integer(i) => i.to_string(),
        yara_x::MetaValue::Float(f) => f.to_string(),
        yara_x::MetaValue::Bool(b) => b.to_string(),
    }
}

/// `CLEAVE_YARA_RULE_TIMING=1` (with the `yara-profiling` feature): sum
/// yara-x's per-rule profiling (each scan's
/// 20 slowest rules) across the whole scan and log the top consumers at the
/// end ([`yara_rule_timing::report`]). The per-scan "Slow YARA rule" warning
/// only sees single scans over a second; a rule that costs 50 ms on each of
/// thousands of members never shows there. Off by default: one cached flag.
#[cfg(feature = "yara-profiling")]
pub(crate) mod yara_rule_timing {
    use parking_lot::Mutex;
    use rustc_hash::FxHashMap;
    use std::sync::OnceLock;
    use std::time::Duration;

    type Totals = FxHashMap<(String, String), (Duration, Duration, u64)>;
    static TOTALS: Mutex<Option<Totals>> = Mutex::new(None);

    pub(crate) fn enabled() -> bool {
        static ON: OnceLock<bool> = OnceLock::new();
        *ON.get_or_init(|| crate::env::flag("CLEAVE_YARA_RULE_TIMING"))
    }

    pub(crate) fn record(namespace: &str, rule: &str, pattern: Duration, condition: Duration) {
        let key = (namespace.to_string(), rule.to_string());
        let mut guard = TOTALS.lock();
        let entry = guard
            .get_or_insert_with(Totals::default)
            .entry(key)
            .or_default();
        entry.0 += pattern;
        entry.1 += condition;
        entry.2 += 1;
        drop(guard);
    }

    pub(crate) fn report(top: usize) {
        if !enabled() {
            return;
        }
        let mut rows: Vec<_> = match TOTALS.lock().as_ref() {
            Some(totals) => totals.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            None => return,
        };
        rows.sort_by_key(|(_, (p, c, _))| std::cmp::Reverse(*p + *c));
        for ((namespace, rule), (pattern, condition, scans)) in rows.into_iter().take(top) {
            tracing::info!(
                namespace = %namespace,
                rule = %rule,
                pattern_ms = pattern.as_millis() as u64,
                condition_ms = condition.as_millis() as u64,
                scans,
                "yara rule time aggregate"
            );
        }
    }
}
