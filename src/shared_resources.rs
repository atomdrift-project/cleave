//! Lazy-loaded global resources for efficient reuse across analyses.
//!
//! This module provides singleton instances of expensive-to-initialize resources
//! like the YARA engine and CapabilityMapper. These are initialized on first use
//! and shared across all subsequent analyses. The CapabilityMapper supports
//! hot-reloading via `reload_capability_mapper()`.

use crate::capabilities::CapabilityMapper;
use crate::yara_engine::YaraEngine;
use std::path::Path;
use std::sync::atomic::{AtomicI8, Ordering};
use std::sync::{Arc, OnceLock};

/// Process-wide override for the trait-loading skip flag.
///
/// 0 = unset (defer to `CLEAVE_SKIP_TRAITS`), 1 = force skip, -1 = force load.
/// Lets tests and library callers opt out of trait loading without mutating
/// the process environment.
static SKIP_TRAITS_OVERRIDE: AtomicI8 = AtomicI8::new(0);

/// Force trait loading on or off for the rest of the process.
///
/// `Some(true)` skips traits (matches `CLEAVE_SKIP_TRAITS`), `Some(false)`
/// forces traits to load, `None` clears the override.
pub fn set_skip_traits_override(value: Option<bool>) {
    let encoded = match value {
        None => 0,
        Some(true) => 1,
        Some(false) => -1,
    };
    if SKIP_TRAITS_OVERRIDE.swap(encoded, Ordering::Relaxed) == encoded {
        return;
    }

    // The flag decides whether the mapper loads rules or is built empty, so a
    // mapper built under the old value must not outlive this call. Without the
    // invalidation the override is silently one-way: the first caller to skip
    // traits memoizes an empty mapper, and every later `Some(false)` / `None`
    // stores a flag nothing re-reads — the analysis still runs, against no rules
    // at all. This is the same singleton-keyed-on-nothing hazard that
    // `set_override_dir` already invalidates for the traits *directory*; the
    // skip flag is the other input to the same decision and gets the same
    // treatment.
    //
    // The traits fingerprint goes too, for the reason `reload_capability_mapper`
    // documents: cache keys carry it, so results computed under the old flag
    // would otherwise be served to callers running under the new one.
    crate::cache::invalidate_traits_scan();
    invalidate_capability_mapper();
}

pub(crate) fn skip_traits_requested() -> bool {
    match SKIP_TRAITS_OVERRIDE.load(Ordering::Relaxed) {
        1 => true,
        -1 => false,
        _ => crate::env::flag("CLEAVE_SKIP_TRAITS"),
    }
}

/// Adopt `report`, evaluated under its own `target.path`, for `new_path`.
/// Returns whether it was adopted; a refusal leaves the report untouched.
///
/// Same path: nothing to do. Otherwise every rule's direct path inputs must
/// read the same value under both paths (`CapabilityMapper::paths_equivalent`)
/// — then identical bytes yield identical findings — and the same must hold
/// for every decoded child file (`<path>##base64`, …) whose path hangs off
/// the member path; those child paths are then rebased onto `new_path`.
pub(crate) fn adopt_report_under(
    report: &mut crate::types::core::AnalysisReport,
    new_path: &str,
    rules: &CapabilityMapper,
) -> bool {
    if report.target.path == new_path {
        return true;
    }
    // Borrowed, not cloned: `target.path` is disjoint from the `files` and
    // `archive_contents` the rebase below walks and rewrites.
    let owner_path = report.target.path.as_str();
    let rebase = |p: &str| -> Option<String> {
        p.strip_prefix(owner_path)
            .map(|rest| format!("{new_path}{rest}"))
    };
    let members = report
        .files
        .iter()
        .map(|f| f.path.as_str())
        .chain(report.archive_contents.iter().map(|e| e.path.as_str()));
    // The first path a rule reads differently once rebased, or that does
    // not hang off the owner's at all.
    let refused = std::iter::once((owner_path, Some(new_path.to_string())))
        .chain(members.map(|path| (path, rebase(path))))
        .find(|(path, rebased)| {
            !rebased
                .as_deref()
                .is_some_and(|rebased| rules.paths_equivalent(path, rebased))
        });
    if let Some((path, rebased)) = refused {
        tracing::debug!(
            cached_path = owner_path,
            new_path,
            path,
            differing = ?rebased.map(|rebased| rules.paths_inequivalent_inputs(path, &rebased)),
            "cached report not adopted: a rule reads a path differently, or a path is not under the report's"
        );
        return false;
    }
    for f in &mut report.files {
        if let Some(np) = rebase(&f.path) {
            f.path = np;
        }
    }
    for e in &mut report.archive_contents {
        if let Some(np) = rebase(&e.path) {
            e.path = np;
        }
    }
    report.target.path = new_path.to_string();
    true
}

/// Give `report`, the analysis of a file named for analysis, to the same
/// bytes at `new_path`.
///
/// Such a file's analysis belongs to its content: the same bytes under
/// another name or in another directory share it, so a download saved twice
/// (`installer.dmg`, `installer(1).dmg`) is analysed once. Rules that read
/// the name of the file they are given are rare and discouraged, and what
/// one of them found under the first name is kept. An archive member is
/// bound to its path instead; see [`adopt_report_under`].
///
/// The report's own path moves, and with it the decoded children and nested
/// members whose paths hang off it (`<path>##base64`, `<path>!!member`). An
/// archive's members are spelled from its root and stay as they are.
pub(crate) fn rename_report(report: &mut crate::types::core::AnalysisReport, new_path: &str) {
    use crate::types::file_analysis::{ARCHIVE_DELIMITER, ENCODING_DELIMITER};

    if report.target.path == new_path {
        return;
    }
    let owner_path = std::mem::replace(&mut report.target.path, new_path.to_string());
    let moved = |path: &str| -> Option<String> {
        let rest = path.strip_prefix(owner_path.as_str())?;
        (rest.is_empty()
            || rest.starts_with(ENCODING_DELIMITER)
            || rest.starts_with(ARCHIVE_DELIMITER))
        .then(|| format!("{new_path}{rest}"))
    };
    for f in &mut report.files {
        if let Some(path) = moved(&f.path) {
            f.path = path;
        }
    }
    for e in &mut report.archive_contents {
        if let Some(path) = moved(&e.path) {
            e.path = path;
        }
    }
}

/// The global CapabilityMapper if one is already loaded, else `None`.
///
/// Never initializes. Only the paths that run before an engine exists use it:
/// the `AnalysisOptions` cache fast path (to adopt a hit cached under another
/// path) and [`fallback_engine`]. An analysis reads its own engine's rules.
pub(crate) fn loaded_capability_mapper() -> Option<Arc<CapabilityMapper>> {
    CAPABILITY_MAPPER.read().clone()
}

/// The engine-level settings `options` ask for: what every
/// `AnalysisOptions` entry point and [`crate::Engine::for_options`] build with.
pub(crate) fn settings_for_options(options: &crate::AnalysisOptions) -> crate::engine::Settings {
    crate::engine::Settings {
        upx: options.upx,
        compact_members: options.compact_members,
        yara: options.yara,
        third_party_yara: options.third_party_yara,
        platforms: options.platforms.clone(),
        min_hostile_precision: options.min_hostile_precision,
        min_suspicious_precision: options.min_suspicious_precision,
        precision_scoring: options.precision_scoring,
        full_validation: options.full_validation,
    }
}

/// The shared rules and YARA engine for `options`, under the settings
/// `options` describe.
pub(crate) fn engine_for_options(
    options: &crate::AnalysisOptions,
) -> anyhow::Result<crate::Engine> {
    let rules = capability_mapper_with_options(options)?;
    Ok(engine_with_rules(options, rules))
}

/// [`engine_for_options`] for one analysis that can start before its rules
/// are ready: when they are not loaded yet, they load on a thread of their
/// own while the analysis reads, parses and extracts strings, none of which
/// needs them. A process scanning one file saves the shorter of the two.
///
/// The loader runs in a rayon pool of its own: analysis workers that reach
/// the rules early block until they are ready, and must not be the threads
/// the loader needs to finish.
///
/// With `speculate`, the loader first tries the rules of `file_type` alone
/// (see [`one_type_mapper`]), which set that flag when the analysis needs
/// more (`CapabilityMapper::subset_incomplete`); the caller then runs again
/// with every rule.
pub(crate) fn engine_for_options_overlapped(
    options: &crate::AnalysisOptions,
    file_type: Option<crate::composite_rules::FileType>,
    speculate: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> anyhow::Result<crate::Engine> {
    if loaded_capability_mapper().is_some() || skip_traits_requested() {
        return engine_for_options(options).inspect(|e| e.rules().warm_for_analysis());
    }
    let one_type = file_type.zip(speculate);
    start_loading(options, move |load_options| {
        let rules = match one_type.and_then(|(file_type, incomplete)| {
            one_type_mapper(load_options, file_type, incomplete)
        }) {
            Some(rules) => Arc::new(rules),
            None => capability_mapper_with_options(load_options)?,
        };
        match file_type {
            Some(file_type) => rules.warm_for_file(file_type),
            None => rules.warm_for_analysis(),
        }
        Ok(rules)
    })
}

/// [`engine_for_options`] for a scan of many files: rules not loaded yet
/// load on a thread of their own while the scan walks, reads and parses, and
/// workers wait at their first use of them. Nothing is warmed: a scan builds
/// each file type's indexes as it meets the type. A caller must check
/// [`crate::Engine::rules_error`] before trusting what it analyzed.
pub(crate) fn engine_for_scan_overlapped(
    options: &crate::AnalysisOptions,
) -> anyhow::Result<crate::Engine> {
    if loaded_capability_mapper().is_some() || skip_traits_requested() {
        return engine_for_options(options);
    }
    start_loading(options, capability_mapper_with_options)
}

/// An engine whose rules `load` builds on a rules-load thread, with the
/// derivation memo read beside them (every index build reads it), while YARA
/// loads on the caller: on a first run each takes ~0.2 s. The caller is never
/// the rule loader's pool.
fn start_loading(
    options: &crate::AnalysisOptions,
    load: impl FnOnce(&crate::AnalysisOptions) -> anyhow::Result<Arc<CapabilityMapper>> + Send + 'static,
) -> anyhow::Result<crate::Engine> {
    if let Some(ref tracker) = options.phase {
        tracker.set("cleave:resources");
    }
    // Install a missing feed once, before the rules and YARA both look for
    // it (`resolve_and_ensure` returns at once when it is there).
    if let Err(error) = crate::traits_repo::resolve_and_ensure() {
        tracing::debug!(%error, "rules not ensured before loading; the loaders report it");
    }
    let settings = settings_for_options(options);
    let load_options = options.clone();
    let spawned = spawn_loader(move || {
        let (rules, ()) = rayon::join(
            || load(&load_options),
            crate::capabilities::derivation_memo::preload,
        );
        rules
    });
    let yara = options.yara.then(|| yara_engine(options.third_party_yara));
    match spawned {
        Ok(load) => Ok(crate::Engine::loading(load, yara, settings)),
        Err(error) => {
            tracing::debug!(%error, "could not spawn the rule loader; loading in line");
            engine_for_options(options)
        }
    }
}

/// The installed compiled rules for `file_type` alone, when a one-file
/// analysis may start on them: the load would otherwise be the default one
/// (no option changes which rules apply or how), the installed rules are
/// compiled with tables this build trusts, and `CLEAVE_RULE_SUBSET` is not
/// 0. Decoding and indexing one type's rules is a fraction of every rule's.
/// Never installed as the process's mapper: it serves one analysis.
fn one_type_mapper(
    options: &crate::AnalysisOptions,
    file_type: crate::composite_rules::FileType,
    incomplete: Arc<std::sync::atomic::AtomicBool>,
) -> Option<CapabilityMapper> {
    let skip = |why: &str| {
        tracing::debug!(?file_type, why, "loading every rule");
        None
    };
    if !default_load(options)
        || skip_traits_requested()
        || crate::env::bool_var("CLEAVE_RULE_SUBSET") == Some(false)
    {
        return skip("options");
    }
    let Ok(dir) = crate::traits_repo::resolve_and_ensure() else {
        return skip("rules not resolved");
    };
    // As a full load reads them: the installed compiled rules this build
    // trusts, else the ones it compiled for itself last time.
    let compiled = crate::compiled_rules::shipped(&dir).or_else(|| {
        if crate::cache::skip_mapper_cache() {
            return None;
        }
        let path = crate::cache::mapper_cache_path_for(&dir).ok()?;
        crate::compiled_rules::CompiledRules::open(&path)
            .inspect_err(
                |error| tracing::debug!(path = %path.display(), %error, "no compiled rule cache"),
            )
            .ok()
    });
    let Some(compiled) = compiled else {
        return skip("no compiled rules");
    };
    let mut file_types = vec![file_type];
    file_types.extend_from_slice(embedded_types(file_type));
    CapabilityMapper::from_compiled_subset(&compiled, &dir, &file_types, incomplete)
        .inspect_err(|error| {
            tracing::debug!(%error, ?file_type, "one type's rules unavailable; loading every rule");
        })
        .ok()
}

/// The file types whose rules an analysis of `file_type` routinely applies
/// to what it embeds: script in markup, shell in workflows, text in model
/// files. Every rerun across the 300-file regression set was one of these, at
/// a fifth more wall time than loading every rule; a subset that holds them
/// too needs none. Any other crossing still reruns.
fn embedded_types(
    file_type: crate::composite_rules::FileType,
) -> &'static [crate::composite_rules::FileType] {
    use crate::composite_rules::FileType;
    match file_type {
        FileType::Html | FileType::Svg => &[FileType::JavaScript],
        FileType::Yaml | FileType::GithubActions => &[FileType::Shell],
        FileType::Gguf => &[FileType::Text],
        _ => &[],
    }
}

/// Run `load` on a `rules-load` thread, inside a rayon pool of its own: the
/// threads that wait for the rules must never be the ones loading them.
fn spawn_loader(
    load: impl FnOnce() -> anyhow::Result<Arc<CapabilityMapper>> + Send + 'static,
) -> std::io::Result<crate::engine::RulesLoad> {
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    std::thread::Builder::new()
        .name("rules-load".into())
        .spawn(move || {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|i| format!("rules-load-{i}"))
                .build()?;
            pool.install(load)
        })
}

/// The engine a cached report renders with. Finalizing reads the rules —
/// whose citations reach which archive members (`Citations`), which folded
/// values a rule can read — so a cached report must render under the rules
/// a fresh analysis would have. Rendered with none, a cache hit dropped
/// member findings that a fresh run kept. A process that has not loaded the
/// rules loads them on a thread of its own, without YARA or match indexes,
/// which rendering does not use.
pub(crate) fn engine_for_cached(options: &crate::AnalysisOptions) -> crate::Engine {
    let settings = settings_for_options(options);
    if let Some(rules) = loaded_capability_mapper() {
        return crate::Engine::new(rules, None, settings);
    }
    if skip_traits_requested() {
        return rendering_engine(settings);
    }
    let load_options = options.clone();
    match spawn_loader(move || capability_mapper_with_options(&load_options)) {
        Ok(load) => crate::Engine::loading(load, None, settings),
        Err(error) => {
            tracing::debug!(%error, "could not spawn the rule loader; loading in line");
            match capability_mapper_with_options(options) {
                Ok(rules) => crate::Engine::new(rules, None, settings),
                Err(error) => {
                    tracing::warn!(%error, "rules unavailable; rendering the cached report without them");
                    rendering_engine(settings)
                }
            }
        }
    }
}

/// [`engine_for_options`] over rules the caller already holds.
pub(crate) fn engine_with_rules(
    options: &crate::AnalysisOptions,
    rules: Arc<CapabilityMapper>,
) -> crate::Engine {
    let yara = options.yara.then(|| yara_engine(options.third_party_yara));
    crate::Engine::new(rules, yara, settings_for_options(options))
}

/// An engine for rendering a report that is not being analyzed: the loaded
/// global rules, if any, no YARA, and `settings`.
pub(crate) fn rendering_engine(settings: crate::engine::Settings) -> crate::Engine {
    let rules =
        loaded_capability_mapper().unwrap_or_else(|| crate::Engine::empty().rules().clone());
    crate::Engine::new(rules, None, settings)
}

/// The engine for a report that carries none (one built by hand): the loaded
/// global rules under default settings. Reports from any analysis entry
/// point, cache hits included, carry their own engine.
pub(crate) fn fallback_engine() -> crate::Engine {
    rendering_engine(crate::engine::Settings::default())
}

/// A slot holding a lazily built, hot-reloadable CapabilityMapper.
type MapperSlot = parking_lot::RwLock<Option<Arc<CapabilityMapper>>>;

/// Global CapabilityMapper behind a RwLock for hot-reload support.
static CAPABILITY_MAPPER: MapperSlot = parking_lot::RwLock::new(None);

/// Drop the cached global CapabilityMapper so the next request rebuilds it.
///
/// Called when the traits source changes (see [`crate::traits_repo::set_override_dir`]).
/// The mapper is a process-wide singleton keyed on nothing, so without this the
/// first caller's traits directory wins for the life of the process and every
/// later override is silently ignored — the analysis still runs, against the
/// wrong rules. Invalidation is lazy (`None`, not a rebuild) so pointing at a
/// traits dir during startup stays free.
pub(crate) fn invalidate_capability_mapper() {
    *CAPABILITY_MAPPER.write() = None;
}

/// Global lazy-loaded YARA engine (with third-party rules enabled)
static YARA_ENGINE_WITH_THIRD_PARTY: OnceLock<Arc<YaraEngine>> = OnceLock::new();

/// Global lazy-loaded YARA engine (without third-party rules)
static YARA_ENGINE_BUILTIN_ONLY: OnceLock<Arc<YaraEngine>> = OnceLock::new();

/// Create a CapabilityMapper configured from analysis options.
///
/// Returns the cached global singleton when options match defaults.
/// Custom options create a new mapper (typically CLI one-shots, not hot paths).
pub(crate) fn capability_mapper_with_options(
    options: &crate::AnalysisOptions,
) -> anyhow::Result<Arc<CapabilityMapper>> {
    if default_load(options) {
        return capability_mapper();
    }

    if skip_traits_requested() {
        return Ok(Arc::new(CapabilityMapper::empty()));
    }

    Ok(Arc::new(
        CapabilityMapper::load(crate::LoadOptions {
            min_hostile_precision: options.min_hostile_precision,
            min_suspicious_precision: options.min_suspicious_precision,
            full_validation: options.full_validation,
            precision_scoring: options.precision_scoring,
        })
        .map_err(|e| anyhow::anyhow!("failed to initialize capability mapper: {e:#}"))?
        .with_platforms(options.platforms.clone())
        .with_slow_rule_ms(options.slow_rule_ms),
    ))
}

/// Whether `options` load the rules as the process-global mapper does.
fn default_load(options: &crate::AnalysisOptions) -> bool {
    options.min_hostile_precision == CapabilityMapper::DEFAULT_MIN_HOSTILE_PRECISION
        && options.min_suspicious_precision == CapabilityMapper::DEFAULT_MIN_SUSPICIOUS_PRECISION
        && !options.precision_scoring
        && !options.full_validation
        && options.platforms.len() == 1
        && options.platforms[0] == crate::composite_rules::Platform::All
        && options.slow_rule_ms == CapabilityMapper::DEFAULT_SLOW_RULE_MS
}

/// Return (trait_count, composite_count) if the global CapabilityMapper is already loaded.
/// Returns `None` if the mapper has not been initialized yet (avoids triggering init).
pub(crate) fn capability_mapper_stats() -> Option<(usize, usize)> {
    let guard = CAPABILITY_MAPPER.read();
    guard
        .as_ref()
        .map(|m| (m.trait_definitions_count(), m.composite_rules_count()))
}

/// Get or initialize the global CapabilityMapper
pub(crate) fn capability_mapper() -> anyhow::Result<Arc<CapabilityMapper>> {
    shared_mapper(&CAPABILITY_MAPPER, CapabilityMapper::try_new)
}

/// [`capability_mapper`] over an explicit slot and builder, so the
/// first-writer-wins logic can be tested on a private slot instead of the
/// process-wide one every concurrently running analysis reads.
fn shared_mapper(
    slot: &MapperSlot,
    build: impl FnOnce() -> anyhow::Result<CapabilityMapper>,
) -> anyhow::Result<Arc<CapabilityMapper>> {
    // Fast path: already initialized.
    {
        let guard = slot.read();
        if let Some(ref mapper) = *guard {
            return Ok(mapper.clone());
        }
    }

    // Slow path: build the mapper with NO locks held.
    //
    // CapabilityMapper::try_new() uses rayon parallel iteration internally. Rayon
    // work-steals freely across the thread pool, so a rayon worker executing our
    // parallel YAML load may also steal an unrelated analysis task that calls
    // capability_mapper() — re-entering this function on the same thread. Any lock
    // held across try_new() would therefore deadlock against itself.
    //
    // The solution: build with no locks at all. Multiple threads may build concurrently
    // on first startup (wasteful but correct). The write lock is held only for the
    // brief check-and-swap; the first writer wins and all others discard their copy.
    tracing::debug!(
        on_rayon_thread = rayon::current_thread_index().is_some(),
        "CapabilityMapper not yet initialized; building (no lock held)"
    );
    let mapper = Arc::new(build()?);

    let mut guard = slot.write();
    if let Some(ref existing) = *guard {
        // Another thread finished first; use their mapper.
        return Ok(existing.clone());
    }
    *guard = Some(mapper.clone());
    drop(guard);
    Ok(mapper)
}

/// Reload the global CapabilityMapper from trait definitions on disk.
///
/// Loads new traits into a temporary mapper first. Only if loading succeeds
/// does it swap the new mapper into the global slot. On failure the previous
/// mapper remains active and an error is returned.
pub fn reload_capability_mapper() -> anyhow::Result<(usize, usize)> {
    tracing::info!("Reloading CapabilityMapper from disk");

    // A reload exists because the traits on disk changed. The cache keys carry a
    // fingerprint of that tree, memoized per process, so without dropping it the
    // freshly loaded rules would be applied only to files not already cached —
    // every previously scanned file keeps its pre-update verdict.
    crate::cache::invalidate_traits_scan();

    let source = if skip_traits_requested() {
        None
    } else {
        Some(cleave::traits_repo::try_resolve()?)
    };
    reload_mapper_into(&CAPABILITY_MAPPER, source.as_deref())
}

/// Load a mapper from `source` (`None`: the empty, skip-traits mapper) and
/// install it in `slot` only if the load succeeds; on failure `slot` keeps
/// its previous mapper. The body of [`reload_capability_mapper`], over an
/// explicit slot so tests never swap the process-wide mapper out from under
/// analyses running on other test threads.
fn reload_mapper_into(slot: &MapperSlot, source: Option<&Path>) -> anyhow::Result<(usize, usize)> {
    let Some(resolved) = source else {
        *slot.write() = Some(Arc::new(CapabilityMapper::empty()));
        return Ok((0, 0));
    };
    let path = resolved;

    let mapper = if path.is_dir() {
        CapabilityMapper::from_directory_with_options(path, crate::LoadOptions::default()).map_err(
            |e| anyhow::anyhow!("Failed to load traits from {}: {e:#}", resolved.display()),
        )?
    } else if path.is_file() {
        CapabilityMapper::from_yaml_with_options(path, crate::LoadOptions::default()).map_err(
            |e| anyhow::anyhow!("Failed to load traits from {}: {e:#}", resolved.display()),
        )?
    } else {
        return Err(anyhow::anyhow!(
            "Traits path does not exist: {}",
            resolved.display()
        ));
    };

    let trait_count = mapper.trait_definitions_count();
    let composite_count = mapper.composite_rules_count();

    // Build the match indexes here, on this (non-rayon) caller, before the new
    // mapper becomes reachable. A reload lands mid-scan with the rayon pool
    // already busy, so publishing it unwarmed makes every in-flight analysis race
    // its own copy of a multi-second parallel build. `match_indexes` keeps that
    // race deadlock-free; warming here keeps it from happening at all.
    mapper.warm_indexes();

    let mut guard = slot.write();
    *guard = Some(Arc::new(mapper));
    drop(guard);

    // Arc swap is sufficient: in-flight analyses hold their own Arc clone.
    // rayon::broadcast was removed — it deadlocks when workers are stuck in YARA scans.
    tracing::info!(
        traits = trait_count,
        composites = composite_count,
        "CapabilityMapper reloaded"
    );
    Ok((trait_count, composite_count))
}

/// Get or initialize the global YARA engine.
///
/// Prefer warming this once from a non-rayon thread before any rayon worker can
/// reach it. `cleave::prefetch_yara_engine` does that by spawning a
/// `std::thread`, and cleave and embedder entry points call it at startup.
///
/// Why the contract exists: `load_all_rules` uses rayon `par_iter` internally.
/// If the first caller to win `get_or_init` is itself a rayon worker, peers call
/// `yara_engine()` too and park on the `OnceLock`'s internal mutex — starving the
/// very pool the winner's `par_iter` needs. Any task the winner steals while
/// waiting can also re-enter `get_or_init` on the same thread and self-deadlock.
/// Forcing first init onto a non-rayon thread avoids both failure modes without
/// changing the lock primitive.
///
/// As a safety net, cold rule collection avoids nested rayon work when this
/// initializer is already running on a rayon worker. That makes missed prefetch
/// a startup-latency problem instead of a deadlock.
pub(crate) fn yara_engine(enable_third_party: bool) -> Arc<YaraEngine> {
    let lock = if enable_third_party {
        &YARA_ENGINE_WITH_THIRD_PARTY
    } else {
        &YARA_ENGINE_BUILTIN_ONLY
    };

    // Fast path: already initialized.
    if let Some(engine) = lock.get() {
        return engine.clone();
    }

    // Slow path: about to init. Surface missed prefetches because they still
    // put cold-start latency on a worker, even though cold collection is safe.
    if rayon::current_thread_index().is_some() {
        tracing::warn!(
            enable_third_party,
            "yara_engine() first call landed on a rayon worker — prefetch was not \
             called or ran too late; initialization will continue without nested \
             rayon work, but startup latency may be visible"
        );
    } else {
        tracing::debug!(enable_third_party, "Initializing global YARA engine");
    }

    lock.get_or_init(|| {
        let mut engine = YaraEngine::new();
        engine.load_all_rules(enable_third_party);
        // Tiers materialize lazily per file type on first scan (see
        // `prewarm_filetypes`), so there is nothing to warm up front — there is
        // no shared cross-format tier any more.
        let engine = Arc::new(engine);
        engine.share();
        engine
    })
    .clone()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    //! Every test here works on a private [`MapperSlot`] and passes its traits
    //! source explicitly. They used to reload the process-wide mapper under
    //! `CLEAVE_SKIP_TRAITS` / `CLEAVE_TRAITS_DIR` env overrides, and a restore
    //! guard only puts things back *afterwards*: for the length of the test
    //! every other test in the `cargo test --lib` process that analyzed with
    //! default options read a one-trait or empty stub mapper (or failed to
    //! resolve a traits dir that had just been deleted). That was the
    //! intermittent `analyze_bytes_shared_matches_owned` failure -- its two
    //! analyses straddled the swap and disagreed on the finding count.
    use super::*;

    fn write_good_traits(dir: &Path) {
        std::fs::write(
            dir.join("good.yaml"),
            r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/simple::basic"
    desc: "Basic test trait"
    crit: baseline
    if:
      type: text
      substr: "test_pattern"
"#,
        )
        .expect("write good yaml");
    }

    #[test]
    #[allow(clippy::panic)]
    fn test_capability_mapper_singleton() {
        let slot: MapperSlot = parking_lot::RwLock::new(None);
        let m1 =
            shared_mapper(&slot, || Ok(CapabilityMapper::empty())).expect("mapper should load");
        // The second call must be served from the slot, never rebuilt.
        let m2 = shared_mapper(&slot, || panic!("rebuilt an initialized mapper"))
            .expect("mapper should load");
        assert!(Arc::ptr_eq(&m1, &m2));
    }

    #[test]
    fn test_reload_skip_traits_installs_empty_mapper() {
        let slot: MapperSlot = parking_lot::RwLock::new(None);
        assert_eq!(reload_mapper_into(&slot, None).ok(), Some((0, 0)));
        let mapper = slot.read().clone().expect("empty mapper installed");
        assert_eq!(mapper.trait_definitions_count(), 0);
    }

    /// Verify that a failed reload preserves the previous mapper.
    ///
    /// Reloading from a path that does not exist is the way to make the reload
    /// return `Err`: a directory of unparseable YAML does *not* fail it -- the
    /// loader deliberately skips files it cannot parse (one bad trait file must
    /// not kill a scan) and returns a mapper missing those rules. The previous
    /// mapper must stay installed.
    #[test]
    fn test_reload_rollback_on_bad_traits() {
        let slot: MapperSlot = parking_lot::RwLock::new(None);
        let good = tempfile::tempdir().expect("create tempdir");
        write_good_traits(good.path());

        reload_mapper_into(&slot, Some(good.path())).expect("load good traits");
        let before = slot.read().clone().expect("mapper before bad reload");
        let before_traits = before.trait_definitions_count();

        let result = reload_mapper_into(&slot, Some(&good.path().join("missing-traits-dir")));
        assert!(
            result.is_err(),
            "Expected reload to fail with a missing dir"
        );

        let after = slot.read().clone().expect("mapper after bad reload");
        assert_eq!(
            after.trait_definitions_count(),
            before_traits,
            "Trait count should be unchanged after failed reload"
        );
        assert!(
            Arc::ptr_eq(&before, &after),
            "The slot should hold the same Arc after a failed reload"
        );
    }
}
