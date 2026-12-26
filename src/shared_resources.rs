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
use std::sync::{Arc, LazyLock, OnceLock};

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
    let is_container = !report.archive_contents.is_empty();
    let check_eq = |a: &str, b: &str, ft: &str| {
        if is_container {
            rules.paths_equivalent(a, b)
        } else {
            rules.paths_equivalent_for_type(a, b, ft)
        }
    };
    let members = report
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.file_type.as_str()))
        .chain(
            report
                .archive_contents
                .iter()
                .map(|e| (e.path.as_str(), e.file_type.as_str())),
        );
    // The first path a rule reads differently once rebased, or that does
    // not hang off the owner's at all.
    let refused = std::iter::once((
        owner_path,
        report.target.file_type.as_str(),
        Some(new_path.to_string()),
    ))
    .chain(members.map(|(path, ft)| (path, ft, rebase(path))))
    .find(|(path, ft, rebased)| {
        !rebased
            .as_deref()
            .is_some_and(|rebased| check_eq(path, rebased, ft))
    });
    if let Some((path, _ft, rebased)) = refused {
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

/// Rebase a report's path and nested paths without evaluating filename rules.
/// Production cache reuse must use [`adopt_report_under`] instead.
///
/// The report's own path moves, and with it the decoded children and nested
/// members whose paths hang off it (`<path>##base64`, `<path>!!member`). An
/// archive's members are spelled from its root and stay as they are.
#[cfg(test)]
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
    CAPABILITY_MAPPER.get()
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
    if default_load(options) {
        if let Some(ref tracker) = options.phase {
            tracker.set("cleave:resources");
        }
        if let Err(error) = crate::traits_repo::resolve_and_ensure() {
            tracing::debug!(%error, "rules not ensured before loading; the loaders report it");
        }
        if let Some((ft, incomplete)) = file_type.zip(speculate)
            && !CAPABILITY_MAPPER.has_in_flight()
            && let Some((compiled, dir)) = open_compiled_for_subset(options)
        {
            return start_subset_loading(options, compiled, dir, ft, incomplete);
        }
        let warm = match file_type {
            Some(ft) => WarmMode::File(ft),
            None => WarmMode::Analysis,
        };
        return Ok(start_shared_loading(options, warm, true));
    }
    start_loading(options, move |load_options| {
        let rules = capability_mapper_with_options(load_options)?;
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
    if default_load(options) {
        if let Some(ref tracker) = options.phase {
            tracker.set("cleave:resources");
        }
        if let Err(error) = crate::traits_repo::resolve_and_ensure() {
            tracing::debug!(%error, "rules not ensured before loading; the loaders report it");
        }
        return Ok(start_shared_loading(options, WarmMode::None, true));
    }
    start_loading(options, capability_mapper_with_options)
}

/// Start loading the rules an [`analyze_file`](crate::analyze_file) under
/// `options` will use, with the indexes every analysis needs, and return at
/// once.
///
/// For a process that analyzes one file and has other startup work first (a
/// model to load, a cache to ask): the analysis joins this load and waits for
/// it at its first use of the rules, so reading, unpacking and parsing the
/// file run beside it. Every rule is loaded, never one file type's alone.
///
/// Does nothing once the rules are loaded or loading, or when `options` load
/// rules of their own, which only the analysis itself can hold. A load that
/// fails is reported by the analysis that joins it.
pub fn preload_rules(options: &crate::AnalysisOptions) {
    if loaded_capability_mapper().is_some() || skip_traits_requested() || !default_load(options) {
        return;
    }
    if let Err(error) = crate::traits_repo::resolve_and_ensure() {
        tracing::debug!(%error, "rules not ensured before loading; the loaders report it");
    }
    drop(CAPABILITY_MAPPER.start_or_join(true, WarmMode::Analysis, CapabilityMapper::try_new));
}

/// [`preload_rules`] for a scan of many files: the loader also builds the
/// indexes a fan-out shares ([`CapabilityMapper::warm_indexes`]) before any
/// analysis is given the rules, so every worker reads the same indexes it
/// would had they been built before the scan began.
///
/// The scan that follows walks, reads, hashes and parses beside the load,
/// and each worker waits at its first use of the rules.
pub fn preload_rules_for_scan(options: &crate::AnalysisOptions) {
    if loaded_capability_mapper().is_some() || skip_traits_requested() || !default_load(options) {
        return;
    }
    if let Err(error) = crate::traits_repo::resolve_and_ensure() {
        tracing::debug!(%error, "rules not ensured before loading; the loaders report it");
    }
    drop(CAPABILITY_MAPPER.start_or_join(true, WarmMode::FanOut, CapabilityMapper::try_new));
}

/// Start or join the process-wide single-flight load of the default mapper so
/// concurrent analyses share one loader thread, one rayon pool, and one build
/// instead of racing N copies in parallel.
fn start_shared_loading(
    options: &crate::AnalysisOptions,
    warm: WarmMode,
    preload_memo: bool,
) -> crate::Engine {
    let settings = settings_for_options(options);
    let handle = CAPABILITY_MAPPER.start_or_join(preload_memo, warm, CapabilityMapper::try_new);
    let yara = options.yara.then(|| yara_engine(options.third_party_yara));
    match handle {
        LoadHandle::Ready(rules) => {
            if matches!(warm, WarmMode::Analysis | WarmMode::File(_)) {
                rules.warm_for_analysis();
            }
            crate::Engine::new(rules, yara, settings)
        }
        LoadHandle::InFlight(load) => {
            let reload = options.rules_repair.clone().map(|repair| {
                let warm = load.warm;
                let reload: crate::engine::Reload = Box::new(move |error| {
                    reload_repaired(&repair, error, || {
                        CAPABILITY_MAPPER.start_or_join(true, warm, CapabilityMapper::try_new)
                    })
                });
                reload
            });
            crate::Engine::loading(
                crate::engine::RulesLoad::Shared(load, reload),
                yara,
                settings,
            )
        }
    }
}

/// The rules `load` loads, once `repair` says it mended those whose load
/// failed with `error`.
///
/// The repair runs on a thread of its own. The caller may be a pool worker
/// whose peers wait behind it for these rules, and fetching and compiling
/// rules fans out: a worker that waits for work it fanned out takes up
/// other work of its pool meanwhile, which may be an analysis that waits
/// for these same rules.
fn reload_repaired(
    repair: &crate::RulesRepair,
    error: &anyhow::Error,
    load: impl FnOnce() -> LoadHandle,
) -> Option<Arc<CapabilityMapper>> {
    let error = format!("{error:#}");
    let repaired = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("rules-repair".into())
            .spawn_scoped(scope, || (repair.0)(&error))
            .ok()
            .and_then(|thread| thread.join().ok())
    });
    if repaired != Some(true) {
        return None;
    }
    match load() {
        LoadHandle::Ready(rules) => Some(rules),
        LoadHandle::InFlight(load) => load.wait().ok(),
    }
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

/// Shared pool for one-type subset decodes (`start_subset_loading`). Subset
/// decodes only read already-compiled rules and never take `mapper_build_lock`
/// or wait on the global mapper, so sharing one bounded pool caps thread count
/// without any risk of pool starvation.
fn subset_load_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("rules-subset-{i}"))
            .build()
            .inspect_err(|error| tracing::debug!(%error, "no subset load pool; decoding in line"))
            .ok()
    })
    .as_ref()
}

/// Open compiled rules for a one-type subset load when available and allowed by
/// `options` and `CLEAVE_RULE_SUBSET`. Returning `None` on a cold cache lets
/// the caller attach straight to the shared single-flight full load without
/// spawning an extra thread.
fn open_compiled_for_subset(
    options: &crate::AnalysisOptions,
) -> Option<(crate::compiled_rules::CompiledRules, std::path::PathBuf)> {
    if !default_load(options)
        || skip_traits_requested()
        || crate::env::bool_var("CLEAVE_RULE_SUBSET") == Some(false)
    {
        return None;
    }
    let dir = crate::traits_repo::resolve_and_ensure().ok()?;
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
    })?;
    Some((compiled, dir))
}

/// Decode and warm only `file_type`'s rules from already-compiled rules on a
/// background thread, falling back to the shared full mapper if subset decode
/// fails. Never installed as the process's mapper: it serves one analysis.
fn start_subset_loading(
    options: &crate::AnalysisOptions,
    compiled: crate::compiled_rules::CompiledRules,
    dir: std::path::PathBuf,
    file_type: crate::composite_rules::FileType,
    incomplete: Arc<std::sync::atomic::AtomicBool>,
) -> anyhow::Result<crate::Engine> {
    let settings = settings_for_options(options);
    let load_options = options.clone();
    let spawned = std::thread::Builder::new().name("rules-load".into()).spawn(
        move || -> anyhow::Result<Arc<CapabilityMapper>> {
            let decode = || {
                let mut file_types = vec![file_type];
                file_types.extend_from_slice(embedded_types(file_type));
                let (subset, ()) = rayon::join(
                    || {
                        CapabilityMapper::from_compiled_subset(
                            &compiled,
                            &dir,
                            &file_types,
                            incomplete,
                        )
                    },
                    crate::capabilities::derivation_memo::preload,
                );
                let rules = subset?;
                rules.warm_for_file(file_type);
                Ok::<_, anyhow::Error>(Arc::new(rules))
            };
            let result = match subset_load_pool() {
                Some(pool) => pool.install(decode),
                None => decode(),
            };
            match result {
                Ok(rules) => Ok(rules),
                Err(error) => {
                    tracing::debug!(
                        %error,
                        ?file_type,
                        "one type's rules unavailable; loading every rule"
                    );
                    let rules = capability_mapper_with_options(&load_options)?;
                    rules.warm_for_file(file_type);
                    Ok(rules)
                }
            }
        },
    );
    let yara = options.yara.then(|| yara_engine(options.third_party_yara));
    match spawned {
        Ok(handle) => Ok(crate::Engine::loading(
            crate::engine::RulesLoad::Thread(handle),
            yara,
            settings,
        )),
        Err(error) => {
            tracing::debug!(%error, "could not spawn the rule loader; loading in line");
            engine_for_options(options)
        }
    }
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

/// Run `load` on a `rules-load` thread, inside a private rayon pool of its own:
/// the threads that wait for the rules must never be the ones loading them, and
/// pool workers are marked private so `mapper_build_lock` still serializes cold
/// builds across processes.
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
                .start_handler(|_| crate::cache::mark_private_loader_thread())
                .build()?;
            pool.install(load)
        })
        .map(crate::engine::RulesLoad::Thread)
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
    if default_load(options) {
        return match CAPABILITY_MAPPER.start_or_join(
            false,
            WarmMode::None,
            CapabilityMapper::try_new,
        ) {
            LoadHandle::Ready(rules) => crate::Engine::new(rules, None, settings),
            LoadHandle::InFlight(load) => {
                crate::Engine::loading(crate::engine::RulesLoad::Shared(load, None), None, settings)
            }
        };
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

thread_local! {
    /// Whether this thread is currently executing a [`MapperSlot`] builder, so
    /// a hypothetical recursive call runs inline instead of waiting on itself.
    static IN_SHARED_MAPPER_LOAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What warming the single-flight loader runs on a freshly built mapper before
/// notifying waiters.
#[derive(Clone, Copy)]
enum WarmMode {
    None,
    Analysis,
    File(crate::composite_rules::FileType),
    /// The indexes the workers of a scan share, then the rule text released.
    FanOut,
}

/// Handle to a single-flight build of a [`MapperSlot`].
///
/// The build runs on its own `rules-load` thread with a private rayon pool, so
/// callers blocked in [`Self::wait`] — including global-rayon analysis workers
/// — can never starve it.
pub(crate) struct SharedMapperLoad {
    state: parking_lot::Mutex<Option<Result<Arc<CapabilityMapper>, String>>>,
    ready: parking_lot::Condvar,
    /// What the load warms before it hands the rules to its waiters.
    warm: WarmMode,
}

impl SharedMapperLoad {
    fn new(warm: WarmMode) -> Self {
        Self {
            state: parking_lot::Mutex::new(None),
            ready: parking_lot::Condvar::new(),
            warm,
        }
    }

    fn finish(&self, outcome: Result<Arc<CapabilityMapper>, String>) {
        let notify = {
            let mut guard = self.state.lock();
            if guard.is_none() {
                *guard = Some(outcome);
                true
            } else {
                false
            }
        };
        if notify {
            self.ready.notify_all();
        }
    }

    /// Block until the build finishes and return its result.
    pub(crate) fn wait(&self) -> anyhow::Result<Arc<CapabilityMapper>> {
        let mut guard = self.state.lock();
        while guard.is_none() {
            self.ready.wait(&mut guard);
        }
        let outcome = guard.clone();
        drop(guard);
        match outcome {
            Some(Ok(mapper)) => Ok(mapper),
            Some(Err(msg)) => Err(anyhow::anyhow!("{msg}")),
            None => Err(anyhow::anyhow!("rule loader finished without a result")),
        }
    }
}

enum LoadHandle {
    Ready(Arc<CapabilityMapper>),
    InFlight(Arc<SharedMapperLoad>),
}

struct SlotState {
    mapper: Option<Arc<CapabilityMapper>>,
    in_flight: Option<Arc<SharedMapperLoad>>,
    generation: u64,
}

struct SlotInner {
    state: parking_lot::Mutex<SlotState>,
}

/// A slot holding a lazily built, hot-reloadable [`CapabilityMapper`] with
/// single-flight deduplication across concurrent callers.
struct MapperSlot(Arc<SlotInner>);

impl MapperSlot {
    fn new() -> Self {
        Self(Arc::new(SlotInner {
            state: parking_lot::Mutex::new(SlotState {
                mapper: None,
                in_flight: None,
                generation: 0,
            }),
        }))
    }

    fn get(&self) -> Option<Arc<CapabilityMapper>> {
        self.0.state.lock().mapper.clone()
    }

    fn has_in_flight(&self) -> bool {
        self.0.state.lock().in_flight.is_some()
    }

    fn set(&self, mapper: Arc<CapabilityMapper>) {
        let mut state = self.0.state.lock();
        state.generation = state.generation.wrapping_add(1);
        state.in_flight = None;
        state.mapper = Some(mapper);
    }

    fn invalidate(&self) {
        let mut state = self.0.state.lock();
        state.generation = state.generation.wrapping_add(1);
        state.in_flight = None;
        state.mapper = None;
    }

    /// Return the loaded mapper, join an in-flight load, or start one on a
    /// dedicated `rules-load` thread with a private rayon pool.
    fn start_or_join(
        &self,
        preload_memo: bool,
        warm: WarmMode,
        build: impl FnOnce() -> anyhow::Result<CapabilityMapper> + Send + 'static,
    ) -> LoadHandle {
        let (load, generation) = {
            let mut state = self.0.state.lock();
            if let Some(ref mapper) = state.mapper {
                return LoadHandle::Ready(Arc::clone(mapper));
            }
            if let Some(ref in_flight) = state.in_flight {
                return LoadHandle::InFlight(Arc::clone(in_flight));
            }
            let load = Arc::new(SharedMapperLoad::new(warm));
            state.in_flight = Some(Arc::clone(&load));
            (load, state.generation)
        };

        let inner = Arc::clone(&self.0);
        let thread_load = Arc::clone(&load);
        let threads = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);

        // Move `build` inside an `Option` behind a `Mutex` only so a thread
        // spawn failure can still fall back to running it inline on the caller
        // and unblock any waiter that already attached to `load`.
        let build_cell = Arc::new(parking_lot::Mutex::new(Some(build)));
        let thread_build = Arc::clone(&build_cell);

        let spawned = std::thread::Builder::new()
            .name("rules-load".into())
            .spawn(move || {
                struct PanicGuard {
                    inner: Arc<SlotInner>,
                    load: Arc<SharedMapperLoad>,
                    completed: bool,
                }
                impl Drop for PanicGuard {
                    fn drop(&mut self) {
                        if !self.completed {
                            clear_in_flight(&self.inner, &self.load);
                            self.load
                                .finish(Err("the rule loading thread panicked".into()));
                        }
                    }
                }

                let mut guard = PanicGuard {
                    inner: Arc::clone(&inner),
                    load: Arc::clone(&thread_load),
                    completed: false,
                };
                let Some(build) = thread_build.lock().take() else {
                    clear_in_flight(&inner, &thread_load);
                    guard.completed = true;
                    thread_load.finish(Err("rule builder unavailable".into()));
                    return;
                };
                let run_build = || {
                    let result = if preload_memo {
                        let (res, ()) =
                            rayon::join(build, crate::capabilities::derivation_memo::preload);
                        res
                    } else {
                        build()
                    };
                    result.map(|mapper| {
                        let mapper = Arc::new(mapper);
                        match warm {
                            WarmMode::None => {}
                            WarmMode::Analysis => mapper.warm_for_analysis(),
                            WarmMode::File(ft) => mapper.warm_for_file(ft),
                            WarmMode::FanOut => {
                                mapper.warm_indexes();
                                crate::rule_sources::release_idle();
                            }
                        }
                        mapper
                    })
                };
                let outcome = match rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .thread_name(|i| format!("rules-load-{i}"))
                    .start_handler(|_| {
                        crate::cache::mark_private_loader_thread();
                        IN_SHARED_MAPPER_LOAD.set(true);
                    })
                    .build()
                {
                    Ok(pool) => pool.install(run_build),
                    Err(error) => {
                        tracing::debug!(%error, "no rules-load pool; building on loader thread");
                        IN_SHARED_MAPPER_LOAD.set(true);
                        run_build()
                    }
                };
                publish_load_outcome(&inner, generation, &thread_load, outcome);
                guard.completed = true;
            });

        if let Err(error) = spawned {
            tracing::debug!(%error, "could not spawn the rule loader; building in line");
            let build = build_cell.lock().take();
            let outcome = match build {
                Some(build) => build().map(Arc::new),
                None => Err(anyhow::anyhow!("rule builder unavailable")),
            };
            publish_load_outcome(&self.0, generation, &load, outcome);
        }

        LoadHandle::InFlight(load)
    }
}

fn clear_in_flight(inner: &SlotInner, load: &Arc<SharedMapperLoad>) {
    let mut state = inner.state.lock();
    if state
        .in_flight
        .as_ref()
        .is_some_and(|cur| Arc::ptr_eq(cur, load))
    {
        state.in_flight = None;
    }
}

fn publish_load_outcome(
    inner: &SlotInner,
    generation: u64,
    load: &Arc<SharedMapperLoad>,
    outcome: anyhow::Result<Arc<CapabilityMapper>>,
) {
    match outcome {
        Ok(mapper) => {
            let published = {
                let mut state = inner.state.lock();
                if state
                    .in_flight
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, load))
                {
                    state.in_flight = None;
                }
                if state.generation == generation {
                    if let Some(ref existing) = state.mapper {
                        Arc::clone(existing)
                    } else {
                        state.mapper = Some(Arc::clone(&mapper));
                        mapper
                    }
                } else {
                    mapper
                }
            };
            load.finish(Ok(published));
        }
        Err(error) => {
            clear_in_flight(inner, load);
            load.finish(Err(format!("{error:#}")));
        }
    }
}

/// Global CapabilityMapper with single-flight initialization and hot-reload support.
static CAPABILITY_MAPPER: LazyLock<MapperSlot> = LazyLock::new(MapperSlot::new);

/// Drop the cached global CapabilityMapper so the next request rebuilds it.
///
/// Called when the traits source changes (see [`crate::traits_repo::set_override_dir`]).
/// The mapper is a process-wide singleton keyed on nothing, so without this the
/// first caller's traits directory wins for the life of the process and every
/// later override is silently ignored — the analysis still runs, against the
/// wrong rules. Invalidation is lazy (`None`, not a rebuild) so pointing at a
/// traits dir during startup stays free.
pub(crate) fn invalidate_capability_mapper() {
    CAPABILITY_MAPPER.invalidate();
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
    CAPABILITY_MAPPER
        .get()
        .map(|m| (m.trait_definitions_count(), m.composite_rules_count()))
}

/// Get or initialize the global CapabilityMapper
pub(crate) fn capability_mapper() -> anyhow::Result<Arc<CapabilityMapper>> {
    shared_mapper(&CAPABILITY_MAPPER, CapabilityMapper::try_new)
}

/// [`capability_mapper`] over an explicit slot and builder, so the
/// single-flight and first-writer-wins logic can be tested on a private slot
/// instead of the process-wide one every concurrently running analysis reads.
fn shared_mapper(
    slot: &MapperSlot,
    build: impl FnOnce() -> anyhow::Result<CapabilityMapper> + Send + 'static,
) -> anyhow::Result<Arc<CapabilityMapper>> {
    if let Some(mapper) = slot.get() {
        return Ok(mapper);
    }

    // Belt-and-suspenders: if somehow called recursively from inside the
    // single-flight loader itself, build inline instead of waiting on self.
    if IN_SHARED_MAPPER_LOAD.get() {
        return build().map(Arc::new);
    }

    tracing::debug!(
        on_rayon_thread = rayon::current_thread_index().is_some(),
        "CapabilityMapper not yet initialized; joining single-flight loader"
    );
    match slot.start_or_join(false, WarmMode::None, build) {
        LoadHandle::Ready(mapper) => Ok(mapper),
        LoadHandle::InFlight(load) => load.wait(),
    }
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
        slot.set(Arc::new(CapabilityMapper::empty()));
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

    slot.set(Arc::new(mapper));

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
        let slot = MapperSlot::new();
        let m1 =
            shared_mapper(&slot, || Ok(CapabilityMapper::empty())).expect("mapper should load");
        // The second call must be served from the slot, never rebuilt.
        let m2 = shared_mapper(&slot, || panic!("rebuilt an initialized mapper"))
            .expect("mapper should load");
        assert!(Arc::ptr_eq(&m1, &m2));
    }

    #[test]
    fn test_reload_skip_traits_installs_empty_mapper() {
        let slot = MapperSlot::new();
        assert_eq!(reload_mapper_into(&slot, None).ok(), Some((0, 0)));
        let mapper = slot.get().expect("empty mapper installed");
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
        let slot = MapperSlot::new();
        let good = tempfile::tempdir().expect("create tempdir");
        write_good_traits(good.path());

        reload_mapper_into(&slot, Some(good.path())).expect("load good traits");
        let before = slot.get().expect("mapper before bad reload");
        let before_traits = before.trait_definitions_count();

        let result = reload_mapper_into(&slot, Some(&good.path().join("missing-traits-dir")));
        assert!(
            result.is_err(),
            "Expected reload to fail with a missing dir"
        );

        let after = slot.get().expect("mapper after bad reload");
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

    /// Concurrent cold callers on the same slot must coalesce into a single
    /// build on the dedicated loader pool rather than compiling N copies in
    /// parallel (which previously OOM-killed 48-thread integration test runs).
    #[test]
    fn concurrent_shared_mapper_loads_build_only_once() {
        use std::sync::atomic::AtomicUsize;

        let slot = Arc::new(MapperSlot::new());
        let builds = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(8));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let slot = Arc::clone(&slot);
            let builds = Arc::clone(&builds);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                shared_mapper(&slot, move || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    Ok(CapabilityMapper::empty())
                })
                .expect("mapper should load")
            }));
        }

        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("thread should finish"))
            .collect();
        assert_eq!(
            builds.load(Ordering::SeqCst),
            1,
            "concurrent cold callers should run exactly one build"
        );
        for mapper in &results[1..] {
            assert!(
                Arc::ptr_eq(&results[0], mapper),
                "every waiter should receive the same Arc"
            );
        }
    }

    /// A failed single-flight build unblocks all waiters with the error and
    /// clears the in-flight state so a subsequent caller can retry.
    #[test]
    fn failed_shared_mapper_load_unblocks_waiters_and_allows_retry() {
        let slot = Arc::new(MapperSlot::new());
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let slot = Arc::clone(&slot);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                shared_mapper(&slot, || {
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    Err(anyhow::anyhow!("boom"))
                })
            }));
        }
        for handle in handles {
            let res = handle.join().expect("thread should finish");
            assert!(res.is_err(), "every waiter should observe the failure");
        }
        assert!(!slot.has_in_flight(), "failed load must clear in-flight");
        let recovered =
            shared_mapper(&slot, || Ok(CapabilityMapper::empty())).expect("retry should succeed");
        assert!(Arc::ptr_eq(
            &recovered,
            &slot.get().expect("installed after retry")
        ));
    }

    /// An engine over a shared load that fails, whose host answers `repaired`
    /// when asked to repair the rules; and how often it was asked.
    #[allow(clippy::panic)]
    fn engine_over_failed_load(
        repaired: bool,
    ) -> (crate::Engine, Arc<std::sync::atomic::AtomicUsize>) {
        let slot = Arc::new(MapperSlot::new());
        let handle = slot.start_or_join(false, WarmMode::None, || Err(anyhow::anyhow!("boom")));
        let LoadHandle::InFlight(load) = handle else {
            panic!("an empty slot starts a load");
        };
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let repair = crate::RulesRepair(Arc::new({
            let asked = Arc::clone(&asked);
            move |error: &str| {
                assert!(error.contains("boom"), "the repair is told what failed");
                asked.fetch_add(1, Ordering::SeqCst);
                repaired
            }
        }));
        let reload: crate::engine::Reload = Box::new(move |error| {
            reload_repaired(&repair, error, || {
                slot.start_or_join(false, WarmMode::None, || Ok(CapabilityMapper::empty()))
            })
        });
        let engine = crate::Engine::loading(
            crate::engine::RulesLoad::Shared(load, Some(reload)),
            None,
            crate::engine::Settings::default(),
        );
        (engine, asked)
    }

    /// Rules that fail to load beside an analysis are repaired where the
    /// analysis waits for them, once, and loaded again.
    #[test]
    fn a_failed_shared_load_is_repaired_and_loaded_again() {
        let (engine, asked) = engine_over_failed_load(true);
        assert_eq!(engine.rules_error(), None);
        assert_eq!(engine.rules_error(), None, "the second use asks nothing");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// Rules the host cannot repair fail the engine with the first error.
    #[test]
    fn a_failed_shared_load_left_unrepaired_fails_its_engine() {
        let (engine, asked) = engine_over_failed_load(false);
        assert_eq!(engine.rules_error(), Some("boom"));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// Invalidation while a single-flight load is running prevents the stale
    /// pre-invalidation build from installing itself over the cleared slot.
    #[test]
    fn invalidation_during_in_flight_load_does_not_publish_stale_mapper() {
        let slot = MapperSlot::new();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let handle = slot.start_or_join(false, WarmMode::None, move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            Ok(CapabilityMapper::empty())
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("builder should start");

        slot.invalidate();
        assert!(!slot.has_in_flight());
        let _ = release_tx.send(());

        assert!(
            matches!(handle, LoadHandle::InFlight(_)),
            "expected in-flight load"
        );
        if let LoadHandle::InFlight(load) = handle {
            let _ = load
                .wait()
                .expect("pre-invalidation caller still completes");
        }
        assert!(
            slot.get().is_none(),
            "stale pre-invalidation build must not populate the invalidated slot"
        );
    }
}
