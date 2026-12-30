//! The engine an analysis runs under.
//!
//! An [`Engine`] bundles everything besides the input that decides what an
//! analysis reports: the trait rules, the YARA rules, and the settings that
//! change what is unpacked and what is kept. Analyzers carry the engine and
//! read these from it, so engines with different [`Settings`] can analyze
//! side by side in one process.
//!
//! One process-wide input remains, folded into the analysis cache key: the
//! shared YARA engine. It is loaded once per process, so `CLEAVE_SKIP_YARA`,
//! `CLEAVE_BUILTIN_YARA_ONLY` and
//! [`crate::yara_engine::set_builtin_yara_only_override`] apply to every
//! engine that scans with it.

use crate::capabilities::CapabilityMapper;
use crate::types::AnalysisReport;
use crate::yara_engine::YaraEngine;
use crate::{AnalysisOptions, EngineFor};
use std::path::Path;
use std::sync::{Arc, LazyLock};

/// Rules plus the settings that change a result. Cheap to clone: one `Arc`.
#[derive(Clone)]
pub struct Engine(Arc<Inner>);

struct Inner {
    rules: Rules,
    yara: Option<Arc<YaraEngine>>,
    settings: Settings,
}

/// What a thread or shared single-flight load of trait rules hands back.
pub(crate) enum RulesLoad {
    /// A one-shot loader thread owned exclusively by this engine.
    Thread(std::thread::JoinHandle<anyhow::Result<Arc<CapabilityMapper>>>),
    /// A shared in-flight load of the process-wide default mapper, and what
    /// loads the rules again when that load fails and the host can repair
    /// them (see [`crate::AnalysisOptions::rules_repair`]).
    Shared(
        Arc<crate::shared_resources::SharedMapperLoad>,
        Option<Reload>,
    ),
}

/// Rules loaded again after the load that failed with the error given, or
/// `None` when they were not repaired or still do not load.
pub(crate) type Reload = Box<dyn FnOnce(&anyhow::Error) -> Option<Arc<CapabilityMapper>> + Send>;

/// An engine's trait rules: ready, or still loading on another thread while
/// the analysis does the work that needs none (reading, parsing, extracting
/// strings). The first use waits for them.
struct Rules {
    ready: std::sync::OnceLock<Arc<CapabilityMapper>>,
    loading: parking_lot::Mutex<Option<RulesLoad>>,
    /// Why loading failed; the analysis ran with no rules and must not be
    /// reported as if it had them (see [`Engine::rules_error`]).
    failed: std::sync::OnceLock<String>,
}

impl Rules {
    fn ready(rules: Arc<CapabilityMapper>) -> Self {
        Self {
            ready: std::sync::OnceLock::from(rules),
            loading: parking_lot::Mutex::new(None),
            failed: std::sync::OnceLock::new(),
        }
    }

    fn loading(load: RulesLoad) -> Self {
        Self {
            ready: std::sync::OnceLock::new(),
            loading: parking_lot::Mutex::new(Some(load)),
            failed: std::sync::OnceLock::new(),
        }
    }

    /// The rules, waiting for the loader on first use. The loader runs in a
    /// rayon pool of its own, so analysis workers blocked here cannot starve
    /// it. Concurrent first users wait inside `get_or_init` for one join.
    fn get(&self) -> &Arc<CapabilityMapper> {
        self.ready.get_or_init(|| {
            let started = std::time::Instant::now();
            let load = self.loading.lock().take();
            let rules = match load {
                Some(RulesLoad::Thread(handle)) => match handle.join() {
                    Ok(Ok(rules)) => rules,
                    Ok(Err(error)) => {
                        let _ = self.failed.set(format!("{error:#}"));
                        Arc::new(CapabilityMapper::empty())
                    }
                    Err(_) => {
                        let _ = self.failed.set("the rule loading thread panicked".into());
                        Arc::new(CapabilityMapper::empty())
                    }
                },
                Some(RulesLoad::Shared(shared, reload)) => match shared.wait() {
                    Ok(rules) => rules,
                    // Every analysis of this engine waits here for the one
                    // repair, as a scan that loads its rules before it
                    // starts waits for it then.
                    Err(error) => match reload.and_then(|reload| reload(&error)) {
                        Some(rules) => rules,
                        None => {
                            let _ = self.failed.set(format!("{error:#}"));
                            Arc::new(CapabilityMapper::empty())
                        }
                    },
                },
                None => Arc::new(CapabilityMapper::empty()),
            };
            tracing::debug!(
                waited_ms = started.elapsed().as_millis() as u64,
                "trait rules ready"
            );
            rules
        })
    }
}

/// Everything an engine was built for that changes a result: the inputs the
/// rules were loaded with and the analysis settings. The analysis cache key is
/// derived from these (plus the per-call inputs), so a report is only ever
/// served to an engine that would have produced it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Settings {
    /// Unpack UPX-packed executables and analyze the unpacked image too.
    pub(crate) upx: bool,
    /// Fold archive members into the compact projection: fields only the full
    /// v3 output reads (`kv` no rule reaches, `filefacts.values`, findings no
    /// rule references) are dropped as each member folds into its container.
    pub(crate) compact_members: bool,
    /// The engine scans with YARA.
    pub(crate) yara: bool,
    /// Third-party YARA rules were requested (subject to the builtin-only override).
    pub(crate) third_party_yara: bool,
    /// The rule-loading inputs of [`crate::AnalysisOptions`] the rules were built with.
    pub(crate) platforms: Vec<crate::composite_rules::Platform>,
    pub(crate) min_hostile_precision: f32,
    pub(crate) min_suspicious_precision: f32,
    pub(crate) precision_scoring: bool,
    pub(crate) full_validation: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            upx: true,
            compact_members: false,
            yara: false,
            third_party_yara: false,
            platforms: vec![crate::composite_rules::Platform::All],
            min_hostile_precision: CapabilityMapper::DEFAULT_MIN_HOSTILE_PRECISION,
            min_suspicious_precision: CapabilityMapper::DEFAULT_MIN_SUSPICIOUS_PRECISION,
            precision_scoring: false,
            full_validation: false,
        }
    }
}

/// The filefacts options an engine with `settings` parses files with:
/// filefacts' disk cache only when `FILEFACTS_CACHE` turns it on and cleave's
/// own cache is in use.
pub(crate) fn filefacts_options(_settings: &Settings) -> filefacts::OpenOptions<'static> {
    filefacts::OpenOptions::new()
        .cache(!crate::cache::skip_cache() && filefacts::cache::env_override().unwrap_or(false))
}

/// The engine with no rules, no YARA and default settings.
static EMPTY: LazyLock<Engine> =
    LazyLock::new(|| Engine::from_rules(Arc::new(CapabilityMapper::empty())));

impl Engine {
    #[must_use]
    pub(crate) fn new(
        rules: Arc<CapabilityMapper>,
        yara: Option<Arc<YaraEngine>>,
        mut settings: Settings,
    ) -> Self {
        settings.yara = yara.is_some();
        Self(Arc::new(Inner {
            rules: Rules::ready(rules),
            yara,
            settings,
        }))
    }

    /// An engine whose trait rules `load` is still loading. Analysis can start
    /// at once; the first use of the rules waits for them.
    #[must_use]
    pub(crate) fn loading(
        load: RulesLoad,
        yara: Option<Arc<YaraEngine>>,
        mut settings: Settings,
    ) -> Self {
        settings.yara = yara.is_some();
        Self(Arc::new(Inner {
            rules: Rules::loading(load),
            yara,
            settings,
        }))
    }

    /// Why this engine's rules failed to load, if they did. Such an engine
    /// analyzed with no rules, so its caller must report the failure rather
    /// than the result.
    #[must_use]
    pub(crate) fn rules_error(&self) -> Option<&str> {
        self.0.rules.get();
        self.0.rules.failed.get().map(String::as_str)
    }

    /// An engine over `rules` with no YARA and default settings.
    #[must_use]
    pub fn from_rules(rules: Arc<CapabilityMapper>) -> Self {
        Self::new(rules, None, Settings::default())
    }

    /// The engine with no rules: what an analyzer runs under until given one.
    #[must_use]
    pub fn empty() -> Self {
        EMPTY.clone()
    }

    /// The trait rules.
    #[must_use]
    pub fn rules(&self) -> &Arc<CapabilityMapper> {
        self.0.rules.get()
    }

    /// The YARA rules the top-level pipeline scans with; `None` when YARA is off.
    #[must_use]
    pub(crate) fn yara(&self) -> Option<&Arc<YaraEngine>> {
        self.0.yara.as_ref()
    }

    #[must_use]
    pub(crate) fn settings(&self) -> &Settings {
        &self.0.settings
    }

    /// Evaluate one layer, ensuring YARA evidence is available before traits.
    /// A supplied map reuses the caller's prefetch, including an empty result;
    /// otherwise this engine scans this layer's bytes, or takes the scan of
    /// them its context holds. Format analyzers cannot accidentally omit
    /// inline results when entering through this method.
    pub(crate) fn evaluate_and_merge_findings_with_precomputed(
        &self,
        report: &mut AnalysisReport,
        data: &[u8],
        analysis: crate::capabilities::AnalysisBorrow<'_, '_>,
        prefetched_inline: Option<&std::collections::HashMap<String, Vec<crate::types::Evidence>>>,
        raw_regex: Option<Option<crate::capabilities::indexes::RawGateHits>>,
        arch_ranges: Option<&[(crate::composite_rules::Arch, std::ops::Range<usize>)]>,
        cancellation: Option<&std::sync::atomic::AtomicBool>,
    ) {
        if cancellation.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return;
        }
        let generated;
        let inline = if let Some(prefetched) = prefetched_inline {
            Some(prefetched)
        } else {
            use crate::analyzers::FileTypeExt;
            // Office reports use variant labels such as xlsx, while YARA
            // routes those files through the canonical ooxml bucket.
            let file_type = crate::FileType::from_label(&report.target.file_type).or_else(|| {
                analysis
                    .filefacts
                    .map(|ctx| ctx.parsed.fileid().file_type())
            });
            let skipped = file_type
                .is_some_and(|ft| yara_skip_reason(&report.target.path, ft, data.len()).is_some());
            if !skipped && let Some(yara) = self.yara().filter(|yara| yara.is_loaded()) {
                let filters = file_type.map(|ft| ft.yara_filetypes()).unwrap_or_default();
                let yara_started = std::time::Instant::now();
                // The scan run beside this layer's parse, when there was one.
                let scan = analysis
                    .filefacts
                    .and_then(|ctx| ctx.take_yara(data, &filters))
                    .unwrap_or_else(|| yara.scan_bytes(data, Some(filters.as_slice())));
                generated = crate::process_yara_result(report, Some(scan), Some(yara));
                if yara_started.elapsed() > std::time::Duration::from_secs(4) {
                    tracing::warn!(path = %report.target.path,
                        elapsed_ms = yara_started.elapsed().as_millis() as u64,
                        "Slow YARA scan before trait evaluation");
                }
                Some(&generated)
            } else {
                None
            }
        };
        self.rules().evaluate_and_merge_findings_with_precomputed(
            report,
            data,
            analysis,
            inline,
            raw_regex,
            arch_ranges,
            cancellation,
        );
    }

    /// Whether UPX-packed executables are unpacked.
    #[must_use]
    pub(crate) fn upx(&self) -> bool {
        self.0.settings.upx
    }

    /// The filefacts options this engine's analyses parse files with. Per
    /// parse, so another engine's settings never reach these files.
    pub(crate) fn filefacts_options(&self) -> filefacts::OpenOptions<'static> {
        filefacts_options(&self.0.settings)
    }

    /// Whether archive members fold into the compact projection.
    #[must_use]
    pub(crate) fn compact_members(&self) -> bool {
        self.0.settings.compact_members
    }

    /// This engine with different analysis settings, sharing its rules and YARA.
    #[must_use]
    pub(crate) fn with_settings(&self, settings: Settings) -> Self {
        if settings == self.0.settings {
            return self.clone();
        }
        Self::new(self.rules().clone(), self.0.yara.clone(), settings)
    }

    /// This engine, folding archive members into the compact projection or not.
    ///
    /// Compact folding drops what only the full v3 output reads as each member
    /// folds into its container; a caller that consumes only the compact
    /// projection saves most of an archive's member memory with it.
    #[must_use]
    pub fn with_compact_members(&self, compact: bool) -> Self {
        self.with_settings(Settings {
            compact_members: compact,
            ..self.0.settings.clone()
        })
    }
}

/// Building an engine and analyzing with it.
///
/// Every `analyze_*` method takes the per-call inputs from `options`: zip
/// passwords, cancellation, size limits, and phase
/// tracking. What the engine was built with (rules, YARA, UPX, platforms, precision thresholds, member folding) comes from the
/// engine, and the fields of `options` that describe it are not consulted.
impl Engine {
    /// The engine `options` describe: the process's shared rules and YARA
    /// engine for them (loaded on first use, then reused), with `options`'
    /// settings. Build one at startup and analyze every file with it.
    ///
    /// # Errors
    /// When the rules cannot be loaded.
    pub fn for_options(options: &AnalysisOptions) -> anyhow::Result<Self> {
        crate::shared_resources::engine_for_options(options)
    }

    /// Analyze the file at `path`.
    ///
    /// # Errors
    /// When the file cannot be read, or analysis fails or panics.
    pub fn analyze_file<P: AsRef<Path>>(
        &self,
        path: P,
        options: &AnalysisOptions,
    ) -> anyhow::Result<AnalysisReport> {
        crate::analyze_path_under(path.as_ref(), options, &EngineFor::Given(self), None)
    }

    /// Analyze `data`, labeled `filename` for type detection and reporting
    /// (it need not exist on disk).
    ///
    /// # Errors
    /// When analysis fails or panics.
    pub fn analyze_bytes(
        &self,
        data: Vec<u8>,
        filename: &str,
        options: &AnalysisOptions,
    ) -> anyhow::Result<AnalysisReport> {
        crate::analyze_data_under(
            crate::file_io::FileData::Owned(data),
            filename,
            options,
            &EngineFor::Given(self),
        )
    }

    /// [`Self::analyze_bytes`] over a refcounted buffer, adopted without a copy.
    ///
    /// # Errors
    /// When analysis fails or panics.
    pub fn analyze_bytes_shared(
        &self,
        data: bytes::Bytes,
        filename: &str,
        options: &AnalysisOptions,
    ) -> anyhow::Result<AnalysisReport> {
        crate::analyze_data_under(
            crate::file_io::FileData::Shared(data),
            filename,
            options,
            &EngineFor::Given(self),
        )
    }
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("traits", &self.rules().trait_definitions_count())
            .field("composites", &self.rules().composite_rules_count())
            .field("yara", &self.0.yara.is_some())
            .field("settings", &self.0.settings)
            .finish()
    }
}

/// Why a file gets no YARA pass, or `None` when it is scanned.
///
/// One policy for a standalone file and an archive member alike: the analysis
/// caches key on content, so the same bytes under the same name must get the
/// same scan wherever they are found. Archive members once applied the size
/// and name skips alone, and a member's YARA-less verdict for a large source
/// map or licence file was served to the standalone copy. String, trait and
/// encoded-payload analysis run either way; only the YARA pass is skipped.
pub(crate) fn yara_skip_reason(
    path: &str,
    file_type: crate::FileType,
    size_bytes: usize,
) -> Option<&'static str> {
    use crate::FileType;
    use crate::analyzers::FileTypeExt;

    // An unidentified file has no bucket; scanning it with no filter would
    // hit every tier and materialize all per-filetype rule sets.
    if file_type.yara_filetypes().is_empty() {
        return Some("no targeted YARA tier for file type");
    }

    let lower_path = path.to_ascii_lowercase();
    let file_name = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase();

    if lower_path.ends_with(".asar") {
        return Some("archive-like asar container");
    }

    // A YARA rule file *is* a list of the strings and hex patterns YARA rules
    // search for, so scanning it self-detects: a packaged rule corpus lights
    // up the third-party tiers and reports the rule's own subject as hostile.
    // Rule files classify as PHP/Python/Kotlin/shell-like source, so the
    // extension is checked as well as the type. The traits side handles the
    // first-party half via `metadata/path/ext/source::yara-extension`.
    if file_type == FileType::Yara || lower_path.ends_with(".yar") || lower_path.ends_with(".yara")
    {
        return Some("YARA rule source");
    }

    if size_bytes >= 512 * 1024 && lower_path.ends_with(".map") {
        return Some("large source map");
    }

    let is_licenseish = file_name.starts_with("license")
        || file_name.starts_with("licenses")
        || file_name.starts_with("copying")
        || file_name.starts_with("notice");
    if size_bytes >= 128 * 1024
        && is_licenseish
        && matches!(
            file_type,
            FileType::Html | FileType::Markdown | FileType::Unknown
        )
    {
        return Some("large license/notice document");
    }

    None
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::types::TargetInfo;

    /// Rules still loading are waited for once, and every first user, on any
    /// thread, gets the same rules.
    #[test]
    fn rules_still_loading_are_shared_once_ready() {
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let load = std::thread::spawn(move || {
            wait.recv().ok();
            Ok(Arc::new(CapabilityMapper::empty()))
        });
        let engine = Engine::loading(RulesLoad::Thread(load), None, Settings::default());
        let users: Vec<_> = (0..4)
            .map(|_| {
                let engine = engine.clone();
                std::thread::spawn(move || Arc::as_ptr(engine.rules()) as usize)
            })
            .collect();
        go.send(()).unwrap();
        let seen: std::collections::BTreeSet<_> =
            users.into_iter().map(|u| u.join().unwrap()).collect();
        assert_eq!(seen.len(), 1);
        assert_eq!(engine.rules_error(), None);
    }

    /// A load that failed leaves the analysis without rules, and says so, so
    /// the caller reports the failure instead of a rule-less result.
    #[test]
    fn rules_that_failed_to_load_are_reported() {
        let load = std::thread::spawn(|| Err(anyhow::anyhow!("no rules here")));
        let engine = Engine::loading(RulesLoad::Thread(load), None, Settings::default());
        assert_eq!(engine.rules().trait_definitions_count(), 0);
        assert_eq!(engine.rules_error(), Some("no rules here"));
    }

    fn member_report(path: &str) -> AnalysisReport {
        let mut report = AnalysisReport::new(TargetInfo {
            path: path.to_string(),
            file_type: "json".to_string(),
            size_bytes: 0,
            sha256: String::new(),
            architectures: None,
        });
        report.values_tree = Some(Box::new(serde_json::json!({"name": "x"})));
        report
    }

    /// Compact folding keeps a member's `kv` only when a rule reads it as a
    /// sibling (`config.json::name`). Which rules count is the folding
    /// engine's to say: this once consulted the process-wide mapper instead,
    /// so a caller analyzing with its own rules had member facts dropped
    /// whenever that slot was empty.
    #[test]
    fn compact_folding_keeps_what_the_engines_rules_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("kv.yaml"),
            r#"
defaults:
  for: [binaries, scripts, source, manifests, documents, media, data, archives]

traits:
  - id: "test/kv::reads-config-name"
    desc: "Reads a sibling config value"
    crit: baseline
    if:
      type: value
      path: "config.json::name"
      exact: "x"
"#,
        )
        .unwrap();
        let rules = CapabilityMapper::from_directory_with_options(
            dir.path(),
            crate::LoadOptions::default(),
        )
        .unwrap();
        assert!(rules.kv_sibling_basenames().contains("config.json"));
        let reading = Engine::from_rules(Arc::new(rules)).with_compact_members(true);
        let blind = Engine::empty().with_compact_members(true);

        let (kept, _, _) = member_report("pkg/config.json").into_file_analysis(1, &reading);
        let (dropped, _, _) = member_report("pkg/config.json").into_file_analysis(1, &blind);
        assert_eq!(kept.kv.get("name"), Some(&serde_json::json!("x")));
        assert!(dropped.kv.is_empty(), "{:?}", dropped.kv);

        // Full retention keeps it either way.
        let (full, _, _) = member_report("pkg/config.json").into_file_analysis(1, &Engine::empty());
        assert_eq!(full.kv.get("name"), Some(&serde_json::json!("x")));
    }

    #[test]
    fn settings_changes_share_rules_and_yara() {
        let engine = Engine::empty();
        let compact = engine.with_compact_members(true);
        assert!(Arc::ptr_eq(engine.rules(), compact.rules()));
        assert!(compact.compact_members() && !engine.compact_members());
        // An unchanged setting reuses the engine itself.
        assert!(Arc::ptr_eq(
            &compact.0,
            &compact.with_compact_members(true).0
        ));
    }

    #[test]
    fn yara_skip_reason_allows_inline_yara_on_data_text_and_json() {
        for (path, file_type) in [
            ("records.csv", crate::FileType::Text),
            ("records.tsv", crate::FileType::Data),
            ("events.jsonl", crate::FileType::Text),
            ("events.ndjson", crate::FileType::Data),
            ("service.log", crate::FileType::Text),
            ("payload.json", crate::FileType::Json),
        ] {
            assert_eq!(
                yara_skip_reason(path, file_type, 1024),
                None,
                "{path} ({file_type:?}) should run first-party inline YARA"
            );
        }
        assert_eq!(
            yara_skip_reason("records.csv", crate::FileType::Unknown, 1024),
            Some("no targeted YARA tier for file type"),
        );
    }
}
