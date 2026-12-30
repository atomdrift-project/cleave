//! YARA rule engine integration.
//!
//! This module provides YARA pattern matching for malware detection.
//! It loads and compiles YARA rules from:
//! - Built-in rules (traits/yara/)
//! - Third-party rules (if enabled)
//!
//! Rules are compiled once at startup for performance.

#[cfg(test)]
use crate::capabilities::CapabilityMapper;
use crate::types::{Evidence, MAX_EVIDENCE_PER_TRAIT, MatchedString, YaraMatch};
use anyhow::Result;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI8, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

mod matches;
mod scan;
pub(crate) mod sources;
mod warm;

#[cfg(feature = "yara-profiling")]
pub(crate) use scan::yara_rule_timing;
#[cfg(test)]
use scan::{MAX_PATTERN_MATCHES, meta_text};
pub(crate) use scan::{MAX_SCANNER_PATTERN_MATCHES, SCAN_TIMEOUT};

/// A scan's reportable matches and inline-trait evidence travel together.
/// Neither channel alone describes everything the scan found.
#[derive(Debug, Default)]
#[must_use]
pub struct YaraScan {
    /// Standalone YARA matches for the analysis report.
    pub matches: Vec<YaraMatch>,
    /// Trait evidence keyed by namespace (`inline.{trait_id}`).
    pub inline_traits: HashMap<String, Vec<Evidence>>,
}

/// Process-wide override for "load built-in YARA rules only" (skip third-party).
///
/// 0 = unset, 1 = force builtin-only, -1 = force third-party-allowed.
static BUILTIN_YARA_ONLY_OVERRIDE: AtomicI8 = AtomicI8::new(0);

fn decode(atom: &AtomicI8) -> Option<bool> {
    match atom.load(Ordering::Relaxed) {
        1 => Some(true),
        -1 => Some(false),
        _ => None,
    }
}

fn store(atom: &AtomicI8, value: Option<bool>) {
    atom.store(
        match value {
            None => 0,
            Some(true) => 1,
            Some(false) => -1,
        },
        Ordering::Relaxed,
    );
}

/// Force YARA loading to use built-in rules only (skipping third-party).
/// `Some(true)` skips third-party, `Some(false)` keeps them, `None` clears.
pub fn set_builtin_yara_only_override(value: Option<bool>) {
    store(&BUILTIN_YARA_ONLY_OVERRIDE, value);
}

fn builtin_yara_only_active() -> bool {
    if let Some(v) = decode(&BUILTIN_YARA_ONLY_OVERRIDE) {
        return v;
    }
    crate::env::flag("CLEAVE_BUILTIN_YARA_ONLY")
}

fn skip_yara_active() -> bool {
    crate::env::flag("CLEAVE_SKIP_YARA")
}

/// The process-wide YARA settings that change scan results outside
/// `AnalysisOptions`: whether YARA is skipped entirely, and whether
/// third-party rules are dropped. Analysis cache keys fold these in, so a
/// report written under one setting is not served to a run under another.
#[must_use]
pub(crate) fn result_affecting_overrides() -> YaraOverrides {
    YaraOverrides {
        skip: skip_yara_active(),
        builtin_only: builtin_yara_only_active(),
    }
}

/// See [`result_affecting_overrides`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct YaraOverrides {
    pub(crate) skip: bool,
    pub(crate) builtin_only: bool,
}
use walkdir::WalkDir;
#[cfg(test)]
use yara_classify::YaraTier;

/// Bucket key for untyped standalone/third-party rules that apply to any
/// YARA-scanned format (EICAR-style). Loaded alongside the detected file type's
/// buckets except for types excluded from third-party YARA (`text`, `data`,
/// `json`, `unknown`).
const FALLBACK_BUCKET: &str = "fallback";

/// Bucket key for first-party inline `type: yara` traits with no concrete
/// `for:` restriction (`all` or empty). Loaded on every typed YARA scan,
/// including `text`, `data`, and `json`, without pulling in third-party
/// fallback rules.
const INLINE_FALLBACK_BUCKET: &str = "inline-fallback";

/// Evidence for a YARA rule whose condition matched without any string hit.
pub(crate) fn rule_level_evidence(rule_name: &str) -> Evidence {
    Evidence {
        method: "yara".to_string(),
        source: "yara-x".to_string(),
        value: format!("condition:{rule_name}"),
        location: None,
        ..Default::default()
    }
}

/// Compiled regex for YARA rule header matching — shared across all preprocessing steps.
fn rule_start_re() -> Option<&'static regex::Regex> {
    static_regex!(r"(?m)^(\s*)((?:private\s+|global\s+)*)rule\s+(\w+)")
}

// YARA panics indicate a broken scanner/rule state, not a recoverable per-file
// condition. Once we catch one, continuing to scan every subsequent file just
// repeats the same expensive unwind path and floods logs. Flip this breaker and
// let the rest of the analysis proceed without YARA until rules are reloaded.
static YARA_SCANS_DISABLED_AFTER_PANIC: AtomicBool = AtomicBool::new(false);

// Count of rule sources that failed to compile during a runtime (lazy) bucket
// build. Nonzero means scans in this process ran with fewer rules than the
// trait set defines — a degradation the CLI surfaces as a hard failure rather
// than letting verdicts silently weaken. See [`yara_degradation`].
static YARA_RUNTIME_COMPILE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Describes how YARA scanning degraded in this process, if it did.
///
/// `Some` when a YARA panic tripped the scan breaker or any rule failed to
/// compile during a runtime bucket build. Callers (the CLIs) treat this as a
/// visible failure: results produced without the full rule set must not look
/// like a clean scan.
#[must_use]
pub fn yara_degradation() -> Option<String> {
    let mut parts = Vec::new();
    if YARA_SCANS_DISABLED_AFTER_PANIC.load(Ordering::Relaxed) {
        parts.push("YARA scanning was disabled mid-run after an engine panic".to_string());
    }
    let compile_errors = YARA_RUNTIME_COMPILE_ERRORS.load(Ordering::Relaxed);
    if compile_errors > 0 {
        parts.push(format!(
            "{compile_errors} YARA rule source(s) failed to compile at runtime"
        ));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

fn rule_context_key(namespace: &str, rule_name: &str) -> String {
    format!("{namespace}\u{1f}{rule_name}")
}

fn extract_header_tags_from_source(rule_text: &str) -> Vec<String> {
    let header = rule_text.split('{').next().unwrap_or(rule_text);
    let Some((_, tags)) = header.split_once(':') else {
        return Vec::new();
    };
    tags.split_whitespace()
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(std::string::ToString::to_string)
        .collect()
}

fn platform_label(platform: &crate::composite_rules::Platform) -> &'static str {
    platform.label()
}

fn looks_like_unix_shell_payload(lower_source: &str) -> bool {
    [
        "/bin/sh",
        "/bin/bash",
        "/etc/ld.so.preload",
        "/etc/crontab",
        "/proc/self",
        "chmod +x",
        "chmod a+x",
        "sh | sh",
        "exec bash --login",
        "mkfifo fifo ; nc.traditional -u",
        "< fifo | { bash -i; } > fifo",
        "wget ",
        "curl ",
        "tmsh",
        "big-ip",
        "launchctl",
    ]
    .iter()
    .any(|needle| lower_source.contains(needle))
}

/// Rule metadata derived once from the full source text and cached alongside tiers.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
struct RuleContext {
    filetypes: Vec<String>,
    filetype_source: String,
    platforms: Vec<String>,
    os_meta: Option<String>,
    arch_context: Option<String>,
}

struct SplitSource {
    /// Per-filetype-bucket source text, keyed by filetype string (e.g. "pe",
    /// "docx") or [`FALLBACK_BUCKET`] for rules with no filetype constraint.
    tiers: HashMap<String, String>,
    contexts: HashMap<String, RuleContext>,
}

/// YARA-X engine for pattern-based detection.
///
/// Rules are compiled into tiered sets by file type. Typed scans run the tier
/// matching the target file type plus the `CrossFormat` tier. Untyped scans can
/// additionally include the `Raw` and residual `Unknown` tiers.
///
/// Scanners are cached per-thread to avoid expensive re-creation.
/// How a tier's compiled `Rules` are produced on first access.
///
/// One lazy path for both warm and cold: [`YaraEngine::build_tier`] reads the
/// tier's per-tier compiled cache file (`<dir>/<tier>.yrc`) if present, else
/// compiles just that tier from source and writes the file. So a run only ever
/// compiles or holds the tiers it actually scans — never all ~14k rules at once
/// — and the cache fills in incrementally as file types are seen. `sources` is
/// collected (rule text read + classified) lazily on the first cache miss, so a
/// fully-warm process never touches rule text at all.
#[derive(Debug)]
enum TierSource {
    /// No rules available, or tier cells are externally pre-filled (a pre-set
    /// `OnceLock` cell is returned directly, so `build_tier` is never reached).
    Empty,
    /// Compile-or-load each tier on demand.
    Lazy {
        /// Local per-user compiled-cache directory, the only place compiled
        /// rules are read from or written to (`None` = caching disabled).
        ///
        /// Never a traits tree: a `.yrc` is native code (yara-x deserializes
        /// it into wasmtime, which maps its machine code as is), so it is only
        /// loaded when this host compiled it — never from a downloaded bundle.
        cache_dir: Option<std::path::PathBuf>,
        /// Per bucket, the [`bucket_tag`] its compiled file is named by. A
        /// bucket with no tag is compiled but not cached.
        bucket_tags: std::collections::BTreeMap<String, String>,
        traits_dir: std::path::PathBuf,
        third_party_dir: std::path::PathBuf,
        enable_third_party: bool,
        /// Per-bucket rule source, collected on the first cache miss. Keyed by
        /// filetype string (or [`FALLBACK_BUCKET`]).
        sources: OnceLock<BucketSources>,
    },
}

#[derive(Debug)]
struct BucketSources {
    by_tier: HashMap<String, parking_lot::Mutex<Vec<(String, String)>>>,
}

impl From<HashMap<String, Vec<(String, String)>>> for BucketSources {
    fn from(buckets: HashMap<String, Vec<(String, String)>>) -> Self {
        Self {
            by_tier: buckets
                .into_iter()
                .map(|(tier, sources)| (tier, sources.into()))
                .collect(),
        }
    }
}

/// Fingerprint of the compiled-rule *producer*: this build's `yara_x`, the
/// features it was built with, and anything else that changes serialized
/// output.
///
/// A `.yrc` is only loadable by an engine whose serializer agrees with the one
/// that wrote it, and nothing in the file records who that was — the same
/// sources compiled by two different cleave builds yield different bytes under
/// an identical `source_tag`, which reads downstream as "stale rules" when
/// nothing is stale. Naming a version would miss the rest: feature flags change
/// the format too (`native-code-serialization` alone roughly doubles the
/// output, and makes it architecture-specific). So probe it instead — compile
/// one fixed rule and hash what this build serializes. Two engines agree on
/// this tag exactly when they agree on the format.
///
/// Deliberately over-strict: a tag that changes when the format did not costs
/// one recompile from source, while a tag that stays put across a real format
/// change means loading rules the engine will misread.
fn engine_tag() -> u64 {
    static TAG: OnceLock<u64> = OnceLock::new();
    *TAG.get_or_init(|| {
        // Exercise several constructs, not just a literal: the more of the
        // compiler the probe touches, the less room for two builds to agree
        // here and diverge on a real rule set.
        const CANARY: &str = r#"
import "math"
rule cleave_engine_probe {
  strings:
    $text = "cleave-engine-probe" nocase
    $hex  = { 6A 40 68 00 30 00 00 6A 14 8D 91 }
    $re   = /pro(be|of)[0-9a-f]{2,8}/i
  condition:
    filesize > 0 and math.entropy(0, filesize) >= 0.0
      and ($text or $hex or #re > 1)
}"#;
        let mut compiler = yara_x::Compiler::new();
        // A probe that cannot compile or serialize means this build cannot
        // produce loadable rules at all. Return a tag no real one can equal, so
        // every cached set is rejected and recompiled rather than trusted.
        if compiler.add_source(CANARY.as_bytes()).is_err() {
            return u64::MAX;
        }
        match compiler.build().serialize() {
            Ok(mut bytes) => {
                // The serialized compiler format alone does not capture our
                // namespace and filetype routing semantics. Invalidate older
                // caches that used short IDs or unnormalized language labels.
                // v5: large buckets are sharded (`shard_large_buckets`).
                // v6: a decoder in a condition is not compiled (`decodes_in_condition`).
                // v7: third-party/fallback YARA excluded for text/data/json/unknown;
                // inline fallback split into `inline-fallback`.
                bytes.extend_from_slice(b"cleave-yara-routing-canonical-labels-v7");
                crate::cache::digest_bytes(&bytes)
            }
            Err(_) => u64::MAX,
        }
    })
}

/// Metadata persisted alongside the per-tier compiled rule files. Lets a warm
/// start restore counts/contexts/namespaces without reading or classifying any
/// rule text — the tiers themselves load lazily from their `.yrc` files.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct YaraManifest {
    builtin_count: usize,
    third_party_count: usize,
    inline_namespaces: Vec<String>,
    #[serde(default, serialize_with = "serialize_sorted_contexts")]
    rule_contexts: HashMap<String, RuleContext>,
    /// Labels of tiers that carry at least one rule.
    populated_tiers: Vec<String>,
    /// Fingerprint (hex u64) of the rule sources these compiled rules were
    /// built from: path + contents, no mtimes. A manifest that does not match
    /// the loaded rule sources is ignored.
    #[serde(default)]
    source_tag: Option<String>,
    /// Fingerprint (hex u64) of the engine that compiled these `.yrc`, from
    /// [`engine_tag`]. A manifest whose tag differs from this engine's is
    /// ignored: the bytes are for a different serializer, whatever the sources
    /// say.
    #[serde(default)]
    engine_tag: Option<String>,
    /// The cleave build that classified the sources this manifest describes
    /// (counts, contexts, bucket routing all come from code, not rules).
    #[serde(default)]
    cleave_version: Option<String>,
    /// Per bucket, a digest of what its compiled file is a function of — the
    /// engine and that bucket's sources ([`bucket_tag`]). Lets a rule update
    /// recompile only the buckets it changed.
    #[serde(default)]
    bucket_tags: std::collections::BTreeMap<String, String>,
}

/// What a bucket's compiled file is a function of: the engine that compiles it
/// and the exact sources it compiles, in order.
fn bucket_tag(bucket: &str, sources: &[(String, String)]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(engine_tag().to_le_bytes());
    h.update(bucket.as_bytes());
    for (namespace, source) in sources {
        h.update([0]);
        h.update(namespace.as_bytes());
        h.update([0]);
        h.update(source.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Where a bucket compiled under `tag` lives in the cache. The tag is in the
/// name, so a file only ever answers for the sources it was compiled from: a
/// process still compiling from older rules writes a name no current reader
/// looks up, instead of overwriting the current one.
fn compiled_path(dir: &Path, bucket: &str, tag: &str) -> PathBuf {
    dir.join(format!("{bucket}.{}.yrc", tag.get(..16).unwrap_or(tag)))
}

/// Serialize the rule-context map with its keys in sorted order.
///
/// `HashMap` iteration order is randomized per process, so without this the
/// same rule sources render a different `manifest.json` on every run — the
/// bundle hash changes even when nothing changed, defeating content-based
/// change gating in the publish pipeline. Only writes are affected; the warm
/// load path still deserializes straight into the `HashMap`.
fn serialize_sorted_contexts<S: serde::Serializer>(
    map: &HashMap<String, RuleContext>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();
    let mut out = serializer.serialize_map(Some(map.len()))?;
    for key in keys {
        out.serialize_entry(key, &map[key])?;
    }
    out.end()
}

/// `scan_bytes` with no rules loaded. Not a failed scan: with no rules there
/// are no matches to miss, and every run without rules sees the same, so the
/// report needs no `YaraIncomplete` gap and may be cached.
#[derive(Debug)]
pub(crate) struct NoYaraRules;

impl std::fmt::Display for NoYaraRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("No YARA rules loaded")
    }
}

impl std::error::Error for NoYaraRules {}

#[derive(Debug)]
pub(crate) struct YaraEngine {
    /// Per-bucket compiled rule sets, materialized lazily. The map is keyed by
    /// filetype string (e.g. "pe", "docx") plus [`FALLBACK_BUCKET`]; it is
    /// pre-keyed from [`Self::populated_tiers`] at load. Each cell is built on
    /// first access via [`YaraEngine::tier_rules`] from [`Self::source`]. `None`
    /// = bucket has no rules.
    tiers: HashMap<String, OnceLock<Option<Arc<yara_x::Rules>>>>,
    /// Backing source for lazy bucket construction.
    source: TierSource,
    /// Buckets that actually carry rules — lets scans skip empty buckets and
    /// `is_empty`/scan-gating work without forcing every cell to build.
    populated_tiers: std::collections::HashSet<String>,
    /// (builtin, third_party) rule counts recorded at load, so `total_rules`
    /// doesn't have to materialize every tier.
    rule_counts: (usize, usize),
    /// Full-rule-derived sidecar metadata keyed by `(namespace, rule_name)`.
    rule_contexts: HashMap<String, RuleContext>,
    /// Namespaces compiled into the combined engine from inline trait YARA conditions.
    /// Used to split scan results: inline matches (keyed here) go to trait evaluation;
    /// all other matches are returned as regular YARA findings.
    compiled_inline_namespaces: Vec<String>,
    /// Precomputed lookup set for `compiled_inline_namespaces`, avoiding a
    /// fresh `HashSet` allocation + SipHash pass on every `scan_bytes` call.
    inline_ns_set: OnceLock<rustc_hash::FxHashSet<String>>,
    /// Large buckets, held whole as well as sharded (see
    /// [`sources::shard_large_buckets`]), by bucket.
    wholes: HashMap<String, Whole>,
    /// This engine, for the whole-bucket builds it starts on its own threads.
    /// Unset for an engine nothing shares; it then always scans shards.
    this: OnceLock<std::sync::Weak<YaraEngine>>,
}

/// A large bucket and its shards. The shards compile side by side, so a
/// process that has nothing compiled scans with them at once; but each is
/// another pass over the file, which a scan of many files pays for in wall
/// time. So the whole bucket is used whenever it is ready, and a process
/// scanning the shards often enough builds it (see [`WHOLE_AFTER_SHARD_SCANS`]).
#[derive(Debug)]
struct Whole {
    shards: Vec<String>,
    /// The whole bucket's compiled file was in the cache at load.
    cached: bool,
    /// Scans in this process that used the shards.
    shard_scans: std::sync::atomic::AtomicUsize,
}

/// Shard scans after which a process builds the whole bucket in the
/// background. Each shard-scanned PE costs ~0.13 CPU-s more than one whole
/// scan; building the whole `pe` bucket costs ~2.3 s. A one-file run, or an
/// archive with a few PEs, never pays for the build; a bulk scan pays once
/// and caches it for every later run.
const WHOLE_AFTER_SHARD_SCANS: usize = 8;

/// Fan `f` out over `items` WITHOUT touching the shared rayon pool: on a
/// rayon worker it runs inline; elsewhere it uses a few scoped plain threads.
///
/// Bucket source collection runs inside `build_tier`, i.e. while other
/// threads may be parked on that bucket's `OnceLock`. Using the global pool
/// from a non-worker caller (a startup prewarm thread, or a library caller)
/// then deadlocks: the caller waits for the pool to run its jobs while every
/// pool thread waits for the caller to finish the bucket (observed as a
/// 30-minute STARVED stall on a fresh traits dir, where buckets compile from
/// source). Plain threads cannot be blocked by the pool.
fn off_pool_flat_map<T, R, I>(items: &[T], f: impl Fn(&T) -> I + Sync) -> Vec<R>
where
    T: Sync,
    R: Send,
    I: IntoIterator<Item = R>,
{
    if rayon::current_thread_index().is_some() || items.len() < 2 {
        return items.iter().flat_map(&f).collect();
    }
    let threads = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(2, 8)
        .min(items.len());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut per_thread: Vec<Vec<(usize, Vec<R>)>> = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(i) else { break };
                        out.push((i, f(item).into_iter().collect::<Vec<R>>()));
                    }
                    out
                })
            })
            .collect();
        for h in handles {
            if let Ok(v) = h.join() {
                per_thread.push(v);
            }
        }
    });
    // Restore item order so callers see the same sequence as the old
    // `iter().flat_map()` path.
    let mut all: Vec<(usize, Vec<R>)> = per_thread.into_iter().flatten().collect();
    all.sort_by_key(|(i, _)| *i);
    all.into_iter().flat_map(|(_, v)| v).collect()
}

/// Whether a YAML document could contain a scalar equal to `yara`, the only
/// way it can declare an inline YARA trait. Plain, single-quoted and block
/// scalars can only spell it literally. A double-quoted scalar can also build
/// it from `\x`/`\u`/`\U` escapes or join it across an escaped line
/// break -- a backslash before `\n`, `\r`, NEL, LS or PS, which libyaml
/// counts as breaks. No other escape yields a letter.
fn may_spell_yara(content: &str) -> bool {
    content.contains("yara")
        || content
            .as_bytes()
            .windows(2)
            .any(|w| w[0] == b'\\' && matches!(w[1], b'x' | b'u' | b'U' | b'\n' | b'\r'))
        || ["\\\u{85}", "\\\u{2028}", "\\\u{2029}"]
            .iter()
            .any(|s| content.contains(s))
}

impl YaraEngine {
    /// An empty tier map pre-keyed with one `OnceLock` per bucket key.
    /// Keys are filetype strings (or [`FALLBACK_BUCKET`]) that actually carry
    /// rules — bucket keys cannot be pre-enumerated, so they are seeded from the
    /// populated set discovered at load.
    fn tier_cells<'a>(
        keys: impl IntoIterator<Item = &'a str>,
    ) -> HashMap<String, OnceLock<Option<Arc<yara_x::Rules>>>> {
        keys.into_iter()
            .map(|k| (k.to_string(), OnceLock::new()))
            .collect()
    }

    /// Lazily materialize the compiled rules for `bucket`, building from
    /// [`Self::source`] on first access. Thread-safe: concurrent first-touch
    /// callers block on the cell until the winner finishes. Returns `None` for
    /// a bucket that was never populated.
    fn tier_rules(&self, bucket: &str) -> Option<&Arc<yara_x::Rules>> {
        self.tiers
            .get(bucket)?
            .get_or_init(|| {
                let rules = self.build_tier(bucket).map(Arc::new);
                // This cell keeps the compiled rules. Each other tier owns
                // the source text it still needs for its first compilation.
                if let TierSource::Lazy { sources, .. } = &self.source
                    && let Some(text) = sources.get().and_then(|all| all.by_tier.get(bucket))
                {
                    *text.lock() = Vec::new();
                }
                rules
            })
            .as_ref()
    }

    /// Compile or deserialize one bucket's rules. Safe to call from a rayon
    /// worker during a scan: a compile runs on a plain thread the caller joins
    /// (on the YARA compile pool), so the caller never runs other jobs while
    /// it holds the bucket's cell.
    fn build_tier(&self, bucket: &str) -> Option<yara_x::Rules> {
        let TierSource::Lazy {
            cache_dir,
            bucket_tags,
            traits_dir,
            third_party_dir,
            enable_third_party,
            sources,
        } = &self.source
        else {
            // Empty, or Compiled (cells externally pre-filled by a test helper).
            return None;
        };

        // 1. Per-bucket compiled rule file in the local cache; deserialize +
        //    re-JIT just this one bucket.
        let cached = cache_dir
            .as_deref()
            .zip(bucket_tags.get(bucket))
            .map(|(dir, tag)| compiled_path(dir, bucket, tag));
        if let Some(path) = &cached {
            match Self::read_compiled_bucket(path) {
                Ok(bytes) => match yara_x::Rules::deserialize(&bytes) {
                    Ok(rules) => return Some(rules),
                    Err(e) => {
                        // `warn`, not `debug`: at `debug` a host can pay a full
                        // compile per tier per process indefinitely with
                        // nothing to show for it.
                        tracing::warn!(bucket = %bucket, path = %path.display(), error = ?e, "compiled YARA bucket failed to deserialize (engine/yara-x version skew or corrupt file); recompiling from source");
                    }
                },
                Err(error) => {
                    if path.exists() || path.with_extension("yrc.zst").exists() {
                        tracing::warn!(bucket = %bucket, path = %path.display(), %error,
                            "compiled YARA bucket could not be read; recompiling from source");
                    }
                }
            }
        }

        // 2. Cache miss — compile just this bucket from source. The rule text is
        //    read + classified once, lazily, and shared across buckets.
        let sources = sources.get_or_init(|| {
            // Reading the tree uses rayon, and the workers of the current pool
            // may all be parked on this cell or a tier cell. Read on the
            // compile pool, from a plain thread the caller joins.
            let collect =
                || Self::collect_all_sources(traits_dir, third_party_dir, *enable_third_party).0;
            std::thread::scope(|scope| {
                scope
                    .spawn(|| match warm::compile_pool() {
                        Some(pool) => pool.install(collect),
                        None => collect(),
                    })
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))
            })
            .into()
        });
        let bucket_sources = sources.by_tier.get(bucket)?.lock();
        if bucket_sources.is_empty() {
            return None;
        }
        let started = std::time::Instant::now();
        let source_count = bucket_sources.len();
        let source_bytes: usize = bucket_sources.iter().map(|(_, src)| src.len()).sum();
        let largest_source_bytes = bucket_sources.iter().map(|(_, src)| src.len()).max();
        let compile = || {
            let mut compiler = yara_x::Compiler::new();
            let mut compile_errors = 0usize;
            for (ns, src) in bucket_sources.iter() {
                compiler.new_namespace(ns);
                if let Err(e) = compiler.add_source(src.as_bytes()) {
                    compile_errors += 1;
                    YARA_RUNTIME_COMPILE_ERRORS.fetch_add(1, Ordering::Relaxed);
                    tracing::error!("Bucket {bucket}: YARA rule source failed to compile: {e}");
                }
            }
            (compiler.build(), compile_errors)
        };
        // On a plain thread when called from a Rayon worker so the worker does
        // not steal jobs that re-enter this cell; direct when off the pool.
        let run_on_compile_pool = || match warm::compile_pool() {
            Some(pool) => pool.install(compile),
            None => compile(),
        };
        let (rules, compile_errors) = if rayon::current_thread_index().is_none() {
            run_on_compile_pool()
        } else {
            std::thread::scope(|scope| {
                match std::thread::Builder::new()
                    .name("yara-compile".into())
                    .spawn_scoped(scope, run_on_compile_pool)
                {
                    Ok(h) => h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)),
                    Err(error) => {
                        tracing::debug!(%error, "no thread for YARA compile; compiling in line");
                        compile()
                    }
                }
            })
        };
        drop(bucket_sources);
        tracing::debug!(
            bucket = %bucket,
            sources = source_count,
            source_bytes,
            largest_source_bytes,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "compiled YARA bucket from source"
        );

        // A bucket can have source entries that compile successfully without
        // defining any rules. Keep that empty result uncached: there is no
        // useful scanner to restore, and an empty cache file only adds work
        // and noise to every later lookup.
        rules.iter().next()?;

        // 3. Write the compiled bucket to the LOCAL cache (best effort, atomic)
        //    so later scans and processes skip the compile.
        //
        //    A bucket that lost rules to compile errors is deliberately NOT
        //    cached: caching it would silence the failure after the first run,
        //    leaving every later scan quietly missing those rules with nothing
        //    to report. Recompiling each run keeps the errors visible until the
        //    rules are fixed.
        if compile_errors > 0 {
            tracing::error!(
                bucket = %bucket,
                compile_errors,
                "bucket compiled with missing rules; not caching it so the failure stays visible"
            );
            return Some(rules);
        }
        if let Some(path) = &cached
            && let Ok(bytes) = rules.serialize()
            && std::fs::create_dir_all(path.parent().unwrap_or(path)).is_ok()
        {
            Self::write_compiled_bucket(path, &bytes);
        }
        Some(rules)
    }

    fn read_compiled_bucket(path: &Path) -> std::io::Result<Vec<u8>> {
        let packed = path.with_extension("yrc.zst");
        if packed.exists() {
            return crate::cache::decode_cached_zstd(std::fs::File::open(packed)?);
        }
        std::fs::read(path)
    }

    fn write_compiled_bucket(path: &Path, bytes: &[u8]) {
        #[cfg(windows)]
        let (path, bytes) = {
            let Ok(packed) = zstd::encode_all(bytes, 3) else {
                return;
            };
            (path.with_extension("yrc.zst"), packed)
        };
        #[cfg(not(windows))]
        let (path, bytes) = (path.to_path_buf(), bytes.to_vec());

        if crate::cache::atomic_write(&path, &bytes).is_ok() {
            #[cfg(windows)]
            {
                // Retire an older uncompressed cache entry after the packed
                // replacement is safely in place.
                let _ = std::fs::remove_file(path.with_extension(""));
            }
        }
    }

    /// Collect rule source per tier (plus contexts/namespaces/counts) — the
    /// cheap text read + classify pass shared by the cold load and the lazy
    /// per-tier compile. Compiles nothing.
    fn collect_all_sources(
        traits_dir: &Path,
        third_party_dir: &Path,
        enable_third_party: bool,
    ) -> (
        HashMap<String, Vec<(String, String)>>,
        HashMap<String, RuleContext>,
        Vec<String>,
        usize,
        usize,
    ) {
        let sources = crate::rule_sources::shared(traits_dir).ok();
        Self::collect_all_sources_with_sources(
            traits_dir,
            third_party_dir,
            enable_third_party,
            sources.as_deref(),
        )
    }

    fn read_source<'a>(
        sources: Option<&'a crate::rule_sources::RuleSources>,
        dir: &Path,
        path: &Path,
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        match sources {
            Some(sources) => sources
                .file(path.strip_prefix(dir).ok()?)
                .map(|file| std::borrow::Cow::Borrowed(file.bytes.as_ref())),
            None => fs::read(path).ok().map(std::borrow::Cow::Owned),
        }
    }

    fn collect_all_sources_with_sources(
        traits_dir: &Path,
        third_party_dir: &Path,
        enable_third_party: bool,
        sources: Option<&crate::rule_sources::RuleSources>,
    ) -> (
        HashMap<String, Vec<(String, String)>>,
        HashMap<String, RuleContext>,
        Vec<String>,
        usize,
        usize,
    ) {
        let (mut inline_tier_sources, inline_namespaces) =
            if sources.is_some() || traits_dir.exists() {
                Self::collect_inline_trait_sources_tiered_with_sources(traits_dir, sources)
            } else {
                (HashMap::new(), Vec::new())
            };
        let (mut builtin_tier_sources, builtin_contexts, builtin_count) =
            if sources.is_some() || traits_dir.exists() {
                Self::collect_builtin_sources_tiered_with_sources(traits_dir, sources)
            } else {
                (HashMap::new(), HashMap::new(), 0)
            };
        let third_party_sources = sources
            .and_then(|s| s.subtree_relative(third_party_dir.strip_prefix(traits_dir).ok()?));
        let third_party_exists = sources.map_or_else(
            || third_party_dir.exists(),
            |_| third_party_sources.is_some(),
        );
        let (mut tier_sources, third_party_contexts, third_party_count, _vt, _disabled) =
            if enable_third_party && third_party_exists {
                Self::collect_third_party_sources_tiered_with_sources(
                    third_party_dir,
                    third_party_sources.as_ref(),
                )
            } else {
                (HashMap::new(), HashMap::new(), 0, 0, 0)
            };

        let mut rule_contexts = builtin_contexts;
        rule_contexts.extend(third_party_contexts);
        for (tier, s) in builtin_tier_sources.drain() {
            tier_sources.entry(tier).or_default().extend(s);
        }
        for (tier, s) in inline_tier_sources.drain() {
            tier_sources.entry(tier).or_default().extend(s);
        }

        let sharded = if crate::validation_performance::running_fixtures() {
            tier_sources
        } else {
            Self::shard_large_buckets(tier_sources)
        };
        (
            sharded,
            rule_contexts,
            inline_namespaces,
            builtin_count,
            third_party_count,
        )
    }

    fn read_manifest(dir: &Path) -> Option<YaraManifest> {
        let bytes = std::fs::read(dir.join("manifest.json")).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Read `dir`'s manifest and accept it only if it describes the rule
    /// sources currently on disk, as loaded by this build of cleave, compiled
    /// by an engine that serializes the way this one does. Anything else is a
    /// cold start: sources are re-read and only changed buckets recompile (see
    /// [`Self::retire_stale_buckets`]).
    fn validated_manifest(dir: &Path, current_tag: Option<u64>) -> Option<YaraManifest> {
        let manifest = Self::read_manifest(dir)?;
        let hex = |tag: Option<u64>| tag.map(|t| format!("{t:016x}"));
        let same_engine = manifest.engine_tag == hex(Some(engine_tag()));
        let current = same_engine
            && manifest.cleave_version.as_deref() == Some(env!("CARGO_PKG_VERSION"))
            && current_tag.is_some()
            && manifest.source_tag == hex(current_tag);
        if !current {
            tracing::debug!(
                dir = %dir.display(),
                "compiled YARA cache describes other sources or another build; recompiling what changed"
            );
        }
        current.then_some(manifest)
    }

    /// Remove every compiled file in `dir` that is not a current bucket under
    /// its current tag — a bucket whose sources (or engine) changed, one that
    /// no longer exists, or a stray. The rest stay, so a rule update
    /// recompiles only what it touched.
    fn retire_stale_buckets(dir: &Path, tags: &std::collections::BTreeMap<String, String>) {
        let current: std::collections::HashSet<PathBuf> = tags
            .iter()
            .map(|(bucket, tag)| compiled_path(dir, bucket, tag))
            .collect();
        for entry in walkdir::WalkDir::new(dir).into_iter().flatten() {
            let path = entry.path();
            let compiled = path.extension().is_some_and(|e| e == "yrc")
                || path.to_string_lossy().ends_with(".yrc.zst");
            let kept = current.contains(path) || current.contains(&path.with_extension(""));
            if entry.file_type().is_file() && compiled && !kept {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Compile every populated bucket that has no compiled file in the cache
    /// yet, in parallel, leaving the others untouched (and unloaded). Returns
    /// `(compiled, buckets)`.
    pub(crate) fn compile_missing(&self) -> (usize, usize) {
        let TierSource::Lazy {
            cache_dir: Some(dir),
            bucket_tags,
            ..
        } = &self.source
        else {
            return (0, self.populated_tiers.len());
        };
        let missing: Vec<&String> = self
            .populated_tiers
            .iter()
            .filter(|bucket| {
                bucket_tags.get(*bucket).is_some_and(|tag| {
                    let path = compiled_path(dir, bucket, tag);
                    !path.exists() && !path.with_extension("yrc.zst").exists()
                })
            })
            .collect();
        missing.par_iter().for_each(|bucket| {
            let _ = self.build_tier(bucket);
        });
        (missing.len(), self.populated_tiers.len())
    }

    fn write_manifest(dir: &Path, manifest: &YaraManifest) {
        if std::fs::create_dir_all(dir).is_err() {
            return;
        }
        if let Ok(bytes) = serde_json::to_vec(manifest) {
            let _ = crate::cache::atomic_write(&dir.join("manifest.json"), &bytes);
        }
    }

    /// Total number of YARA rules loaded (recorded at load; does not force
    /// lazy tiers to materialize).
    #[must_use]
    pub(crate) fn total_rules(&self) -> usize {
        self.rule_counts.0 + self.rule_counts.1
    }

    /// Bucket keys a scan with `file_type_filter` should load, intersected with
    /// the populated set.
    ///
    /// A concrete filter loads the buckets named by its filetype strings plus
    /// [`INLINE_FALLBACK_BUCKET`], and [`FALLBACK_BUCKET`] unless every
    /// requested type skips third-party YARA (`text`, `data`, `json`,
    /// `unknown`). An unfiltered scan (`None`, used by tests and untyped paths)
    /// loads every populated bucket.
    fn buckets_to_scan(&self, file_type_filter: Option<&[&str]>) -> Vec<String> {
        let wanted: Option<Vec<String>> = file_type_filter.map(|types| {
            let all_unknown = !types.is_empty()
                && types
                    .iter()
                    .all(|ft| ft.eq_ignore_ascii_case(crate::FileType::Unknown.label()));
            let include_fallback = types.is_empty()
                || types
                    .iter()
                    .any(|ft| !crate::analyzers::skips_third_party_yara_bucket(ft));
            let mut wanted: Vec<String> = types.iter().map(|ft| ft.to_ascii_lowercase()).collect();
            if !all_unknown {
                wanted.push(INLINE_FALLBACK_BUCKET.to_string());
            }
            if include_fallback {
                wanted.push(FALLBACK_BUCKET.to_string());
            }
            wanted
        });
        let mut buckets = Vec::new();
        for key in &self.populated_tiers {
            // Shards come with their bucket, below.
            if sources::bucket_base(key) != key || wanted.as_ref().is_some_and(|w| !w.contains(key))
            {
                continue;
            }
            match self.wholes.get(key) {
                Some(whole)
                    if !crate::validation_performance::running_fixtures()
                        && !self.whole_ready(key, whole) =>
                {
                    buckets.extend(whole.shards.iter().cloned());
                }
                _ => buckets.push(key.clone()),
            }
        }
        buckets.sort();
        buckets
    }

    /// Create a new YARA engine without rules loaded
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            tiers: HashMap::new(),
            source: TierSource::Empty,
            populated_tiers: std::collections::HashSet::new(),
            rule_counts: (0, 0),
            rule_contexts: HashMap::new(),
            compiled_inline_namespaces: Vec::new(),
            inline_ns_set: OnceLock::new(),
            wholes: HashMap::new(),
            this: OnceLock::new(),
        }
    }

    /// Let this engine start builds on its own threads (see [`Whole`]).
    pub(crate) fn share(self: &Arc<Self>) {
        let _ = self.this.set(Arc::downgrade(self));
    }

    /// The large buckets populated in `populated`, each with its shards and
    /// whether its whole compiled file is already in `cache_dir`.
    fn wholes(
        populated: &std::collections::HashSet<String>,
        cache_dir: Option<&Path>,
        bucket_tags: &std::collections::BTreeMap<String, String>,
    ) -> HashMap<String, Whole> {
        let mut wholes: HashMap<String, Whole> = HashMap::new();
        for key in populated {
            let base = sources::bucket_base(key);
            if base == key || !populated.contains(base) {
                continue;
            }
            let whole = wholes.entry(base.to_string()).or_insert_with(|| Whole {
                shards: Vec::new(),
                cached: cache_dir
                    .zip(bucket_tags.get(base))
                    .is_some_and(|(dir, tag)| {
                        let path = compiled_path(dir, base, tag);
                        path.exists() || path.with_extension("yrc.zst").exists()
                    }),
                shard_scans: std::sync::atomic::AtomicUsize::new(0),
            });
            whole.shards.push(key.clone());
        }
        for whole in wholes.values_mut() {
            whole.shards.sort();
        }
        wholes
    }

    /// Whether `bucket`'s whole rules are built or cached, so a scan uses
    /// them instead of its shards.
    fn whole_ready(&self, bucket: &str, whole: &Whole) -> bool {
        whole.cached
            || self
                .tiers
                .get(bucket)
                .and_then(OnceLock::get)
                .is_some_and(Option::is_some)
    }

    /// Create a new YARA engine for testing (without validation)
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_for_test() -> Self {
        Self::new()
    }

    /// Load all YARA rules (built-in from traits/ + optionally third-party from third_party/)
    /// Uses cache if available and valid.
    ///
    /// Rules are compiled into separate per-tier `yara_x::Rules` sets:
    /// - **CrossFormat**: built-in rules + inline trait YARA + intentionally broad rules
    /// - **Raw**: explicit raw/blob/shellcode rules that exclude normal container magic
    /// - **Pe/Elf/MachO/ScriptJs/Script/Doc**: rules classified by file type
    /// - **Unknown**: residual third-party rules still needing audit
    ///
    /// Each typed scan runs the tier matching the target + CrossFormat. Unknown
    /// rules are only scanned when the target file type is itself unknown.
    ///
    /// Environment variables:
    /// - `CLEAVE_SKIP_YARA=1`: Skip YARA entirely (for fast unit tests)
    /// - `CLEAVE_BUILTIN_YARA_ONLY=1`: Load only built-in rules, skip third-party (~500 vs 14k)
    pub(crate) fn load_all_rules(&mut self, enable_third_party: bool) -> (usize, usize) {
        let _span = tracing::info_span!("load_yara_rules").entered();

        // Fast path: skip YARA entirely for tests that don't need it
        if skip_yara_active() {
            tracing::info!("YARA skipped (CLEAVE_SKIP_YARA)");
            return (0, 0);
        }

        // Tests that need YARA but not 14k rules can disable third-party rules
        // via env var or `set_builtin_yara_only_override`.
        let enable_third_party = enable_third_party && !builtin_yara_only_active();

        self.tiers = HashMap::new();
        self.populated_tiers.clear();
        self.source = TierSource::Empty;
        self.rule_counts = (0, 0);
        self.rule_contexts.clear();
        self.compiled_inline_namespaces.clear();
        self.inline_ns_set = OnceLock::new();
        self.wholes.clear();
        YARA_SCANS_DISABLED_AFTER_PANIC.store(false, Ordering::Relaxed);

        tracing::info!("Loading YARA rules");

        let traits_dir = crate::cache::traits_path();
        let third_party_dir = crate::cache::third_party_path();

        // The local compiled-rule cache, and its manifest when that describes
        // the rule sources on disk as this build loads them.
        // `CLEAVE_SKIP_YARA_CACHE` bypasses it, so a forced from-source
        // recompile stays possible.
        let current_tag = crate::cache::rules_source_tag();
        let (cache_dir, manifest) = if crate::cache::skip_yara_cache() {
            tracing::info!(
                "Skipping the YARA cache (CLEAVE_SKIP_YARA_CACHE / CLEAVE_SKIP_CACHE); compiling from source"
            );
            (None, None)
        } else {
            let cache_dir = crate::cache::yara_cache_path(enable_third_party).ok();
            let manifest = cache_dir
                .as_ref()
                .and_then(|dir| Self::validated_manifest(dir, current_tag));
            (cache_dir, manifest)
        };

        // Warm path: a manifest restores counts/contexts/namespaces without
        // reading any rule text; each tier compiles or deserializes lazily on
        // the first scan that needs it (see `build_tier`), so only the tiers a
        // run actually touches ever allocate.
        if let Some(manifest) = manifest {
            // Age this tree's cache by last use, so pruning spares it while
            // it is still being loaded (see `cache::cleanup_old_caches`).
            if let Some(dir) = &cache_dir {
                crate::cache::mark_used(&dir.join("manifest.json"));
            }
            self.rule_counts = (manifest.builtin_count, manifest.third_party_count);
            self.rule_contexts = manifest.rule_contexts;
            self.compiled_inline_namespaces = manifest.inline_namespaces;
            self.tiers = Self::tier_cells(manifest.populated_tiers.iter().map(String::as_str));
            self.populated_tiers = manifest.populated_tiers.into_iter().collect();
            self.wholes = Self::wholes(
                &self.populated_tiers,
                cache_dir.as_deref(),
                &manifest.bucket_tags,
            );
            self.source = TierSource::Lazy {
                cache_dir,
                bucket_tags: manifest.bucket_tags,
                traits_dir,
                third_party_dir,
                enable_third_party,
                sources: OnceLock::new(),
            };
            tracing::info!(
                buckets = self.populated_tiers.len(),
                "Loaded YARA manifest (buckets compile lazily on first scan)"
            );
            return self.rule_counts;
        }

        // Cold path: read + classify rule text (cheap), record metadata, write
        // the manifest. Compile nothing here — each tier compiles lazily and
        // caches itself per-tier on the first scan that needs it.
        tracing::info!("Collecting YARA rule sources (tiers compile lazily on first scan)");
        let (tier_sources, rule_contexts, inline_namespaces, builtin_count, third_party_count) =
            Self::collect_all_sources(&traits_dir, &third_party_dir, enable_third_party);

        if builtin_count + third_party_count + inline_namespaces.len() == 0 {
            return (0, 0);
        }

        self.rule_contexts = rule_contexts;
        self.compiled_inline_namespaces = inline_namespaces.clone();
        self.populated_tiers = tier_sources
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(t, _)| t.clone())
            .collect();
        self.tiers = Self::tier_cells(self.populated_tiers.iter().map(String::as_str));
        // Inline trait rules are folded into the built-in tally for reporting.
        let builtin_count = builtin_count + inline_namespaces.len();
        self.rule_counts = (builtin_count, third_party_count);

        // Hashed across threads: with shards, the buckets hold ~40 MB of source.
        let populated: Vec<(&String, &Vec<(String, String)>)> = tier_sources
            .iter()
            .filter(|(_, sources)| !sources.is_empty())
            .collect();
        let bucket_tags: std::collections::BTreeMap<String, String> =
            off_pool_flat_map(&populated, |(bucket, sources)| {
                std::iter::once(((*bucket).clone(), bucket_tag(bucket, sources)))
            })
            .into_iter()
            .collect();
        if let Some(dir) = &cache_dir {
            Self::retire_stale_buckets(dir, &bucket_tags);
            Self::write_manifest(
                dir,
                &YaraManifest {
                    builtin_count,
                    third_party_count,
                    inline_namespaces,
                    rule_contexts: self.rule_contexts.clone(),
                    populated_tiers: self.populated_tiers.iter().cloned().collect(),
                    source_tag: current_tag.map(|t| format!("{t:016x}")),
                    engine_tag: Some(format!("{:016x}", engine_tag())),
                    cleave_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    bucket_tags: bucket_tags.clone(),
                },
            );
            // An unchanged manifest is not rewritten; it was still used.
            crate::cache::mark_used(&dir.join("manifest.json"));
            let _ = crate::cache::cleanup_old_caches(dir);
        }

        // Pre-fill the lazy source cell so the first scan compiles straight from
        // memory instead of re-reading the rule files.
        let sources = OnceLock::new();
        let _ = sources.set(tier_sources.into());
        self.wholes = Self::wholes(&self.populated_tiers, cache_dir.as_deref(), &bucket_tags);
        self.source = TierSource::Lazy {
            cache_dir,
            bucket_tags,
            traits_dir,
            third_party_dir,
            enable_third_party,
            sources,
        };

        (builtin_count, third_party_count)
    }

    fn yaml_string_list(value: Option<&serde_json::Value>) -> Vec<String> {
        match value {
            Some(serde_json::Value::Array(seq)) => seq
                .iter()
                .filter_map(|v| v.as_str().map(std::string::ToString::to_string))
                .collect(),
            Some(serde_json::Value::String(s)) => vec![s.to_string()],
            _ => Vec::new(),
        }
    }

    /// Determine the filetype buckets an inline trait YARA rule belongs in.
    ///
    /// The buckets are the canonical labels of every identified file type the
    /// trait's `for:` admits, or [`INLINE_FALLBACK_BUCKET`] when it admits all.
    fn classify_inline_trait_yara_tiers(declared_for: &[String]) -> Vec<String> {
        // The trait's own `for:` is authoritative: reuse capability parsing so
        // group names and exclusions mean the same here as in the trait, and
        // bucket by each type's canonical label — the same key a scan of that
        // type loads. A trait that names no concrete type (absent `for:`,
        // `all`, `unknown`) applies everywhere and goes to the inline fallback
        // bucket. The rule name never routes an inline trait.
        use crate::composite_rules::FileType as RuleFileType;
        let parsed = crate::capabilities::parse_file_types(declared_for, &mut Vec::new());
        let wanted: std::collections::HashSet<RuleFileType> = parsed.types.into_iter().collect();
        if wanted.is_empty() || wanted.contains(&RuleFileType::All) {
            return vec![INLINE_FALLBACK_BUCKET.to_string()];
        }
        // Invert the identification → routing map trait gating uses, so the
        // buckets are exactly the identified types this trait can apply to.
        let buckets: Vec<String> = filefacts::FileType::ALL
            .iter()
            .filter(|ff| !matches!(ff, filefacts::FileType::Unknown))
            .filter(|ff| wanted.contains(&RuleFileType::from(**ff)))
            .map(|ff| ff.label().to_string())
            .collect();
        if buckets.is_empty() {
            vec![INLINE_FALLBACK_BUCKET.to_string()]
        } else {
            buckets
        }
    }

    /// Parse trait YAML files and collect all `type: yara` conditions into tiered source lists.
    ///
    /// Each rule is tagged with namespace `inline.{trait_id}` so that scan results
    /// can be mapped back to the originating trait during evaluation.
    #[cfg(test)]
    fn collect_inline_trait_sources_tiered(
        traits_dir: &Path,
    ) -> (HashMap<String, Vec<(String, String)>>, Vec<String>) {
        Self::collect_inline_trait_sources_tiered_with_sources(traits_dir, None)
    }

    fn collect_inline_trait_sources_tiered_with_sources(
        traits_dir: &Path,
        sources: Option<&crate::rule_sources::RuleSources>,
    ) -> (HashMap<String, Vec<(String, String)>>, Vec<String>) {
        let yaml_files: Vec<PathBuf> = if let Some(sources) = sources {
            sources
                .files()
                .iter()
                .filter(|file| {
                    !file.follows_directory_symlink()
                        && true
                        && matches!(
                            file.relative_path.extension().and_then(|e| e.to_str()),
                            Some("yaml" | "yml")
                        )
                })
                .map(|file| traits_dir.join(&file.relative_path))
                .collect()
        } else {
            WalkDir::new(traits_dir)
                .follow_links(false)
                .into_iter()
                .filter_entry(crate::traits_repo::is_rule_source_entry)
                .filter_map(std::result::Result::ok)
                .filter(|e| {
                    let p = e.path();
                    p.is_file()
                        && p.extension()
                            .map(|ext| ext == "yaml" || ext == "yml")
                            .unwrap_or(false)
                })
                .map(|e| e.path().to_path_buf())
                .collect()
        };

        let collect_one = |path: &PathBuf| {
            let Some(bytes) = Self::read_source(sources, traits_dir, path) else {
                return vec![];
            };
            let Ok(content) = std::str::from_utf8(&bytes) else {
                return vec![];
            };
            // Parsing every trait file to find the few that hold inline YARA
            // was over a quarter of a small file's cold analysis; on
            // only 457 of 19,611 files could hold one.
            if !may_spell_yara(content) {
                return vec![];
            }
            let Ok(doc) = crate::yaml::from_str::<serde_json::Value>(content) else {
                return vec![];
            };

            let defaults_for = match &doc {
                serde_json::Value::Object(m) => {
                    Self::yaml_string_list(m.get("defaults").and_then(|v| v.get("for")))
                }
                _ => Vec::new(),
            };

            let items = match &doc {
                serde_json::Value::Object(m) => m
                    .get("traits")
                    .and_then(|v| v.as_array())
                    .map(|s| s.to_vec()),
                serde_json::Value::Array(s) => Some(s.clone()),
                _ => None,
            };

            let Some(items) = items else { return vec![] };

            let prefix = path
                .strip_prefix(traits_dir)
                .ok()
                .and_then(|p| p.parent())
                .map(|p| p.to_string_lossy().replace('\\', "/"));

            let mut result = Vec::new();
            for item in &items {
                let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(if_cond) = item.get("if") else {
                    continue;
                };
                if if_cond.get("type").and_then(|v| v.as_str()) != Some("yara") {
                    continue;
                }
                // A decoder in a condition is not compiled: `validate` lists them.
                let source = if_cond.get("source").and_then(|v| v.as_str());
                let Some(source) = source.filter(|s| !sources::decodes_in_condition(s)) else {
                    continue;
                };
                let item_for = Self::yaml_string_list(item.get("for"));
                let declared_for = if item_for.is_empty() {
                    defaults_for.clone()
                } else {
                    item_for
                };
                let qualified_id = crate::traits_repo::qualify_trait_id(id, prefix.as_deref());
                let namespace = format!("inline.{qualified_id}");
                let buckets = Self::classify_inline_trait_yara_tiers(&declared_for);
                tracing::debug!(
                    trait_id = id,
                    buckets = ?buckets,
                    declared_for = ?declared_for,
                    "Classified inline YARA rule"
                );
                let gated = sources::hoist_any_of_them_gate(source);
                for bucket in buckets {
                    result.push((bucket, namespace.clone(), gated.clone()));
                }
            }
            result
        };

        // Read and parse YAML files in parallel unless already on a rayon
        // worker. Cold YARA init may happen from a library caller inside rayon;
        // starting another rayon pass there can starve the pool while peers wait
        // on the global YARA singleton.
        let collected: Vec<(String, String, String)> = off_pool_flat_map(&yaml_files, collect_one);

        let mut tier_sources: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut namespaces = Vec::with_capacity(collected.len());
        for (bucket, namespace, source) in collected {
            namespaces.push(namespace.clone());
            tier_sources
                .entry(bucket)
                .or_default()
                .push((namespace, source));
        }
        namespaces.sort();
        namespaces.dedup();
        (tier_sources, namespaces)
    }

    /// Check if rules are loaded
    #[must_use]
    pub(crate) fn is_loaded(&self) -> bool {
        !self.populated_tiers.is_empty()
    }
}

impl Default for YaraEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl YaraEngine {
    /// Compile YARA rules from source text into the always-scanned fallback
    /// bucket. For tests only — keeps functional tests filetype-agnostic since
    /// the fallback bucket is loaded by every scan regardless of filter.
    fn load_rule_source(&mut self, source: &str) -> Result<()> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(source.as_bytes())
            .map_err(|e| anyhow::anyhow!("{:?}", e))?;
        let rules = compiler.build();
        let count = rules.iter().count();
        let cell = self.tiers.entry(FALLBACK_BUCKET.to_string()).or_default();
        let _ = cell.set(Some(Arc::new(rules)));
        self.populated_tiers.insert(FALLBACK_BUCKET.to_string());
        // Source stays `Empty`: the pre-set cell above is returned directly, so
        // `build_tier` is never consulted for this bucket.
        self.rule_counts = (count, 0);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Tests use direct assertions and helpers for brevity
mod tests;
