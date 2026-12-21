//! R2-backed trait rule updates.
//!
//! `cleave rules update` fetches a manifest from the update bucket, resolves the
//! trait bundle compatible with *this* cleave release, downloads it, verifies its
//! sha256, and installs it into the traits directory.
//!
//! Signature verification is deferred for v1: trust is HTTPS to our own bucket
//! plus the manifest's per-artifact sha256 (which catches corruption). The
//! manifest is already cosign-signed upstream, so authenticity checking can be
//! added later without changing the publish side.
//!
//! # Feeds
//!
//! Three feeds publish the same layout (see [`crate::feed`]). `oss` is the
//! public bucket, rolled up every eight days and fetched with no token.
//! `zero-day` and `supporter` are served by the rules Worker, which checks a
//! subscription token and answers from the private bucket, or refuses with
//! the feeds the token's plan does open.
//!
//! [`crate::feed::current`] chooses the feed; holding a token does not. A feed
//! the Worker refuses is an error carrying what the plan opens, never a quiet
//! downgrade — [`refresh`] decides whether to fall back.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::progress::Progress;

static DOWNLOADS_DISABLED: AtomicBool = AtomicBool::new(false);

/// Prevent rule downloads for the rest of this process, including automatic
/// recovery when the installed compiled rules cannot be loaded. Embedders
/// running offline should call this before resolving or loading any rules.
pub fn disable_downloads() {
    DOWNLOADS_DISABLED.store(true, Ordering::Relaxed);
}

/// Base URL for the public update bucket (`<base>/versions.toml`, `<base>/traits/...`).
const BASE_URL: &str = "https://updates.atomdrift.org/cleave";

/// Base URL for the paid feeds: `<FEED_URL>/<feed>/versions.toml` and the
/// bundles beside it, served from the private bucket once the token has been
/// checked.
///
/// The counterpart of [`BASE_URL`] rather than a different shape: both resolve
/// the manifest's relative `file` paths the same way, so the only thing a feed
/// changes is which base answers.
const FEED_URL: &str = "https://updates.isotope13.ai/v1/rules/cleave";

/// The manifest's name under either base.
const MANIFEST: &str = "versions.toml";
/// The feed the rules Worker served.
const FEED_HEADER: &str = "x-isotope13-feed";
/// The feeds the caller's token opens, best first.
const FEEDS_HEADER: &str = "x-isotope13-feeds";
/// The plan a recognised token is on; absent for one the Worker never minted.
const TIER_HEADER: &str = "x-isotope13-tier";

/// Whole-request budget for manifest + bundle downloads.
const TIMEOUT: Duration = Duration::from_secs(60);
/// Connect budget — fail fast when the bucket is unreachable so a default
/// auto-update can't stall on an offline host (the whole-request [`TIMEOUT`]
/// still covers a slow but reachable download).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);

/// Sidecar recording what the R2 backend installed. The installed tree is a
/// `git archive` extraction with no `.git`, so the commit/date live here instead.
const SIDECAR: &str = ".cleave-rules.toml";

/// Largest download accepted from the update bucket. A rules bundle is tens of
/// megabytes compressed; the cap bounds what a misbehaving server can make us
/// buffer.
const MAX_DOWNLOAD_BYTES: u64 = 1 << 30;

/// Why rules were not updated.
///
/// Two kinds, because callers treat them oppositely. A host that cannot reach
/// the bucket keeps scanning with the rules it has; a host whose feed cannot
/// be had must say so, or fall back, not quietly scan with something else.
#[derive(Debug)]
pub enum Error {
    /// The feed cannot be had: no token, or one the rules Worker refused.
    Refused(Refusal),
    /// Anything else: the network, the bucket, the manifest, the disk.
    Other(String),
}

/// A feed the rules service would not serve, and what it would.
#[derive(Debug)]
pub struct Refusal {
    /// What was wrong and what to do, in words.
    pub message: String,
    /// The feeds the token opens, best first; empty when it opened none.
    pub opened: Vec<crate::feed::Feed>,
    /// Whether the service recognised the token, so `opened` reflects a plan.
    pub recognised: bool,
}

impl Refusal {
    fn new(message: String) -> Self {
        Self {
            message,
            opened: Vec::new(),
            recognised: false,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused(refusal) => f.write_str(&refusal.message),
            Error::Other(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

fn print_status(message: &str) {
    eprintln!("{}", crate::output::escape_control_chars(message));
}

/// This build's version, matched against the manifest's release keys (e.g. `2.0.0-rc.4`).
fn our_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    latest: String,
    #[serde(default)]
    artifacts: BTreeMap<String, Artifact>,
    #[serde(default)]
    stable: BTreeMap<String, String>,
    #[serde(default)]
    upgrade: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Artifact {
    /// The whole traits tree as `git archive` + zstd: what every release
    /// reads. Installed as the `rules.source` of its rule sources.
    file: String,
    sha256: String,
    commit: String,
    date: String,
    /// The `rules.source` ([`crate::source_pack`]), when the publisher made one.
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    source_sha256: Option<String>,
    /// Compiled rules ([`crate::compiled_rules`]), one per compiled version.
    #[serde(default)]
    compiled: Vec<CompiledRef>,
}

/// One published `rules.compiled` of an artifact.
#[derive(Deserialize)]
struct CompiledRef {
    version: u32,
    file: String,
    sha256: String,
}

/// Sidecar contents — what the R2 backend last installed.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Installed {
    /// Full commit hash of the installed traits bundle.
    pub commit: String,
    /// Committer date of that commit (`YYYY-MM-DD`).
    pub date: String,
    /// Commit time of that commit, Unix seconds: the mtime `git archive`
    /// stamps on every entry. Absent from sidecars written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed: Option<u64>,
    /// `stable:<version>`, `latest`, or `pin:<key>` — how the pointer was resolved.
    pub source: String,
    /// The cleave version that performed the install.
    pub version: String,
}

/// Read the install sidecar, if the traits dir was populated by the R2 backend.
#[must_use]
pub fn installed(dir: &Path) -> Option<Installed> {
    let text = std::fs::read_to_string(dir.join(SIDECAR)).ok()?;
    toml::from_str(&text).ok()
}

/// When the traits installed at `dir` were committed, Unix seconds. A sidecar
/// written before the commit time was kept answers with the last second of
/// its commit date, so a verdict from that day never counts as newer. `None`
/// without a sidecar: a git checkout, whose working tree may be newer than
/// any commit.
#[must_use]
pub fn committed_at(dir: &Path) -> Option<u64> {
    let installed = installed(dir)?;
    installed.committed.or_else(|| end_of_day(&installed.date))
}

/// The last second of the UTC day `date` (`YYYY-MM-DD`), Unix seconds.
fn end_of_day(date: &str) -> Option<u64> {
    let mut parts = date.splitn(3, '-').map(str::parse::<i64>);
    let (Some(Ok(y)), Some(Ok(m)), Some(Ok(d))) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from 1970-01-01 to y-m-d (Howard Hinnant's days_from_civil).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from((days + 1) * 86_400 - 1).ok()
}

/// True if the dir is a git checkout (or symlinked to one) — a dev tree we must
/// never overwrite. `join(".git").exists()` follows the symlink, so it catches
/// both the symlinked-to-a-checkout and the direct-checkout cases.
fn is_git_managed(dir: &Path) -> bool {
    dir.join(".git").exists()
}

/// Install or refresh the rules compatible with this cleave release, and
/// prepare them all for scanning, YARA included.
pub fn update(dir: &Path, force: bool, quiet: bool) -> Result<(), Error> {
    update_with(dir, force, quiet, Yara::Warm)
}

/// [`update`] for a run about to scan: YARA is left to compile lazily, only
/// for the file types the run meets (a few of ~100 sets, not all of them).
pub(crate) fn update_for_run(dir: &Path, force: bool, quiet: bool) -> Result<(), Error> {
    update_with(dir, force, quiet, Yara::Lazy)
}

/// Whether an install compiles every YARA set up front.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Yara {
    Warm,
    Lazy,
}

fn update_with(dir: &Path, force: bool, quiet: bool, yara: Yara) -> Result<(), Error> {
    if is_git_managed(dir) {
        if !quiet {
            print_status(&format!(
                "Rules at {} are git-managed (a checkout or symlink to one); leaving them untouched.\nUse 'git pull' there to update, or remove the directory to switch to bundle updates.",
                dir.display()
            ));
        }
        return Ok(());
    }
    // Rules a cleave from before packs installed beside `dir` are repacked
    // first, offline, so an update that finds that commit current downloads
    // nothing. Every caller (cleave, scan, hood) gets this, not only cleave's
    // own first-run path.
    if !crate::source_pack::is_packed_root(dir)
        && let Some(legacy) = crate::traits_repo::legacy_for(dir)
        && installed(&legacy).is_some()
        && !legacy.join(".git").exists()
        && let Err(error) = repack_legacy(&legacy, dir)
    {
        tracing::warn!(from = %legacy.display(), %error, "could not repack the previously installed rules; downloading");
    }
    // A quiet refresh of an already-present install is the auto-update path: fail
    // fast if the bucket is unreachable. A first-ever download — or any explicit,
    // non-quiet update — stays patient so a slow first fetch still completes.
    let connect = (quiet && installed(dir).is_some()).then_some(CONNECT_TIMEOUT);
    let (manifest, channel) = fetch_manifest(connect)?;
    let (key, source) = resolve(&manifest).map_err(Error::Other)?;
    let artifact = artifact_for(&manifest, &key).map_err(Error::Other)?;

    if !force && holds(dir, &key) {
        if !quiet {
            print_status(&format!("Already up to date: {} ({})", key, artifact.date));
            warn_if_behind(&manifest);
        }
        return Ok(());
    }

    let feed = channel.feed().slug();
    let progress = (!quiet).then(|| Progress::start(&format!("Downloading {feed} rules {key}…")));
    if !install(dir, artifact, &source, &channel, force).map_err(Error::Other)? {
        if let Some(progress) = progress {
            progress.finish(&format!(
                "Already up to date: {key} ({}), installed by a concurrent update",
                artifact.date
            ));
        }
        return Ok(());
    }
    tracing::info!(
        event = "feed.rules",
        feed = channel.feed().slug(),
        commit = %artifact.commit,
        date = %artifact.date,
        outcome = "installed"
    );
    compile_installed(dir, progress.as_ref(), yara);
    if let Some(progress) = progress {
        progress.finish(&format!("Installed {feed} rules {key} ({})", artifact.date));
        warn_if_behind(&manifest);
    }
    Ok(())
}

/// Report what would be installed without changing anything.
pub fn check(dir: &Path) -> Result<(), Error> {
    if is_git_managed(dir) {
        print_status(&format!(
            "Rules at {} are git-managed; use 'git pull' there to update.",
            dir.display()
        ));
        return Ok(());
    }
    let (manifest, _) = fetch_manifest(None)?;
    let (key, source) = resolve(&manifest).map_err(Error::Other)?;
    let artifact = artifact_for(&manifest, &key).map_err(Error::Other)?;

    match installed(dir) {
        Some(i) if i.commit.starts_with(&key) && loadable(dir) => {
            print_status(&format!("Up to date: {} ({})", key, artifact.date));
        }
        Some(i) if i.commit.starts_with(&key) => {
            print_status(&format!(
                "Rule revision is current, but not in a form this build loads; run `cleave rules update` ({key})"
            ));
        }
        Some(i) => {
            print_status(&format!(
                "Update available: {} ({}) — currently {} [{}]",
                key,
                artifact.date,
                i.commit.chars().take(9).collect::<String>(),
                source
            ));
        }
        None => print_status(&format!(
            "Not installed; available: {} ({}) [{}]",
            key, artifact.date, source
        )),
    }
    warn_if_behind(&manifest);
    Ok(())
}

/// Pin to a specific commit, if a bundle for it was published.
pub fn pin(dir: &Path, commit: &str) -> Result<(), Error> {
    let (manifest, channel) = fetch_manifest(None)?;
    let key = manifest
        .artifacts
        .keys()
        .find(|k| k.starts_with(commit) || commit.starts_with(k.as_str()))
        .cloned()
        .ok_or_else(|| {
            format!(
                "no published bundle for commit {commit} (only pointed-to commits have bundles)"
            )
        })
        .map_err(Error::Other)?;
    let artifact = artifact_for(&manifest, &key).map_err(Error::Other)?;
    let progress = Progress::start(&format!("Downloading rules {key}…"));
    install(dir, artifact, &format!("pin:{key}"), &channel, true).map_err(Error::Other)?;
    compile_installed(dir, Some(&progress), Yara::Warm);
    progress.finish(&format!("Pinned rules {key} ({})", artifact.date));
    Ok(())
}

/// Prepare the rules just installed into `dir` now, as part of the update,
/// rather than in the first scan after it: compile `rules.source` into the
/// local cache when no installed compiled rules apply, and, for
/// [`Yara::Warm`], compile the YARA buckets whose sources changed. An install
/// never carries compiled YARA (it is native code), so this host's cache is
/// the only place it comes from.
///
/// `progress` is the install's status line, relabelled for each step; with
/// none (a quiet update) nothing is drawn, not even by the rule compile.
///
/// Only for the tree scans actually read: an update of some other directory
/// has nothing here to warm.
fn compile_installed(dir: &Path, progress: Option<&Progress>, yara: Yara) {
    crate::cache::invalidate_traits_scan();
    let canonical = |p: &Path| std::fs::canonicalize(p).ok();
    if canonical(dir).is_none() || canonical(dir) != canonical(&crate::cache::traits_path()) {
        return;
    }
    let say = |label: &str| {
        if let Some(progress) = progress {
            progress.set(label);
        }
    };
    let prepare = || {
        if crate::compiled_rules::shipped(dir).is_none() {
            say("Preparing rules (one-time)…");
            let started = std::time::Instant::now();
            match crate::capabilities::CapabilityMapper::from_directory_with_options(
                dir,
                crate::LoadOptions::default(),
            ) {
                Ok(_) => tracing::info!(
                    elapsed_ms = started.elapsed().as_millis(),
                    "compiled installed rules into the local cache"
                ),
                Err(error) => tracing::warn!(%error, "could not compile installed rules"),
            }
        }
        if yara == Yara::Lazy {
            return;
        }
        say("Preparing YARA rules (one-time)…");
        let started = std::time::Instant::now();
        let (compiled, buckets) = crate::compile_yara_rules(true);
        tracing::info!(
            compiled,
            buckets,
            elapsed_ms = started.elapsed().as_millis(),
            "compiled installed YARA rule sets"
        );
    };
    let _preparing = Preparing::begin();
    if progress.is_some() {
        prepare();
    } else {
        crate::progress::quietly(prepare);
    }
}

/// Installs in this process now compiling the rules they installed.
static PREPARING: AtomicUsize = AtomicUsize::new(0);

/// One install counted in [`PREPARING`] until dropped, even by a panic.
struct Preparing;

impl Preparing {
    fn begin() -> Self {
        PREPARING.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for Preparing {
    fn drop(&mut self) {
        PREPARING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Whether this process is compiling rules it just installed: the one-time
/// cost of each rules update, which a host drawing its own status line (a
/// quiet [`refresh`] prints nothing) can name while it waits.
#[must_use]
pub fn preparing() -> bool {
    PREPARING.load(Ordering::Relaxed) > 0
}

// --- internals --------------------------------------------------------------

/// Resolve this build's trait pointer: its own `[stable]` entry, else `latest`.
fn resolve(m: &Manifest) -> Result<(String, String), String> {
    if let Some(key) = m.stable.get(our_version()) {
        return Ok((key.clone(), format!("stable:{}", our_version())));
    }
    if !m.latest.is_empty() {
        return Ok((m.latest.clone(), "latest".to_string()));
    }
    Err("manifest has no pointer for this version and no `latest`".to_string())
}

fn artifact_for<'a>(m: &'a Manifest, key: &str) -> Result<&'a Artifact, String> {
    m.artifacts
        .get(key)
        .ok_or_else(|| format!("manifest references {key} but has no [artifacts.{key}] entry"))
}

/// Warn (but don't fail) if a newer *release* supports rules this build can't.
/// The manifest's `[upgrade]` table already excludes HEAD-only-ahead cases, so a
/// dev/unlisted build is never warned.
fn warn_if_behind(m: &Manifest) {
    if let Some(target) = m.upgrade.get(our_version()) {
        print_status(&format!(
            "Note: cleave {} cannot use the newest rules. Upgrade to cleave {} for the latest detections.",
            our_version(),
            target
        ));
    }
}

/// Which feed answered, carried from the manifest fetch to the bundle fetch.
///
/// Threaded rather than recomputed on purpose: a manifest from a paid feed
/// names bundles that exist only there, so resolving the two against
/// different bases would 404 on a subscriber whose token was revoked between
/// the two requests. One decision, made once, used twice.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Channel {
    Public,
    Paid(crate::feed::Feed, crate::feed::Token),
}

impl Channel {
    fn base(&self) -> String {
        match self {
            Channel::Public => BASE_URL.to_string(),
            Channel::Paid(feed, _) => format!("{FEED_URL}/{}", feed.slug()),
        }
    }

    fn feed(&self) -> crate::feed::Feed {
        match self {
            Channel::Public => crate::feed::Feed::Oss,
            Channel::Paid(feed, _) => *feed,
        }
    }

    fn token(&self) -> Option<&crate::feed::Token> {
        match self {
            Channel::Public => None,
            Channel::Paid(_, token) => Some(token),
        }
    }
}

fn fetch_manifest(connect: Option<Duration>) -> Result<(Manifest, Channel), Error> {
    // Even a lazy rule load can reach here. Stop before credentials, device
    // sign-in or a network request, for both public and paid feeds.
    if DOWNLOADS_DISABLED.load(Ordering::Relaxed) {
        return Err(Error::Other(
            "offline mode requires compatible rules already installed".into(),
        ));
    }
    let feed = crate::feed::current();
    let (bytes, channel) = if feed.needs_token() {
        let held =
            crate::feed::token().map_err(|e| Error::Refused(Refusal::new(format!("{e:#}"))))?;
        let (bytes, token) = paid_manifest(feed, held, connect)?;
        (bytes, Channel::Paid(feed, token))
    } else {
        let fetched =
            download(&Channel::Public, MANIFEST, connect).map_err(|e| Error::Other(e.message))?;
        (fetched.bytes, Channel::Public)
    };
    let text = String::from_utf8(bytes)
        .map_err(|e| Error::Other(format!("manifest is not valid UTF-8: {e}")))?;
    let manifest = toml::from_str(&text).map_err(|e| {
        Error::Other(format!(
            "parsing manifest {}/{MANIFEST}: {e}",
            channel.base()
        ))
    })?;
    Ok((manifest, channel))
}

/// Install or refresh the rules this run uses, in the tree it chose.
///
/// When the rules Worker refuses the feed and it was not named on the command
/// line, the run falls back to the best feed the plan opens — says so once,
/// through [`crate::feed::fall_back`] — and refreshes that instead. A named
/// feed's refusal is the error. A network failure is neither: it is returned,
/// and the rules on disk serve.
pub fn refresh(force: bool, quiet: bool) -> Result<(), Error> {
    refresh_with(force, quiet, Yara::Warm)
}

/// [`refresh`] for a run about to scan: YARA is left to compile lazily, only
/// for the file types the run meets (a few of ~100 sets, not all of them).
pub fn refresh_for_run(force: bool, quiet: bool) -> Result<(), Error> {
    refresh_with(force, quiet, Yara::Lazy)
}

fn refresh_with(force: bool, quiet: bool, yara: Yara) -> Result<(), Error> {
    match update_with(&crate::traits_repo::install_target(), force, quiet, yara) {
        Err(Error::Refused(refusal)) if !crate::feed::explicit() => {
            crate::feed::fall_back(&refusal.opened, refusal.recognised, &refusal.message);
            // The target moved with the fall back: it is the new feed's tree now.
            update_with(&crate::traits_repo::install_target(), force, quiet, yara)
        }
        done => done,
    }
}

/// The sign-in a named paid feed needs, asked for now if this host holds
/// none; and the feed's rules, installed now if they are not yet. Does
/// nothing for `oss`, or under `auto` (which falls back instead of asking).
///
/// Called once, before anything fetches rules, so the asking happens at the
/// start of a run, ahead of anything else it prints, rather than inside
/// whichever download happens first. A first install is what finds a saved
/// sign-in that no longer works, so it happens here too.
///
/// # Errors
///
/// No token and no terminal to ask on, none accepted, or the feed's rules
/// cannot be installed.
pub fn sign_in() -> Result<(), Error> {
    use crate::feed::Ask;
    let feed = crate::feed::current();
    if !feed.needs_token() || !crate::feed::explicit() {
        return Ok(());
    }
    match crate::feed::token().map_err(|e| Error::Refused(Refusal::new(format!("{e:#}"))))? {
        None if crate::feed::interactive() => connect_device(Ask::Needs(feed), None).map(drop),
        None => Err(needs_a_token()),
        Some(_) => {
            let dir = crate::traits_repo::installed_dir(feed);
            // Only into the feed's own tree: an override is the operator's.
            if installed(&dir).is_none() && crate::traits_repo::install_target() == dir {
                update_for_run(&dir, false, false)
            } else {
                Ok(())
            }
        }
    }
}

/// Sign this computer in to Atomdrift: approve it at the console, check the
/// token it is issued, and save it for every atomdrift tool. What
/// `<tool> login` runs. Signing in again replaces the saved token.
///
/// # Errors
///
/// No terminal to approve on, no approval, or a token the rules service does
/// not recognise.
pub fn login() -> Result<(), Error> {
    use colored::Colorize;
    if !crate::feed::interactive() {
        return Err(Error::Refused(Refusal::new(format!(
            "signing in needs a terminal; on a host without one, set {}",
            crate::feed::token_env()
        ))));
    }
    connect_device(crate::feed::Ask::Login, None)?;
    if std::env::var_os(crate::feed::token_env()).is_some() {
        let note = format!(
            "{} is set, and is used instead of this sign-in while it is.",
            crate::feed::token_env()
        );
        eprintln!("    {}\n", note.dimmed());
    }
    Ok(())
}

fn needs_a_token() -> Error {
    Error::Refused(Refusal::new(format!(
        "The {} requires a subscription: {}",
        crate::feed::current(),
        crate::feed::how_to_get_one()
    )))
}

/// A device sign-in that failed in this process. A run that needs rules in
/// several places asks once, and says why once.
static SIGN_IN_FAILED: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// How long a newly issued token may take to reach the rules Worker. The console
/// writes it to KV a moment before handing it over; KV takes up to a minute
/// to reach every edge, and the Worker caches a miss for another minute. A
/// check that lands first is not believed until both have run out.
const ISSUE_PROPAGATION: Duration = Duration::from_secs(150);
/// How often a newly issued token is checked again while it propagates.
const ISSUE_RECHECK: Duration = Duration::from_secs(5);

/// Sign in, check, save: the one place a token is asked for, and at most
/// once per process — a failure is remembered and returned again unasked.
///
/// The issued token is checked against the paid feed this run needs, or for
/// a plain sign-in against the zero-day feed: either way the answer says
/// whether the rules service knows the token and which feeds its plan opens.
/// Returns the feed's manifest when the token opened it.
///
/// A token the console has just issued is real, so it is saved whatever plan
/// it is on. What it is not, yet, is everywhere — so a check that does not
/// recognise it waits out KV's propagation before believing that.
fn connect_device(
    ask: crate::feed::Ask,
    connect: Option<Duration>,
) -> Result<Option<(Vec<u8>, crate::feed::Token)>, Error> {
    if let Some(why) = SIGN_IN_FAILED.get() {
        return Err(Error::Refused(Refusal::new(why.clone())));
    }
    let signed_in = sign_in_device(ask, connect);
    if let Err(error) = &signed_in {
        let _ = SIGN_IN_FAILED.set(error.to_string());
    }
    signed_in
}

fn sign_in_device(
    ask: crate::feed::Ask,
    connect: Option<Duration>,
) -> Result<Option<(Vec<u8>, crate::feed::Token)>, Error> {
    use crate::feed::{Connected, Feed, Source};
    // What the console records the device as: the tool and the OS, nothing
    // that names the person or the machine.
    let label = format!("{} on {}", crate::feed::tool(), std::env::consts::OS);
    let Connected { token, progress } = crate::feed::connect(ask, &label)
        .map_err(|e| Error::Refused(Refusal::new(format!("{e:#}"))))?;
    progress.set("Approved. Signing in…");
    let feed = ask.feed();

    let probe = feed.unwrap_or(Feed::ZeroDay);
    let started = std::time::Instant::now();
    let checked = loop {
        match check_token(&token, Source::Device, probe, connect)? {
            Err(Answer::Refused { tier: None, .. }) if started.elapsed() < ISSUE_PROPAGATION => {
                if crate::cancellation::is_cancelled() {
                    return Err(Error::Refused(Refusal::new("connection cancelled".into())));
                }
                let waited = started.elapsed().as_secs();
                tracing::debug!(
                    tid = %token.fingerprint(),
                    waited,
                    "issued token not at the edge yet; checking again"
                );
                // A second stage, so a wait that is KV catching up reads as
                // one — and a wait that never ends names which side to look at.
                progress.set(&format!(
                    "Approved. Waiting for the rules service to see this sign-in… {waited}s"
                ));
                std::thread::sleep(ISSUE_RECHECK);
            }
            other => break other,
        }
    };
    let tid = token.fingerprint();
    match checked {
        Ok(Opened { manifest, .. }) => {
            progress.finish(&signed_in(&token));
            save_issued(&token);
            Ok(Some((manifest, token)))
        }
        // A plain sign-in: a recognised token is signed in, whatever its plan
        // includes.
        Err(Answer::Refused { tier: Some(_), .. }) if feed.is_none() => {
            progress.finish(&signed_in(&token));
            save_issued(&token);
            Ok(None)
        }
        Err(answer @ Answer::Refused { tier: Some(_), .. }) => {
            drop(progress);
            let saved = save_issued(&token);
            let refused = refusal(&tid, Source::Device, probe, answer);
            Err(Error::Refused(Refusal {
                message: format!(
                    "Signed in, but {}.{saved}",
                    lowercase_first(&refused.message)
                ),
                ..refused
            }))
        }
        Err(Answer::Refused { tier: None, .. }) => Err(Error::Refused(Refusal::new(format!(
            "Signed in, but the rules service had not seen this sign-in ({tid}) after {}s; try again in a minute",
            ISSUE_PROPAGATION.as_secs()
        )))),
        Err(answer) => Err(Error::Refused(refusal(&tid, Source::Device, probe, answer))),
    }
}

/// The line a sign-in ends on: `✓ Signed in · Zero-Day Basic plan · zero-day,
/// supporter, oss`, from what the rules service just said about `token`.
fn signed_in(token: &crate::feed::Token) -> String {
    use colored::Colorize;
    let mut line = format!("{} Signed in", "✓".green());
    if let Some(plan) = crate::feed::Plan::for_token(token) {
        let dot = "·".dimmed();
        if let Some(tier) = &plan.tier {
            line += &format!(" {dot} {} plan", crate::feed::plan_name(tier));
        }
        let feeds: Vec<_> = plan.feeds.iter().map(|feed| feed.slug()).collect();
        line += &format!(" {dot} {}", feeds.join(", ").dimmed());
    }
    line
}

/// `s` with its first letter lowercased, to follow a clause.
fn lowercase_first(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(chars).collect()
    })
}

/// Save a token this computer was just issued, and say where, quietly. A
/// token that could not be saved still opens the feed for this run; the
/// next one signs in again. Returns what was said, for an error to carry.
fn save_issued(token: &crate::feed::Token) -> String {
    use colored::Colorize;
    let said = match crate::feed::save(token) {
        Ok(path) => format!("Saved to {}", crate::feed::tilde(&path)),
        Err(e) => format!("Could not be saved ({e}); used for this run only"),
    };
    eprintln!("    {}\n", said.dimmed());
    format!(" {said}.")
}

/// A paid feed's manifest, and the token that opened it.
///
/// A feed named on the command line whose saved token the Worker no longer
/// recognises — revoked, or this computer signed out — is reached by signing
/// in again, on a terminal; any other refusal is an error that says
/// what was wrong, where the token came from, and which feeds the plan does
/// open, and [`refresh`] turns it into a fall back when the feed was not
/// named. No token at all is the same error — the CLIs ask through
/// [`sign_in`] before they get here.
fn paid_manifest(
    feed: crate::feed::Feed,
    held: Option<(crate::feed::Token, crate::feed::Source)>,
    connect: Option<Duration>,
) -> Result<(Vec<u8>, crate::feed::Token), Error> {
    use crate::feed::Source;
    let Some((token, source)) = held else {
        return Err(needs_a_token());
    };
    let answer = match check_token(&token, source, feed, connect)? {
        Ok(Opened { manifest, .. }) => return Ok((manifest, token)),
        Err(answer) => answer,
    };
    let unknown = matches!(
        answer,
        Answer::Refused { tier: None, .. } | Answer::Status(_)
    );
    if source == Source::File && unknown && crate::feed::explicit() && crate::feed::interactive() {
        tracing::info!(
            event = "feed.token",
            tid = %token.fingerprint(),
            refused = %answer,
            "the saved sign-in no longer works; signing in again"
        );
        return connect_device(crate::feed::Ask::Expired(feed), connect)?
            .ok_or_else(|| Error::Other(format!("signed in, but the {feed} did not answer")));
    }
    Err(Error::Refused(refusal(
        &token.fingerprint(),
        source,
        feed,
        answer,
    )))
}

/// A paid feed's manifest, as the token opened it.
struct Opened {
    manifest: Vec<u8>,
}

/// Ask the rules Worker for `feed` with a token: what it opened, or what it
/// said instead. Only a transport or bucket failure is an `Error`; a refusal
/// is an answer.
fn check_token(
    token: &crate::feed::Token,
    source: crate::feed::Source,
    feed: crate::feed::Feed,
    connect: Option<Duration>,
) -> Result<Result<Opened, Answer>, Error> {
    let tid = token.fingerprint();
    let fetched = download(&Channel::Paid(feed, token.clone()), MANIFEST, connect);
    // Whatever else the answer was, it said what the token's plan opens.
    match &fetched {
        Ok(got) => crate::feed::Plan::remember(token, got.tier.as_deref(), &got.feeds),
        Err(err) => crate::feed::Plan::remember(token, err.tier.as_deref(), &err.feeds),
    }
    let answer = match fetched {
        Ok(got) if got.feed == Some(feed) => {
            tracing::info!(
                event = "feed.token",
                source = source.as_str(),
                feed = feed.slug(),
                outcome = "ok",
                tier = got.tier.as_deref().unwrap_or(""),
                %tid
            );
            return Ok(Ok(Opened {
                manifest: got.bytes,
            }));
        }
        // The Worker names the feed it served; anything else is not the feed
        // asked for, whatever the bytes are.
        Ok(got) => Answer::Status(format!(
            "an answer for {} instead",
            got.feed.map_or("no named feed", crate::feed::Feed::slug)
        )),
        Err(err) if err.status == Some(403) => Answer::Refused {
            opened: err.feeds,
            tier: err.tier,
        },
        Err(err) if err.unauthorized() => Answer::Status(err.status_text()),
        Err(err) => return Err(Error::Other(err.message)),
    };
    // Info, not warn: the caller turns a refusal into an error that says the
    // same thing in words, and a terminal should not read it twice.
    tracing::info!(
        event = "feed.token",
        source = source.as_str(),
        feed = feed.slug(),
        outcome = "refused",
        %tid,
        refused = %answer
    );
    Ok(Err(answer))
}

/// What the rules Worker said instead of serving a feed.
enum Answer {
    /// A 403: the feeds the token opens, and the plan it resolved to when the
    /// Worker recognised it.
    Refused {
        opened: Vec<crate::feed::Feed>,
        tier: Option<String>,
    },
    /// A 401, or an answer that was not the feed asked for.
    Status(String),
}

impl std::fmt::Display for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Answer::Refused {
                tier: Some(tier),
                opened,
            } => {
                let opened: Vec<_> = opened.iter().map(|feed| feed.slug()).collect();
                write!(f, "{tier} plan; opens {}", opened.join(","))
            }
            Answer::Refused { tier: None, .. } => f.write_str("token not recognised"),
            Answer::Status(status) => f.write_str(status),
        }
    }
}

/// A refusal in words someone can act on — what was wrong and what to do
/// about it — with the feeds the plan does open. Where the token itself is
/// the problem, its fingerprint is named, as the console names it.
fn refusal(
    tid: &str,
    source: crate::feed::Source,
    feed: crate::feed::Feed,
    answer: Answer,
) -> Refusal {
    use crate::feed::Source;
    let env = crate::feed::token_env();
    let tool = crate::feed::tool();
    let message = match (&answer, source) {
        (
            Answer::Refused {
                tier: Some(tier),
                opened,
            },
            _,
        ) => {
            let plan = crate::feed::plan_name(tier);
            match opened.iter().find(|open| open.needs_token()) {
                Some(best) => format!(
                    "Your {plan} plan includes the {best} ({} after QA), not the {feed} ({}): use `--feed={}` or `--feed=auto`, or see plans with it at {}",
                    best.delay(),
                    feed.delay(),
                    best.slug(),
                    feed.plans()
                ),
                None => format!(
                    "The {feed} ({} after QA) requires a subscription, and your {plan} plan includes only the {} ({}): see plans at {}",
                    feed.delay(),
                    crate::feed::Feed::Oss,
                    crate::feed::Feed::Oss.delay(),
                    feed.plans()
                ),
            }
        }
        (Answer::Refused { tier: None, .. }, Source::Env) => format!(
            "The token in {env} ({tid}) is not recognised: check it is the whole token, and that it has not been revoked"
        ),
        (Answer::Refused { tier: None, .. }, Source::File) => format!(
            "This computer's sign-in ({tid}) has expired or was revoked: run `{tool} login`"
        ),
        (Answer::Refused { tier: None, .. }, Source::Device) => {
            format!("The sign-in just issued ({tid}) is not recognised yet; try again in a minute")
        }
        (Answer::Status(status), _) => {
            format!("The {feed} refused this computer's sign-in ({tid}, {status})")
        }
    };
    match answer {
        Answer::Refused { opened, tier } => Refusal {
            message,
            opened,
            recognised: tier.is_some(),
        },
        Answer::Status(_) => Refusal::new(message),
    }
}

/// Whether `dir` already holds `commit`'s tree, in the storage this platform
/// needs (packed on Windows).
fn holds(dir: &Path, commit: &str) -> bool {
    installed(dir).is_some_and(|i| i.commit.starts_with(commit)) && loadable(dir)
}

/// Whether this build can load the rules installed in `dir`: from their
/// sources, or from compiled rules it may use.
pub(crate) fn loadable(dir: &Path) -> bool {
    crate::source_pack::has_source(dir) || crate::compiled_rules::shipped(dir).is_some()
}

/// Make `dir`, which holds only compiled rules this build cannot use (another
/// version, or a build that compiles for itself), loadable again: reinstall,
/// which fetches `rules.source` unless the feed now offers compiled rules this
/// build can use. Needs the network, once.
pub(crate) fn make_loadable(dir: &Path) -> Result<(), String> {
    update_for_run(dir, true, true).map_err(|e| e.to_string())?;
    crate::cache::invalidate_traits_scan();
    if loadable(dir) {
        Ok(())
    } else {
        Err(format!(
            "{} still holds no rules this build can load",
            dir.display()
        ))
    }
}

/// Download the rules for `artifact` (its `rules.compiled` when this build can
/// use the published one, else its `rules.source`), verify them against the
/// manifest, and swap them into `dir` as one directory.
///
/// Returns `false`, having changed nothing, when `force` is unset and a
/// concurrent updater installed this revision while we waited for the lock.
fn install(
    dir: &Path,
    artifact: &Artifact,
    source: &str,
    channel: &Channel,
    force: bool,
) -> Result<bool, String> {
    let _lock = lock_install(dir)?;
    // First use starts many updaters at once (every thread of a server, every
    // test in a suite) and all but one queue here. Re-installing the revision
    // the winner just put in place would pull the tree out from under its
    // readers — sending them back here — and churn the fixed backup path,
    // whose best-effort removal can leave a partial tree that wedges the next
    // swap with ENOTEMPTY.
    if !force && holds(dir, &artifact.commit) {
        tracing::debug!(dir = %dir.display(), commit = %artifact.commit, "installed by a concurrent updater");
        return Ok(false);
    }

    // Compiled rules this build can use are all it needs; anything else
    // installs the sources, which every build can compile.
    let (rules, committed, license) = match fetch_compiled(channel, artifact, dir) {
        Some(verified) => (
            Rules::Compiled(verified.bytes),
            verified.committed,
            verified.license,
        ),
        None => {
            let verified = fetch_source(channel, artifact)?;
            (
                Rules::Source(verified.bytes),
                verified.committed,
                verified.license,
            )
        }
    };
    let meta = Installed {
        commit: artifact.commit.clone(),
        date: artifact.date.clone(),
        committed,
        source: source.to_string(),
        version: our_version().to_string(),
    };
    put_in_place(dir, &rules, &meta, license.as_deref())?;
    Ok(true)
}

/// Verified pack bytes, their commit time, and any bundled `LICENSE`.
#[derive(Debug)]
struct Verified {
    bytes: Vec<u8>,
    committed: Option<u64>,
    license: Option<Vec<u8>>,
}

/// What an install puts in place.
enum Rules {
    /// `rules.source`: any build compiles it.
    Source(Vec<u8>),
    /// `rules.compiled` alone, for a build of its version.
    Compiled(Vec<u8>),
}

/// The install lock for `dir`, held until the swap is done: concurrent
/// updaters (an auto-update, an explicit `rules update`, a server's reload)
/// would otherwise share the fixed staging path, one deleting what another is
/// writing, and install a partial tree whose sidecar claims the whole commit.
fn lock_install(dir: &Path) -> Result<std::fs::File, String> {
    let parent = dir.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    let lock_path = sibling(parent, &format!(".{}.lock", install_name(dir)));
    let lock = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("opening {}: {e}", lock_path.display()))?;
    match lock.lock() {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
        Err(e) => return Err(format!("locking {}: {e}", lock_path.display())),
    }
    Ok(lock)
}

/// Named for the directory they replace: each feed's tree shares a parent,
/// and two installs must not share a staging tree.
fn install_name(dir: &Path) -> String {
    dir.file_name()
        .map_or_else(|| "traits".into(), |n| n.to_string_lossy().into_owned())
}

/// Stage `rules`, the sidecar `meta`, and any bundled `LICENSE` beside `dir`,
/// then swap them in as one directory. The caller holds [`lock_install`].
fn put_in_place(
    dir: &Path,
    rules: &Rules,
    meta: &Installed,
    license: Option<&[u8]>,
) -> Result<(), String> {
    let parent = dir.parent().unwrap_or_else(|| Path::new("."));
    let name = install_name(dir);
    let staging = sibling(parent, &format!(".{name}-staging"));
    let backup = sibling(parent, &format!(".{name}-backup"));
    remove_any(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| format!("create staging: {e}"))?;
    let (name, bytes) = match rules {
        Rules::Source(bytes) => (crate::source_pack::SOURCE_FILE, bytes),
        Rules::Compiled(bytes) => (crate::compiled_rules::COMPILED_FILE, bytes),
    };
    std::fs::write(staging.join(name), bytes).map_err(|e| format!("writing {name}: {e}"))?;
    if let Some(license) = license {
        std::fs::write(staging.join(crate::source_pack::LICENSE_FILE), license)
            .map_err(|e| format!("writing {}: {e}", crate::source_pack::LICENSE_FILE))?;
    }
    let rendered = toml::to_string(meta).map_err(|e| format!("rendering sidecar: {e}"))?;
    std::fs::write(staging.join(SIDECAR), rendered).map_err(|e| format!("writing sidecar: {e}"))?;
    swap_into_place(&staging, dir, &backup)
}

/// Install, into `dir`, a pack of the rules a cleave from before packs
/// installed at `legacy`, without the network: they are already on disk. The
/// sidecar is copied, so `dir` names the same commit; testdata, scripts and
/// the rest of the old tree stay behind, and `legacy` is not changed, since
/// older builds on the same host still read it.
pub(crate) fn repack_legacy(legacy: &Path, dir: &Path) -> Result<(), String> {
    let _lock = lock_install(dir)?;
    if crate::source_pack::is_packed_root(dir) {
        return Ok(()); // Another process got here first.
    }
    let meta =
        installed(legacy).ok_or_else(|| format!("{} has no install sidecar", legacy.display()))?;
    let started = std::time::Instant::now();
    let mut entries: Vec<crate::source_pack::Entry> =
        crate::rule_sources::RuleSources::fresh(legacy)
            .map_err(|e| format!("reading {}: {e:#}", legacy.display()))?
            .files()
            .iter()
            .filter(|file| crate::source_pack::is_rule_source(&file.relative_path))
            .map(|file| crate::source_pack::Entry {
                path: file.relative_path.clone(),
                bytes: file.bytes.to_vec(),
                mtime: meta.committed.unwrap_or(0),
            })
            .collect();
    if entries.is_empty() {
        return Err(format!("{} holds no rule files", legacy.display()));
    }
    let license =
        crate::source_pack::license_entry(legacy, meta.committed).map_err(|e| format!("{e:#}"))?;
    let license_bytes = license.as_ref().map(|entry| entry.bytes.clone());
    if let Some(entry) = license {
        entries.push(entry);
    }
    let count = entries.len();
    let mut pack = Vec::new();
    crate::source_pack::write(&mut pack, entries, crate::source_pack::LOCAL_LEVEL)
        .map_err(|e| format!("{e:#}"))?;
    let bytes = pack.len();
    put_in_place(dir, &Rules::Source(pack), &meta, license_bytes.as_deref())?;
    crate::cache::invalidate_traits_scan();
    tracing::info!(from = %legacy.display(), to = %dir.display(), files = count,
        bytes, elapsed_ms = started.elapsed().as_millis(), "repacked installed rules");
    Ok(())
}

/// Download `file` and check it against the manifest's `sha256`.
fn download_verified(channel: &Channel, file: &str, sha256: &str) -> Result<Vec<u8>, String> {
    // Patient: the manifest fetch already reached the bucket.
    let bytes = download(channel, file, None).map_err(|e| e.message)?.bytes;
    let got = hex(Sha256::digest(&bytes).as_slice());
    if got != sha256 {
        return Err(format!(
            "sha256 mismatch for {file}: got {got}, manifest says {sha256}"
        ));
    }
    Ok(bytes)
}

/// The `rules.source` to install for `artifact`, its commit time, and any
/// bundled `LICENSE`: the published one when there is one, else the legacy
/// bundle turned into one.
fn fetch_source(channel: &Channel, artifact: &Artifact) -> Result<Verified, String> {
    if let (Some(file), Some(sha256)) = (&artifact.source, &artifact.source_sha256) {
        let pack = download_verified(channel, file, sha256)?;
        // Read whole once here, so a pack that would not load is refused
        // before it replaces rules that do.
        let unpacked =
            crate::source_pack::read(&pack[..]).map_err(|e| format!("reading {file}: {e:#}"))?;
        let license = crate::source_pack::license_bytes(&unpacked.entries);
        return Ok(Verified {
            bytes: pack,
            committed: unpacked.newest_mtime,
            license,
        });
    }
    let bundle = download_verified(channel, &artifact.file, &artifact.sha256)?;
    pack_from_bundle(&bundle).map_err(|e| format!("converting {}: {e}", artifact.file))
}

/// A pack of the rule sources (and top-level `LICENSE`) in a legacy `.tar.zst`
/// bundle, and the commit time. Nothing is extracted: entries are read into
/// memory and only rule sources and `LICENSE` kept, which leaves out testdata
/// (malware fixtures included), scripts, docs and compiled YARA. The tar is
/// still walked strictly, so a link or special entry anywhere refuses the
/// bundle.
fn pack_from_bundle(bundle: &[u8]) -> Result<Verified, String> {
    let decoder = zstd::stream::read::Decoder::new(bundle)
        .map_err(|e| format!("opening zstd stream: {e}"))?;
    let unpacked = crate::source_pack::walk_tar(decoder, crate::source_pack::is_pack_file)
        .map_err(|e| format!("{e:#}"))?;
    if !unpacked
        .entries
        .iter()
        .any(|entry| crate::source_pack::is_rule_source(&entry.path))
    {
        return Err("bundle holds no rule files".into());
    }
    let license = crate::source_pack::license_bytes(&unpacked.entries);
    let mut pack = Vec::new();
    crate::source_pack::write(&mut pack, unpacked.entries, crate::source_pack::LOCAL_LEVEL)
        .map_err(|e| format!("{e:#}"))?;
    Ok(Verified {
        bytes: pack,
        committed: unpacked.newest_mtime,
        license,
    })
}

/// The compiled rules published for this build's [`COMPILED_VERSION`], their
/// commit time, and any bundled `LICENSE`, when this build uses published
/// compiled rules at all. They are checked as a load would check them before
/// anything is replaced; a download or check that fails only means installing
/// the sources instead.
///
/// [`COMPILED_VERSION`]: crate::compiled_rules::COMPILED_VERSION
fn fetch_compiled(channel: &Channel, artifact: &Artifact, dir: &Path) -> Option<Verified> {
    if !crate::compiled_rules::trusts_published() {
        return None;
    }
    let published = artifact
        .compiled
        .iter()
        .find(|c| c.version == crate::compiled_rules::COMPILED_VERSION)?;
    let checked =
        download_verified(channel, &published.file, &published.sha256).and_then(|bytes| {
            let (committed, license) = check_compiled(&bytes, &artifact.commit, dir)
                .map_err(|e| format!("checking {}: {e:#}", published.file))?;
            Ok(Verified {
                bytes,
                committed,
                license,
            })
        });
    match checked {
        Ok(compiled) => Some(compiled),
        Err(error) => {
            tracing::warn!(%error, "compiled rules unavailable; installing rules.source");
            None
        }
    }
}

/// Check downloaded compiled rules the way a load will (version, commit, and
/// embedded sources that read) and return their commit time and any bundled
/// `LICENSE`.
fn check_compiled(
    bytes: &[u8],
    commit: &str,
    dir: &Path,
) -> anyhow::Result<(Option<u64>, Option<Vec<u8>>)> {
    let parent = dir.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    io::Write::write_all(&mut tmp, bytes)?;
    let compiled = crate::compiled_rules::CompiledRules::open(tmp.path())?;
    anyhow::ensure!(
        compiled.version() == crate::compiled_rules::COMPILED_VERSION,
        "compiled version {} is not {}",
        compiled.version(),
        crate::compiled_rules::COMPILED_VERSION
    );
    anyhow::ensure!(
        compiled.commit() == commit,
        "compiled for commit {}, not {commit}",
        compiled.commit()
    );
    let sources = compiled
        .sources()?
        .ok_or_else(|| anyhow::anyhow!("no embedded sources"))?;
    let unpacked = crate::source_pack::read(&sources[..])?;
    let license = crate::source_pack::license_bytes(&unpacked.entries);
    Ok((unpacked.newest_mtime, license))
}

/// Replace `dir` with `staging`, keeping a rollback copy at `backup`.
///
/// Existence is probed with `symlink_metadata`, not `exists`: a *dangling*
/// symlink at `dir` — e.g. a hand-made pointer to a traits checkout that has
/// since moved — reports as absent to `exists()`, so the old path was left in
/// place and renaming the staging directory onto it failed with `ENOTDIR`,
/// wedging every install until the link was removed by hand.
fn swap_into_place(staging: &Path, dir: &Path, backup: &Path) -> Result<(), String> {
    remove_any(backup);
    if std::fs::symlink_metadata(dir).is_ok() {
        std::fs::rename(dir, backup).map_err(|e| format!("backing up old traits: {e}"))?;
    }
    if let Err(e) = std::fs::rename(staging, dir) {
        if std::fs::symlink_metadata(backup).is_ok()
            && let Err(restore) = std::fs::rename(backup, dir)
        {
            return Err(format!(
                "installing traits: {e}; restoring the previous traits also failed \
                 ({restore}); they are at {}",
                backup.display()
            ));
        }
        return Err(format!("installing traits: {e}"));
    }
    remove_any(backup);
    Ok(())
}

/// Best-effort removal of `path`, whatever it is.
///
/// `remove_dir_all` fails on a symlink, and a stale link left behind blocks the
/// swap, so dispatch on the link's own type rather than its target's.
fn remove_any(path: &Path) {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => drop(std::fs::remove_dir_all(path)),
        Ok(_) => drop(std::fs::remove_file(path)),
        Err(_) => {}
    }
}

fn sibling(parent: &Path, name: &str) -> PathBuf {
    parent.join(name)
}

/// A successful download, and the feed the rules Worker said it served.
struct Fetched {
    bytes: Vec<u8>,
    /// `x-isotope13-feed`; absent from the public bucket.
    feed: Option<crate::feed::Feed>,
    /// `x-isotope13-feeds`: what the token opens, best first.
    feeds: Vec<crate::feed::Feed>,
    /// The plan the token resolved to, when the Worker recognised it.
    tier: Option<String>,
}

/// A failed download, with the HTTP status when there was one.
///
/// The status is what tells a refused token apart from a bucket that is down:
/// the first asks for another token, the second is an error the operator needs
/// to see, and neither is retried into the other.
#[derive(Default)]
struct FetchError {
    status: Option<u16>,
    message: String,
    /// `x-isotope13-feeds` on a refusal: what the token does open.
    feeds: Vec<crate::feed::Feed>,
    /// `x-isotope13-tier` on a refusal from a Worker that knew the token.
    tier: Option<String>,
}

impl FetchError {
    fn unauthorized(&self) -> bool {
        matches!(self.status, Some(401 | 403))
    }

    /// Whether asking again could plausibly answer differently. A transport
    /// failure has no status at all and is the commonest thing worth retrying.
    fn retryable(&self) -> bool {
        match self.status {
            None => true,
            Some(status) => status == 408 || status == 429 || status >= 500,
        }
    }

    fn status_text(&self) -> String {
        self.status
            .map_or_else(|| "no response".to_string(), |s| format!("HTTP {s}"))
    }
}

/// How many times a download is attempted before it is called a failure.
const ATTEMPTS: u32 = 4;
/// First backoff step; each retry doubles it, and jitter is applied on top.
const RETRY_BASE: Duration = Duration::from_millis(250);
/// Ceiling for one backoff step, so a run of failures cannot stall a scan.
const RETRY_MAX: Duration = Duration::from_secs(8);

/// Fetch one artifact, retrying the failures that are worth retrying.
///
/// A rules update runs at startup on every scan, so a single dropped
/// connection to the bucket should not cost a host its update — it would go on
/// scanning with whatever it installed last, silently a week behind. Only
/// transport errors and 5xx are retried: a 404 means the manifest names a
/// bundle that is not published, and a 401 means the token was refused, which
/// [`paid_manifest`] answers by asking for another. Asking either of those
/// again just spends the user's time.
fn download(
    channel: &Channel,
    path: &str,
    connect: Option<Duration>,
) -> Result<Fetched, FetchError> {
    let mut backoff = RETRY_BASE;
    let mut attempt = 1;
    loop {
        match download_once(channel, path, connect) {
            Ok(bytes) => {
                if attempt > 1 {
                    tracing::info!(attempt, path, "rules download succeeded after a retry");
                }
                return Ok(bytes);
            }
            Err(err) => {
                if attempt >= ATTEMPTS || !err.retryable() {
                    return Err(err);
                }
                let wait = jitter(backoff);
                tracing::warn!(
                    attempt,
                    path,
                    wait_ms = wait.as_millis(),
                    error = %err.message,
                    "rules download failed; retrying"
                );
                std::thread::sleep(wait);
                backoff = (backoff * 2).min(RETRY_MAX);
                attempt += 1;
            }
        }
    }
}

/// Full jitter: anywhere between nothing and the whole step.
///
/// Every host in a CI fleet starts its scans on the same schedule, so a fixed
/// backoff would send them all back at the bucket together — which is the
/// shape of load that keeps something down once it is.
fn jitter(step: Duration) -> Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let span = u64::try_from(step.as_millis()).unwrap_or(u64::MAX).max(1);
    Duration::from_millis(u64::from(nanos) % span)
}

fn download_once(
    channel: &Channel,
    path: &str,
    connect: Option<Duration>,
) -> Result<Fetched, FetchError> {
    let url = format!("{}/{path}", channel.base());
    tracing::debug!("fetching {url}");
    // The bucket answers over TLS only, and nothing it serves is a redirect:
    // following one could hand the token, or the manifest that vouches for
    // every bundle, to a host that is neither of ours.
    let mut builder = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT);
    if let Some(connect) = connect {
        builder = builder.connect_timeout(connect);
    }
    let client = builder.build().map_err(|e| FetchError {
        message: format!("http client: {e}"),
        ..FetchError::default()
    })?;

    let mut request = client.get(&url);
    if let Some(token) = channel.token() {
        request = request.bearer_auth(token.secret());
    }
    let resp = request.send().map_err(|e| FetchError {
        message: format!("GET {url}: {e}"),
        ..FetchError::default()
    })?;

    let status = resp.status();
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    // Echoed by the Worker; only a plain identifier is believed.
    let tier = header(TIER_HEADER)
        .filter(|t| !t.is_empty() && t.len() <= 32 && t.bytes().all(|b| b.is_ascii_alphanumeric()));
    let feeds = header(FEEDS_HEADER).map_or_else(Vec::new, |feeds| {
        feeds
            .split(',')
            .filter_map(|name| crate::feed::Feed::from_slug(name.trim()))
            .collect()
    });
    if !status.is_success() {
        return Err(FetchError {
            status: Some(status.as_u16()),
            message: format!("GET {url}: {status}"),
            feeds,
            tier,
        });
    }
    let feed = header(FEED_HEADER).and_then(|name| crate::feed::Feed::from_slug(&name));
    let mut bytes = Vec::new();
    resp.take(MAX_DOWNLOAD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| FetchError {
            status: Some(status.as_u16()),
            message: format!("reading {url}: {e}"),
            ..FetchError::default()
        })?;
    if bytes.len() as u64 > MAX_DOWNLOAD_BYTES {
        return Err(FetchError {
            status: Some(status.as_u16()),
            message: format!("{url} is larger than {MAX_DOWNLOAD_BYTES} bytes"),
            ..FetchError::default()
        });
    }
    Ok(Fetched {
        bytes,
        feed,
        feeds,
        tier,
    })
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
