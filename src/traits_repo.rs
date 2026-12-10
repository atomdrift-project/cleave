//! Locates the traits directory and installs/updates it from the R2 bundle.
//!
//! Traits (detection rules) are distributed as `.tar.zst` bundles from
//! the update bucket — see [`crate::rule_update`], which `cleave rules update`
//! drives and verifies each bundle against the manifest's SHA-256. This module
//! resolves the active traits directory and bootstraps it.
//! For git-managed checkouts without a bundle sidecar, it reads HEAD and checks
//! for local rule edits so the reported version identifies the loaded rules.
//! See [`version`].
//!
//! Resolution order:
//! 1. `--traits-dir` CLI flag / `CLEAVE_TRAITS_DIR` env var / API override
//! 2. Platform data directory (bootstrapped from the bundle if missing)
//!
//! The working directory is never consulted: cleave is routinely run from
//! inside untrusted trees, and a `traits/` directory there must not be able to
//! replace the rules.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{OnceLock, RwLock};

/// Known top-level directories in a traits checkout.
pub(crate) const RULE_SOURCE_DIRS: &[&str] = &[
    "metadata",
    "micro-behaviors",
    "objectives",
    "well-known",
    "third-party",
];

/// Keep rule discovery within the taxonomy, excluding checkout/build artifacts.
/// Explicit rule subtrees and standalone rule directories remain supported.
/// The selected root is admitted even if its name starts with a dot/underscore.
pub(crate) fn is_rule_source_entry(entry: &walkdir::DirEntry) -> bool {
    if entry.depth() == 0 || !entry.file_type().is_dir() {
        return true;
    }
    let name = entry.file_name().to_string_lossy();
    if name.starts_with('.') || name.starts_with('_') || name == "testdata" {
        return false;
    }
    if entry.depth() == 1 && entry.path().parent().is_some_and(has_traits) {
        return RULE_SOURCE_DIRS.contains(&name.as_ref());
    }
    true
}

/// Use the same directory-qualified ID for capability loading and inline YARA.
pub(crate) fn qualify_trait_id(id: &str, prefix: Option<&str>) -> String {
    if let Some(prefix) = prefix
        && !prefix.is_empty()
        && !id.starts_with(prefix)
        && !id.contains("::")
        && !id.contains('/')
    {
        format!("{prefix}::{id}")
    } else {
        id.to_string()
    }
}

/// Process-wide override for the traits directory.
///
/// Set by [`set_override_dir`] (e.g. from a CLI flag or library caller) and
/// consulted before the `CLEAVE_TRAITS_DIR` env var. Lets library callers
/// configure traits resolution without mutating process environment.
static TRAITS_DIR_OVERRIDE: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();

fn traits_dir_override_lock() -> &'static RwLock<Option<PathBuf>> {
    TRAITS_DIR_OVERRIDE.get_or_init(|| RwLock::new(None))
}

/// Set a process-wide override for the traits directory.
///
/// Takes precedence over `CLEAVE_TRAITS_DIR`. Pass `None` to clear.
///
/// Drops any cached capability mapper, since it was built from the previous
/// directory. Without that, the mapper — a process-wide singleton keyed on
/// nothing — keeps serving the first traits directory any caller happened to
/// load, and every later override is silently ignored: analyses still run, just
/// against the wrong rules. Invalidation is lazy, so calling this before the
/// first analysis (the CLI's `--traits-dir`) costs nothing.
pub fn set_override_dir(dir: Option<PathBuf>) {
    *traits_dir_override_lock()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = dir;
    // Deliberately outside the guard scope: rebuilding a mapper or re-walking
    // the traits tree resolves the traits dir, so holding the override lock
    // across invalidation would invert the lock order against a concurrent build.
    crate::shared_resources::invalidate_capability_mapper();
    // The analysis/YARA cache keys carry a fingerprint of the traits tree. It is
    // memoized per process, so without this a scan after the switch is served
    // from cache under the previous directory's fingerprint.
    crate::cache::invalidate_traits_scan();
}

/// Returns the active override, if any.
#[must_use]
pub fn override_dir() -> Option<PathBuf> {
    traits_dir_override_lock()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Returns the explicit traits dir from override-or-env, if either is set.
fn explicit_traits_dir() -> Option<String> {
    explicit_traits_dir_from(override_dir(), std::env::var("CLEAVE_TRAITS_DIR").ok())
}

/// The precedence rule behind [`explicit_traits_dir`], over given inputs: the
/// API override beats `CLEAVE_TRAITS_DIR`. Separate so it can be tested without
/// installing a process-wide override, which drops the global mapper and
/// repoints every concurrently running analysis at the test's directory.
fn explicit_traits_dir_from(override_dir: Option<PathBuf>, env: Option<String>) -> Option<String> {
    override_dir
        .map(|p| p.to_string_lossy().into_owned())
        .or(env)
}

/// The explicit traits directory (API override or `CLEAVE_TRAITS_DIR`), if one
/// was given, checked to exist.
fn checked_explicit_dir() -> Option<anyhow::Result<PathBuf>> {
    let explicit = explicit_traits_dir()?;
    let path = PathBuf::from(&explicit);
    let feed = crate::feed::current();
    // A named feed is insisted on; an override would quietly replace it.
    // (scan pins the named feed's own tree, which is no conflict.)
    Some(if crate::feed::explicit() && path != installed_dir(feed) {
        Err(anyhow::anyhow!(
            "--feed={} conflicts with the traits directory override ({explicit}), which would win: drop one",
            feed.slug()
        ))
    } else if path.exists() {
        tracing::debug!("Using traits from explicit override: {}", path.display());
        Ok(path)
    } else {
        Err(anyhow::anyhow!(
            "traits dir override {explicit} does not exist"
        ))
    })
}

/// Resolve the traits directory, installing from the bundle if necessary.
///
/// Returns the path to a usable traits directory, or an error if traits cannot
/// be obtained.
pub fn resolve_and_ensure() -> anyhow::Result<PathBuf> {
    migrate_legacy_install();
    checked_explicit_dir().unwrap_or_else(ensure_data_dir)
}

/// The installed tree for this run's feed, installing it on first use.
///
/// When a paid feed that was not named on the command line cannot be
/// installed — refused, or offline — the run falls back (to the best feed the
/// plan opens, or `oss`) rather than scan with no rules at all. A feed named
/// with `--feed` fails instead.
fn ensure_data_dir() -> anyhow::Result<PathBuf> {
    let data_dir = default_traits_dir();
    // A pack holding only compiled rules for another build is as good as
    // missing: reinstalling it asks the rules service again, so a feed the
    // plan no longer opens falls back below instead of failing at load.
    let stale =
        crate::source_pack::is_packed_root(&data_dir) && !crate::rule_update::loadable(&data_dir);
    if stale {
        tracing::info!(
            event = "feed.stale",
            feed = crate::feed::current().slug(),
            dir = %data_dir.display(),
            "installed rules are compiled for another build; reinstalling"
        );
    } else if has_traits(&data_dir) {
        tracing::debug!("Using traits from data directory: {}", data_dir.display());
        return Ok(data_dir);
    } else {
        let legacy = legacy_dir(crate::feed::current());
        // A checkout, or a link to one, where cleaves before packs installed: a
        // developer's rules, used as they are.
        if legacy.join(".git").exists() && has_traits(&legacy) {
            tracing::debug!("Using traits from checkout at {}", legacy.display());
            return Ok(legacy);
        }
        // Rules a cleave from before packs installed are repacked offline, once,
        // leaving that tree to the older builds that still read it.
        if crate::rule_update::installed(&legacy).is_some() {
            match crate::rule_update::repack_legacy(&legacy, &data_dir) {
                Ok(()) => return Ok(data_dir),
                Err(error) => tracing::warn!(
                    from = %legacy.display(),
                    %error,
                    "could not repack the previously installed rules; downloading"
                ),
            }
        }
    }
    // A stale pack may hold the current revision, which only a forced
    // install replaces.
    match crate::rule_update::update_for_run(&data_dir, stale, false) {
        Ok(()) => Ok(data_dir),
        Err(e) if crate::feed::current().needs_token() && !crate::feed::explicit() => {
            match &e {
                crate::rule_update::Error::Refused(refusal) => {
                    crate::feed::fall_back(&refusal.opened, refusal.recognised, &refusal.message)
                }
                crate::rule_update::Error::Other(why) => crate::feed::fall_back(&[], false, why),
            }
            ensure_data_dir()
        }
        // A refusal already says what to do; anything else is the network or
        // the disk, and the next run tries again by itself.
        Err(e @ crate::rule_update::Error::Refused(_)) => Err(anyhow::anyhow!("{e}")),
        Err(e) => Err(anyhow::anyhow!(
            "could not install the {}: {e}",
            crate::feed::current()
        )),
    }
}

/// Resolve the traits directory without installing anything.
///
/// Same resolution order as [`resolve_and_ensure`], but a missing install is
/// an error. Used by hot-reload paths, which must not block on a download.
pub fn try_resolve() -> anyhow::Result<PathBuf> {
    checked_explicit_dir().unwrap_or_else(|| {
        let data_dir = serving_traits_dir();
        if has_traits(&data_dir) {
            Ok(data_dir)
        } else {
            Err(anyhow::anyhow!(
                "no rules are installed at {}",
                data_dir.display()
            ))
        }
    })
}

/// Directory the updater installs into: the explicit override if set, else the
/// platform data dir. Unlike [`try_resolve`], the directory need not exist.
#[must_use]
pub fn install_target() -> PathBuf {
    migrate_legacy_install();
    resolve_current_traits_dir()
}

/// Where the update bucket's traits are installed for this process: the
/// current feed's tree.
pub(crate) fn default_traits_dir() -> PathBuf {
    installed_dir(crate::feed::current())
}

/// The tree rules are read from when nothing overrides it: the feed's
/// installed pack, or, while that is not installed, the checkout (or link to
/// one) a cleave from before packs left where [`ensure_data_dir`] also uses it
/// as it is. Everything that reads rules (YARA, third-party, the mapper cache)
/// must agree with `ensure_data_dir`, or a developer's checkout is accepted
/// there and then looked for under the empty pack directory here.
pub(crate) fn serving_traits_dir() -> PathBuf {
    let data_dir = default_traits_dir();
    if !has_traits(&data_dir) {
        let legacy = legacy_dir(crate::feed::current());
        if legacy.join(".git").exists() && has_traits(&legacy) {
            return legacy;
        }
    }
    data_dir
}

/// Where one feed's rules are installed:
/// `<data>/atomdrift/cleave/rules-<feed>`.
///
/// The trees sit side by side so a host can hold several and switch between
/// them without a download, and so one feed's tree is never overwritten by, or
/// mistaken for, another's. The directory name is the feed.
#[must_use]
pub fn installed_dir(feed: crate::feed::Feed) -> PathBuf {
    installed_root().join(feed.dir_name())
}

/// Where a cleave from before packs installed `feed` (see
/// [`crate::feed::Feed::legacy_dir_name`]).
fn legacy_dir(feed: crate::feed::Feed) -> PathBuf {
    installed_root().join(feed.legacy_dir_name())
}

/// Whether `feed`'s rules are on this host, as a pack or as a tree a cleave
/// from before packs installed, which the next run repacks without a download.
#[must_use]
pub fn has_installed(feed: crate::feed::Feed) -> bool {
    has_traits(&installed_dir(feed)) || has_traits(&legacy_dir(feed))
}

/// The tree a cleave from before packs installed for the feed whose rules
/// live in `dir`, when `dir` is a feed's install directory.
pub(crate) fn legacy_for(dir: &Path) -> Option<PathBuf> {
    let name = dir.file_name()?.to_str()?;
    let feed = crate::feed::Feed::ALL
        .into_iter()
        .find(|feed| feed.dir_name() == name)?;
    Some(dir.parent()?.join(feed.legacy_dir_name()))
}

/// Which rules a process is using, read from the tree it resolved rather than
/// from the flag it was given: a run that fell back says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edition {
    /// A feed's installed tree.
    Feed(crate::feed::Feed),
    /// A checkout or an explicit directory, whatever it holds.
    Checkout(PathBuf),
}

impl Edition {
    /// The edition of the traits directory currently in use.
    #[must_use]
    pub fn current() -> Self {
        Self::of(resolve_current_traits_dir())
    }

    fn of(dir: PathBuf) -> Self {
        let name = dir.file_name().and_then(|name| name.to_str());
        crate::feed::Feed::ALL
            .into_iter()
            .find(|feed| name == Some(feed.dir_name()))
            .map_or(Self::Checkout(dir), Self::Feed)
    }

    /// The one-word form, for JSON and logs: the feed's slug, or `checkout`.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Feed(feed) => feed.slug(),
            Self::Checkout(_) => "checkout",
        }
    }
}

impl std::fmt::Display for Edition {
    /// "zero-day feed", or "checkout".
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Feed(feed) => write!(f, "{feed}"),
            Self::Checkout(_) => f.write_str("checkout"),
        }
    }
}

fn installed_root() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("atomdrift")
        .join("cleave")
}

/// Move trees left by older cleaves to their feed's name, once per process,
/// before anything resolves or installs the default tree: the Uplink-era
/// `traits-enriched/` (each ruleset as it cleared QA) becomes
/// `traits-zero-day/`, and `traits-oss-delayed/`, or the pre-split `traits/`,
/// becomes `traits-oss/`. Atomic renames, so a host that is offline right
/// after an upgrade still has rules.
fn migrate_legacy_install() {
    use crate::feed::Feed;
    static MIGRATE: std::sync::Once = std::sync::Once::new();
    MIGRATE.call_once(|| {
        let root = installed_root();
        let renames = [
            ("traits-enriched", Feed::ZeroDay),
            ("traits-oss-delayed", Feed::Oss),
            ("traits", Feed::Oss),
        ];
        for (legacy, feed) in renames {
            migrate_legacy_dir(&root.join(legacy), &legacy_dir(feed));
        }
    });
}

/// Rename a legacy tree to its feed's name, unless that one exists.
///
/// Whatever it is moves: an installed bundle, a checkout, or a symlink to one —
/// a rename moves the link, not its target, so a developer's `traits` link to
/// a checkout keeps pointing where it did. Leaving a git-managed tree behind
/// would instead strand it and bootstrap a public bundle in its place.
fn migrate_legacy_dir(legacy: &Path, oss: &Path) {
    if std::fs::symlink_metadata(oss).is_ok() || std::fs::symlink_metadata(legacy).is_err() {
        return;
    }
    match std::fs::rename(legacy, oss) {
        Ok(()) => {
            tracing::info!(from = %legacy.display(), to = %oss.display(), "moved installed traits")
        }
        Err(e) => {
            tracing::warn!(from = %legacy.display(), error = %e, "could not move installed traits; reinstalling")
        }
    }
}

/// Check if a directory looks like a valid traits checkout.
pub(crate) fn has_traits(path: &Path) -> bool {
    // An installed pack, or a tree with at least one of the rule directories.
    path.is_dir()
        && (crate::source_pack::is_packed_root(path)
            || RULE_SOURCE_DIRS.iter().any(|name| path.join(name).is_dir()))
}

/// Get the traits commit (short) currently in use.
///
/// Prefers the bundle's sidecar; falls back to the checked-out commit when the
/// traits directory is a git checkout, which has no sidecar because
/// [`crate::rule_update::update`] deliberately refuses to touch a git-managed
/// tree.
///
/// The fallback is not cosmetic. This value becomes `CompactReport::traits_version`,
/// serialized as `rev` and omitted entirely when `None`. Downstream, a report store's
/// `/api/known` reports a stored verdict "current" only when its recorded traits
/// version matches the producer's, and scan skips re-posting exactly those — so a
/// producer that reports no version has that negotiation silently disabled and
/// re-posts every verdict, forever. Returning `None` here is therefore expensive
/// and invisible, which is the worst combination; prefer any true answer.
#[must_use]
pub fn version() -> Option<String> {
    let traits_dir = resolve_current_traits_dir();
    if let Some(installed) = crate::rule_update::installed(&traits_dir) {
        return Some(short_commit_prefix(&installed.commit));
    }
    let head = git_head_commit(&traits_dir)?;
    let rules_digest = crate::cache::traits_content_for(&traits_dir).rules;
    if git_rule_tree_dirty_cached(&traits_dir, &head, rules_digest) {
        // A checkout can load changed rules while HEAD still names the old
        // rules. Consumers use this revision as a dedupe key, so a dirty tree
        // needs a content-derived version distinct from every commit prefix.
        Some(format!("w{}", hex::encode(&rules_digest[..8])))
    } else {
        Some(head)
    }
}

type GitDirtyCache = (PathBuf, String, [u8; 32], bool);
static GIT_DIRTY_CACHE: OnceLock<RwLock<Option<GitDirtyCache>>> = OnceLock::new();

/// [`git_rule_tree_dirty`], remembered in the process and in a one-entry
/// cache file. `git status` over a 50k-file checkout takes ~400 ms, and the
/// answer is a function of what the key holds: the commit, and the content
/// digest of every rule file. Files that are not rules can change the status
/// without changing the key; they do not change the rules loaded either.
fn git_rule_tree_dirty_cached(dir: &Path, head: &str, rules_digest: [u8; 32]) -> bool {
    let cache = GIT_DIRTY_CACHE.get_or_init(|| RwLock::new(None));
    {
        let guard = cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((cached_dir, cached_head, cached_digest, dirty)) = guard.as_ref()
            && cached_dir == dir
            && cached_head == head
            && *cached_digest == rules_digest
        {
            return *dirty;
        }
    }
    let memo_key = format!(
        "{} {head} {}",
        hex::encode(Sha256::digest(dir.as_os_str().as_encoded_bytes())),
        hex::encode(rules_digest)
    );
    // Gated like the mapper cache: the key pins the checkout, HEAD and rule
    // contents, so a stale memo can only miss. `make test` sets
    // CLEAVE_SKIP_CACHE=1, and a `git status` of the traits tree in every
    // test process was most of their kernel time.
    let memo = if crate::cache::skip_mapper_cache() {
        None
    } else {
        crate::cache::cache_dir()
            .ok()
            .map(|cache| cache.join("traits-git-status"))
    };
    let remembered = memo.as_ref().and_then(|path| {
        let text = std::fs::read_to_string(path).ok()?;
        let (key, dirty) = text.trim_end().rsplit_once(' ')?;
        (key == memo_key).then_some(dirty == "dirty")
    });
    let dirty = remembered.unwrap_or_else(|| {
        let dirty = git_rule_tree_dirty(dir);
        if let Some(path) = &memo {
            let line = format!("{memo_key} {}\n", if dirty { "dirty" } else { "clean" });
            if let Err(error) = crate::cache::atomic_write(path, line.as_bytes()) {
                tracing::debug!(path = %path.display(), %error, "could not save the git status memo");
            }
        }
        dirty
    });
    tracing::debug!(dir = %dir.display(), head, dirty, remembered = remembered.is_some(),
        "traits checkout status");
    *cache
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some((dir.to_path_buf(), head.to_string(), rules_digest, dirty));
    dirty
}

/// Target this checkout even when invoked from another repository's Git hook.
/// `git -C` changes directory but does not override inherited repository paths,
/// notably the parent's GIT_INDEX_FILE (which may name its commit index.lock).
/// git is found by [`crate::tool_resolution::resolve`], never by a bare name:
/// a relative or empty `PATH` entry would otherwise run a `git` planted in the
/// working directory, which is often the sample tree.
fn git_command_in(dir: &Path) -> std::io::Result<Command> {
    let git = crate::tool_resolution::resolve("git")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "git not found"))?;
    let mut command = Command::new(git);
    command.arg("-C").arg(dir);
    for name in [
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_IMPLICIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_GRAFT_FILE",
        "GIT_SHALLOW_FILE",
        "GIT_REPLACE_REF_BASE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_PREFIX",
    ] {
        command.env_remove(name);
    }
    Ok(command)
}

fn git_rule_tree_dirty(dir: &Path) -> bool {
    let result = git_command_in(dir).and_then(|mut command| {
        command
            // Global excludes are a user convenience for working-tree status, but
            // they must not hide rule files from the version check. Cleave can load
            // an ignored YAML file just like any other rule source, so a global
            // `*.yaml` ignore would otherwise make the reported revision stale.
            .arg("-c")
            .arg(format!(
                "core.excludesFile={}",
                if cfg!(windows) { "NUL" } else { "/dev/null" }
            ))
            .args(["status", "--porcelain=v1", "--untracked-files=normal", "--"])
            .args(RULE_SOURCE_DIRS.iter().copied())
            .output()
    });
    // libtest captures this output and nextest shows it when a test fails.
    // Keep the original status result: rerunning Git after an assertion could
    // hide a transient subprocess failure.
    #[cfg(test)]
    match &result {
        Ok(output) => eprintln!(
            "git rule status in {}: {}\nstdout: {}\nstderr: {}",
            dir.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        ),
        Err(error) => eprintln!(
            "git rule status in {} could not run: {error}",
            dir.display()
        ),
    }
    // If Git is unavailable, a content version is safer than declaring a
    // potentially edited checkout equivalent to the recorded commit.
    !matches!(result, Ok(output) if output.status.success() && output.stdout.is_empty())
}

/// First 9 chars of a commit hash — the sidecar's own convention, kept for the
/// git fallback so both sources are indistinguishable downstream.
fn short_commit_prefix(commit: &str) -> String {
    commit.chars().take(9).collect()
}

/// Validate and shorten a candidate commit hash read from git's on-disk refs.
fn checked_commit(hash: &str) -> Option<String> {
    let hash = hash.trim();
    (hash.len() >= 9 && hash.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| short_commit_prefix(hash))
}

/// Read the checked-out commit straight from git's on-disk refs.
///
/// Parsed rather than shelled out to `git`: this runs on the report-emit path,
/// cleave takes no git dependency, and a subprocess per report would be absurd.
/// Handles the three shapes that actually occur — a detached HEAD holding a raw
/// hash, a symbolic ref resolved through a loose ref file, and one resolved
/// through `packed-refs` (which is the common case in a freshly cloned tree).
fn git_head_commit(dir: &Path) -> Option<String> {
    let git = dir.join(".git");
    // A worktree or submodule stores `gitdir: <path>` in a .git FILE, not a dir.
    let git_dir = if git.is_file() {
        let text = std::fs::read_to_string(&git).ok()?;
        let target = PathBuf::from(text.trim().strip_prefix("gitdir:")?.trim());
        if target.is_absolute() {
            target
        } else {
            dir.join(target)
        }
    } else {
        git
    };

    let head = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head.trim();
    let Some(reference) = head.strip_prefix("ref:") else {
        return checked_commit(head); // detached HEAD
    };
    let reference = reference.trim();

    // A loose ref file wins; git only packs refs it has not since moved.
    if let Ok(text) = std::fs::read_to_string(git_dir.join(reference)) {
        return checked_commit(&text);
    }

    let packed = std::fs::read_to_string(git_dir.join("packed-refs")).ok()?;
    packed.lines().find_map(|line| {
        let line = line.trim();
        // '#' is the header; '^' lines are peeled tag targets, never the ref.
        if line.starts_with('#') || line.starts_with('^') {
            return None;
        }
        let (hash, name) = line.split_once(' ')?;
        if name.trim() != reference {
            return None;
        }
        checked_commit(hash)
    })
}

/// Resolve the traits directory that is currently in use (without bootstrapping).
fn resolve_current_traits_dir() -> PathBuf {
    resolve_current_traits_dir_from(explicit_traits_dir())
}

fn resolve_current_traits_dir_from(explicit: Option<String>) -> PathBuf {
    explicit.map_or_else(default_traits_dir, PathBuf::from)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_edition_is_the_name_of_the_tree_in_use() {
        use crate::feed::Feed;
        for feed in Feed::ALL {
            assert_eq!(Edition::of(installed_dir(feed)), Edition::Feed(feed));
            assert_eq!(Edition::Feed(feed).as_str(), feed.slug());
        }
        let checkout = PathBuf::from("/src/traits");
        assert_eq!(
            Edition::of(checkout.clone()),
            Edition::Checkout(checkout.clone())
        );
        // A pre-feed tree name is a directory like any other, not a feed.
        let legacy = installed_root().join("traits-enriched");
        assert!(matches!(Edition::of(legacy), Edition::Checkout(_)));
        assert_eq!(Edition::Feed(Feed::ZeroDay).to_string(), "zero-day feed");
        assert_eq!(Edition::Checkout(checkout).to_string(), "checkout");
    }

    #[test]
    fn a_pre_split_install_becomes_the_oss_tree_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (legacy, oss) = (tmp.path().join("traits"), tmp.path().join("traits-oss"));
        std::fs::create_dir_all(legacy.join("objectives")).unwrap();
        migrate_legacy_dir(&legacy, &oss);
        assert!(oss.join("objectives").is_dir());
        assert!(!legacy.exists());

        // An existing traits-oss is never replaced by a stale traits/.
        std::fs::create_dir_all(legacy.join("stale")).unwrap();
        migrate_legacy_dir(&legacy, &oss);
        assert!(legacy.join("stale").is_dir());
        assert!(!oss.join("stale").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_pre_split_symlink_moves_and_keeps_its_target() {
        let tmp = tempfile::tempdir().unwrap();
        let checkout = tmp.path().join("rules-checkout");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::create_dir_all(checkout.join("objectives")).unwrap();
        let (legacy, oss) = (tmp.path().join("traits"), tmp.path().join("traits-oss"));
        std::os::unix::fs::symlink(&checkout, &legacy).unwrap();

        migrate_legacy_dir(&legacy, &oss);
        assert_eq!(
            std::fs::read_link(&oss).unwrap(),
            checkout,
            "the link moved, not its target"
        );
        assert!(std::fs::symlink_metadata(&legacy).is_err());
        assert!(
            checkout.join("objectives").is_dir(),
            "the checkout is untouched"
        );
    }

    #[test]
    fn git_rule_tree_dirty_tracks_only_rule_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        // Keep user or system Git settings (for example commit.gpgsign or a
        // custom init template) from changing this scratch repository's setup.
        let git_config = dir.join("empty-git-config");
        std::fs::write(&git_config, "").unwrap();
        let git_template = dir.join("empty-git-template");
        std::fs::create_dir(&git_template).unwrap();
        eprintln!("temporary rule repository: {}", dir.display());
        for name in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_COUNT",
        ] {
            if let Some(value) = std::env::var_os(name) {
                eprintln!("{name}={value:?}");
            }
        }
        let run = |args: &[&str]| {
            let output = git_command_in(dir)
                .unwrap()
                .env("GIT_CONFIG_GLOBAL", &git_config)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TEMPLATE_DIR", &git_template)
                .args(args)
                .output()
                .map_err(|error| {
                    format!("could not run git -C {} {args:?}: {error}", dir.display())
                })
                .unwrap();
            assert!(
                output.status.success(),
                "git -C {} {args:?} failed: {}\nstdout: {}\nstderr: {}",
                dir.display(),
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        };
        run(&["init", "-q"]);
        std::fs::create_dir(dir.join("metadata")).unwrap();
        std::fs::write(dir.join("metadata/base.yaml"), "old\n").unwrap();
        run(&["add", "metadata/base.yaml"]);
        run(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "base",
        ]);
        assert!(
            !git_rule_tree_dirty(dir),
            "freshly committed rule sources should be clean"
        );

        std::fs::write(dir.join("README.md"), "unrelated\n").unwrap();
        assert!(
            !git_rule_tree_dirty(dir),
            "an unrelated README should not mark rule sources dirty"
        );
        std::fs::write(dir.join("metadata/base.yaml"), "edited\n").unwrap();
        assert!(
            git_rule_tree_dirty(dir),
            "editing a tracked rule should mark rule sources dirty"
        );
        run(&["checkout", "--", "metadata/base.yaml"]);
        std::fs::write(dir.join("metadata/new.yaml"), "new\n").unwrap();
        assert!(
            git_rule_tree_dirty(dir),
            "adding an untracked rule should mark rule sources dirty"
        );
    }

    #[test]
    fn git_rule_tree_dirty_ignores_parent_repository_environment() {
        let tmp = tempfile::tempdir().unwrap();
        let index = tmp.path().join("index.lock");
        let sentinel = b"parent commit index must remain untouched\n";
        std::fs::write(&index, sentinel).unwrap();

        // Exercise both fixture setup and production status checks in a child
        // process, without changing the environment of concurrent tests.
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "traits_repo::tests::git_rule_tree_dirty_tracks_only_rule_sources",
                "--nocapture",
            ])
            .env("GIT_INDEX_FILE", &index)
            .env("GIT_DIR", tmp.path().join("foreign.git"))
            .env("GIT_COMMON_DIR", tmp.path().join("foreign.git"))
            .env("GIT_WORK_TREE", tmp.path())
            .env("GIT_OBJECT_DIRECTORY", tmp.path().join("foreign-objects"))
            .env(
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                tmp.path().join("foreign-alternates"),
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "rule repository checks failed with an inherited Git environment: {}\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(&index).unwrap(), sentinel);
    }

    #[test]
    fn test_default_traits_dir_is_under_cleave() {
        use crate::feed::Feed;
        assert!(installed_dir(Feed::ZeroDay).ends_with("atomdrift/cleave/rules-zero-day"));
        assert!(installed_dir(Feed::Supporter).ends_with("atomdrift/cleave/rules-supporter"));
        assert!(installed_dir(Feed::Oss).ends_with("atomdrift/cleave/rules-oss"));
        assert!(legacy_dir(Feed::Oss).ends_with("atomdrift/cleave/traits-oss"));
        assert_eq!(
            legacy_for(Path::new("/data/atomdrift/cleave/rules-zero-day")),
            Some(PathBuf::from("/data/atomdrift/cleave/traits-zero-day"))
        );
        assert_eq!(legacy_for(Path::new("/elsewhere/my-traits")), None);
    }

    /// A git-managed traits checkout must still report a version. It carries no
    /// bundle sidecar (`update` refuses to touch a git tree), and a `None` here
    /// omits `rev` from every emitted report, which silently disables a report store's
    /// `/api/known` currency negotiation and makes producers re-post verdicts
    /// forever. Covers the three on-disk shapes that actually occur.
    #[test]
    fn test_git_head_commit_resolves_every_ref_shape() {
        let hash = "4c8739fad0123456789abcdef0123456789abcde";
        let cases: Vec<(&str, Box<dyn Fn(&Path)>)> = vec![
            (
                "detached HEAD holds the hash directly",
                Box::new(move |git: &Path| {
                    std::fs::write(git.join("HEAD"), format!("{hash}\n")).unwrap();
                }),
            ),
            (
                "symbolic ref via a loose ref file",
                Box::new(move |git: &Path| {
                    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
                    std::fs::create_dir_all(git.join("refs/heads")).unwrap();
                    std::fs::write(git.join("refs/heads/main"), format!("{hash}\n")).unwrap();
                }),
            ),
            (
                "symbolic ref via packed-refs",
                Box::new(move |git: &Path| {
                    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
                    std::fs::write(
                        git.join("packed-refs"),
                        format!("# pack-refs with: peeled fully-peeled sorted \n{hash} refs/heads/main\n^{hash}\n"),
                    )
                    .unwrap();
                }),
            ),
        ];

        for (name, setup) in cases {
            let tmp = std::env::temp_dir().join(format!("cleave-traits-{}", std::process::id()));
            let git = tmp.join(".git");
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&git).unwrap();
            setup(&git);
            assert_eq!(
                git_head_commit(&tmp).as_deref(),
                Some("4c8739fad"),
                "{name}"
            );
            std::fs::remove_dir_all(&tmp).unwrap();
        }
    }

    #[test]
    fn test_git_head_commit_rejects_non_git_and_garbage() {
        let tmp = std::env::temp_dir().join(format!("cleave-nogit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        assert_eq!(git_head_commit(&tmp), None, "no .git at all");

        let git = tmp.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert_eq!(git_head_commit(&tmp), None, "ref resolves to nothing");

        // A short or non-hex value must be rejected rather than reported as a
        // version: a bogus `rev` is worse than none, because it would make
        // a report store call an unrelated verdict current.
        std::fs::write(git.join("HEAD"), "not-a-hash\n").unwrap();
        assert_eq!(git_head_commit(&tmp), None, "garbage HEAD");
        std::fs::write(git.join("HEAD"), "abc123\n").unwrap();
        assert_eq!(git_head_commit(&tmp), None, "too short to be a commit");
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn test_resolve_current_prefers_override() {
        // Exercised through the pure precedence helpers, not `set_override_dir`:
        // that setter is process-wide and drops the global capability mapper,
        // so while this test held it every analysis running on another test
        // thread rebuilt its mapper from `/tmp/test-traits` (and failed with
        // "traits dir override ... does not exist").
        let explicit = explicit_traits_dir_from(
            Some(PathBuf::from("/tmp/test-traits")),
            Some("/tmp/env-traits".to_string()),
        );
        assert_eq!(explicit.as_deref(), Some("/tmp/test-traits"));
        assert_eq!(
            explicit_traits_dir_from(None, Some("/tmp/env-traits".to_string())).as_deref(),
            Some("/tmp/env-traits")
        );
        assert_eq!(
            resolve_current_traits_dir_from(explicit),
            PathBuf::from("/tmp/test-traits")
        );
    }

    #[test]
    fn working_directory_traits_are_never_used() {
        // A `traits/` in the working directory belongs to whatever tree is being
        // analyzed, not to the user; it must not be able to replace the rules.
        assert_eq!(resolve_current_traits_dir_from(None), default_traits_dir());
    }

    #[test]
    fn test_has_traits_empty_dir() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!has_traits(tmp.path()));
    }

    #[test]
    fn test_has_traits_with_objectives() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("objectives")).unwrap();
        assert!(has_traits(tmp.path()));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod rule_source_tests {
    #[test]
    fn rule_discovery_is_limited_to_known_tiers_in_a_traits_checkout() {
        let root = tempfile::tempdir().unwrap();
        for name in super::RULE_SOURCE_DIRS.iter().copied().chain([
            "testdata",
            "samples",
            "scripts",
            "taxonomy-migration",
            "triage-reports",
            "unexpected",
            ".scratch",
            "_scratch",
            "metadata/nested",
            "metadata/.scratch",
            "metadata/_scratch",
        ]) {
            std::fs::create_dir_all(root.path().join(name)).unwrap();
            std::fs::write(root.path().join(name).join("control.yaml"), "driver: test").unwrap();
        }
        let admitted: std::collections::HashSet<_> = walkdir::WalkDir::new(root.path())
            .into_iter()
            .filter_entry(super::is_rule_source_entry)
            .map(Result::unwrap)
            .filter(|e| e.file_type().is_file())
            .map(walkdir::DirEntry::into_path)
            .collect();
        let mut expected: std::collections::HashSet<_> = super::RULE_SOURCE_DIRS
            .iter()
            .map(|name| root.path().join(name).join("control.yaml"))
            .collect();
        expected.insert(root.path().join("metadata/nested/control.yaml"));
        assert_eq!(admitted, expected);
    }

    #[test]
    fn explicitly_selected_rule_subtrees_are_not_restricted_to_tier_names() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".rules");
        std::fs::create_dir_all(dir.join("arbitrary/category")).unwrap();
        std::fs::write(dir.join("arbitrary/category/control.yaml"), "driver: test").unwrap();
        let admitted: Vec<_> = walkdir::WalkDir::new(&dir)
            .into_iter()
            .filter_entry(super::is_rule_source_entry)
            .map(Result::unwrap)
            .filter(|e| e.file_type().is_file())
            .map(walkdir::DirEntry::into_path)
            .collect();
        assert_eq!(admitted, [dir.join("arbitrary/category/control.yaml")]);
    }
}
