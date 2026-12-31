//! SQLite-based analysis result cache.
//!
//! Caches `AnalysisReport` results keyed by `(file SHA256, options hash, traits revision)`.
//! Reports are stored as zstd-compressed JSON blobs in a SQLite database with WAL mode.
//!
//! # Concurrency
//!
//! Each thread holds its own `Connection` to the database. WAL mode allows all reader
//! threads to proceed concurrently without blocking each other. A bounded writer queues
//! disk persistence and batches transactions; analysis threads never wait on write locks.
//!
//! # Cache Invalidation
//!
//! Cache entries are automatically invalidated when:
//! - The file content changes (different SHA256)
//! - Trait definitions are modified (different content digest, see
//!   `cache::traits_revision_fingerprint_for`)
//! - The cleave binary is updated (different ELF build-id)
//! - Analysis options change (different options hash)
//!
//! # Eviction
//!
//! Each table is held to an entry cap, a byte cap and an idle TTL, evicting the
//! least recently used rows down to 90% of whichever cap is exceeded. A store
//! samples the eviction point 1-in-100 and, when it fires, hands the work to a
//! background thread with its own connection, so it never blocks the storing
//! thread. A per-table guard keeps at most one eviction in flight per process.
//!
//! That thread dies with its process, and most processes are short, so a pass
//! must make progress however little of it runs. Finding what to evict reads
//! newest-first and stops at the cap, so its cost does not grow with the
//! excess; deletion commits in small batches, so an interrupted pass keeps what
//! it did. Counting the whole table and deleting the excess in one transaction
//! did neither: once a table outgrew what one process could count, no pass
//! ever finished, and one host's cache reached 1 TB.

mod memo;
mod single_flight;
mod writer;

#[cfg(test)]
use single_flight::{IdleWatch, OWNED_FLIGHTS, process_cpu_time};
pub(crate) use single_flight::{
    ReportFlight, acquire_archive_flight, acquire_member_flight, acquire_report_flight,
    owns_any_flight,
};

pub(crate) fn flush_pending() {
    writer::flush();
}

use crate::AnalysisOptions;
use crate::cache::cache_dir;
use crate::capabilities::CapabilityMapper;
use crate::engine::Settings;
use crate::types::AnalysisReport;
use crate::types::FileAnalysis;
use rusqlite::Connection;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

/// Maximum number of toplevel report cache entries before eviction triggers.
const MAX_REPORT_ENTRIES: i64 = 100_000;

/// Maximum number of file analysis cache entries before eviction triggers.
const MAX_FILE_ANALYSIS_ENTRIES: i64 = 500_000;

/// Reciprocal probability of running eviction on each store (1-in-N).
///
/// With cache caps in the 100k-entry range and a few dozen concurrent writers,
/// `interval = 100` keeps overshoot under ~2.5 % of cap (at most
/// `threads * (interval-1)` entries between checks). The check walks up to a
/// cap's worth of index entries, too much to repeat on every store.
const EVICTION_CHECK_INTERVAL: u64 = 100;

/// After eviction, target this fraction of the cap. Bringing the cache down to
/// 90% avoids oscillation where each eviction only shaves 10% of *current*
/// size (which, when current > cap, leaves us still above cap).
const EVICTION_TARGET_NUMERATOR: i64 = 9;
const EVICTION_TARGET_DENOMINATOR: i64 = 10;

/// Evict entries idle longer than this regardless of the count cap, so nothing
/// lingers indefinitely. Keyed on `last_accessed`, so a still-used entry is
/// never dropped for age alone. 30 days.
const MAX_IDLE_SECS: i64 = 30 * 24 * 60 * 60;

/// Byte ceiling for the cache DB's live data. Enforced by evicting the
/// least-recently-used rows once a table's blobs exceed its share — not by
/// VACUUM (which can't delete live rows, and stalls concurrent writers while it
/// rewrites a multi-GB WAL DB). SQLite reuses the pages freed by eviction, so
/// the file stops growing even though it isn't shrunk back on disk. 2 GiB.
const MAX_DB_BYTES: i64 = 2 * 1024 * 1024 * 1024;

/// A database file this large is deleted and started afresh. SQLite never
/// returns evicted pages to the filesystem, so a file that once outgrew its cap
/// would hold the space for good. Well above [`MAX_DB_BYTES`], so the overshoot
/// of many concurrent writers never reaches it.
const RECREATE_DB_BYTES: u64 = 4 * MAX_DB_BYTES.unsigned_abs();

/// Rows deleted per eviction transaction: few enough that each commits quickly
/// and holds the write lock briefly.
const EVICTION_BATCH_ROWS: i64 = 500;

/// How long an eviction waits for another connection's write lock. It runs on a
/// background thread, so unlike a lookup it can afford to wait; with no wait, a
/// busy database is never evicted from.
const EVICTION_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The most WAL kept on disk once a checkpoint has emptied it.
const WAL_SIZE_LIMIT_BYTES: i64 = 64 * 1024 * 1024;

/// Each of the two cache tables is bounded to half of [`MAX_DB_BYTES`], so their
/// combined live data stays within the ceiling.
const MAX_TABLE_BYTES: i64 = MAX_DB_BYTES / 2;

/// Global store counter for report cache eviction scheduling, shared across all threads.
static REPORT_STORE_COUNT: AtomicU64 = AtomicU64::new(0);

/// Global store counter for file analysis cache eviction scheduling.
static FILE_ANALYSIS_STORE_COUNT: AtomicU64 = AtomicU64::new(0);

/// Bytes a table takes on between size checks. A check leaves a table at or
/// under nine tenths of its cap, so it cannot pass the cap before another
/// tenth is stored; half of that covers an eviction that was cut short.
/// Summing a full table's blob lengths on every eviction pass cost a cold
/// dependency scan ~37 core-seconds.
const SIZE_CHECK_BYTES: u64 = MAX_TABLE_BYTES.unsigned_abs() / 20;

/// Bytes stored to each table since its last size check. Each starts at the
/// threshold so a process's first eviction pass measures the table.
static REPORT_BYTES_UNCHECKED: AtomicU64 = AtomicU64::new(SIZE_CHECK_BYTES);
static FILE_ANALYSIS_BYTES_UNCHECKED: AtomicU64 = AtomicU64::new(SIZE_CHECK_BYTES);

/// Database path, resolved once at first use. `None` means no cache directory.
static DB_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

// Per-thread SQLite connection. Initialized lazily on first use.
thread_local! {
    static CONN: RefCell<Option<Connection>> = const { RefCell::new(None) };
}

/// Resolve the database path, or `None` if caching is disabled or unavailable.
/// The skip setting is read on every call, so an override set after the
/// first lookup still takes effect.
fn db_path() -> Option<&'static Path> {
    if crate::cache::skip_cache() {
        return None;
    }
    DB_PATH
        .get_or_init(|| match cache_dir() {
            Ok(dir) => {
                let path = dir.join("analysis-cache.db");
                remove_oversized_db(&path, RECREATE_DB_BYTES);
                Some(path)
            }
            Err(e) => {
                tracing::warn!("Cache directory unavailable: {}", e);
                None
            }
        })
        .as_deref()
}

/// Delete the database at `path` if its file is larger than `limit`. Called
/// before this process opens it. Best-effort.
///
/// A process that already has it open keeps the unlinked file until it exits,
/// as when a corrupt database is recreated. The lock, with the size read again
/// under it, keeps a second process from deleting the first one's replacement.
fn remove_oversized_db(path: &Path, limit: u64) {
    let size = || std::fs::metadata(path).map_or(0, |m| m.len());
    if size() <= limit {
        return;
    }
    let Ok(lock) = std::fs::File::create(path.with_extension("db-recreate.lock")) else {
        return;
    };
    if lock.try_lock().is_err() {
        return;
    }
    let bytes = size();
    if bytes <= limit {
        return;
    }
    tracing::warn!(path = %path.display(), bytes, limit, "Analysis cache far over its cap; recreating it");
    remove_db_files(path);
}

/// Remove a database file and its WAL and shared-memory companions.
fn remove_db_files(path: &Path) {
    for file in [
        path.to_path_buf(),
        path.with_extension("db-wal"),
        path.with_extension("db-shm"),
    ] {
        if let Err(e) = std::fs::remove_file(&file)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(path = %file.display(), "Failed to remove cache file: {}", e);
        }
    }
}

/// The longest a new connection waits on another's lock while it sets up.
const SETUP_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

/// Open a new connection to `path` with WAL mode and the cache schema.
fn open_connection(path: &Path) -> Result<Connection, rusqlite::Error> {
    let started = std::time::Instant::now();
    let conn = Connection::open(path)?;
    // Setup gets a short, bounded wait rather than none: when a process starts,
    // each analysis thread opens a connection at once, and the first one
    // rebuilds the WAL index under an exclusive lock held for a few
    // milliseconds. With no wait every other thread failed and ran uncached.
    // It must still never inherit rusqlite's five-second default.
    conn.busy_timeout(SETUP_BUSY_TIMEOUT)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    // No fsync, ever: this is a cache, rebuilt from the files it describes,
    // and a database the OS lost writes to is deleted and recreated on first
    // read (see `is_corruption_error`). With fsync, the WAL checkpoint
    // every few runs inherit at exit cost ~25 ms, almost all of it flushing.
    conn.pragma_update(None, "synchronous", "OFF")?;
    conn.pragma_update(None, "journal_size_limit", WAL_SIZE_LIMIT_BYTES)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS toplevel_report_cache (
            sha256 TEXT NOT NULL,
            options_hash TEXT NOT NULL,
            traits_timestamp INTEGER NOT NULL,
            report BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            last_accessed INTEGER NOT NULL,
            PRIMARY KEY (sha256, options_hash, traits_timestamp)
        );
        CREATE INDEX IF NOT EXISTS idx_toplevel_report_last_accessed
            ON toplevel_report_cache(last_accessed);
        CREATE TABLE IF NOT EXISTS file_analysis_cache (
            sha256 TEXT NOT NULL,
            options_hash TEXT NOT NULL,
            traits_timestamp INTEGER NOT NULL,
            file_analysis BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            last_accessed INTEGER NOT NULL,
            PRIMARY KEY (sha256, options_hash, traits_timestamp)
        );
        CREATE INDEX IF NOT EXISTS idx_file_analysis_last_accessed
            ON file_analysis_cache(last_accessed);",
    )?;
    // Lookups are optional work and must never park an analysis worker.
    conn.busy_timeout(std::time::Duration::ZERO)?;
    tracing::debug!(path = %path.display(), open_ms = started.elapsed().as_millis() as u64,
        "Analysis cache connection opened");
    Ok(conn)
}

/// Whether `err` reflects the *database file itself* being unreadable
/// (corrupt header, wrong magic, wrong page size, …) rather than a busy or
/// locked file. Only this class justifies deleting and recreating the file
/// in [`with_conn`]'s recovery path — `SQLITE_BUSY`/`SQLITE_LOCKED` mean a
/// concurrent writer (this process's own other threads, or an entirely
/// different `cleave` process sharing the same cache directory) briefly held
/// the file, which `busy_timeout` already retries around; treating that as
/// "corrupt" and deleting the shared DB out from under a live sibling
/// process would be a self-inflicted data-loss bug, not a repair.
fn is_corruption_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase,
                ..
            },
            _
        )
    )
}

/// Whether `err` is another connection holding a lock (`SQLITE_BUSY` or
/// `SQLITE_LOCKED`): transient, and retried on this thread's next lookup.
fn is_busy_error(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

/// Execute `f` with this thread's SQLite connection, initializing it if needed.
/// Returns `None` if caching is disabled or the connection cannot be established.
fn with_conn<T>(f: impl FnOnce(&Connection) -> T) -> Option<T> {
    let path = db_path()?;
    CONN.with(|cell| {
        let mut opt = cell.borrow_mut();
        if opt.is_none() {
            *opt = open_connection(path)
                .or_else(|e| {
                    if !is_corruption_error(&e) {
                        // Busy/locked (or any other transient failure): another
                        // connection — possibly a different process — holds the
                        // file right now. Leave it alone; this call just runs
                        // without a cache, and a later call retries afresh.
                        tracing::debug!("Cache open failed (transient, not recreating): {}", e);
                        return Err(e);
                    }
                    // The database file itself is corrupt — delete and recreate.
                    tracing::debug!("Cache open failed, recreating: {}", e);
                    remove_db_files(path);
                    open_connection(path)
                })
                .map_err(|e| {
                    // Contention outlasting the setup wait is expected under a
                    // sibling process and costs only this one lookup. Anything
                    // else (permissions, a full disk) persists, so say it once
                    // rather than on every lookup of every thread.
                    static WARNED: AtomicBool = AtomicBool::new(false);
                    if is_busy_error(&e) || WARNED.swap(true, Ordering::Relaxed) {
                        tracing::debug!("Analysis cache unavailable: {}", e);
                    } else {
                        tracing::warn!("Analysis cache unavailable: {}", e);
                    }
                })
                .ok();
        }
        opt.as_ref().map(f)
    })
}

/// SQL for one cache table: (lookup, touch, store).
fn table_sql(kind: memo::Kind) -> [&'static str; 3] {
    match kind {
        memo::Kind::Report => [
            "SELECT report, last_accessed FROM toplevel_report_cache
             WHERE sha256 = ?1 AND options_hash = ?2 AND traits_timestamp = ?3",
            "UPDATE toplevel_report_cache SET last_accessed = ?1
             WHERE sha256 = ?2 AND options_hash = ?3 AND traits_timestamp = ?4",
            "INSERT OR REPLACE INTO toplevel_report_cache
             (sha256, options_hash, traits_timestamp, report, created_at, last_accessed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
        ],
        memo::Kind::FileAnalysis => [
            "SELECT file_analysis, last_accessed FROM file_analysis_cache
             WHERE sha256 = ?1 AND options_hash = ?2 AND traits_timestamp = ?3",
            "UPDATE file_analysis_cache SET last_accessed = ?1
             WHERE sha256 = ?2 AND options_hash = ?3 AND traits_timestamp = ?4",
            "INSERT OR REPLACE INTO file_analysis_cache
             (sha256, options_hash, traits_timestamp, file_analysis, created_at, last_accessed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
        ],
    }
}

/// Look up the serialized JSON of a cached entry in `conn`. Returns `None` on
/// a miss or an undecodable blob.
fn cache_lookup_conn(
    conn: &Connection,
    kind: memo::Kind,
    sha256: &str,
    opts_hash: &str,
    traits_ts: i64,
) -> Option<Vec<u8>> {
    let [lookup, touch, _] = table_sql(kind);
    let (compressed, last_accessed): (Vec<u8>, i64) = conn
        .prepare_cached(lookup)
        .ok()?
        .query_row(rusqlite::params![sha256, opts_hash, traits_ts], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .ok()?;

    // Update last_accessed best-effort; may lose the race with another writer, that's fine.
    let now = unix_timestamp();
    if now.saturating_sub(last_accessed) >= 600 {
        let _ = conn.execute(touch, rusqlite::params![now, sha256, opts_hash, traits_ts]);
    }

    crate::cache::decode_cached_zstd(compressed.as_slice()).ok()
}

/// Store serialized JSON in `conn` for cache round-trip tests.
#[cfg(test)]
fn cache_store_conn(
    conn: &Connection,
    kind: memo::Kind,
    sha256: &str,
    opts_hash: &str,
    traits_ts: i64,
    json: &[u8],
) {
    let Ok(compressed) = zstd::encode_all(json, 3) else {
        return;
    };
    let [_, _, store] = table_sql(kind);
    let now = unix_timestamp();
    let _ = conn.execute(
        store,
        rusqlite::params![sha256, opts_hash, traits_ts, compressed, now],
    );
}

/// Guards so at most one background eviction per table runs at a time; a
/// store that samples the eviction point while one is in flight skips it.
static REPORT_EVICTING: AtomicBool = AtomicBool::new(false);
static FILE_ANALYSIS_EVICTING: AtomicBool = AtomicBool::new(false);

/// Run a table eviction on a background thread with its own connection, so
/// neither the search nor the deletes block the storing thread. No-op if an eviction for this table is already running, caching is
/// disabled, or the thread/connection cannot be created.
fn spawn_eviction(guard: &'static AtomicBool, evict: fn(&Connection)) {
    if guard
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let Some(path) = db_path().map(Path::to_path_buf) else {
        guard.store(false, Ordering::Release);
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("cleave-cache-evict".into())
        .spawn(move || {
            match open_connection(&path).and_then(|conn| {
                conn.busy_timeout(EVICTION_BUSY_TIMEOUT)?;
                Ok(conn)
            }) {
                Ok(conn) => evict(&conn),
                Err(e) => log_eviction_error("all", &e),
            }
            guard.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        guard.store(false, Ordering::Release);
    }
}

/// Report an eviction that stopped early. A cache that cannot evict grows
/// without bound, so this is never silent; contention alone is expected.
fn log_eviction_error(table: &str, err: &rusqlite::Error) {
    if is_busy_error(err) {
        tracing::info!(
            table,
            "Cache eviction cut short by a busy database: {}",
            err
        );
    } else {
        tracing::warn!(table, "Cache eviction failed: {}", err);
    }
}

/// A row's place in eviction order: `(last_accessed, rowid)`.
type Age = (i64, i64);

/// Delete the rows of `table` at or before `newest` in eviction order, oldest
/// first, committing every [`EVICTION_BATCH_ROWS`]. Returns the rows deleted.
/// `table` is a trusted literal from this module, never user input, here and
/// below, so the interpolation is safe.
fn delete_through(conn: &Connection, table: &str, newest: Age) -> usize {
    let sql = format!(
        "DELETE FROM {table} WHERE rowid IN
         (SELECT rowid FROM {table} WHERE (last_accessed, rowid) <= (?1, ?2)
          ORDER BY last_accessed, rowid LIMIT ?3)"
    );
    let mut deleted = 0;
    loop {
        match conn.execute(
            &sql,
            rusqlite::params![newest.0, newest.1, EVICTION_BATCH_ROWS],
        ) {
            Ok(0) => return deleted,
            Ok(n) => deleted += n,
            Err(e) => {
                log_eviction_error(table, &e);
                return deleted;
            }
        }
    }
}

/// Delete entries in `table` not accessed within [`MAX_IDLE_SECS`] (the 30-day
/// TTL). Best-effort.
fn evict_idle(conn: &Connection, table: &str) {
    let cutoff = unix_timestamp() - MAX_IDLE_SECS;
    let deleted = delete_through(conn, table, (cutoff - 1, i64::MAX));
    if deleted > 0 {
        tracing::info!(deleted, table, "Evicted cache entries past 30d TTL");
    }
}

/// When `table` holds more than `max_entries` rows, delete the least recently
/// used down to 90% of that. Reads at most `max_entries` index entries, however
/// many rows there are. Best-effort.
fn enforce_table_entries(conn: &Connection, table: &str, max_entries: i64) {
    let nth_newest = |n: i64| {
        conn.query_row(
            &format!(
                "SELECT last_accessed, rowid FROM {table}
                 ORDER BY last_accessed DESC, rowid DESC LIMIT 1 OFFSET ?1"
            ),
            rusqlite::params![n],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    };
    let target = max_entries * EVICTION_TARGET_NUMERATOR / EVICTION_TARGET_DENOMINATOR;
    let newest = match nth_newest(max_entries).and_then(|_| nth_newest(target)) {
        Ok(age) => age,
        Err(rusqlite::Error::QueryReturnedNoRows) => return,
        Err(e) => return log_eviction_error(table, &e),
    };
    let deleted = delete_through(conn, table, newest);
    if deleted > 0 {
        tracing::info!(deleted, table, "Evicted cache entries over the entry cap");
    }
}

/// [`enforce_table_bytes`], once [`SIZE_CHECK_BYTES`] have been stored to the
/// table since its last check.
fn enforce_table_bytes_when_due(
    conn: &Connection,
    table: &str,
    blob: &str,
    max_bytes: i64,
    unchecked: &AtomicU64,
) {
    if unchecked.load(Ordering::Relaxed) < SIZE_CHECK_BYTES {
        return;
    }
    unchecked.store(0, Ordering::Relaxed);
    enforce_table_bytes(conn, table, blob, max_bytes);
}

/// Keep `table`'s live data within its byte share ([`MAX_TABLE_BYTES`]) by
/// deleting the least recently used rows beyond 90% of it. Sizes are summed
/// newest-first and only until that target is passed, so an overgrown table
/// costs no more to check than a full one. `blob` is the size-bearing column, a
/// trusted module literal. Best-effort.
fn enforce_table_bytes(conn: &Connection, table: &str, blob: &str, max_bytes: i64) {
    let target = max_bytes / 10 * 9;
    let newest = match newest_beyond_bytes(conn, table, blob, target) {
        Ok(Some(age)) => age,
        Ok(None) => return,
        Err(e) => return log_eviction_error(table, &e),
    };
    let deleted = delete_through(conn, table, newest);
    if deleted > 0 {
        tracing::info!(deleted, table, "Evicted cache entries over the byte cap");
    }
}

/// The most recently used row of `table` that does not fit in `target` bytes
/// together with every row used after it; `None` when they all fit.
fn newest_beyond_bytes(
    conn: &Connection,
    table: &str,
    blob: &str,
    target: i64,
) -> Result<Option<Age>, rusqlite::Error> {
    let mut stmt = conn.prepare(&format!(
        "SELECT last_accessed, rowid, LENGTH({blob}) FROM {table}
         ORDER BY last_accessed DESC, rowid DESC"
    ))?;
    let mut rows = stmt.query([])?;
    let mut used = 0_i64;
    while let Some(row) = rows.next()? {
        used = used.saturating_add(row.get(2)?);
        if used > target {
            return Ok(Some((row.get(0)?, row.get(1)?)));
        }
    }
    Ok(None)
}

/// Hold the toplevel report cache to its TTL and caps. Runs on a background
/// thread.
fn evict_report_cache(conn: &Connection) {
    evict_idle(conn, "toplevel_report_cache");
    enforce_table_entries(conn, "toplevel_report_cache", MAX_REPORT_ENTRIES);
    enforce_table_bytes_when_due(
        conn,
        "toplevel_report_cache",
        "report",
        MAX_TABLE_BYTES,
        &REPORT_BYTES_UNCHECKED,
    );
}

/// Compute a short deterministic hash of the result-affecting analysis options.
///
/// Engine-level inputs come from `settings` (what the engine analyzing this
/// call was built for); only per-call inputs come from `options`.
fn options_hash(options: &AnalysisOptions, settings: &Settings) -> String {
    options_hash_with(
        options,
        settings,
        crate::yara_engine::result_affecting_overrides(),
    )
}

/// [`options_hash`] with the process-wide YARA overrides passed in.
fn options_hash_with(
    options: &AnalysisOptions,
    settings: &Settings,
    yara: crate::yara_engine::YaraOverrides,
) -> String {
    use sha2::{Digest, Sha256};

    // Sort so the key is independent of the order platforms were supplied on the
    // command line: platform filters `linux,macos` and `macos,linux` share cache entries.
    let mut platform_names: Vec<String> = settings
        .platforms
        .iter()
        .map(|p| format!("{p:?}"))
        .collect();
    platform_names.sort_unstable();
    let platforms_str = platform_names.join(",");
    // Cache version bumped v=5 → v=6 for the filefacts v6 schema cut
    // (Symbol enum collapse, Text/Literals split). Cached reports from
    // older binaries deserialize via `serde_json::Value` flexibility,
    // but the underlying field semantics differ — force re-analysis.
    //
    // `recovery=` folds in filefacts' recovery fingerprint (the binform
    // recovery policy). This lookup short-circuits *before* filefacts runs, so
    // without it a report built under an older recovery policy would be served
    // to a run with a newer one, hiding newly recovered symbols. filefacts' own
    // cache uses the same fingerprint; this keeps the report layer in step.
    // v=6 → v=7: the raw report now serializes the transient fields the cache
    // round-trip needs — context-line `notes`, finding `evidence` (compact
    // `spans`), and `composite_sources` (compact `from`). Older entries lack
    // them and would render anchorless, so force a re-analysis.
    // v=8 → v=9: reports now carry `suppressions` — the notable-or-above traits
    // that matched but were withheld or demoted by their own `unless:`/
    // `downgrade:` legs. A cache hit skips evaluation, which is the only place
    // they are produced, so an older entry would render a file as having
    // suppressed nothing when it suppressed something.
    // v=7 → v=8: `ContextLine` is now uniformly byte-addressed — `loc` is always a
    // byte offset (never a line number), `addr` is gone, and textual chunks carry
    // derived `line`/`col`. Older entries encode `loc` as a line number, which the
    // new renderer would misread as an offset, so force a re-analysis.
    // `cm=` separates compact-member-retention entries: the two modes fold
    // members with different retained fields (`kv`, `filefacts.values`), so
    // an entry written in one mode would change the other mode's output.
    // v=10: the per-file cache now stores only complete leaf reports. Older
    // entries may be root-only projections of archives or decoded trees;
    // falling back to one after full-report eviction silently loses children.
    // v=11: AST literals above 10 KB are retained under aggregate string
    // budgets; old reports omit that evidence even for unchanged rule packs.
    // v=12: per-query flow diagnostics and contextual field/literal traversal.
    // Older reports cannot distinguish unresolved evidence from a non-match.
    // v=13: cached verdicts retain and validate their originating path,
    // including negative path matches. Older entries may contain findings
    // inherited from a non-equivalent filename or parent directory.
    // v=14: risk aggregation is order-independent. Cached per-file scores
    // from older builds may have rounded differently for identical findings.
    // v=15: format-declared run bodies are separate analyzed source members;
    // older manifest reports omit their findings and analysis limitations.
    // v=16: CPIO entries consume alignment padding and reject malformed data;
    // older RPM reports may silently omit later members or extraction errors.
    // v=18: RPM header scriptlets are independently analyzed declared sources.
    // v=19: compound assignment flow retains both the old value and RHS;
    // cached verdicts may omit or misattribute those source relationships.
    // v=20: the key covers every input that changes a report: the YARA
    // overrides outside `AnalysisOptions` (`CLEAVE_SKIP_YARA`, builtin-only)
    // and the zip passwords, which decide whether encrypted members are read.
    // v=21: filefacts 2.0 renamed 75 fact keys (schema v9); older reports carry
    // the old names, which no rule reads any more. `recovery=` is the
    // fingerprint of the options the analysis opened files with.
    // v=22: compact members retain npm identity and install hooks for dependency
    // discovery. Historical compact reports discarded them before scan ran.
    // v=23: context windows store bytes as byte text (`s`) and no notes; notes
    // are derived from findings when a report renders.
    // v=27: combine the context-byte schema with packed binary extraction.
    // v=29: compact members retain bounded Yarn workspace declarations.
    // v=28: rizin severed — recovery is now unconditional binform, so the
    // standalone `rizin` on/off flag is gone and `recovery=` carries the policy.
    // v=30: filefacts 3.0 renamed people, hash, summary and archive-member keys
    // (schema v11); older reports carry the old names.
    // v=31: engine-emitted ids follow the taxonomy (`metadata/encoding::
    // base64-decoded-<type>`, `metadata/installer/layout::inno-setup-*`),
    // `structure` is no longer populated and partial extraction is the
    // `extraction-partial` analysis gap; older reports carry the old ids.
    // v=32: canonical child containment and universal child-composite evaluation.
    // Older reports can omit inherited findings and carrier composites.
    // `af=`/`mm=`: `all_files` decides which archive members are analyzed and
    // `max_memory_file_size` which .NET bundle members are skipped, so a
    // report from a run with other values lists different members.
    // v=33: `tools=` is gone. Which extractors a host has mattered only to
    // the few files that need one, yet finding out cost every process a
    // `PATH` search (~40 ms where `PATH` crosses an automounted `/home`). A
    // file that needed a missing tool now carries `AnalysisGap::ToolMissing`
    // and is not cached, so every cached report was made with the tools it
    // needed.
    // v=34: UPX-unpacked children capture their own evidence windows.
    // v=35: analyze archives after SFX configuration and at their exact span.
    // v=36: archive metadata no longer includes fallback text truncation.
    let zip_passwords = Sha256::digest(options.zip_passwords.join("\0").as_bytes());
    let key = format!(
        "v=36,cm={},3p={},yara={},yskip={},ybuiltin={},zpw={},upx={},plat={},hp={},sp={},ps={},fv={},af={},mm={},recovery={}",
        settings.compact_members,
        settings.third_party_yara,
        settings.yara,
        yara.skip,
        yara.builtin_only,
        hex::encode(&zip_passwords[..8]),
        settings.upx,
        platforms_str,
        settings.min_hostile_precision,
        settings.min_suspicious_precision,
        settings.precision_scoring,
        settings.full_validation,
        options.all_files,
        options.max_memory_file_size,
        filefacts::RECOVERY_FINGERPRINT,
    );
    let hash = Sha256::digest(key.as_bytes());
    // First 16 hex chars is plenty for a small option space
    hex::encode(hash)[..16].to_string()
}

/// Add the detected file type to the analysis key. Detection may depend on a
/// member's logical path when content is ambiguous, so SHA equality alone does
/// not guarantee that two paths have the same analysis semantics.
fn typed_options_hash(options: &AnalysisOptions, settings: &Settings, file_type: &str) -> String {
    use sha2::{Digest, Sha256};

    let key = format!("{},type={file_type}", options_hash(options, settings));
    let hash = Sha256::digest(key.as_bytes());
    hex::encode(hash)[..16].to_string()
}

/// An archive member's report cache type key: the detected type plus the
/// member's name. A file named for analysis is keyed by its type alone
/// (see [`named_file_report_lookup`]).
///
/// The table holds one row per key, and a row serves another path only when
/// the path guard finds the two equivalent. So byte-identical files whose
/// names the traits read differently -- `sample.cmd` beside `sample.bat`, two
/// same-bytes zips named for different payloads -- replaced each other's row
/// on every store, and every scan that met both re-analyzed one of them,
/// paying for the match indexes on the way: `cleave validate` spent 2.7 of
/// its 4.9 seconds on one such fixture. Keying on the name gives each its own
/// row. Same-named files in different directories still share one, which is
/// what callers scanning temporary copies rely on, and the path guard still
/// checks them. A finer key only ever turns a hit into a miss, never into a
/// wrong hit.
pub(crate) fn report_type_key(file_type: &str, path: &std::path::Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    format!("{file_type}/{name}")
}

/// The ambient analysis-cache revision: the fingerprint of the traits a fresh
/// analysis would use *right now*.
///
/// Correct for a cache *lookup*, which asks "is there a result for the rules I
/// am about to run?". A *store* must not use it — see
/// [`crate::capabilities::CapabilityMapper::traits_revision`]; it passes the
/// revision the analysis actually ran under.
fn ambient_traits_revision() -> i64 {
    // `0` is the "no traits" revision that `CapabilityMapper::empty()` pins,
    // so a skip-traits run reuses its own entries and never exchanges them
    // with a run that has rules. Nothing else in the key encodes the flag:
    // invalidating the traits scan on a flag flip only forces a re-walk of the
    // same directory, which yields the same fingerprint.
    if crate::shared_resources::skip_traits_requested() {
        return 0;
    }
    crate::cache::traits_revision_fingerprint()
}

/// Current time as Unix seconds.
fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Log the in-process analysis memo's occupancy and hit rate at `info`.
pub(crate) fn log_analysis_memo_stats() {
    tracing::info!(
        paths = crate::rayon_nest::wait_work_runs(),
        independent_members = crate::rayon_nest::independent_member_analyses(),
        "scan paths analyzed by lanes during single-flight waits"
    );
    let (entries, bytes, hits, misses) = memo::stats();
    if hits + misses == 0 {
        return;
    }
    tracing::info!(
        entries,
        mb = bytes / (1024 * 1024),
        hits,
        misses,
        "analysis memo stats"
    );
}

/// Memo key. Mirrors the persistent cache's key exactly, `traits_revision`
/// included — a store passes the revision its analysis ran under, a lookup the
/// ambient one, so the in-process memo can never serve a result across a
/// traits reload either.
fn memo_key(sha256: &str, opts_hash: &str, traits_revision: i64) -> String {
    format!("{sha256}:{opts_hash}:{traits_revision}")
}

/// Look up an archive member's cached report for the given file hash and
/// options.
///
/// Returns `Some(report)` on cache hit, `None` on miss or if caching is unavailable.
///
/// `rules` decide whether a hit cached under another path can be adopted for
/// `path` (see [`cached_report_under`]); pass the rules this caller analyzes
/// under. They are asked only about such a hit: a miss must not wait for
/// rules that are still loading (see [`named_file_report_lookup`]), or an
/// archive's first members wait for them before they are read at all.
pub(crate) fn report_cache_lookup<'r>(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<AnalysisReport> {
    cached_report_under(
        stored_report(sha256, file_type, options, settings)?,
        path,
        rules,
    )
}

/// Look up the cached report of a file named for analysis, for the same
/// bytes at `path`.
///
/// A content match can be reused under a different name only if the rules
/// read equivalent path inputs. Without rules, accept only the original path.
///
/// `rules` is asked only about a match stored under another name. A miss,
/// which is every lookup of a first scan, must not wait for rules that are
/// still loading: the analysis reads and unpacks the file meanwhile.
pub(crate) fn named_file_report_lookup<'r>(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<AnalysisReport> {
    cached_report_under(
        stored_report(sha256, file_type, options, settings)?,
        path,
        rules,
    )
}

/// The report stored for these bytes, type and options, as it was stored.
fn stored_report(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
) -> Option<AnalysisReport> {
    let opts_hash = typed_options_hash(options, settings, file_type);
    if crate::validation_performance::active() {
        return crate::validation_performance::lookup_session_report(sha256, &opts_hash);
    }
    // A lookup keys on the ambient revision: it asks for a result computed
    // under the rules this caller is about to run.
    let traits_ts = ambient_traits_revision();
    let key = memo_key(sha256, &opts_hash, traits_ts);
    if let Some(entry) = memo::get_entry(memo::Kind::Report, &key) {
        match entry {
            memo::MemoValue::Report(report, _) => return Some((*report).clone()),
            memo::MemoValue::Json(bytes) => {
                if let Ok(report) = serde_json::from_slice::<AnalysisReport>(&bytes) {
                    return Some(report);
                }
            }
            memo::MemoValue::FileAnalysis(_, _) => {}
        }
    }
    let bytes = with_conn(|conn| {
        cache_lookup_conn(conn, memo::Kind::Report, sha256, &opts_hash, traits_ts)
    })
    .flatten()?;
    let report = serde_json::from_slice::<AnalysisReport>(&bytes).ok()?;
    memo::put_entry(
        memo::Kind::Report,
        key,
        memo::MemoValue::Report(std::sync::Arc::new(report.clone()), bytes.len()),
    );
    Some(report)
}

/// A content hit is not a verdict hit until every path input agrees. Reuse
/// the same check as single-flight sharing, including decoded child paths.
/// Without `rules` there is no way to tell, so only a same-path hit is used.
fn cached_report_under<'r>(
    mut report: AnalysisReport,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<AnalysisReport> {
    if report.target.path.is_empty()
        || !(report.target.path == path
            || rules().is_some_and(|rules| {
                crate::shared_resources::adopt_report_under(&mut report, path, rules)
            }))
    {
        return None;
    }
    crate::restamp_path_derived_values(&mut report, Path::new(path));
    Some(report)
}

fn cached_file_under<'r>(
    mut file: FileAnalysis,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<FileAnalysis> {
    // No findings under one path does not prove independence from that path.
    // In particular, lib.rs cannot donate a negative build.rs-name result.
    if file.path.is_empty()
        || (file.path != path
            && !rules().is_some_and(|rules| {
                rules.paths_equivalent_for_type(&file.path, path, &file.file_type)
            }))
    {
        return None;
    }
    file.path = path.to_string();
    Some(file)
}

/// Whether the report cache holds any entry under the revision a lookup would
/// use right now. False for a revision new to this cache (edited traits, or a
/// new build) and when caching is unavailable: then every lookup will miss.
#[cfg(feature = "lint")]
pub(crate) fn has_reports_for_current_traits() -> bool {
    with_conn(|conn| has_reports_conn(conn, ambient_traits_revision())).unwrap_or(false)
}

/// Whether `conn` holds any report under `traits_ts`. Without an index on the
/// revision this scans the primary-key index: ~12 ms at the 100k-entry cap.
#[cfg(feature = "lint")]
fn has_reports_conn(conn: &Connection, traits_ts: i64) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM toplevel_report_cache WHERE traits_timestamp = ?1)",
        [traits_ts],
        |row| row.get(0),
    )
    .unwrap_or(false)
}

/// Whether YARA is scanning with less than its full rule set in this process
/// (a tripped panic breaker, or rules that failed to compile). Reports from
/// such a run lack findings an intact run would have; caching them would
/// serve the degraded verdict to every later run.
fn yara_degraded() -> bool {
    crate::yara_engine::yara_degradation().is_some()
}

/// Whether `report` or any file in it is missing results another analysis of
/// the same bytes would produce: rule evaluation ran out of time (findings
/// depend on how loaded the machine was), a source parse was cut short, a
/// YARA scan failed, a child's temporary file could not be written, or
/// decoding stopped at a nesting limit that counts from where this analysis
/// started. The cache keys on content, so caching it
/// would serve the shortfall to every later analysis of those bytes.
pub(crate) fn evaluation_incomplete(report: &AnalysisReport) -> bool {
    let incomplete = |gaps: &crate::types::AnalysisGaps| {
        INCOMPLETE_GAPS.into_iter().any(|gap| gaps.contains(gap))
    };
    incomplete(&report.analysis_gaps) || report.files.iter().any(|f| incomplete(&f.analysis_gaps))
}

/// The gaps [`evaluation_incomplete`] refuses to cache.
const INCOMPLETE_GAPS: [crate::types::AnalysisGap; 6] = [
    crate::types::AnalysisGap::EvaluationDeadline,
    crate::types::AnalysisGap::SourceParseIncomplete,
    crate::types::AnalysisGap::NestingLimit,
    crate::types::AnalysisGap::YaraIncomplete,
    crate::types::AnalysisGap::IoFailure,
    crate::types::AnalysisGap::ToolMissing,
];

/// Store a toplevel analysis report in the cache.
///
/// Silently does nothing if caching is unavailable or any error occurs.
pub(crate) fn report_cache_store(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
    report: &mut AnalysisReport,
    traits_revision: i64,
) {
    // Validation never touches the persistent cross-run cache, so storing to
    // SQLite or serializing JSON is skipped; retain only an unserialized
    // session-scoped reference so identical bytes within this run share their
    // freshly measured report under `cached_report_under`.
    if yara_degraded() || evaluation_incomplete(report) {
        return;
    }
    let opts_hash = typed_options_hash(options, settings, file_type);
    if crate::validation_performance::active() {
        crate::validation_performance::store_session_report(sha256, &opts_hash, report);
        return;
    }
    let path = db_path();
    let key = memo_key(sha256, &opts_hash, traits_revision);
    let Some(path) = path else {
        // Disk cache is disabled: keep small unserialized reports in the
        // process memo, and skip large multi-file archives whose full reports
        // rarely repeat in server mode and would otherwise evict high-hit-rate
        // leaf `FileAnalysis` entries.
        if report.files.len() >= 16 {
            return;
        }
        let est_bytes = estimate_report_bytes(report);
        if est_bytes > memo::max_entry() {
            return;
        }
        let mut cached = report.clone();
        normalize_report_for_memo(&mut cached);
        memo::put_entry(
            memo::Kind::Report,
            key,
            memo::MemoValue::Report(std::sync::Arc::new(cached), est_bytes),
        );
        return;
    };
    let Ok(json) = report_json(report) else {
        return;
    };
    writer::store(
        path,
        memo::Kind::Report,
        sha256,
        &opts_hash,
        traits_revision,
        &json,
    );
    REPORT_BYTES_UNCHECKED.fetch_add(json.len() as u64, Ordering::Relaxed);
    let count = REPORT_STORE_COUNT.fetch_add(1, Ordering::Relaxed);
    if count.is_multiple_of(EVICTION_CHECK_INTERVAL) {
        spawn_eviction(&REPORT_EVICTING, evict_report_cache);
    }
    memo::put(memo::Kind::Report, key, json);
}

fn normalize_findings_for_memo(findings: &mut [crate::types::Finding]) {
    for f in findings {
        f.source_file = None;
        for e in &mut f.evidence {
            e.alt_value = None;
            if e.offsets.len() > crate::types::traits_findings::MAX_OFFSETS_IN_JSON {
                e.offsets
                    .truncate(crate::types::traits_findings::MAX_OFFSETS_IN_JSON);
            }
            if let Some(bounded) = crate::types::traits_findings::bound_evidence_value(&e.value) {
                if e.match_len.is_none() && bounded.len() != e.value.len() {
                    e.match_len = Some(e.value.len() as u64);
                }
                e.value = bounded;
            }
        }
    }
}

fn normalize_report_for_memo(report: &mut AnalysisReport) {
    report.cache_hit = false;
    report.cached_member_kv = None;
    report.engine = None;
    report.parent_type = None;
    report.child_origins = None;
    report.encoding = None;
    report.member = false;
    normalize_findings_for_memo(&mut report.findings);
    for m in &mut report.yara_matches {
        m.arch_context = None;
    }
    for file in &mut report.files {
        normalize_findings_for_memo(&mut file.findings);
    }
}

fn estimate_file_analysis_bytes(fa: &FileAnalysis) -> usize {
    let findings_bytes: usize = fa
        .findings
        .iter()
        .map(|f| {
            256 + f
                .evidence
                .iter()
                .map(|e| {
                    160 + e
                        .value
                        .len()
                        .min(crate::types::traits_findings::MAX_EVIDENCE_VALUE_SIZE)
                })
                .sum::<usize>()
        })
        .sum();
    let metrics_bytes = fa.filefacts_metrics.as_ref().map_or(0, |m| m.len() * 64);
    let kv_bytes = fa.kv.len() * 96;
    2048 + findings_bytes
        + metrics_bytes
        + kv_bytes
        + fa.imports.len() * 96
        + fa.exports.len() * 96
        + fa.traits.len() * 128
        + fa.functions.len() * 96
        + fa.sections.len() * 96
}

fn estimate_report_bytes(report: &AnalysisReport) -> usize {
    let root_findings: usize = report
        .findings
        .iter()
        .map(|f| {
            160 + f
                .evidence
                .iter()
                .map(|e| {
                    96 + e
                        .value
                        .len()
                        .min(crate::types::traits_findings::MAX_EVIDENCE_VALUE_SIZE)
                })
                .sum::<usize>()
        })
        .sum();
    let files_bytes: usize = report.files.iter().map(estimate_file_analysis_bytes).sum();
    1024 + root_findings + report.strings.len() * 96 + files_bytes
}

/// A report too large for the process memo has no consumer when disk
/// caching is off. Serialize directly into a bounded buffer so the member
/// JSON and the assembled report never need to coexist. A full buffer only
/// stops the cache write, after the complete analysis is available.
#[cfg(test)]
fn bounded_json(report: &AnalysisReport, limit: usize) -> Option<Vec<u8>> {
    struct Buffer {
        data: Vec<u8>,
        limit: usize,
    }
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.limit - self.data.len() {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            self.data.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut buffer = Buffer {
        data: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut buffer, report).ok()?;
    Some(buffer.data)
}

/// Reports with at least this many files serialize them across the pool.
const PARALLEL_JSON_FILES: usize = 64;

/// `report` as JSON, a large report's files serialized across the pool.
///
/// A whole archive's report is stored on the thread that analyzed it, once
/// every member has finished and before anything can render it, and nearly
/// all of it is `files`: for an npm package's 1,500 members, ~170 MB of JSON
/// that took ~0.2 s to serialize on one thread. The files are spliced into
/// the rest of the object, whose keys serde reads in any order; `files` is
/// back in `report` when this returns.
fn report_json(report: &mut AnalysisReport) -> serde_json::Result<Vec<u8>> {
    use rayon::prelude::*;
    if report.files.len() < PARALLEL_JSON_FILES {
        return serde_json::to_vec(report);
    }
    let files = std::mem::take(&mut report.files);
    // Without its files the report is an object with no `files` key: the
    // field is skipped when empty.
    let rest = serde_json::to_vec(report);
    let parts: serde_json::Result<Vec<Vec<u8>>> =
        files.par_iter().map(serde_json::to_vec).collect();
    report.files = files;
    let (mut json, parts) = (rest?, parts?);
    if json.pop() != Some(b'}') {
        return serde_json::to_vec(report);
    }
    json.reserve(parts.iter().map(|part| part.len() + 1).sum::<usize>() + 12);
    if json.len() > 1 {
        json.push(b',');
    }
    json.extend_from_slice(br#""files":["#);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            json.push(b',');
        }
        json.extend_from_slice(part);
    }
    json.extend_from_slice(b"]}");
    Ok(json)
}

/// Look up a cached `FileAnalysis` for the given file hash and options.
///
/// Returns `Some(fa)` on cache hit, `None` on miss or if caching is unavailable.
/// `rules` is asked only about a match stored under another path (see
/// [`named_file_report_lookup`]).
pub(crate) fn file_analysis_cache_lookup<'r>(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    settings: &Settings,
    path: &str,
    rules: impl FnOnce() -> Option<&'r CapabilityMapper>,
) -> Option<FileAnalysis> {
    // FileAnalysis has no child inventory. An archive must use a full report
    // cache hit or be analyzed again, never be reconstructed as a leaf.
    if archive_file_type(file_type) {
        return None;
    }
    let opts_hash = typed_options_hash(options, settings, file_type);
    if crate::validation_performance::active() {
        let fa = crate::validation_performance::lookup_session_file_analysis(sha256, &opts_hash)?;
        return cached_file_under(fa, path, rules);
    }
    // See `report_cache_lookup`: ambient revision, not a pinned one.
    let traits_ts = ambient_traits_revision();
    let key = memo_key(sha256, &opts_hash, traits_ts);
    if let Some(entry) = memo::get_entry(memo::Kind::FileAnalysis, &key) {
        match entry {
            memo::MemoValue::FileAnalysis(fa, _) => {
                return cached_file_under((*fa).clone(), path, rules);
            }
            memo::MemoValue::Json(bytes) => {
                if let Ok(fa) = serde_json::from_slice::<FileAnalysis>(&bytes) {
                    return cached_file_under(fa, path, rules);
                }
            }
            memo::MemoValue::Report(_, _) => {}
        }
    }
    let bytes = with_conn(|conn| {
        cache_lookup_conn(
            conn,
            memo::Kind::FileAnalysis,
            sha256,
            &opts_hash,
            traits_ts,
        )
    })
    .flatten()?;
    let fa = serde_json::from_slice::<FileAnalysis>(&bytes).ok()?;
    memo::put_entry(
        memo::Kind::FileAnalysis,
        key,
        memo::MemoValue::FileAnalysis(std::sync::Arc::new(fa.clone()), bytes.len()),
    );
    cached_file_under(fa, path, rules)
}

fn archive_file_type(file_type: &str) -> bool {
    // A leaf's key carries its lineage after `<` (`Lineage::cache_key`).
    let label = file_type
        .split_once('<')
        .map_or(file_type, |(label, _)| label);
    filefacts::FileType::from_label(label).is_some_and(|kind| kind.is_archive())
}

/// Whether projecting this report to one FileAnalysis preserves its tree.
/// This also excludes source files with decoded children, not just archives.
fn complete_leaf_report(report: &AnalysisReport) -> bool {
    !archive_file_type(&report.target.file_type)
        && report.files.is_empty()
        && report.archive_contents.is_empty()
}

/// Store a `FileAnalysis` only when it represents a complete leaf report.
///
/// Silently does nothing if caching is unavailable or any error occurs.
pub(crate) fn file_analysis_cache_store(
    sha256: &str,
    file_type: &str,
    options: &AnalysisOptions,
    engine: &crate::Engine,
    origin: &Path,
    report: &AnalysisReport,
    traits_revision: i64,
) {
    if archive_file_type(file_type)
        || !complete_leaf_report(report)
        || yara_degraded()
        || evaluation_incomplete(report)
    {
        return;
    }
    // Materialize the projection only for a report the store will accept.
    let mut fa = report.to_file_analysis(0, engine);
    // Negative path matches depend on the origin too.
    fa.path = origin.display().to_string();
    if crate::validation_performance::active() {
        let opts_hash = typed_options_hash(options, engine.settings(), file_type);
        crate::validation_performance::store_session_file_analysis(sha256, &opts_hash, fa);
        return;
    }
    let opts_hash = typed_options_hash(options, engine.settings(), file_type);
    let key = memo_key(sha256, &opts_hash, traits_revision);
    if let Some(path) = db_path() {
        let Ok(json) = serde_json::to_vec(&fa) else {
            return;
        };
        writer::store(
            path,
            memo::Kind::FileAnalysis,
            sha256,
            &opts_hash,
            traits_revision,
            &json,
        );
        FILE_ANALYSIS_BYTES_UNCHECKED.fetch_add(json.len() as u64, Ordering::Relaxed);
        let count = FILE_ANALYSIS_STORE_COUNT.fetch_add(1, Ordering::Relaxed);
        if count.is_multiple_of(EVICTION_CHECK_INTERVAL) {
            spawn_eviction(&FILE_ANALYSIS_EVICTING, evict_file_analysis_cache);
        }
        let json_len = json.len();
        normalize_findings_for_memo(&mut fa.findings);
        memo::put_entry(
            memo::Kind::FileAnalysis,
            key,
            memo::MemoValue::FileAnalysis(std::sync::Arc::new(fa), json_len),
        );
    } else {
        normalize_findings_for_memo(&mut fa.findings);
        let est_bytes = estimate_file_analysis_bytes(&fa);
        memo::put_entry(
            memo::Kind::FileAnalysis,
            key,
            memo::MemoValue::FileAnalysis(std::sync::Arc::new(fa), est_bytes),
        );
    }
}

/// Hold the file analysis cache to its TTL and caps. Runs on a background
/// thread.
fn evict_file_analysis_cache(conn: &Connection) {
    evict_idle(conn, "file_analysis_cache");
    enforce_table_entries(conn, "file_analysis_cache", MAX_FILE_ANALYSIS_ENTRIES);
    enforce_table_bytes_when_due(
        conn,
        "file_analysis_cache",
        "file_analysis",
        MAX_TABLE_BYTES,
        &FILE_ANALYSIS_BYTES_UNCHECKED,
    );
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
