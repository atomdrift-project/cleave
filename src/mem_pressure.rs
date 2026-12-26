//! Live host-memory pressure gate for archive member fan-out.
//!
//! `scan_mem_gate` admits *top-level* files against a reservation budget, and
//! the worker's admission gate does the same per job — but neither sees the
//! parallel member walk inside one archive. On the generic disk-walk path
//! nothing bounds how many members analyze at once: a tarball of a dozen
//! bundled binaries and JS bundles fans every member across the rayon pool,
//! and each member can hold hundreds of MB of transient analysis state. On a
//! host that is already near its limit that fan-out is what tips it into
//! swap or the OOM killer.
//!
//! This gate does not estimate anything. It reads what the kernel reports as
//! available physical memory and, while that sits below a floor, the member
//! walk runs its next chunk serially instead of fanning out — the peak stops
//! climbing. The moment memory frees the walk goes parallel again. Sampling is throttled so a 100k-member archive does not
//! pay a syscall per member. Hosts without a live signal (`available_memory`
//! is `None`) are never throttled: a gate that guesses is worse than none.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// How long one `available_memory` reading stays authoritative.
const SAMPLE_TTL: Duration = Duration::from_millis(100);

/// The floor `CLEAVE_MEMBER_PRESSURE_FLOOR_MB` sets, if it is set; 0 disables
/// the gate.
fn floor_override() -> Option<u64> {
    static SET: OnceLock<Option<u64>> = OnceLock::new();
    *SET.get_or_init(|| {
        crate::env::parse::<u64>("CLEAVE_MEMBER_PRESSURE_FLOOR_MB").map(|mb| mb.saturating_mul(MIB))
    })
}

/// The host's RAM, read once.
fn total_bytes() -> Option<u64> {
    static TOTAL: OnceLock<Option<u64>> = OnceLock::new();
    *TOTAL.get_or_init(crate::memory_tracker::total_memory)
}

/// Below this much available host memory, member analysis serializes: a
/// tenth of the memory this process could have had, at least 1 GiB. That is
/// the host's RAM, or the `most` it has ever found available if that is less.
///
/// A tenth of RAM alone is a floor a shared host can sit under before the
/// scan has allocated anything. On a 251 GiB machine whose other work left
/// 13-20 GiB available, the 25 GiB floor serialized every archive member from
/// the first to the last: a folder that scans in 5.5 s, peaking at 7.5 GiB,
/// took 76 s. `scan_mem_gate` sizes its own floor from what is available for
/// the same reason. The most ever available, not the first reading, so that
/// a long-lived process started on a full host regains its margin as the
/// host empties.
fn default_floor(total: Option<u64>, most: u64) -> u64 {
    let usable = total.map_or(most, |total| total.min(most));
    (usable / 10).max(GIB)
}

/// The most memory any sample has found available.
static MOST_AVAILABLE: AtomicU64 = AtomicU64::new(0);

/// Process start reference for the sample timestamp.
fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

static LAST_SAMPLE_MS: AtomicU64 = AtomicU64::new(u64::MAX);
static PRESSURED: AtomicBool = AtomicBool::new(false);
static EPISODE_LOGGED: AtomicBool = AtomicBool::new(false);

/// Latest pressure verdict, refreshing the sample when the TTL has lapsed.
pub(crate) fn under_pressure() -> bool {
    let set = floor_override();
    if set == Some(0) {
        return false;
    }
    let now_ms = u64::try_from(epoch().elapsed().as_millis()).unwrap_or(u64::MAX);
    let last = LAST_SAMPLE_MS.load(Ordering::Relaxed);
    if last != u64::MAX && now_ms.saturating_sub(last) < SAMPLE_TTL.as_millis() as u64 {
        return PRESSURED.load(Ordering::Relaxed);
    }
    // Several threads may resample at once; the reading is idempotent so a
    // duplicate syscall costs nothing but the syscall.
    LAST_SAMPLE_MS.store(now_ms, Ordering::Relaxed);
    let Some(available) = crate::memory_tracker::available_memory() else {
        PRESSURED.store(false, Ordering::Relaxed);
        return false;
    };
    let floor = set.unwrap_or_else(|| {
        let most = MOST_AVAILABLE
            .fetch_max(available, Ordering::Relaxed)
            .max(available);
        default_floor(total_bytes(), most)
    });
    let pressured = available < floor;
    PRESSURED.store(pressured, Ordering::Relaxed);
    if pressured {
        if !EPISODE_LOGGED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                available_mb = available / MIB,
                floor_mb = floor / MIB,
                "host memory below pressure floor: archive member analysis \
                 serialized until memory frees"
            );
        }
    } else if EPISODE_LOGGED.swap(false, Ordering::Relaxed) {
        tracing::info!(
            available_mb = available / MIB,
            floor_mb = floor / MIB,
            "host memory back above pressure floor: member analysis parallel again"
        );
    }
    pressured
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_is_stable_within_ttl() {
        let first = under_pressure();
        assert_eq!(under_pressure(), first);
    }

    #[test]
    fn the_floor_is_a_tenth_of_what_the_process_could_have_had() {
        // A host with its memory to itself keeps a tenth of its RAM.
        assert_eq!(default_floor(Some(64 * GIB), 64 * GIB), 64 * GIB / 10);
        // A shared host cannot keep free what it never had: 20 GiB available
        // of 250 is not pressure the scan caused, and leaves it room to run.
        assert_eq!(default_floor(Some(250 * GIB), 20 * GIB), 2 * GIB);
        // More than the host's RAM is never counted, nor less than 1 GiB kept.
        assert_eq!(default_floor(Some(32 * GIB), 40 * GIB), 32 * GIB / 10);
        assert_eq!(default_floor(Some(4 * GIB), 3 * GIB), GIB);
        assert_eq!(default_floor(Some(250 * GIB), GIB / 2), GIB);
        // With no reading of the host's RAM, what was available stands in.
        assert_eq!(default_floor(None, 30 * GIB), 3 * GIB);
    }

    #[test]
    fn an_override_of_zero_disables_the_gate_and_none_leaves_the_default() {
        match floor_override() {
            Some(0) => assert!(!under_pressure()),
            Some(floor) => assert!(floor >= MIB),
            None => assert!(default_floor(total_bytes(), 0) >= GIB),
        }
    }
}
