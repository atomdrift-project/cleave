//! Process-wide cancellation flag driven by SIGINT / SIGTERM.
//!
//! The CLI scan path runs entirely on rayon workers with no tokio runtime, so
//! `tokio::signal` isn't available. A dedicated signal thread flips a
//! `OnceLock<Arc<AtomicBool>>`; the scan worker closure checks
//! the flag before pulling the next file.
//!
//! Cancellation is observed *between* units of work, never inside one. cleave's
//! own analyzers take the `AnalysisOptions.cancellation` `Arc` through
//! `with_cancellation` and poll it at their phase boundaries, and the YARA
//! prefetch declines to start a scan once the flag is set. The three
//! long-running leaf workers, however, do not observe it while running:
//!
//! - **tree-sitter** — *does* observe it. `AnalysisContext::with_cancellation`
//!   hands the flag to filefacts, whose parse polls it and abandons the tree,
//!   degrading to a `source.ast_unavailable.parse_cancelled` diagnostic. A
//!   15 s wall budget backs it up when no flag is supplied.
//! - **native recovery** — now in-process (binform, inside filefacts' parse);
//!   no subprocess remains to reap. It is bounded by being fast rather than by
//!   a subprocess timeout, so the flag does not make a parse already underway
//!   stop sooner.
//! - **YARA** — an in-flight scan runs to yara-x's cooperative `set_timeout`
//!   (20 min); the flag only prevents a scan that hasn't begun.
//!
//! So a cancelled run stops scheduling promptly and abandons the one leaf that
//! could otherwise run long in-process, but an in-flight YARA scan still costs
//! its own timeout.
//!
//! The library never installs signal handlers: the host sets the flag, with
//! [`cancel`] so that the flags linked to it stop too. The `cleave`
//! binary does so on SIGINT/SIGTERM and force-exits on the second.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

static FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

/// Get (or lazily initialize) the global cancellation flag.
#[must_use]
pub fn global_flag() -> Arc<AtomicBool> {
    FLAG.get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

/// True if a SIGINT/SIGTERM has been observed.
#[must_use]
pub fn is_cancelled() -> bool {
    FLAG.get().is_some_and(|f| f.load(Ordering::Relaxed))
}

/// Flags that [`cancel`] sets along with the global one.
static LINKED: parking_lot::Mutex<Vec<std::sync::Weak<AtomicBool>>> =
    parking_lot::Mutex::new(Vec::new());

/// Set the global flag and every flag linked to it. Returns whether the
/// global flag was already set.
pub fn cancel() -> bool {
    let was = global_flag().swap(true, Ordering::SeqCst);
    for flag in LINKED.lock().iter().filter_map(std::sync::Weak::upgrade) {
        flag.store(true, Ordering::SeqCst);
    }
    was
}

/// A fresh flag that [`cancel`] also sets: work that must stop for a reason
/// of its own as well as for the host's, and can poll only one flag, polls
/// this one.
pub(crate) fn linked() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    {
        let mut linked = LINKED.lock();
        linked.retain(|weak| weak.strong_count() > 0);
        linked.push(Arc::downgrade(&flag));
    }
    // Registered first, so a cancel from here on reaches it; one before is
    // read now.
    if is_cancelled() {
        flag.store(true, Ordering::SeqCst);
    }
    flag
}

/// Whether `flag` is the global flag.
pub(crate) fn is_global(flag: &Arc<AtomicBool>) -> bool {
    FLAG.get().is_some_and(|global| Arc::ptr_eq(global, flag))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A linked flag stops with the host's cancel, and on its own without it.
    #[test]
    fn linked_flags_follow_cancel_but_not_back() {
        let own = linked();
        own.store(true, Ordering::SeqCst);
        assert!(!is_cancelled(), "a linked flag never sets the global one");
        let follower = linked();
        assert!(!follower.load(Ordering::SeqCst));
        assert!(is_global(&global_flag()));
        assert!(!is_global(&follower));
        // Process-wide: the last check, so no other test sees it set.
        let _ = cancel();
        assert!(follower.load(Ordering::SeqCst));
        assert!(linked().load(Ordering::SeqCst), "linked after a cancel");
        global_flag().store(false, Ordering::SeqCst);
    }
}
