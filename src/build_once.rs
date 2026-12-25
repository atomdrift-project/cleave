//! One build of a lazily built shared value, however many threads ask first.
//!
//! The match indexes are built on first use, and a build fans out. Holding a
//! `OnceLock` across a build that runs on the shared rayon pool parks the pool
//! behind the cell and starves the build of the workers it waits for, so those
//! cells were race-don't-block: every first caller built a copy of its own and
//! all but one were dropped. A scan fans out before anything has built them.
//! Scanning one 65 MB APK, 66 workers each built the index over every trait
//! and 32 built JavaScript's regex set: 290 s of builds, summed, in a scan of
//! 450 CPU-seconds. A folder of 327 files built 317 regex sets for 12 types.
//!
//! [`get_or_build`] builds once and has the other first callers wait. The
//! build runs on a small pool of its own, entered from a plain thread, so it
//! needs nothing from the shared pool and nothing the waiters hold.

use std::cell::Cell;
use std::sync::{LazyLock, OnceLock};

thread_local! {
    /// Set on the build pool's threads, which never wait on a cell.
    static ON_BUILD_POOL: Cell<bool> = const { Cell::new(false) };
}

/// Where builds run. A build is a handful of independent automata, the
/// largest of them built on one thread: more threads than this sit idle.
static POOL: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let threads = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(2, 8);
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("index-build-{i}"))
        .start_handler(|_| ON_BUILD_POOL.with(|on| on.set(true)))
        .build()
        .inspect_err(
            |error| tracing::warn!(%error, "no index build pool; first callers each build"),
        )
        .ok()
});

/// The value in `cell`, built by `build` if nothing has built it. Callers
/// that arrive during the build wait for it and share its result.
///
/// `build` may fan out with rayon: it does so on the build pool. It must not
/// wait on work it gave the shared pool, whose workers may all be waiting
/// here. A build that reaches a second cell builds that one where it stands
/// (the old race), since the pool thread it would wait for may be itself.
pub(crate) fn get_or_build<T, F>(cell: &OnceLock<T>, build: F) -> &T
where
    T: Send + Sync,
    F: FnOnce() -> T + Send,
{
    if let Some(built) = cell.get() {
        return built;
    }
    let Some(pool) = POOL.as_ref().filter(|_| !ON_BUILD_POOL.with(Cell::get)) else {
        let built = build();
        return cell.get_or_init(|| built);
    };
    cell.get_or_init(|| on_pool(pool, build))
}

/// Run `build` on `pool` while this thread sleeps.
///
/// A rayon worker that calls `install` on another pool runs its own pool's
/// queued jobs until the result is back, and one of those may ask for the cell
/// this thread is filling: it would wait on itself. A plain thread sleeps, so
/// a worker hands the build to one. Should the thread not start, `spawn`
/// panics, as a failed build does: the cell stays empty for the next caller.
fn on_pool<T: Send>(pool: &rayon::ThreadPool, build: impl FnOnce() -> T + Send) -> T {
    if rayon::current_thread_index().is_none() {
        return pool.install(build);
    }
    std::thread::scope(|scope| scope.spawn(|| pool.install(build)).join())
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[cfg(test)]
mod tests {
    use super::get_or_build;
    use rayon::prelude::*;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A build that fans out, as an index build does.
    fn fanned_out_sum() -> usize {
        (0..1000usize).into_par_iter().map(|n| n % 7).sum()
    }

    #[test]
    fn racing_first_callers_share_one_build() {
        let cell = OnceLock::new();
        let builds = AtomicUsize::new(0);
        let seen: Vec<usize> = (0..256)
            .into_par_iter()
            .map(|_| {
                *get_or_build(&cell, || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    fanned_out_sum()
                })
            })
            .collect();
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(seen.iter().all(|&sum| sum == fanned_out_sum()));
    }

    #[test]
    fn a_build_that_needs_another_cell_does_not_wait_for_it() {
        let outer = OnceLock::new();
        let inner = OnceLock::new();
        let value = *get_or_build(&outer, || {
            (0..64usize)
                .into_par_iter()
                .map(|_| *get_or_build(&inner, fanned_out_sum))
                .max()
                .unwrap_or_default()
        });
        assert_eq!(value, fanned_out_sum());
    }

    #[test]
    fn a_panicking_build_leaves_the_cell_for_the_next_caller() {
        let cell: OnceLock<usize> = OnceLock::new();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rayon::join(
                || {
                    get_or_build(&cell, || {
                        std::panic::resume_unwind(Box::new("build failed"))
                    })
                },
                || (),
            );
        }));
        assert!(panicked.is_err());
        assert_eq!(*get_or_build(&cell, || 7), 7);
    }
}
