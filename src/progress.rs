//! The one transient status line a run shows on stderr while it waits.
//!
//! A [`Progress`] redraws a single line in place and erases it when dropped,
//! so waiting costs no screen space; [`Progress::finish`] leaves one line in
//! its place, and is the only output that outlives it. At most one line is
//! drawn per process: a `Progress` started while another is showing is inert,
//! so a step nested inside a longer one (a cold rule compile inside an
//! install) never draws over it. Nothing is drawn unless stderr is a
//! terminal, nor on a thread inside [`quietly`].
//!
//! Drawing is the host's call: a library cannot know what else its process
//! writes to the terminal meanwhile (atomscan installs its bundles beside
//! cleave's rules, each printing). So [`Progress::start`] draws only once the
//! binary has called [`enable`]; elsewhere it prints just its outcome line.
//! [`Progress::prompt`] is the exception, for a wait that owns the terminal.

use std::cell::Cell;
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Whether some [`Progress`] is drawing.
static SHOWING: AtomicBool = AtomicBool::new(false);

/// Whether this process draws [`Progress::start`] lines; see [`enable`].
static ENABLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const FRAME: Duration = Duration::from_millis(80);

/// Let [`Progress::start`] draw: for a binary that owns its terminal output.
pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

/// Run `f` with no [`Progress`] drawn on this thread: for work a caller asked
/// to be silent, such as a background rules refresh.
pub fn quietly<T>(f: impl FnOnce() -> T) -> T {
    let was = QUIET.replace(true);
    let out = f();
    QUIET.set(was);
    out
}

/// A status line redrawn in place on stderr; see the [module docs](self).
#[derive(Debug)]
pub struct Progress {
    indent: &'static str,
    label: Arc<Mutex<String>>,
    stop: Arc<AtomicBool>,
    /// The drawing thread; `None` when inert or already cleared.
    spinner: Option<JoinHandle<()>>,
}

impl Progress {
    /// Show `label`, animated, when the binary has called [`enable`].
    #[must_use]
    pub fn start(label: &str) -> Self {
        Self::new("", label, ENABLED.load(Ordering::Relaxed))
    }

    /// Show `label`, animated, after `indent`, for a wait that owns the
    /// terminal (the user approving a sign-in), whatever the binary.
    #[must_use]
    pub fn prompt(indent: &'static str, label: &str) -> Self {
        Self::new(indent, label, true)
    }

    fn new(indent: &'static str, label: &str, wanted: bool) -> Self {
        let label = Arc::new(Mutex::new(clean(label)));
        let stop = Arc::new(AtomicBool::new(false));
        let drawable = wanted && !cfg!(test) && !QUIET.get() && io::stderr().is_terminal();
        let spinner = if drawable && !SHOWING.swap(true, Ordering::AcqRel) {
            let (label, stop) = (label.clone(), stop.clone());
            let spawned = std::thread::Builder::new()
                .name("progress".into())
                .spawn(move || draw(indent, &label, &stop));
            if spawned.is_err() {
                SHOWING.store(false, Ordering::Release);
            }
            spawned.ok()
        } else {
            None
        };
        Self {
            indent,
            label,
            stop,
            spinner,
        }
    }

    /// Change what is being waited for.
    pub fn set(&self, label: &str) {
        if let Ok(mut held) = self.label.lock() {
            *held = clean(label);
        }
    }

    /// Stop, and leave `line` in its place; printed plainly when nothing was
    /// drawn, so a log gets the same outcome a terminal does.
    pub fn finish(mut self, line: &str) {
        self.clear();
        eprintln!("{}{}", self.indent, clean(line));
    }

    fn clear(&mut self) {
        let Some(spinner) = self.spinner.take() else {
            return;
        };
        self.stop.store(true, Ordering::Release);
        spinner.thread().unpark();
        let _ = spinner.join();
        let mut err = io::stderr().lock();
        let _ = write!(err, "\r\x1b[2K");
        let _ = err.flush();
        SHOWING.store(false, Ordering::Release);
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Redraw the line every frame until told to stop. Parked between frames, so
/// a stop is seen at once rather than up to a frame later.
fn draw(indent: &str, label: &Mutex<String>, stop: &AtomicBool) {
    for frame in FRAMES.iter().cycle() {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let text = label.lock().map(|l| l.clone()).unwrap_or_default();
        let mut err = io::stderr().lock();
        let _ = write!(err, "\r\x1b[2K{indent}{frame} {text}");
        let _ = err.flush();
        drop(err);
        std::thread::park_timeout(FRAME);
    }
}

/// Labels carry manifest fields (keys, dates): never let them steer the terminal.
fn clean(text: &str) -> String {
    crate::output::escape_control_chars(text).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inert_under_test_and_never_claims_the_line() {
        let progress = Progress::start("working…");
        progress.set("still working…");
        assert!(progress.spinner.is_none());
        drop(progress);
        assert!(!SHOWING.load(Ordering::Acquire));
    }

    #[test]
    fn quietly_restores_the_previous_setting() {
        assert!(!QUIET.get());
        let inner = quietly(|| quietly(|| QUIET.get()) && QUIET.get());
        assert!(inner);
        assert!(!QUIET.get());
    }

    #[test]
    fn labels_are_escaped() {
        assert!(!clean("a\x1b[2Jb").contains('\x1b'));
    }
}
