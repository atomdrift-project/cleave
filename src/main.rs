//! cleave - Deep Inspection of Suspicious Software for Evaluation and Classification of Threats
//!
//! cleave is a comprehensive malware analysis tool that performs deep static analysis
//! of binaries, scripts, and archives to identify malicious behavior patterns and capabilities.

#![allow(unreachable_pub)]

/// jemalloc, plus the compile-time tuning it reads at initialization.
///
/// Allocator and configuration share one `cfg` so they cannot drift apart: a
/// build that swaps in the system allocator must not leave a `_rjem_malloc_conf`
/// symbol behind, and one that uses jemalloc must never be left unconfigured.
/// The excluded targets match the scan worker's, and are the platforms where this
/// crate does not link tikv-jemallocator; on FreeBSD the *system* malloc is
/// jemalloc, but it reads the unprefixed `MALLOC_CONF` / `/etc/malloc.conf`, so
/// this symbol would not reach it anyway.
///
/// See [`cleave::JEMALLOC_CONF`] for what each option buys. In short: on 64-bit
/// Linux jemalloc defaults `retain` to true, which fragments the address space
/// until `mmap` returns `ENOMEM` and the process aborts with RSS nowhere near
/// any limit. `iter-files` and a long `scan` hit that the same way a worker
/// does, so the CLI needs the tuning too.
///
/// Runtime configuration still wins: jemalloc applies its compiled-in string
/// first, then `/etc/malloc.conf`, then the environment, with later sources
/// overriding earlier ones per key. The environment variable is
/// `_RJEM_MALLOC_CONF` — `tikv-jemallocator` builds jemalloc with the `_rjem_`
/// prefix, so plain `MALLOC_CONF` is silently ignored.
#[cfg(all(
    unix,
    feature = "jemalloc",
    not(feature = "memprofile-win"),
    not(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris",
        target_arch = "arm",
    ))
))]
mod jemalloc {
    /// Use the Rust heap for parser nodes too. With libc on Linux, worker
    /// arenas retain the largest trees alongside the regex and rules heap.
    pub(super) fn configure_tree_sitter() {
        use std::ffi::c_void;
        fn checked(ptr: *mut c_void, nonempty: bool) -> *mut c_void {
            if ptr.is_null() && nonempty {
                std::process::abort();
            }
            ptr
        }
        unsafe extern "C" fn malloc(size: usize) -> *mut c_void {
            // SAFETY: malloc takes a byte count and has no pointer preconditions.
            let ptr = unsafe { tikv_jemalloc_sys::malloc(size) };
            checked(ptr, size != 0)
        }
        unsafe extern "C" fn calloc(count: usize, size: usize) -> *mut c_void {
            // SAFETY: calloc takes two sizes and checks their product for overflow.
            let ptr = unsafe { tikv_jemalloc_sys::calloc(count, size) };
            checked(ptr, count != 0 && size != 0)
        }
        unsafe extern "C" fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
            // SAFETY: tree-sitter passes null or a live allocation from these jemalloc callbacks.
            let ptr = unsafe { tikv_jemalloc_sys::realloc(ptr, size) };
            checked(ptr, size != 0)
        }
        // SAFETY: called at process startup before any tree-sitter object or
        // worker exists. All callbacks use jemalloc's aligned C allocator.
        unsafe {
            tree_sitter::set_allocator(Some(tree_sitter::Allocator {
                malloc,
                calloc,
                realloc,
                free: tikv_jemalloc_sys::free,
            }));
        }
    }

    #[global_allocator]
    static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

    /// A `Sync` wrapper so a raw `*const c_char` can live in a static;
    /// jemalloc reads the pointer, it is never written after link time.
    #[repr(transparent)]
    struct SyncPtr(*const std::os::raw::c_char);
    // SAFETY: the pointer targets a NUL-terminated 'static CStr and is never
    // mutated, so sharing it across threads is sound.
    unsafe impl Sync for SyncPtr {}

    #[allow(non_upper_case_globals)]
    #[unsafe(no_mangle)]
    static _rjem_malloc_conf: SyncPtr = SyncPtr(cleave::JEMALLOC_CONF.as_ptr());
}

#[cfg(feature = "memprofile-win")]
mod memprofile_win_alloc {
    #[global_allocator]
    static GLOBAL: cleave::mem_profile::CountingAlloc = cleave::mem_profile::CountingAlloc;
}

mod cli_bootstrap;
mod cli_dispatch;

use anyhow::Result;
// Only the `#[cfg(unix)]` SIGUSR1 backtrace thread calls `.context()`, so on
// Windows this import is unused — and `unused_imports = "deny"` makes that a
// build failure rather than a warning. That is what kept Windows binaries out
// of every release through 2.7.1.
#[cfg(unix)]
use anyhow::Context;
use clap::Parser;
use cleave::cli;
#[cfg(feature = "deadlock-detection")]
use cli_bootstrap::start_deadlock_detector;
use cli_bootstrap::{
    apply_runtime_overrides, configure_rayon_thread_pool, init_logging, log_exit_summary,
    log_startup, print_version_banner, start_memory_logger,
};
use cli_dispatch::{build_dispatch_context, dispatch_command, write_output};

/// Largest archive member kept in memory during archive analysis; larger
/// members are written to temp files.
const MAX_MEMORY_FILE_SIZE: u64 = 100 * 1024 * 1024;

/// Largest file a directory scan analyzes; larger files are skipped. Sized to
/// admit full OS images (ISO/UDF, DMG).
const MAX_SCAN_FILE_SIZE: u64 = 20480 * 1024 * 1024;

fn main() -> std::process::ExitCode {
    #[cfg(all(
        unix,
        feature = "jemalloc",
        not(feature = "memprofile-win"),
        not(any(
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "illumos",
            target_os = "solaris",
            target_arch = "arm"
        ))
    ))]
    jemalloc::configure_tree_sitter();
    // cleave owns its terminal: waits show as one transient status line.
    cleave::progress::enable();
    cleave::enable_cli_fast_exit();
    let result = run();
    cleave::flush_analysis_cache();
    match result {
        Ok(()) => {
            if cleave::cli_fast_exit_enabled() {
                use std::io::Write;
                let _ = std::io::stdout().flush();
                let _ = std::io::stderr().flush();
                std::process::exit(0);
            }
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            let rendered = format!("Error: {error:#}\n");
            eprint!("{}", cleave::output::sanitize_terminal_output(&rendered));
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    // Self-debugging hooks are opt-in with `CLEAVE_DEBUG_BACKTRACE=1`: they let
    // any same-user process ptrace this one and make SIGUSR1 run lldb/gdb from
    // `PATH`. A tool that reads hostile files should not weaken its own process
    // isolation by default.
    #[cfg(unix)]
    let debug_backtraces = cleave::env::flag("CLEAVE_DEBUG_BACKTRACE");

    // Block SIGUSR1 process-wide before spawning any threads so they all inherit
    // the blocked mask. With backtraces enabled the sigusr1 thread below consumes
    // it via sigwait; without, a stray SIGUSR1 stays pending instead of taking
    // its default action, which is to terminate the process.
    #[cfg(unix)]
    // SAFETY: `sigset_t` is plain data, so a zeroed value is valid and
    // `sigemptyset` initializes it; every pointer is to this local or null.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGUSR1);
        libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
    }
    // Allow a forked debugger to ptrace us under yama.ptrace_scope=1.
    #[cfg(target_os = "linux")]
    if debug_backtraces {
        // SAFETY: `prctl(PR_SET_PTRACER, ...)` takes integers and touches no memory of ours.
        unsafe {
            libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
        }
    }

    let args = cli::Args::parse();

    // Offline rendering must not initialize analysis, update rules, or touch
    // the original sample. Keep this before all analysis bootstrap work.
    if let Some(cli::Command::Render { args: render_args }) = &args.command {
        let format = args.format();
        let rendered = cleave::report_input::run(render_args, |loaded| {
            let report = &loaded.report;
            match format {
                cli::OutputFormat::Json => {
                    // Preserve an existing profile: omitted facts cannot be restored.
                    let facts = if loaded.fact_profile.is_some() {
                        cleave::types::Facts::Full
                    } else {
                        cleave::types::Facts::Model
                    };
                    let mut compact = cleave::types::compact_from_files(&report.files, facts);
                    if loaded.fact_profile.is_some() {
                        compact.fp.clone_from(&loaded.fact_profile);
                    }
                    compact.traits_version.clone_from(&loaded.traits_version);
                    compact.fetched.clone_from(&loaded.fetched);
                    Ok(serde_json::to_string(&compact)? + "\n")
                }
                cli::OutputFormat::Annotate => Ok(cleave::output::format_context(
                    report,
                    &cleave::output::TinyOpts::terminal(),
                )),
                cli::OutputFormat::Index => Ok(cleave::output::format_index(report)),
            }
        })?;
        return write_output(&rendered, args.output, format);
    }

    // CLI scans run on rayon with no tokio runtime, so tokio::signal isn't
    // available. Install a libc signal handler that flips a global
    // cancellation flag on SIGINT/SIGTERM so long scans drain cleanly on
    // Ctrl-C (second Ctrl-C forces exit).
    cli_bootstrap::install_signal_handlers();

    // Dump all thread backtraces on SIGUSR1 (Linux equivalent of BSD SIGINFO / Ctrl-T).
    // Attaches lldb/gdb to ourselves so every thread is reported with symbols.
    #[cfg(unix)]
    if debug_backtraces {
        std::thread::Builder::new()
            .name("sigusr1".into())
            .spawn(|| {
                use std::io::Write;
                use std::process::{Command, Stdio};
                // SAFETY: `sigset_t` is plain data, so a zeroed value is valid.
                let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
                // SAFETY: both calls write only to the local `mask`.
                unsafe {
                    libc::sigemptyset(&mut mask);
                    libc::sigaddset(&mut mask, libc::SIGUSR1);
                }
                loop {
                    let mut sig: libc::c_int = 0;
                    // SAFETY: `sigwait` reads the local `mask` and writes the local `sig`.
                    if unsafe { libc::sigwait(&mask, &mut sig) } != 0 {
                        continue;
                    }
                    let pid = std::process::id().to_string();
                    let _ = writeln!(
                        std::io::stderr(),
                        "\n--- SIGUSR1 all-thread backtrace (pid {pid}) ---"
                    );
                    // Resolved to absolute paths, never searched for on a
                    // PATH that may name the working directory.
                    let lldb_ok = cleave::tool_resolution::resolve("lldb").is_some_and(|lldb| {
                        Command::new(lldb)
                            .args([
                                "--batch",
                                "-p",
                                &pid,
                                "-o",
                                "thread backtrace all",
                                "-o",
                                "detach",
                                "-o",
                                "quit",
                            ])
                            .stdout(Stdio::inherit())
                            .stderr(Stdio::inherit())
                            .status()
                            .is_ok_and(|s| s.success())
                    });
                    if !lldb_ok && let Some(gdb) = cleave::tool_resolution::resolve("gdb") {
                        let _ = Command::new(gdb)
                            .args([
                                "-batch",
                                "-nx",
                                "-p",
                                &pid,
                                "-ex",
                                "thread apply all bt",
                                "-ex",
                                "detach",
                                "-ex",
                                "quit",
                            ])
                            .stdout(Stdio::inherit())
                            .stderr(Stdio::inherit())
                            .status();
                    }
                    let _ = writeln!(std::io::stderr(), "--- end backtrace ---\n");
                }
            })
            .context("failed to spawn SIGUSR1 thread")?;
    }

    // Facts always returns JSON, even without --format. Applying the terminal
    // sanitizer to it replaces raw DEL/C1/bidi characters with non-JSON \u{...}
    // escapes and corrupts the authoring data stream.
    let chosen_format = args.chosen_format();
    let format = if matches!(args.command, Some(cli::Command::Facts { .. })) {
        cli::OutputFormat::Json
    } else {
        chosen_format.unwrap_or(cli::OutputFormat::Index)
    };
    // Only an analysis that fell back to the index view earns the --annotate
    // tip; anyone who picked a format already knows the choices.
    let suggest_annotate = chosen_format.is_none()
        && args.output.is_none()
        && matches!(args.command, None | Some(cli::Command::Analyze { .. }));
    // `cleave validate` is meant to print a single summary line on success, so
    // suppress the global `warn` tracing floor (e.g. goblin's benign fat-Mach-O
    // offset warnings on testdata fixtures) unless `--verbose` is requested.
    let is_validate_command = matches!(args.command, Some(cli::Command::Validate { .. }));

    init_logging(args.verbose, is_validate_command);
    log_startup(args.verbose);

    // Limit concurrency to reduce peak RSS (especially during archive analysis).
    // Configured via rayon::ThreadPoolBuilder in cli_bootstrap.
    configure_rayon_thread_pool(is_validate_command);

    #[cfg(feature = "deadlock-detection")]
    start_deadlock_detector();

    let disabled = args.disabled_components();
    apply_runtime_overrides(args.traits_dir.as_deref());
    if let Some(dir) = args.leaves_dir.clone() {
        cleave::leaves::set_sink(dir);
    }
    // The rule feed: `--feed`, else the best the login opens. A named paid
    // feed with no login is asked for one here, once, rather than by
    // whichever rules download would otherwise need it first. `cleave login`
    // logs in itself, and loads no rules.
    cleave::feed::resolve(args.feed)?;
    // Local rule tools (pack, list, …) and `login` neither sign in nor
    // install a feed; an update loads no rules before it installs new ones.
    let is_login = matches!(&args.command, Some(cli::Command::Login))
        || matches!(&args.command, Some(cli::Command::Rules { action }) if action.is_local());
    let is_update = matches!(
        &args.command,
        Some(
            cli::Command::UpdateRules { .. }
                | cli::Command::Rules {
                    action: cli::RulesAction::Update { .. }
                }
        )
    );
    if !is_login {
        cleave::rule_update::sign_in()?;
    }
    // `cleave validate` defaults to deterministic scoring with YARA disabled;
    // explicitly enabled fixtures load it lazily.
    // Skip the ~4 s (release) / ~18 s (debug) compile of 14 k+ inline YARA
    // rules that the prefetch triggers. Trait-structure validation doesn't
    // require YARA to have compiled either — mapper loading is independent.
    // The prefetch would also install a missing feed, which `cleave login`
    // must not do.
    // A one-file analysis loads YARA beside its rules instead (see
    // `shared_resources::engine_for_options_overlapped`): prefetching here
    // made the rules wait for it, ~0.2 s on a first run.
    let one_file = match &args.command {
        None => is_one_file(&args.paths),
        Some(cli::Command::Analyze { targets }) => is_one_file(targets),
        _ => false,
    };
    if !disabled.yara && !is_validate_command && !is_login && !is_update && !one_file {
        cleave::prefetch_yara_engine(!disabled.third_party);
    }
    // `Version` prints its own banner, and `login` reports the plan itself;
    // `Validate` emits a single summary line and stays terse on success.
    // `iter-files` is JSONL for a pipeline whatever the format, and a banner
    // ahead of its first record breaks every reader of it.
    if !matches!(
        args.command,
        Some(
            cli::Command::Version
                | cli::Command::Validate { .. }
                | cli::Command::Login
                | cli::Command::Rules { .. }
                | cli::Command::IterFiles { .. }
        )
    ) {
        print_version_banner(format);
    }

    // Interactive runs get a once-a-day, zero-telemetry update notice.
    cleave::update_check::maybe_notify();

    let zip_passwords = args.archive_passwords();
    let _memory_logger = start_memory_logger(args.verbose);
    cleave::memory_tracker::log_startup_diagnostics();

    let output_path = args.output.clone();
    let dispatch_ctx = build_dispatch_context(&cli_dispatch::DispatchOptions {
        format: &format,
        disabled: &disabled,
        zip_passwords: &zip_passwords,
        platforms: &[cleave::Platform::All],
        slow_rule_ms: args.slow_rule_ms,
        output_path: output_path.as_deref(),
        max_memory_file_size: MAX_MEMORY_FILE_SIZE,
        max_scan_file_size: MAX_SCAN_FILE_SIZE,
        min_crit: args.min_crit,
        min_file_crit: args.min_file_crit,
        facts: cleave::types::Facts::Model,
        all_files: args.all_files,
    });

    let Some(result) = dispatch_command(args, &dispatch_ctx)? else {
        return Ok(());
    };

    write_output(&result, output_path, format)?;
    if suggest_annotate {
        cleave::tip::maybe_suggest_annotate();
    }
    log_exit_summary();
    Ok(())
}

/// Whether `paths` names exactly one regular file: an analysis of it takes
/// the one-file path, not a scan.
fn is_one_file(paths: &[String]) -> bool {
    matches!(paths, [path] if path != "-" && std::path::Path::new(path).is_file())
}
