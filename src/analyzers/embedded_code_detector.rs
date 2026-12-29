//! Embedded Code Detector
//!
//! Analyzes strings extracted by stng to detect and analyze embedded code (both plain and encoded).
//! Detects Python, JavaScript, Shell, and PHP code in strings and re-analyzes them with full
//! AST parsing and capability detection.

use crate::analyzers::{FileType, unified::UnifiedSourceAnalyzer};
use crate::types::Evidence;
use crate::types::binary::StringInfo;
use crate::types::file_analysis::{FileAnalysis, leaf_path};
use crate::types::{Criticality, Finding, FindingKind};
use anyhow::{Context, Result};
use regex::Regex;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

mod heredoc;
mod layers;
#[allow(clippy::wildcard_imports)]
pub(crate) use layers::*;

mod binary_payloads;
#[allow(clippy::wildcard_imports)]
use binary_payloads::*;

/// The most programs taken from one script. A few decoys must not use it up.
const MAX_INTERP_SNIPPETS: usize = 32;

/// The least code worth analyzing by itself.
const MIN_SNIPPET: usize = 8;

fn interpreter_file_type(interp: &str, invocation: &str) -> Option<FileType> {
    match interp {
        "python" | "python3" => Some(FileType::Python),
        "node" | "nodejs" | "deno" | "bun" => Some(FileType::JavaScript),
        "ruby" => Some(FileType::Ruby),
        "perl" => Some(FileType::Perl),
        "php" => Some(FileType::Php),
        "osascript" => {
            if invocation.to_ascii_lowercase().contains("javascript") {
                Some(FileType::JavaScript)
            } else {
                Some(FileType::AppleScript)
            }
        }
        _ => None,
    }
}

/// Matches an interpreter inline-code invocation, capturing the interpreter
/// name, the options up to the one that takes the code, and the opening quote:
/// `python3 -c "..."`, `node -e '...'`, `ruby -rsocket -e "..."`,
/// `perl -MIO::Socket -we '...'`, `php -r '...'`,
/// `osascript -l JavaScript -e '...'`. Returns `None` only if the compiled
/// pattern ever fails — the same fallible-init pattern as the other regex
/// statics in this crate, so library code never `expect()`s.
fn inline_interp_re() -> Option<&'static Regex> {
    static_regex!(
        r#"(?:^|[\s;&|(])(?:/[A-Za-z0-9_./-]+/)?(python3|python|nodejs|node|deno|bun|ruby|perl|php|osascript)(?i:\.exe)?((?:\s+-[dIl]\s+[A-Za-z0-9_./=-]{1,64}|\s+['"]?-[^\s'"`;&|<>()$]{1,64}(?:['"][^\s'"]{0,64})?['"]?){0,8}?\s+(?:--eval|-[0-9A-Za-z]{0,15}[cerE]))\s*("|')"#
    )
}

/// Whether `flag`, the last option before a quoted argument, makes `interp`
/// run that argument as source. Single letters bundle, so Perl's `-lane` and
/// Python's `-Ic` end in the letter that takes the code.
fn flag_takes_code(interp: &str, flag: &str) -> bool {
    if let Some(long) = flag.strip_prefix("--") {
        return long == "eval";
    }
    // The letters that take code, and those whose value is the rest of the
    // word (`-MFile`, `-rjson`, `-Werror`), so that its last letter is not an
    // option. `-E` is Perl's `-e` with newer syntax; to Python it is an option.
    let (code, valued): (&[char], &[char]) = match interp {
        "perl" => (&['e', 'E'], &['M', 'm', 'I', 'C']),
        "ruby" => (&['e'], &['r', 'I', 'C', 'W', 'E']),
        "python" | "python3" => (&['c'], &['W', 'X']),
        _ => return matches!(flag, "-c" | "-e" | "-r"),
    };
    flag.strip_prefix('-')
        .is_some_and(|short| short.ends_with(code) && !short.starts_with(valued))
}

/// The most text a quoted argument may span.
const MAX_QUOTED_CODE: usize = 1024 * 1024;

/// Where the shell ends an argument opened with `quote`, as an offset into
/// `rest`: at the next quote not escaped by a backslash inside double quotes
/// or re-opened as `'\\''` or `'"'"'` inside single quotes.
fn closing_quote(rest: &str, quote: char) -> Option<usize> {
    let rest = rest.get(..MAX_QUOTED_CODE).unwrap_or(rest);
    let bytes = rest.as_bytes();
    let mut from = 0;
    while let Some(at) = rest.get(from..)?.find(quote).map(|i| from + i) {
        if quote == '"' && at > 0 && bytes[at - 1] == b'\\' {
            from = at + 1;
            continue;
        }
        let after = rest.get(at + 1..).unwrap_or_default();
        if quote == '\''
            && let Some(escaped) = [r"\''", "\"'\"'"].iter().find(|e| after.starts_with(**e))
        {
            from = at + 1 + escaped.len();
            continue;
        }
        return Some(at);
    }
    None
}

fn line_slice_at(s: &str, pos: usize) -> (&str, usize) {
    match s[pos..].find('\n') {
        Some(rel) => (&s[pos..pos + rel], pos + rel + 1),
        None => (&s[pos..], s.len()),
    }
}

/// The inline code of the first interpreter invocation in the line of `s`
/// starting at `start`, as `(language, offset in s, code)`. The quoted
/// argument may run past the end of that line.
fn extract_inline_on_line<'a>(
    s: &'a str,
    start: usize,
    line: &str,
) -> Option<(FileType, usize, &'a str)> {
    let caps = inline_interp_re()?.captures_iter(line).find(|caps| {
        let flag = caps
            .get(2)
            .and_then(|options| options.as_str().split_ascii_whitespace().last());
        caps.get(1)
            .zip(flag)
            .is_some_and(|(interp, flag)| flag_takes_code(interp.as_str(), flag))
    })?;
    let full = caps.get(0)?.as_str();
    let interp = caps.get(1)?.as_str();
    let quote_m = caps.get(3)?;
    let quote = quote_m.as_str().chars().next()?;
    let open = start + quote_m.end();
    let line_end = start + line.len();
    let rest = line.get(quote_m.end()..)?;
    let close = match rest.rfind(quote) {
        Some(i) if quote != '"' || !rest[..i].ends_with('\\') => open + i,
        // Nothing closes it on this line: the code continues below.
        last => closing_quote(s.get(line_end..)?, quote)
            .map(|i| line_end + i)
            .or_else(|| last.map(|i| open + i))?,
    };
    let code = s.get(open..close)?;
    if code.len() < MIN_SNIPPET {
        return None;
    }
    Some((interpreter_file_type(interp, full)?, open, code))
}

/// Extract all interpreter-dispatched source snippets from a shell-like text:
/// `-c`/`-e`/`-r`/`--eval` arguments, and the programs [`heredoc`] finds
/// (`python3 - <<'PY'`, `cat <<EOF | ruby`, `perl <<< '...'`).
/// Returns `(file_type, byte_offset_in_s, code_slice)`, by the line each is on.
pub(crate) fn extract_interpreter_snippets(s: &str) -> Vec<(FileType, usize, &str)> {
    let mut out = Vec::new();
    let mut script = heredoc::Script::new(s);
    let mut pos = 0;
    while pos < s.len() && out.len() < MAX_INTERP_SNIPPETS {
        let line_start = pos;
        let (raw_line, next_pos) = line_slice_at(s, pos);
        pos = next_pos;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let programs = script.programs_at(line_start);
        if let Some((ft, open, mut code)) = extract_inline_on_line(s, line_start, line) {
            // The last quote on the line may be the heredoc delimiter's.
            if programs.is_some()
                && let Some(quote) = s[..open].chars().next_back()
                && let Some(end) = closing_quote(code, quote)
            {
                code = &code[..end];
            }
            let end = open + code.len();
            // Past this line lies the heredoc's text, not the rest of a quote.
            if programs.is_none() || end <= next_pos {
                out.push((ft, open, code));
                // Code that ran past this line is not searched as shell.
                pos = pos.max(line_slice_at(s, end).1);
            }
        }
        if let Some(programs) = programs {
            pos = programs.resume;
            out.extend(programs.bodies.into_iter().filter_map(|(ft, body)| {
                let start = body.start;
                let code = s.get(body)?;
                (code.trim().len() >= MIN_SNIPPET).then_some((ft, start, code))
            }));
        }
    }
    out.truncate(MAX_INTERP_SNIPPETS);
    out
}

/// Extract the first interpreter inline-code or heredoc invocation from `s`.
/// Returns the language, where the code body starts in `s`, and the body, so
/// the embedded-code detector can name and place it where it lies and analyze
/// it as a real source file — with a clean AST — instead of leaving it as an
/// opaque shell-string argument.
fn extract_inline_interpreter_code(s: &str) -> Option<(FileType, usize, &str)> {
    extract_interpreter_snippets(s).into_iter().next()
}

/// Analyze a single interpreter-extracted snippet as a typed anonymous leaf.
pub(crate) fn analyze_interpreter_snippet(
    parent_path: &str,
    file_type: FileType,
    offset: u64,
    code: &str,
    engine: &crate::Engine,
    depth: u32,
    host_file_type: Option<&FileType>,
    cancelled: Option<&AtomicBool>,
) -> Option<FileAnalysis> {
    let virtual_path = leaf_path(parent_path, file_type.label(), offset);
    if let Some(flag) = cancelled {
        // UnifiedSourceAnalyzer takes Arc<AtomicBool>; callers with an Arc pass it via declared_sources.
        if flag.load(Ordering::Acquire) {
            return None;
        }
    }
    let parent = host_file_type.copied().unwrap_or(FileType::Unknown);
    let mut report = if let Some(analyzer) = UnifiedSourceAnalyzer::for_file_type(&file_type) {
        analyzer
            .with_engine(engine.clone())
            .without_embedded_detection()
            .with_parent(parent, None)
            .analyze_source_as_configured(Path::new(&virtual_path), code)
    } else if matches!(file_type, FileType::SystemdService) {
        super::generic::GenericAnalyzer::new(file_type)
            .with_engine(engine.clone())
            .without_embedded_detection()
            .with_parent(parent, None)
            .analyze_source_as_configured(Path::new(&virtual_path), code)
    } else {
        return None;
    };
    capture_layer_context(&mut report, code.as_bytes(), file_type, engine);
    let (leaf, _) = report.into_leaf(engine, virtual_path, depth, code.as_bytes());
    Some(leaf)
}

/// Maximum nesting depth for decoded strings (prevent infinite recursion)
const MAX_DECODE_DEPTH: usize = 3;

/// Maximum size for individual decoded string (10MB)
const MAX_DECODED_SIZE: usize = 10 * 1024 * 1024;

/// Maximum total decoded bytes per file (50MB)
const MAX_TOTAL_DECODED: usize = 50 * 1024 * 1024;

/// Minimum size for plain strings to analyze (reduce false positives)
const MIN_PLAIN_SIZE: usize = 50;

/// Minimum size for encoded strings to analyze (can be smaller)
const MIN_ENCODED_SIZE: usize = 20;

/// Minimum decoded size for executable payloads embedded as base64.
/// Tiny ELF/PE headers are common in tests and fixtures and are not useful standalone payloads.
const MIN_BASE64_EXECUTABLE_SIZE: usize = 256;

/// Minimum decoded size for compressed payloads embedded as base64.
/// Tiny gzip members are common in source test fixtures and should not spawn nested findings.
const MIN_BASE64_COMPRESSED_SIZE: usize = 160;

/// Maximum number of strings to analyze per file
const MAX_STRINGS_TO_ANALYZE: usize = 100;

/// Maximum entropy for code (compressed data has entropy > 7.5)
const MAX_CODE_ENTROPY: f64 = 7.5;

/// Detect if a string contains code worth analyzing
///
/// Uses stng's classification to identify Python, JavaScript, Shell, or PHP code.
/// For strings extracted by stng, classification is already done (no regex needed).
/// For strings from tree-sitter AST, we classify using stng::classify_string().
/// Returns Some(FileType) if code is detected, None otherwise.
#[must_use]
pub fn detect_language(string_info: &StringInfo, is_encoded: bool) -> Option<FileType> {
    detect_language_with_host(string_info, is_encoded, None)
}

/// Detect the language of embedded code, optionally filtering against the host file type.
/// When the host is known, detections that match syntactically similar languages are
/// suppressed to avoid false positives (e.g., Ruby files misdetected as Python).
#[must_use]
pub fn detect_language_with_host(
    string_info: &StringInfo,
    is_encoded: bool,
    host_file_type: Option<&FileType>,
) -> Option<FileType> {
    detect_language_value(
        &string_info.value,
        string_info.string_type,
        is_encoded,
        host_file_type,
    )
}

fn detect_language_value(
    value: &str,
    string_type: Option<crate::types::binary::StringType>,
    is_encoded: bool,
    host_file_type: Option<&FileType>,
) -> Option<FileType> {
    let result = detect_language_inner(value, &string_type, is_encoded)?;

    if let Some(host) = host_file_type {
        // Suppress false positives from syntactically similar languages.
        if is_sibling_language(host, &result) {
            tracing::debug!(
                "Suppressing {:?} detection in {:?} host (syntactic sibling)",
                result,
                host
            );
            return None;
        }

        // A curly-brace / C-family host (Go, Rust, C/C++, Java, …) shares heavy
        // syntactic overlap with JavaScript/TypeScript — function bodies, braces,
        // and `recv.Method("arg")` call sites. stng's heuristic classifier readily
        // tags the host's *own* plain source as embedded JS, which then runs
        // JavaScript-only traits against, e.g., Go's `db.Exec(`. Suppress that, but
        // only for PLAIN content: an *encoded* JS payload (base64/hex/xor) inside a
        // C-family host is a genuine hidden-payload signal and must still surface.
        if !is_encoded
            && is_curly_brace_family(host)
            && matches!(result, FileType::JavaScript | FileType::TypeScript)
        {
            tracing::debug!(
                "Suppressing plain {:?} detection in {:?} host (C-family self-match)",
                result,
                host
            );
            return None;
        }
    }

    Some(result)
}

/// Languages that share enough syntax to cause false positives in embedded detection.
fn is_sibling_language(host: &FileType, detected: &FileType) -> bool {
    matches!(
        (host, detected),
        (FileType::Ruby, FileType::Python)
            | (FileType::Python, FileType::Ruby)
            | (FileType::Ruby, FileType::Perl)
            | (FileType::Perl, FileType::Ruby)
    )
}

/// Curly-brace / C-family source languages whose syntax overlaps JavaScript and
/// TypeScript enough that the embedded-code detector cannot reliably distinguish the
/// host's own plain source from a genuine embedded JS payload.
fn is_curly_brace_family(file_type: &FileType) -> bool {
    matches!(
        file_type,
        // `FileType::C` covers C, C++, headers, Pascal and asm (see filefacts ext map).
        FileType::C
            | FileType::Go
            | FileType::Rust
            | FileType::Java
            | FileType::CSharp
            | FileType::Swift
            | FileType::Kotlin
            | FileType::Scala
            | FileType::Groovy
            | FileType::Zig
            | FileType::ObjectiveC
    )
}

fn detect_language_inner(
    value: &str,
    kind: &Option<crate::types::binary::StringType>,
    is_encoded: bool,
) -> Option<FileType> {
    // Use stng's classification (either from extraction or by calling classify_string)
    use crate::types::binary::StringType;

    // Check if already classified as code by stng
    match kind {
        Some(StringType::PythonCode) => {
            if should_reject_markup(value, is_encoded) {
                return None;
            }
            return Some(FileType::Python);
        }
        Some(StringType::JavaScriptCode) => {
            if should_reject_markup(value, is_encoded) {
                return None;
            }
            return Some(FileType::JavaScript);
        }
        Some(StringType::PhpCode) => {
            if should_reject_markup(value, is_encoded) {
                return None;
            }
            if !is_probable_php(value, is_encoded) {
                return None;
            }
            return Some(FileType::Php);
        }
        Some(StringType::ShellCmd) if is_real_shell(value) => {
            return Some(FileType::Shell);
        }
        _ => {}
    }

    // Size checks for unclassified strings
    let min_size = if is_encoded {
        MIN_ENCODED_SIZE
    } else {
        MIN_PLAIN_SIZE
    };

    if value.len() < min_size || value.len() > MAX_DECODED_SIZE {
        return None;
    }

    // Check entropy (skip compressed/encrypted data)
    if crate::entropy::shannon(value.as_bytes()) > MAX_CODE_ENTROPY {
        return None;
    }

    // Inline source maps frequently carry original source in base64 comments.
    // Those are packaging metadata, not hidden payloads, and should not generate
    // embedded-code detections for each decoded sourcesContent entry.
    if is_source_map_payload(value) {
        return None;
    }

    // Benign JavaScript color helpers often embed ANSI escapes in template literals.
    // These are decoded unicode-escape strings, but they are not hidden payloads.
    if is_encoded && looks_like_ansi_color_helper(value) {
        return None;
    }

    // If not classified as code by stng yet, classify it now
    let classified_kind = stng::classify_string(value);
    match classified_kind {
        Some(StringType::PythonCode) => {
            if should_reject_markup(value, is_encoded) {
                return None;
            }
            return Some(FileType::Python);
        }
        Some(StringType::JavaScriptCode) => {
            if should_reject_markup(value, is_encoded) {
                return None;
            }
            return Some(FileType::JavaScript);
        }
        Some(StringType::PhpCode) => {
            if should_reject_markup(value, is_encoded) {
                return None;
            }
            if !is_probable_php(value, is_encoded) {
                return None;
            }
            return Some(FileType::Php);
        }
        Some(StringType::ShellCmd) if is_real_shell(value) => {
            return Some(FileType::Shell);
        }
        _ => {}
    }

    None
}

/// Source-map sidecars often contain a complete original file encoded as one
/// Base64 string. Small configuration modules may be valid JavaScript but too
/// declaration-light for stng's general-purpose classifier; keep that content
/// visible when it came from a decoded `.map` member.
fn looks_like_source_map_javascript(value: &str) -> bool {
    let has_declaration = [
        "const ",
        "let ",
        "var ",
        "function ",
        "class ",
        "module.exports",
        "require(",
        "process.env",
    ]
    .iter()
    .any(|marker| value.contains(marker));
    let has_statement_shape =
        value.contains(';') && (value.contains('{') || value.contains('=') || value.contains('('));
    has_declaration && has_statement_shape
}

fn is_source_map_payload(value: &str) -> bool {
    let trimmed = value.trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }

    let markers = [
        "\"version\":3",
        "\"sources\":[",
        "\"mappings\":\"",
        "\"sourcesContent\":[",
    ];

    markers.iter().all(|marker| trimmed.contains(marker))
}

fn is_source_map_string_set(strings: &[StringInfo]) -> bool {
    let mut has_version = false;
    let mut has_sources = false;
    let mut has_mappings = false;
    let mut has_sources_content = false;

    for string_info in strings {
        match string_info.value.as_str() {
            "version" => has_version = true,
            "sources" => has_sources = true,
            "mappings" => has_mappings = true,
            "sourcesContent" => has_sources_content = true,
            _ => {}
        }
    }

    has_version && has_sources && has_mappings && has_sources_content
}

fn should_reject_markup(value: &str, is_encoded: bool) -> bool {
    !is_encoded && looks_like_passive_markup(value)
}

fn looks_like_markup(value: &str) -> bool {
    let trimmed = value.trim_start();

    if !(trimmed.starts_with('<') || trimmed.contains("xmlns=")) {
        return false;
    }

    let markup_markers = [
        "<svg",
        "</svg",
        "<div",
        "</div",
        "<span",
        "</span",
        "<html",
        "</html",
        "<body",
        "</body",
        "<foreignObject",
        "</foreignObject",
        "<xhtml:",
        "xmlns=",
        "xmlns:",
        "<![CDATA[",
    ];

    markup_markers.iter().any(|marker| trimmed.contains(marker))
}

fn looks_like_passive_markup(value: &str) -> bool {
    if !looks_like_markup(value) {
        return false;
    }

    let active_markers = [
        "<script",
        "</script",
        "javascript:",
        "onload=",
        "onerror=",
        "onclick=",
        "onbegin=",
        "href=\"data:",
        "href='data:",
        "xlink:href=\"data:",
        "xlink:href='data:",
        "<?php",
        "<?=",
    ];

    !active_markers.iter().any(|marker| value.contains(marker))
}

fn is_component_source_host(parent_path: &str, host_file_type: Option<&FileType>) -> bool {
    if !matches!(
        host_file_type,
        Some(FileType::JavaScript | FileType::TypeScript | FileType::Html)
    ) {
        return false;
    }

    let host_path = parent_path.split("##").next().unwrap_or(parent_path);
    Path::new(host_path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "svelte" | "vue" | "astro"
            )
        })
}

fn looks_like_component_source_markup(value: &str) -> bool {
    let trimmed = value.trim_start();
    if !(trimmed.starts_with('<') && value.contains('>')) {
        return false;
    }

    let component_markers = [
        "<script",
        "</script",
        "<style",
        "</style",
        "<template",
        "</template",
        "<svelte:",
        "<slot",
        "<div",
        "</div",
        "<span",
        "</span",
        "<button",
        "</button",
        " class=",
        "class=\"",
        "class='",
        "{#if",
        "{#each",
        "{/if}",
        "{/each}",
        "@click=",
        " v-if=",
        " v-for=",
    ];

    component_markers
        .iter()
        .any(|marker| value.contains(marker))
}

fn should_skip_component_source_markup(
    parent_path: &str,
    string_info: &StringInfo,
    host_file_type: Option<&FileType>,
) -> bool {
    string_info.encoding_chain.is_empty()
        && is_component_source_host(parent_path, host_file_type)
        && looks_like_component_source_markup(&string_info.value)
}

fn looks_like_ansi_color_helper(value: &str) -> bool {
    value.contains('\u{1b}')
        && value.contains("colors ?")
        && value.contains("${m}")
        && value.contains(": m")
}

fn looks_like_cli_help_snippet(value: &str) -> bool {
    // A script that names its shell is a script, whatever options it passes.
    if starts_with_shell_shebang(value) {
        return false;
    }
    let long_option_count = value.match_indices("--").count();

    long_option_count >= 2
        && (has_angle_placeholder(value)
            || value.contains("option")
            || value.contains("options")
            || value.contains("curl --help")
            || value.contains("curl --manual")
            || value.contains("Use ")
            || value.contains("Consider ")
            || value.contains("Failed to "))
}

/// `#!/bin/sh`, `#!/usr/bin/env bash`, ...: the first line names a POSIX shell.
fn starts_with_shell_shebang(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("#!") else {
        return false;
    };
    let line = rest.lines().next().unwrap_or("");
    let mut words = line.split_ascii_whitespace();
    let Some(mut program) = words.next().and_then(|path| path.rsplit('/').next()) else {
        return false;
    };
    if program == "env" {
        program = words.find(|word| !word.starts_with('-')).unwrap_or("");
    }
    matches!(
        program,
        "sh" | "bash" | "dash" | "ash" | "ksh" | "zsh" | "busybox"
    )
}

/// A usage placeholder such as `<FILE>` or `<url>`. Heredocs (`<<EOF`) and
/// redirections (`< in`, `2>&1`) are shell syntax, not help text.
fn has_angle_placeholder(value: &str) -> bool {
    value.match_indices('<').any(|(at, _)| {
        let rest = &value[at + 1..];
        rest.starts_with(|c: char| c.is_ascii_alphabetic())
            && rest
                .char_indices()
                .take(41)
                .find(|&(_, c)| matches!(c, '<' | '>' | '\n'))
                .is_some_and(|(_, c)| c == '>')
    })
}

/// Additional heuristic to filter out false positive shell detection (like foreign languages)
fn is_real_shell(value: &str) -> bool {
    // NOTE: shebang (#!) is NOT shell — it's a kernel execve directive.
    // A string starting with #!/usr/bin/env ruby is Ruby, not shell.

    if looks_like_cli_help_snippet(value) {
        return false;
    }

    // Shell syntax that prose does not produce.
    const SYNTAX: &[&str] = &[" | sh", " | bash", "cat <<", "EOF"];
    // Commands that are rare in natural language, but only where a shell
    // would run them: "or chmod +x the file" is an instruction to a reader.
    const COMMANDS: &[&str] = &[
        "sudo ",
        "grep ",
        "curl ",
        "wget ",
        "chmod ",
        "chown ",
        "apt-get ",
        "yum ",
        "systemctl ",
        "service ",
        "export ",
        "unset ",
        "alias ",
        "rm -rf ",
        "mkdir -p ",
        "tail -f ",
    ];

    if SYNTAX.iter().any(|&k| value.contains(k))
        || COMMANDS.iter().any(|&k| has_command_at_position(value, k))
    {
        return true;
    }

    if has_shell_redirection(value) && has_shell_execution_context(value) {
        return true;
    }

    // Check for plausible shell-style variable assignment followed by expansion.
    // Random XOR-decoded noise often contains stray '=' and '$' bytes.
    if has_shell_variable_assignment(value) && has_shell_variable_expansion(value) {
        return true;
    }

    false
}

/// Whether `command` occurs where a shell would execute it: at the start of
/// the string or a line, after a separator, opening quote, substitution or
/// group, or after a word that runs its argument (`sudo`, `nohup`, `-c`).
fn has_command_at_position(value: &str, command: &str) -> bool {
    const RUNNERS: &[&str] = &[
        "sudo", "nohup", "exec", "env", "time", "timeout", "xargs", "then", "do", "else", "-c",
    ];
    value.match_indices(command).any(|(at, _)| {
        let before = value[..at].trim_end_matches([' ', '\t']);
        before.is_empty()
            || before.ends_with(['\n', ';', '&', '|', '(', '{', '`', '\'', '"'])
            || before
                .rsplit(|c: char| c.is_ascii_whitespace())
                .next()
                .is_some_and(|word| RUNNERS.contains(&word))
    })
}

fn has_shell_variable_assignment(value: &str) -> bool {
    value
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')'))
        .filter_map(|token| token.split_once('='))
        .any(|(name, _)| is_shell_identifier(name))
}

fn has_shell_variable_expansion(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }

        if i + 1 >= bytes.len() {
            break;
        }

        if bytes[i + 1] == b'{' {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'}' {
                end += 1;
            }
            if end > start
                && end < bytes.len()
                && std::str::from_utf8(&bytes[start..end])
                    .ok()
                    .is_some_and(is_shell_identifier)
            {
                return true;
            }
            i = end.saturating_add(1);
            continue;
        }

        let mut end = i + 1;
        while end < bytes.len() && is_shell_identifier_char(bytes[end] as char) {
            end += 1;
        }
        if end > i + 1
            && std::str::from_utf8(&bytes[i + 1..end])
                .ok()
                .is_some_and(is_shell_identifier)
        {
            return true;
        }
        i = end;
    }

    false
}

fn has_shell_redirection(value: &str) -> bool {
    value.contains("2>&1") || value.contains("> /dev/null") || value.contains(">/dev/null")
}

fn has_shell_execution_context(value: &str) -> bool {
    let bytes = value.as_bytes();

    for pattern in ["2>&1", "> /dev/null", ">/dev/null"] {
        let mut start = 0;
        while let Some(relative_idx) = value[start..].find(pattern) {
            let idx = start + relative_idx;
            if has_command_before(bytes, idx) {
                return true;
            }
            start = idx + pattern.len();
        }
    }

    value.contains("&&") || value.contains("||") || value.contains("; ")
}

fn has_command_before(bytes: &[u8], marker_idx: usize) -> bool {
    let prefix = &bytes[..marker_idx];
    let end = prefix
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|pos| pos + 1)
        .unwrap_or(0);
    if end == 0 {
        return false;
    }

    let start = prefix[..end]
        .iter()
        .rposition(u8::is_ascii_whitespace)
        .map_or(0, |pos| pos + 1);
    if start >= end {
        return false;
    }

    let Ok(token) = std::str::from_utf8(&prefix[start..end]) else {
        return false;
    };

    is_shell_command_token(token)
}

fn is_shell_command_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }

    let trimmed = token.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')'));
    if trimmed.is_empty() {
        return false;
    }

    if !trimmed.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }

    trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':'))
}

fn is_shell_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(is_shell_identifier_char)
}

fn is_shell_identifier_char(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

fn is_probable_php(value: &str, is_encoded: bool) -> bool {
    let trimmed = value.trim_start();

    if trimmed.starts_with("<?php") || trimmed.starts_with("<?=") {
        return true;
    }

    if !is_encoded {
        return false;
    }

    let markers = [
        "$_GET",
        "$_POST",
        "$_REQUEST",
        "$_COOKIE",
        "$_SERVER",
        "$this->",
        "->",
        "function ",
        "echo ",
        "print ",
        "eval(",
        "base64_decode(",
        "include ",
        "include_once",
        "require ",
        "require_once",
        "phpinfo(",
        "$",
    ];

    markers.iter().any(|marker| value.contains(marker))
}

fn is_top_level_self_detection(
    is_encoded: bool,
    offset: u64,
    file_type: &FileType,
    host_file_type: Option<&FileType>,
) -> bool {
    if is_encoded || offset != 0 {
        return false;
    }
    // The host's identity is its detected type; a name is never used in its
    // place, so with no detected host there is nothing to call self-detection.
    let Some(host_type) = host_file_type else {
        return false;
    };
    *host_type == *file_type
        || is_sibling_language(host_type, file_type)
        || host_type.is_source_code()
}

/// Analyze a string detected as code: the anonymous leaf it becomes, decoded
/// (`host##base64@0x40`, with an `encoding`) or quoted (`host##shell@0x40`).
pub fn analyze_embedded_string(
    parent_path: &str,
    string_info: &StringInfo,
    _string_index: usize,
    engine: &crate::Engine,
    current_depth: usize,
    host_file_type: Option<&FileType>,
) -> Result<FileAnalysis> {
    analyze_embedded_haystack(
        parent_path,
        &string_info.value,
        string_info.offset.unwrap_or(0),
        &string_info.encoding_chain,
        string_info.string_type,
        engine,
        current_depth,
        host_file_type,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn analyze_embedded_haystack(
    parent_path: &str,
    value: &str,
    offset: u64,
    encoding_chain: &[String],
    string_type: Option<crate::types::binary::StringType>,
    engine: &crate::Engine,
    current_depth: usize,
    host_file_type: Option<&FileType>,
    existing_leaves: Option<&FxHashMap<String, (usize, usize)>>,
) -> Result<FileAnalysis> {
    if current_depth >= MAX_DECODE_DEPTH {
        // Encoded code this deep is not analyzed, but it is reported as an
        // incomplete layer: dropping it would let extra encoding layers hide
        // a payload without a trace.
        if encoding_chain.is_empty()
            || detect_language_value(value, string_type, true, host_file_type).is_none()
        {
            anyhow::bail!("Maximum decode depth {} exceeded", MAX_DECODE_DEPTH);
        }
        let mut layer = FileAnalysis::new(
            0,
            leaf_path(parent_path, &encoding_chain.join("+"), offset),
            "unknown".to_string(),
            crate::leaves::digest(value.as_bytes()),
            value.len() as u64,
        );
        layer.depth = (current_depth + 1) as u32;
        layer.encoding = Some(encoding_chain.to_vec());
        layer
            .analysis_gaps
            .record(crate::types::AnalysisGap::EmbeddedSourceIncomplete);
        layer.compute_summary();
        return Ok(layer);
    }

    // Detect language (uses stng classification, no regex needed)
    let t_detect = std::time::Instant::now();
    let is_encoded = !encoding_chain.is_empty();
    // Interpreter inline-code (`python3 -c "<code>"`, `node -e '<code>'`):
    // unwrap to the inner source and analyze THAT as its real language so the
    // AST/metric rules see clean code, not a shell-string argument. Only for
    // plain (un-encoded) strings.
    let inline_code = if is_encoded {
        None
    } else {
        extract_inline_interpreter_code(value)
    };

    // The unwrapped body is the leaf, so it is named and placed where it
    // starts, not where the string holding the command does.
    let (file_type, source_to_analyze, offset) = match inline_code {
        Some((lang, start, code)) => (lang, code, offset.saturating_add(start as u64)),
        None => {
            let ft = detect_language_value(value, string_type, is_encoded, host_file_type)
                .or_else(|| {
                    (is_encoded
                        && parent_path.to_ascii_lowercase().ends_with(".map")
                        && looks_like_source_map_javascript(value))
                    .then_some(FileType::JavaScript)
                })
                .context("No language detected in string")?;
            // Bail before analyzing the host as "embedded". Offset-0 plain
            // source is the host file; `is_source_code` hosts always
            // self-detect. Inline `python3 -c` unwrap above still runs.
            if is_top_level_self_detection(is_encoded, offset, &ft, host_file_type) {
                anyhow::bail!("Top-level source self-detected as embedded code");
            }
            (ft, value, offset)
        }
    };
    let detect_time = t_detect.elapsed();

    // A decoded leaf is named for its decoding, quoted code for its language.
    let kind = if is_encoded {
        encoding_chain.join("+")
    } else {
        file_type.label().to_owned()
    };
    let virtual_path = leaf_path(parent_path, &kind, offset);
    if existing_leaves
        .and_then(|map| map.get(&virtual_path))
        .is_some_and(|&(_, kept_len)| value.len() >= kept_len)
    {
        anyhow::bail!("Shorter unescaped literal already analyzed at leaf path");
    }

    // Create analyzer for detected language; disable embedded detection to prevent recursion.
    let analyzer = UnifiedSourceAnalyzer::for_file_type(&file_type)
        .context("Failed to create analyzer for language")?
        .with_engine(engine.clone())
        .without_embedded_detection()
        .with_parent(
            host_file_type.copied().unwrap_or(FileType::Unknown),
            is_encoded.then(|| encoding_chain.to_vec()),
        );

    // Analyze in-memory.
    //
    // For an interpreter inline-code invocation (`python3 -c "<code>"`) the
    // language is declared by the interpreter token, so force the parse grammar
    // to it: the virtual path carries no usable extension, and plain
    // `analyze_source` would re-detect the stripped body as Unknown and recover
    // no AST — losing every capability of the payload (a `python3 -c` body's
    // `zlib.decompress` / `open(...,'rb')` calls).
    //
    // For heuristically classified plain embedded code (prose, prompts, doc
    // snippets that stng tagged as shell/python) keep the conservative
    // re-detecting path: forcing a grammar there would promote benign text to
    // full capability analysis and surface intent findings on non-code.
    let t_analyze = std::time::Instant::now();
    let virtual_path_ref = Path::new(&virtual_path);
    let report = if inline_code.is_some() {
        analyzer.analyze_source_as_configured(virtual_path_ref, source_to_analyze)
    } else {
        analyzer.analyze_source(virtual_path_ref, source_to_analyze)
    };
    let analyze_time = t_analyze.elapsed();

    if analyze_time.as_millis() > 100 {
        tracing::debug!(
            "embedded_code_detector: Slow analysis - detect: {:?}, analyze: {:?}, lang: {:?}, size: {}",
            detect_time,
            analyze_time,
            file_type,
            value.len()
        );
    }

    let mut report = report;
    // These offsets refer to the snippet, before any decoded location labels.
    capture_layer_context(&mut report, source_to_analyze.as_bytes(), file_type, engine);
    if is_encoded {
        // Prefix evidence locations. The decoded layer renders against its own
        // buffer, so offsets stay local (shift 0); preserve them out of
        // `location` before that string is overwritten by the label.
        for finding in &mut report.findings {
            for evidence in &mut finding.evidence {
                evidence.reanchor_offset(0);
                evidence.location = Some(format!(
                    "decoded:{}:{}",
                    virtual_path,
                    evidence.location.as_deref().unwrap_or("unknown")
                ));
            }
        }
    }
    // Quoted code is a leaf of its own, as a carved binary is: its findings
    // keep their snippet-local locations, and `scope: file` joins them to the
    // host's (`capabilities::mapper::embedded_scope`).
    let (leaf, _) = report.into_leaf(
        engine,
        virtual_path,
        (current_depth + 1) as u32,
        source_to_analyze.as_bytes(),
    );
    Ok(leaf)
}

// ── Base64 binary payload detection ──────────────────────────────────────────

/// Process all strings from a file, analyzing detected code
/// Returns a leaf (FileAnalysis) for each encoded or quoted piece of code.
pub(crate) fn process_all_strings(
    parent_path: &str,
    strings: &[StringInfo],
    engine: &crate::Engine,
    current_depth: usize,
    host_file_type: Option<&FileType>,
    cancelled: Option<&AtomicBool>,
) -> Vec<FileAnalysis> {
    process_all_strings_with_host(
        parent_path,
        strings,
        engine,
        current_depth,
        host_file_type,
        cancelled,
        false,
        None,
    )
}

/// Candidates read side by side in one round of
/// [`process_all_strings_with_host`], once it has kept
/// [`READ_AHEAD_AFTER`] pieces of code one at a time.
const READ_AHEAD: usize = 32;

/// Pieces of code a file must hold before its candidates are read ahead.
/// Most files hold none or one, and their candidates are strings the
/// detectors turn down in microseconds: not worth a second thread.
const READ_AHEAD_AFTER: usize = 4;

/// What the detectors make of one candidate, read apart from the others.
enum Detected<'a> {
    /// A PowerShell `-EncodedCommand` blob, decoded and analyzed.
    PowerShell(FileAnalysis),
    /// A base64-encoded binary: its carrier layer, then the files in it.
    Binary(Vec<FileAnalysis>),
    /// Interpreter invocations in a shell host's text, each still to analyze.
    HostSnippets(Vec<(FileType, usize, &'a str)>),
    /// Code in a language, analyzed, or why it is not.
    Code(Result<FileAnalysis>),
}

/// The detectors of [`process_all_strings_with_host`], and what they are
/// told of the file the candidates come from.
struct Detector<'c> {
    parent_path: &'c str,
    engine: &'c crate::Engine,
    current_depth: usize,
    host_file_type: Option<&'c FileType>,
    skip_powershell_encoded_command: bool,
}

impl Detector<'_> {
    /// [`Self::detect`] for each of `round`, `crew` of them at a time, each
    /// on a pool of its own; `None` for one no thread was to be had for.
    ///
    /// On pools of their own because the caller is the thread its file's
    /// analysis waits on. Waiting in a `join` of its own pool it would take
    /// whatever job is at hand, an embedded binary's analysis among them,
    /// and could not return until that job ends (see
    /// `rayon_nest::SoloPools`).
    fn read_ahead<'a>(
        &self,
        round: &[EmbedCand<'a>],
        leaves: &FxHashMap<String, (usize, usize)>,
        crew: usize,
    ) -> Vec<Option<Option<Detected<'a>>>> {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Mutex, PoisonError};
        let read: Vec<Mutex<Option<Option<Detected<'a>>>>> =
            round.iter().map(|_| Mutex::new(None)).collect();
        let next = AtomicUsize::new(0);
        let depth = self.current_depth + 1;
        std::thread::scope(|scope| {
            for _ in 0..crew {
                let hand_over = || {
                    loop {
                        let at = next.fetch_add(1, Ordering::Relaxed);
                        let (Some(cand), Some(slot)) = (round.get(at), read.get(at)) else {
                            break;
                        };
                        let detected =
                            crate::rayon_nest::on_solo_pool(depth, || self.detect(cand, leaves));
                        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(detected);
                    }
                };
                let spawned = std::thread::Builder::new()
                    .name("snippet-crew".into())
                    .spawn_scoped(scope, hand_over);
                if let Err(error) = spawned {
                    tracing::debug!(%error, "no thread for a snippet crew");
                    break;
                }
            }
        });
        read.into_iter()
            .map(|slot| slot.into_inner().unwrap_or_else(PoisonError::into_inner))
            .collect()
    }

    /// What `cand` is, or `None` for one no detector is tried on. `leaves`
    /// are the leaf paths kept so far, as [`analyze_embedded_haystack`]
    /// takes them: it only saves the analysis of a string the caller would
    /// drop, so a list that is behind changes nothing that is kept.
    fn detect<'a>(
        &self,
        cand: &EmbedCand<'a>,
        leaves: &FxHashMap<String, (usize, usize)>,
    ) -> Option<Detected<'a>> {
        let Self {
            parent_path,
            engine,
            current_depth,
            host_file_type,
            skip_powershell_encoded_command,
        } = *self;
        let value = cand.value();
        let offset = cand.offset();

        // Strings over 1 MB are a performance trap for the heavyweight
        // detectors (full base64 decode + magic walk + recursive
        // analysis). But they're *also* the exact shape a packed
        // dropper takes — Kong-ingress-controller 2024 carried an
        // 11 MB base64-encoded ELF in a single string. Skip
        // unconditionally only when a cheap head-magic check on the
        // string's first ~256 base64 chars rules out a packed binary;
        // otherwise let the full pipeline run.
        const MAX_STRING_SIZE_FOR_DETECTION: usize = 1024 * 1024; // 1MB
        if value.len() > MAX_STRING_SIZE_FOR_DETECTION {
            let magic = match cand.extracted() {
                Some((_, info)) => head_decodes_to_known_magic(info),
                None => head_decodes_to_known_magic_text(value),
            };
            if !magic {
                return None;
            }
        }

        // Benign XML/HTML/SVG template literals often contain namespace URLs and tags that
        // confuse generic code classifiers. Skip passive markup here before any deeper analysis.
        if cand.encoding_chain_empty() && looks_like_passive_markup(value) {
            return None;
        }

        // Component single-file formats (.svelte/.vue/.astro) are parsed by the
        // source analyzer as JS/TS-like hosts, but their own active markup can
        // look like an embedded second language to string classification. Do not
        // promote plain component markup to an embedded-code layer; encoded
        // content inside the component still flows through the payload checks.
        if match cand.extracted() {
            Some((_, info)) => {
                should_skip_component_source_markup(parent_path, info, host_file_type)
            }
            None => {
                is_component_source_host(parent_path, host_file_type)
                    && looks_like_component_source_markup(value)
            }
        } {
            return None;
        }

        // stng `ScriptDecode` fragments (and the full decoded payload, once
        // ingested) are string-matching material. The typed source layer
        // comes from `analyze_script_deobfuscation_layers`, not a second
        // walk of shredded pieces.
        if cand.has_script_encoding() {
            return None;
        }

        // Check for PowerShell -EncodedCommand blobs first
        if !skip_powershell_encoded_command
            && let Some(ps_layer) = detect_powershell_encoded_command(
                parent_path,
                host_file_type.copied().unwrap_or(FileType::Unknown),
                value,
                offset,
                engine,
                current_depth,
            )
        {
            return Some(Detected::PowerShell(ps_layer));
        }

        // Check for base64-encoded binary payloads (PE, ELF, archives).
        // detect_base64_binary returns the carrier-layer FileAnalysis
        // plus any nested files the unified sub-file dispatcher
        // produced from a container payload (tar.gz members,
        // archive contents, sub-sub-files). All entries already
        // carry their final depth.
        let bin_entries = match cand.extracted() {
            Some((_, info)) => {
                detect_base64_binary(parent_path, info, current_depth as u32, engine)
            }
            None => {
                // Host haystack: only copy into a StringInfo if it actually
                // looks like packed base64. Source files almost never do.
                if looks_like_base64(value) {
                    let tmp = StringInfo {
                        value: value.to_string().into(),
                        offset: Some(offset),
                        string_type: None,
                        encoding: "utf-8".to_string(),
                        section: None,
                        encoding_chain: Vec::new(),
                        fragments: None,
                    };
                    detect_base64_binary(parent_path, &tmp, current_depth as u32, engine)
                } else {
                    Vec::new()
                }
            }
        };
        if !bin_entries.is_empty() {
            return Some(Detected::Binary(bin_entries));
        }

        if matches!(cand, EmbedCand::HostPlain(_))
            && matches!(
                host_file_type,
                Some(FileType::Shell | FileType::Batch | FileType::PowerShell)
            )
        {
            let snippets = extract_interpreter_snippets(value);
            if !snippets.is_empty() {
                return Some(Detected::HostSnippets(snippets));
            }
        }

        Some(Detected::Code(analyze_embedded_haystack(
            parent_path,
            value,
            offset,
            cand.encoding_chain(),
            cand.string_type(),
            engine,
            current_depth,
            host_file_type,
            Some(leaves),
        )))
    }
}

/// Document/prose file types whose fenced code blocks are instructional examples
/// (e.g. a markdown README's ```bash apt-get install …``` block), not executable
/// payloads. We do not promote their embedded code to its own typed sublayer —
/// the raw text is still scanned as a plain "mention", but `for:[shell]`/etc.
/// rules must not fire on documentation. Container/markup types that genuinely
/// carry executable payloads in malware (HTML, XML, JSON, plists) are NOT listed.
///
/// `skip_powershell_encoded_command`: unified source analysis already turned
/// stng `deobfuscate_script` payloads into layers; do not re-decode
/// `-EncodedCommand` on those hosts. Binary/generic callers leave this false.
///
/// `host_plain`: borrowed full-file haystack so unified source analysis can
/// still classify the host without copying `content` and `strings` per member.
enum EmbedCand<'a> {
    Extracted(usize, &'a StringInfo),
    HostPlain(&'a str),
}

impl<'a> EmbedCand<'a> {
    fn value(&self) -> &'a str {
        match self {
            Self::Extracted(_, info) => info.value.as_str(),
            Self::HostPlain(value) => value,
        }
    }

    fn offset(&self) -> u64 {
        match self {
            Self::Extracted(_, info) => info.offset.unwrap_or(0),
            Self::HostPlain(_) => 0,
        }
    }

    fn encoding_chain_empty(&self) -> bool {
        match self {
            Self::Extracted(_, info) => info.encoding_chain.is_empty(),
            Self::HostPlain(_) => true,
        }
    }

    fn has_script_encoding(&self) -> bool {
        match self {
            Self::Extracted(_, info) => info.encoding_chain.iter().any(|step| step == "script"),
            Self::HostPlain(_) => false,
        }
    }

    fn extracted(&self) -> Option<(usize, &'a StringInfo)> {
        match *self {
            Self::Extracted(idx, info) => Some((idx, info)),
            Self::HostPlain(_) => None,
        }
    }

    fn encoding_chain(&self) -> &'a [String] {
        match self {
            Self::Extracted(_, info) => &info.encoding_chain,
            Self::HostPlain(_) => &[],
        }
    }

    fn string_type(&self) -> Option<crate::types::binary::StringType> {
        match self {
            Self::Extracted(_, info) => info.string_type,
            Self::HostPlain(_) => None,
        }
    }

    fn score(&self) -> usize {
        let is_code = |kind: Option<crate::types::binary::StringType>| -> bool {
            matches!(
                kind,
                Some(
                    crate::types::binary::StringType::PythonCode
                        | crate::types::binary::StringType::JavaScriptCode
                        | crate::types::binary::StringType::PhpCode
                        | crate::types::binary::StringType::ShellCmd
                        | crate::types::binary::StringType::AppleScript
                )
            )
        };
        match self {
            Self::Extracted(_, info) if is_code(info.string_type) => 1_000_000,
            Self::Extracted(_, info) => info.value.len(),
            Self::HostPlain(value) => value.len(),
        }
    }
}

pub(crate) fn process_all_strings_with_host(
    parent_path: &str,
    strings: &[StringInfo],
    engine: &crate::Engine,
    current_depth: usize,
    host_file_type: Option<&FileType>,
    cancelled: Option<&AtomicBool>,
    skip_powershell_encoded_command: bool,
    host_plain: Option<&str>,
) -> Vec<FileAnalysis> {
    // A JSON source map is data: its keys and sourcesContent never execute.
    // The host type comes from content sniffing, so a script that merely
    // contains these key names is still analyzed.
    if host_file_type == Some(&FileType::Json) && is_source_map_string_set(strings) {
        tracing::debug!(
            "embedded_code_detector: Skipping source map payload strings for {}",
            parent_path
        );
        return Vec::new();
    }

    // A text file consisting entirely of an encoded binary is a carrier,
    // rather than prose containing a quoted example. Decode only that whole
    // file and do not promote other strings from text documents.
    if host_file_type == Some(&FileType::Text) {
        if let Some(value) = host_plain.filter(|value| {
            value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || byte.is_ascii_whitespace()
                    || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
            }) && head_decodes_to_known_magic_text(value)
        }) {
            let info = StringInfo {
                value: value.to_string().into(),
                offset: Some(0),
                string_type: None,
                encoding: "utf-8".to_string(),
                section: None,
                encoding_chain: Vec::new(),
                fragments: None,
            };
            return detect_base64_binary(parent_path, &info, current_depth as u32, engine);
        }
        return Vec::new();
    }

    // Documentation embeds examples; YARA strings are matching predicates;
    // pickle data strings do not execute on their own (executable code/command
    // strings passed to REDUCE/INST/OBJ callables are carved via
    // `filefacts::ParsedFile::embedded_sources` in `declared_sources::append`).
    // Preserve the strings for host-language rules without synthesizing
    // heuristic executable layers.
    if let Some(
        host @ (FileType::Markdown
        | FileType::PkgInfo
        | FileType::Rtf
        | FileType::Yara
        | FileType::Pickle),
    ) = host_file_type
    {
        tracing::debug!(
            "embedded_code_detector: Skipping embedded sublayers for declarative/document type {:?} in {}",
            host,
            parent_path
        );
        return Vec::new();
    }

    let mut layers = Vec::new();
    let mut seen_binary_payloads: FxHashSet<(String, String, String)> = FxHashSet::default();
    // Each leaf path names one file: where its layer sits in `layers`, and
    // the length of the string it was analyzed from.
    let mut leaf_at_path: FxHashMap<String, (usize, usize)> = FxHashMap::default();
    let mut total_analyzed = 0;
    let mut total_bytes = 0;
    let mut detected_count = 0;

    let t_start = std::time::Instant::now();
    let host_len = host_plain.map_or(0, str::len);
    let total_string_bytes: usize = strings.iter().map(|s| s.value.len()).sum::<usize>() + host_len;
    let max_string_len = strings
        .iter()
        .map(|s| s.value.len())
        .chain(host_plain.map(str::len))
        .max()
        .unwrap_or(0);
    tracing::trace!(
        "embedded_code_detector: Processing {} strings (total {} bytes, max {} bytes)",
        strings.len() + usize::from(host_plain.is_some()),
        total_string_bytes,
        max_string_len
    );

    let mut sorted: Vec<EmbedCand<'_>> = strings
        .iter()
        .enumerate()
        .map(|(idx, info)| EmbedCand::Extracted(idx, info))
        .collect();
    if let Some(host) = host_plain {
        sorted.push(EmbedCand::HostPlain(host));
    }
    // Tie-break equal scores by ascending byte length so the shorter unescaped
    // value at a literal offset is analyzed before its longer escaped spelling.
    sorted.sort_by_key(|cand| (std::cmp::Reverse(cand.score()), cand.value().len()));

    let mut detection_attempts = 0;
    let max_detection_attempts = sorted.len().min(256);

    let detector = Detector {
        parent_path,
        engine,
        current_depth,
        host_file_type,
        skip_powershell_encoded_command,
    };
    let mut rest = sorted.as_slice();
    'candidates: while !rest.is_empty() {
        // Each candidate is read apart from the others; only what is kept of
        // it depends on those before it. So once a file has shown it holds
        // several pieces of code, the next ones are read side by side and
        // kept in order: a 148 MB library's 74 snippets, one after another,
        // were 0.6 s on the thread its analysis waits on, and 0.25 s so.
        // Reading ahead costs at most the candidates of one round that a
        // limit then leaves out.
        let crew = if total_analyzed >= READ_AHEAD_AFTER && rest.len() > 1 {
            crate::rayon_nest::solo_crew(READ_AHEAD.min(rest.len()))
        } else {
            0
        };
        let ahead = if crew > 1 {
            READ_AHEAD.min(rest.len())
        } else {
            1
        };
        let (round, later) = rest.split_at(ahead);
        rest = later;
        let mut read = if ahead > 1 {
            detector.read_ahead(round, &leaf_at_path, crew)
        } else {
            Vec::new()
        }
        .into_iter();
        for cand in round {
            if cancelled.is_some_and(|f| f.load(Ordering::Acquire)) {
                break 'candidates;
            }
            if detection_attempts >= max_detection_attempts {
                break 'candidates;
            }

            // Check limits
            if total_analyzed >= MAX_STRINGS_TO_ANALYZE {
                tracing::debug!(
                    "embedded_code_detector: Hit MAX_STRINGS_TO_ANALYZE limit ({} analyzed)",
                    total_analyzed
                );
                break 'candidates;
            }

            if total_bytes >= MAX_TOTAL_DECODED {
                tracing::debug!(
                    "embedded_code_detector: Hit MAX_TOTAL_DECODED limit ({} bytes)",
                    total_bytes
                );
                break 'candidates;
            }

            let detected = match read.next().flatten() {
                Some(read) => read,
                // Not read ahead, or no thread was to be had for it.
                None => detector.detect(cand, &leaf_at_path),
            };
            let Some(detected) = detected else {
                continue;
            };
            let value = cand.value();
            let offset = cand.offset();
            detection_attempts += 1;

            match detected {
                Detected::PowerShell(ps_layer) => {
                    detected_count += 1;
                    total_bytes += value.len();
                    total_analyzed += 1;
                    layers.push(ps_layer);
                }
                Detected::Binary(bin_entries) => {
                    let Some(bin_layer) = bin_entries.first() else {
                        continue;
                    };
                    let payload_key = (
                        bin_layer.file_type.clone(),
                        bin_layer.sha256.clone(),
                        bin_layer
                            .encoding
                            .as_ref()
                            .map(|enc| enc.join("+"))
                            .unwrap_or_default(),
                    );
                    if !seen_binary_payloads.insert(payload_key) {
                        continue;
                    }
                    detected_count += 1;
                    total_bytes += value.len();
                    total_analyzed += 1;
                    layers.extend(bin_entries);
                }
                Detected::HostSnippets(snippets) => {
                    for (lang, start, code) in snippets {
                        if total_analyzed >= MAX_STRINGS_TO_ANALYZE
                            || total_bytes >= MAX_TOTAL_DECODED
                        {
                            break;
                        }
                        if let Some(leaf) = analyze_interpreter_snippet(
                            parent_path,
                            lang,
                            offset.saturating_add(start as u64),
                            code,
                            engine,
                            (current_depth + 1) as u32,
                            host_file_type,
                            cancelled,
                        ) {
                            if leaf_at_path.contains_key(&leaf.path) {
                                continue;
                            }
                            leaf_at_path.insert(leaf.path.clone(), (layers.len(), code.len()));
                            detected_count += 1;
                            total_bytes += code.len();
                            total_analyzed += 1;
                            layers.push(leaf);
                        }
                    }
                }
                Detected::Code(Ok(leaf)) => {
                    // A path names one file, but one string literal arrives twice
                    // at its offset: as spelled, escapes and all, and as the value
                    // the program holds. Decoding escapes only shortens a string,
                    // so the shorter is the value, and it takes the path.
                    match leaf_at_path.get_mut(&leaf.path) {
                        Some((at, kept_len)) => {
                            if value.len() < *kept_len {
                                tracing::trace!(path = %leaf.path, "unescaped literal replaces its spelling");
                                layers[*at] = leaf;
                                *kept_len = value.len();
                            }
                            continue;
                        }
                        None => {
                            leaf_at_path.insert(leaf.path.clone(), (layers.len(), value.len()));
                        }
                    }
                    detected_count += 1;
                    total_bytes += value.len();
                    total_analyzed += 1;
                    layers.push(leaf);
                }
                Detected::Code(Err(error)) => {
                    // Most strings are simply not code; the reason is diagnostic.
                    tracing::trace!(%error, parent_path, offset, "string not analyzed as embedded code");
                }
            }
        }
    }

    tracing::debug!(
        "embedded_code_detector: Processed {} strings in {:?}, detected {} as code, analyzed {}",
        detection_attempts,
        t_start.elapsed(),
        detected_count,
        total_analyzed
    );

    layers
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod variation_selector_tests;
