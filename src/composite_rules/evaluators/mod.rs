//! Condition evaluators for composite rules.
//!
//! This module contains evaluation functions for different condition types:
//! - **symbol_string**: Symbol and string matching (imports, exports, strings, decoded content)
//! - **binary**: Binary analysis (sections, imports, syscalls)
//! - **ast**: AST pattern and query evaluation for source code
//! - **metrics**: Metric-based thresholds (code metrics, binary metrics)
//! - **yara**: YARA rules and hex patterns
//! - **misc**: Miscellaneous evaluators (structure, traits, filesize)
//!
//! ## Performance Optimizations
//! - Regex patterns are cached globally to avoid recompilation
//! - YARA scanners are cached thread-locally for ~5x speedup
//! - Hex pattern matching uses atom extraction for efficient searching

// Re-export all evaluator modules
pub(crate) mod ast;
mod ast_comment_view;
mod ast_gate;
mod atom_extract;
mod byte_rank;
pub(crate) use ast_gate::{NodeTextIndex, indexed_kind};
pub(crate) mod binary;
pub(crate) mod kv;
pub(crate) mod metrics;
pub(crate) mod misc;
pub(crate) use misc::{path_basename, path_dirname};
mod regex_cache;
pub(crate) mod symbol_string;
mod window;
pub(crate) mod yara;

pub(crate) use ast::*;
pub(crate) use atom_extract::*;
pub(crate) use binary::*;
pub(crate) use kv::*;
pub(crate) use metrics::*;
pub(crate) use misc::*;
pub use regex_cache::clear_regex_caches;
pub(crate) use regex_cache::*;
pub(crate) use symbol_string::*;
pub(crate) use window::*;
pub(crate) use yara::*;

#[cfg(test)]
use atom_extract::{
    parse_hir_like_engine, requires_non_ascii_parsed, text_cannot_require_non_ascii,
};
#[cfg(test)]
use window::{
    MAX_WINDOW_RADIUS, UNBOUNDED_WS_CAP, hir_can_match_newline, look_info, merge_spans,
    unbounded_reps_are_line_local, window_shape,
};

// Test modules
#[cfg(test)]
mod ast_comment_view_tests;
#[cfg(test)]
mod ast_tests;
#[cfg(test)]
mod binary_tests;
#[cfg(test)]
mod kv_tests;
#[cfg(test)]
mod metrics_tests;
#[cfg(test)]
mod misc_tests;
#[cfg(test)]
mod symbol_string_tests;
#[cfg(test)]
mod yara_tests;

// =============================================================================
// Shared Utilities
// =============================================================================

/// A scanner for an inline rule, bounded like the engine's own: a scan that
/// runs past the timeout fails instead of stalling the analysis.
#[must_use]
pub(crate) fn inline_scanner(rules: &yara_x::Rules) -> yara_x::Scanner<'_> {
    let mut scanner = yara_x::Scanner::new(rules);
    scanner.set_timeout(crate::yara_engine::SCAN_TIMEOUT);
    scanner.max_matches_per_pattern(crate::yara_engine::MAX_SCANNER_PATTERN_MATCHES);
    scanner
}

/// Borrow `binary_data[range]` as a UTF-8 `str` with **zero copy** when the
/// bytes are valid UTF-8 (the common case for source/text), allocating only for
/// genuinely invalid UTF-8 (lossy replacement, rare for raw-matched content).
///
/// This keeps a **single copy of the file in memory** — the raw bytes — instead
/// of also materializing an owned UTF-8 duplicate (and previously caching up to
/// 32 such duplicates per thread). `std::str::from_utf8` validation is SIMD-fast
/// and re-run per call; the borrow avoids the allocation that dominated peak RSS
/// on large files.
#[must_use]
pub(crate) fn utf8_view(binary_data: &[u8], range: (usize, usize)) -> std::borrow::Cow<'_, str> {
    let slice = &binary_data[range.0..range.1];
    match std::str::from_utf8(slice) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => std::borrow::Cow::Owned(String::from_utf8_lossy(slice).into_owned()),
    }
}

/// Reset per-file thread-local state between files.
///
/// Called once per file/archive member on the current thread (so under rayon it
/// must run inside the parallel context). Today this just clears the IP
/// validator's current-file id; it is intentionally cheap.
///
/// Does NOT touch the thread-local YARA scanner cache. That cache is a bounded
/// `LruCache` whose `Rules` live for the whole process, so its scanners never go
/// stale and it cannot grow past its bound. Clearing it per member forced a full
/// `Scanner::new()` (a wasmtime VM instantiation over ~500 rules) on the next
/// member and dominated archive scan time — the same mistake the AST query cache
/// note below records. Keep the scanners warm.
///
/// Does NOT touch the process-wide AST query cache. Those `tree_sitter::Query`
/// entries are keyed by `(FileType, query_str)` and never become stale — wiping
/// them between archive members forced every rayon worker to recompile the
/// same queries on the next member, which was the dominant hotspot after the
/// symbol-batch/UTF-8 experiments.
///
/// Does NOT touch the process-global regex caches — those are shared across all
/// threads and clearing them here would invalidate other workers' entries. Use
/// `clear_regex_caches()` from a single thread when memory pressure demands it.
pub fn clear_thread_local_caches() {
    crate::ip_validator::clear_cache();
}

/// Truncate evidence string to max length for display.
#[must_use]
pub(crate) fn truncate_evidence(s: &str, max_len: usize) -> String {
    // Stop at the first char past the limit instead of counting every char:
    // callers hand this whole AST node spans (5 MB on a JSFuck bundle), and a
    // full count per node was 19% of that file's main-thread time.
    match s.char_indices().nth(max_len) {
        None => s.to_string(),
        Some((end, _)) => format!("{}...", &s[..end]),
    }
}

/// Render evidence for a substring match inside a containing string.
///
/// When the containing string is short, return it as-is. Otherwise return a
/// window of `context` chars on each side of the match, with leading/trailing
/// `…` to mark truncation. Byte offsets are snapped to UTF-8 char boundaries.
#[must_use]
pub(crate) fn match_window(
    source: &str,
    mat_start: usize,
    mat_end: usize,
    context: usize,
) -> String {
    // Short enough to show in full — no windowing needed. `nth` stops at the
    // limit instead of counting every char of a multi-megabyte source.
    if source.chars().nth(context * 2 + 40).is_none() {
        return source.to_string();
    }

    // Snap match bounds to char boundaries (Aho-Corasick gives byte offsets).
    let mut start = mat_start.min(source.len());
    while start > 0 && !source.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = mat_end.min(source.len());
    while end < source.len() && !source.is_char_boundary(end) {
        end += 1;
    }

    // Walk back `context` chars from the match start.
    let prefix_start = source[..start]
        .char_indices()
        .rev()
        .take(context)
        .last()
        .map(|(i, _)| i)
        .unwrap_or(start);
    let prefix_truncated = prefix_start > 0;

    // Walk forward `context` chars past the match end.
    let suffix_end = source[end..]
        .char_indices()
        .nth(context)
        .map(|(i, _)| end + i)
        .unwrap_or(source.len());
    let suffix_truncated = suffix_end < source.len();

    let mut out = String::with_capacity(suffix_end - prefix_start + 6);
    if prefix_truncated {
        out.push('…');
    }
    out.push_str(&source[prefix_start..suffix_end]);
    if suffix_truncated {
        out.push('…');
    }
    out
}

/// What a content condition matches: its `exact`/`substr`/`regex`/`word`
/// pattern as the rule wrote it, optionally case-insensitive. It borrows the
/// rule's own strings, so building one per evaluation copies nothing.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TextPattern<'a> {
    pub exact: Option<&'a String>,
    pub substr: Option<&'a String>,
    pub regex: Option<&'a String>,
    pub word: Option<&'a String>,
    pub case_insensitive: bool,
}

/// Parameters for location-constrained content evaluation.
#[derive(Debug, Clone, Default)]
pub(crate) struct ContentLocationParams {
    /// Binary section name constraint (e.g., ".text", "TEXT")
    pub section: Option<String>,
    /// Absolute file offset constraint (negative = from end of file)
    pub offset: Option<i64>,
    /// Absolute file offset range [start, end)
    pub offset_range: Option<(i64, Option<i64>)>,
    /// Offset relative to the section start
    pub section_offset: Option<i64>,
    /// Offset range relative to the section start
    pub section_offset_range: Option<(i64, Option<i64>)>,
    /// Architecture clamp range for fat/universal binaries.
    /// When set, the search is restricted to this byte range.
    pub arch_clamp: Option<(usize, usize)>,
}

/// Resolve the effective byte range for content search based on location constraints.
/// Returns (start, end) as absolute offsets into binary data.
/// When `arch_clamp` is set (fat/universal binaries), the result is intersected
/// with the architecture's byte range to prevent cross-slice false positives.
#[must_use]
pub(crate) fn resolve_effective_range<'a>(
    location: &ContentLocationParams,
    ctx: &crate::composite_rules::context::EvaluationContext<'a>,
) -> (usize, usize) {
    let file_size = ctx.binary_data.len();

    // Compute base range from location constraints
    let (base_start, base_end) = if location.section.is_none()
        && location.offset.is_none()
        && location.offset_range.is_none()
        && location.section_offset.is_none()
        && location.section_offset_range.is_none()
    {
        (0, file_size)
    } else if let Some(section_map) = ctx.section_map {
        if let Some((start, end)) = section_map.resolve_range(
            location.section.as_deref(),
            location.offset,
            location.offset_range,
            location.section_offset,
            location.section_offset_range,
        ) {
            (start as usize, end as usize)
        } else if location.section.is_some()
            || location.section_offset.is_some()
            || location.section_offset_range.is_some()
        {
            resolve_report_section_constraints(location, &ctx.report.sections)
        } else {
            resolve_offset_constraints(location, file_size)
        }
    } else if location.section.is_some()
        || location.section_offset.is_some()
        || location.section_offset_range.is_some()
    {
        resolve_report_section_constraints(location, &ctx.report.sections)
    } else {
        resolve_offset_constraints(location, file_size)
    };

    // Apply architecture clamp for fat/universal binaries
    if let Some((clamp_start, clamp_end)) = location.arch_clamp {
        (base_start.max(clamp_start), base_end.min(clamp_end))
    } else {
        (base_start, base_end)
    }
}

fn resolve_report_section_constraints(
    location: &ContentLocationParams,
    sections: &[crate::types::Section],
) -> (usize, usize) {
    let Some(section_name) = location.section.as_deref() else {
        return (0, 0);
    };

    let (base_start, base_end) = if section_name.eq_ignore_ascii_case("any") {
        let start = sections
            .iter()
            .filter_map(|section| section.offset.or(section.address))
            .min();
        let end = sections
            .iter()
            .filter_map(|section| {
                section
                    .offset
                    .or(section.address)
                    .map(|base| base.saturating_add(section.size))
            })
            .max();
        match (start, end) {
            (Some(start), Some(end)) if start < end => (start as usize, end as usize),
            _ => return (0, 0),
        }
    } else {
        let Some(section) = sections.iter().find(|section| {
            crate::composite_rules::section_map::SectionMap::section_matches(
                section.name.as_str(),
                section_name,
            )
        }) else {
            return (0, 0);
        };

        let Some(base_start) = section.offset.or(section.address).map(|v| v as usize) else {
            return (0, 0);
        };
        (base_start, base_start.saturating_add(section.size as usize))
    };

    if let Some(sec_off) = location.section_offset {
        let start = resolve_relative_offset(sec_off, base_start, base_end, false);
        return start
            .map(|start| (start, start.saturating_add(1)))
            .unwrap_or((0, 0));
    }

    if let Some((rel_start, rel_end)) = location.section_offset_range {
        let Some(start) = resolve_relative_offset(rel_start, base_start, base_end, false) else {
            return (0, 0);
        };
        let end = match rel_end {
            Some(rel_end) => {
                let Some(end) = resolve_relative_offset(rel_end, base_start, base_end, true) else {
                    return (0, 0);
                };
                end
            }
            None => base_end,
        };
        return if start < end { (start, end) } else { (0, 0) };
    }

    (base_start, base_end)
}

/// Resolve absolute offset constraints without SectionMap.
fn resolve_offset_constraints(
    location: &ContentLocationParams,
    file_size: usize,
) -> (usize, usize) {
    if location.section.is_some()
        || location.section_offset.is_some()
        || location.section_offset_range.is_some()
    {
        return (0, 0);
    }

    match (location.offset, &location.offset_range) {
        (Some(off), None) => {
            let resolved = if off < 0 {
                (file_size as i64 + off).max(0) as usize
            } else {
                off as usize
            };
            (resolved, (resolved + 1).min(file_size))
        }
        (None, Some((start, end_opt))) => {
            let file_size_i64 = file_size as i64;
            let resolved_start = if *start < 0 {
                (file_size_i64 + *start).max(0) as usize
            } else {
                *start as usize
            };
            let resolved_end = match end_opt {
                Some(end) if *end < 0 => (file_size_i64 + *end).max(0) as usize,
                Some(end) => *end as usize,
                None => file_size,
            };
            (resolved_start, resolved_end)
        }
        _ => (0, file_size),
    }
}

fn resolve_relative_offset(
    offset: i64,
    base_start: usize,
    base_end: usize,
    allow_end: bool,
) -> Option<usize> {
    let base_size = base_end.saturating_sub(base_start);
    let abs_rel_offset = if offset >= 0 {
        offset as usize
    } else {
        base_size.checked_sub(offset.unsigned_abs() as usize)?
    };

    if allow_end {
        (abs_rel_offset <= base_size).then_some(base_start + abs_rel_offset)
    } else if abs_rel_offset < base_size {
        Some(base_start + abs_rel_offset)
    } else {
        None
    }
}

/// Resolve effective range as Option for string offset filtering.
/// Returns None if no location constraints (no filtering needed).
#[must_use]
pub(crate) fn resolve_effective_range_opt<'a>(
    location: &ContentLocationParams,
    ctx: &crate::composite_rules::context::EvaluationContext<'a>,
) -> Option<(u64, u64)> {
    // If no location constraints, return None (no filtering)
    if location.section.is_none()
        && location.offset.is_none()
        && location.offset_range.is_none()
        && location.section_offset.is_none()
        && location.section_offset_range.is_none()
    {
        return None;
    }

    let (start, end) = resolve_effective_range(location, ctx);
    Some((start as u64, end as u64))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod mandatory_atom_set_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod mandatory_atom_set_probe;

#[cfg(test)]
mod window_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod window_shape_probe;
