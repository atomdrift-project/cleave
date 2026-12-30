//! String and symbol prefiltering helpers for trait evaluation.

use crate::capabilities::indexes::StringMatchIndex;
use crate::composite_rules::FileType as RuleFileType;

/// Build the synthetic `StringInfo` entries for the string-match haystack —
/// import and export symbol names surfaced as strings so `type: text`/`string`
/// traits can match them. The caller chains these (cheap, bounded by symbol
/// count) after `report.strings`, which is borrowed by reference rather than
/// deep-copied into the haystack.
fn build_string_pseudo_entries(
    report: &crate::types::AnalysisReport,
) -> Vec<crate::types::StringInfo> {
    let mut all_strings = Vec::with_capacity(report.imports.len() + report.exports.len());
    for imp in &report.imports {
        let offset = imp.offset.as_ref().and_then(|s| {
            let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
            u64::from_str_radix(s, 16).ok()
        });
        all_strings.push(crate::types::StringInfo {
            value: imp.symbol.clone().into(),
            offset,
            encoding: "symbol".to_string(),
            string_type: Some(crate::types::StringType::Import),
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    for exp in &report.exports {
        let offset = exp.offset.as_ref().and_then(|s| {
            let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
            u64::from_str_radix(s, 16).ok()
        });
        all_strings.push(crate::types::StringInfo {
            value: exp.symbol.clone().into(),
            offset,
            encoding: "symbol".to_string(),
            string_type: Some(crate::types::StringType::Export),
            section: None,
            encoding_chain: Vec::new(),
            fragments: None,
        });
    }
    all_strings
}

/// String-index skip sets for one file.
///
/// On source (`uses_raw_text_search`), `source_text_prefiltered` is set only
/// when the raw file was scanned as one haystack. Exact/substr/regex-prefix
/// skips are then sound because `eval_text` searches those same bytes.
/// Cached evidence stays empty on that path — do not take the PE fast path
/// that would emit extracted-string evidence in place of `eval_raw`.
pub(super) struct StringPrefilter {
    pub matched: rustc_hash::FxHashSet<usize>,
    pub evidence: rustc_hash::FxHashMap<usize, Vec<crate::types::Evidence>>,
    pub regex_candidates: rustc_hash::FxHashSet<usize>,
    /// Per regex trait, the `report.strings` indices holding its prefix
    /// literal (see `StringMatchIndex::find_regex_candidate_strings`).
    /// Empty on the raw-source path.
    pub regex_candidate_strings: RegexCandidateStrings,
    pub source_text_prefiltered: bool,
}

/// Candidate string lists for literal-bearing regex `type: text` traits,
/// valid for a `report.strings` of exactly `native_len` entries.
#[derive(Default)]
pub(crate) struct RegexCandidateStrings {
    pub lists: rustc_hash::FxHashMap<usize, Vec<u32>>,
    pub native_len: usize,
}

/// Whether the prefilters of the file `binary_data` are built side by side:
/// from a megabyte, when this thread may hand work to the pool. Below that
/// each is done before a second thread could take another.
pub(super) fn prefilters_side_by_side(binary_data: &[u8]) -> bool {
    binary_data.len() >= 1 << 20 && crate::rayon_nest::inner_work_parallel()
}

pub(super) fn build_string_prefilter(
    index: &StringMatchIndex,
    file_type: &RuleFileType,
    binary_data: &[u8],
    report: &crate::types::AnalysisReport,
) -> StringPrefilter {
    if file_type.uses_raw_text_search_in(report) {
        if let Some((mut matched, regex_candidates)) = index.find_matches_in_raw_source(binary_data)
        {
            let decoded: Vec<&crate::types::StringInfo> = report
                .strings
                .iter()
                .filter(|s| !s.encoding_chain.is_empty())
                .collect();
            if !decoded.is_empty() {
                let (decoded_matched, _) = index.find_matches_with_evidence(&decoded);
                matched.extend(decoded_matched);
            }
            return StringPrefilter {
                matched,
                evidence: rustc_hash::FxHashMap::default(),
                regex_candidates,
                regex_candidate_strings: RegexCandidateStrings::default(),
                source_text_prefiltered: true,
            };
        }
        return StringPrefilter {
            matched: rustc_hash::FxHashSet::default(),
            evidence: rustc_hash::FxHashMap::default(),
            regex_candidates: rustc_hash::FxHashSet::default(),
            regex_candidate_strings: RegexCandidateStrings::default(),
            source_text_prefiltered: false,
        };
    }

    if report.strings.is_empty() && report.imports.is_empty() && report.exports.is_empty() {
        return StringPrefilter {
            matched: rustc_hash::FxHashSet::default(),
            evidence: rustc_hash::FxHashMap::default(),
            regex_candidates: rustc_hash::FxHashSet::default(),
            regex_candidate_strings: RegexCandidateStrings::default(),
            source_text_prefiltered: false,
        };
    }

    let _mp = crate::mem_profile::phase(crate::mem_profile::Phase::Prefilter);
    let t_prefilter = std::time::Instant::now();
    let pseudo_strings = build_string_pseudo_entries(report);
    let all_strings: Vec<&crate::types::StringInfo> =
        report.strings.iter().chain(pseudo_strings.iter()).collect();
    let matches = || {
        if index.has_patterns() {
            index.find_matches_with_evidence(&all_strings)
        } else {
            Default::default()
        }
    };
    let candidates = || {
        let t_lists = std::time::Instant::now();
        let lists = index.find_regex_candidate_strings(&all_strings, report.strings.len());
        (lists, t_lists.elapsed())
    };
    // Two sweeps of the same strings, each into a set of its own.
    let ((matched, evidence), ((regex_candidates, lists), lists_elapsed)) =
        if prefilters_side_by_side(binary_data) {
            rayon::join(matches, candidates)
        } else {
            (matches(), candidates())
        };
    let total_ms = t_prefilter.elapsed().as_millis();
    if total_ms >= 100 {
        tracing::info!(
            strings = all_strings.len(),
            bytes = all_strings.iter().map(|s| s.value.len()).sum::<usize>(),
            lists = lists.len(),
            list_entries = lists.values().map(Vec::len).sum::<usize>(),
            lists_ms = lists_elapsed.as_millis() as u64,
            total_ms = total_ms as u64,
            "slow string prefilter"
        );
    }
    StringPrefilter {
        matched,
        evidence,
        regex_candidates,
        regex_candidate_strings: RegexCandidateStrings {
            lists,
            native_len: report.strings.len(),
        },
        source_text_prefiltered: false,
    }
}

/// Build the symbol-prefilter haystack the `SymbolMatchIndex` runs over to
/// decide which `type: symbol` traits are candidates for evaluation.
///
/// Includes import/export symbol names (binary symbol tables) *and* every
/// source-AST projection filefacts extracted — call targets, member-access
/// chains, bind targets, and identifiers (`Symbol::name()` yields the
/// matchable name for each kind). Without the filefacts names a
/// `kind: member`/`bind`/`identifier` trait could never become a candidate
/// (its literal would never appear in the haystack) and would be silently
/// skipped — the prefilter must see the same facts the evaluators do.
pub(super) fn build_all_symbols<'a>(report: &'a crate::types::AnalysisReport) -> Vec<&'a str> {
    let filefacts_len = report.filefacts.as_ref().map_or(0, |v| v.symbols.len());
    let cap = report.imports.len() + report.exports.len() + report.functions.len() + filefacts_len;
    let mut all = Vec::with_capacity(cap.min(4096));
    let mut seen =
        rustc_hash::FxHashSet::with_capacity_and_hasher(cap.min(4096), rustc_hash::FxBuildHasher);
    let mut push = |sym: &'a str| {
        if !sym.is_empty() && seen.insert(sym) {
            all.push(sym);
        }
    };
    for i in &report.imports {
        push(i.symbol.as_str());
    }
    for e in &report.exports {
        push(e.symbol.as_str());
    }
    // Binary function names come from the typed `report.functions` (the view
    // only mirrors source-AST kinds); source-AST names come from the view.
    for f in &report.functions {
        push(f.name.as_str());
    }
    if let Some(view) = report.filefacts.as_ref() {
        for sym in view.symbols.iter().filter_map(|s| s.name()) {
            push(sym);
        }
        // Provenance predicates also match canonical targets (for example
        // net/http.Post behind a Go import alias). The candidate index must
        // include them or it can discard a rule before its evaluator runs.
        if let Some(flow) = &view.flow {
            for sym in flow
                .values
                .iter()
                .filter_map(|value| value.target.as_deref())
            {
                push(sym);
            }
        }
    }
    all
}

/// Map a symbol name to its file-offset (hex string such as `"0x1234"`),
/// drawn from the report's imports and exports. The symbol-match index works
/// on names alone, so its evidence is anchored back to the symbol's real
/// location via this map (an import's offset is its `.dynstr` name offset; an
/// export's is its `st_value`). Used by `fill_symbol_evidence_locations`.
pub(super) fn build_symbol_offset_map(
    report: &crate::types::AnalysisReport,
) -> rustc_hash::FxHashMap<&str, String> {
    let mut map: rustc_hash::FxHashMap<&str, String> = rustc_hash::FxHashMap::default();
    for i in &report.imports {
        if let Some(off) = i.offset.as_ref() {
            map.entry(i.symbol.as_str()).or_insert_with(|| off.clone());
        }
    }
    for e in &report.exports {
        if let Some(off) = e.offset.as_ref() {
            map.entry(e.symbol.as_str()).or_insert_with(|| off.clone());
        }
    }
    // Function offsets come from the typed `report.functions` — the view no
    // longer mirrors `Function` symbols (see `FilefactsView::retained_symbols`).
    for f in &report.functions {
        if let Some(off) = f.offset.as_ref() {
            map.entry(f.name.as_str()).or_insert_with(|| off.clone());
        }
    }
    if let Some(view) = report.filefacts.as_ref() {
        for symbol in &view.symbols {
            let Some(name) = symbol.name() else {
                continue;
            };
            let offset = match symbol {
                filefacts::Symbol::Import { offset, .. }
                | filefacts::Symbol::Export { offset, .. }
                | filefacts::Symbol::Function { offset, .. }
                | filefacts::Symbol::Call { offset, .. }
                | filefacts::Symbol::Member { offset, .. }
                | filefacts::Symbol::Identifier { offset, .. } => *offset,
                filefacts::Symbol::Bind { offset, .. } => Some(*offset),
                _ => None,
            };
            if let Some(offset) = offset {
                map.entry(name).or_insert_with(|| format!("{:#x}", offset));
            }
        }
    }
    map
}

/// Anchor symbol-index evidence at the matched symbol's file offset.
///
/// The symbol-match index emits evidence whose `value` is the symbol name but
/// with no `location` (it sees names, not offsets). Fill each such item from
/// `offsets`. Callers discard any item that remains unanchored so cached
/// symbol evidence never fabricates a file-start location.
pub(super) fn fill_symbol_evidence_locations(
    evidence: &mut [crate::types::Evidence],
    offsets: &rustc_hash::FxHashMap<&str, String>,
) {
    for ev in evidence.iter_mut() {
        if ev.location.is_none() {
            ev.location = offsets.get(ev.value.as_str()).cloned();
        }
    }
}
