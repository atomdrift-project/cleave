//! Cleave's report-side mirror of filefacts's typed views.
//!
//! Schema v4 (cleave) ships filefacts v6's output verbatim under
//! `filefacts: ...` so downstream consumers can navigate
//! `filefacts.values.pe.signatures[0]` and friends without going through
//! cleave's projection structs.
//!
//! The fields are held as `serde_json::Value` (rather than the strongly
//! typed filefacts structs) because cleave's `AnalysisReport` derives
//! `Deserialize` for its on-disk cache. Even though filefacts v6 now
//! uses `String` (not `&'static str`) for `source` fields and would
//! deserialize cleanly, JSON Values keep cleave's report independent of
//! filefacts version drift — a forward-compatible field that filefacts
//! adds shows up automatically without a cleave rebuild.

use serde::{Deserialize, Serialize};

/// Report-side projection of `filefacts::ParsedFile`'s typed views.
///
/// Built from an `AnalysisContext`
/// via [`FilefactsView::from_ctx`]. Every field is `skip_serializing_if`-elided
/// when empty so binary-only fields don't appear in source-file
/// reports and vice versa.
///
/// The eight-key flat shape mirrors filefacts v6's public output:
/// `values`, `metrics`, `sections`, `symbols`, `text`, `literals`,
/// `errors`. There is no `ast` field — calls / members / binds live
/// inside `symbols` tagged by kind.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilefactsView {
    /// Typed, policy-free value links, independent of the producing format.
    /// None means unavailable, not an empty graph or a clean verdict.
    /// Dropped after member evaluation in compact mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<filefacts::Flow>,
    /// Structural key-value tree (`pe.*`, `elf.*`, `macho.*`, …). Mirrors
    /// `ctx.parsed.values()`. Retained because host-PE detectors read
    /// `pe.signatures[*].subject` and `pe.debug.pdb.path` from it. Small for
    /// source members (no binary tree). Held as filefacts' own view, which
    /// serializes as the bare tree, so a consumer reads it without a copy.
    #[serde(skip_serializing_if = "is_null_or_empty_object", default)]
    pub values: filefacts::Values,
    /// Source-AST symbols only — `Call`, `Member`, `Bind`, `Identifier` —
    /// held as typed `filefacts::Symbol`. These are the four kinds the
    /// `type: symbol, kind: …` evaluators read back from this view (`eval_call`
    /// for `Call`, `eval_symbol_fact` for the rest). `Import`/`Export`/`Function`
    /// are deliberately NOT mirrored here: they already live in the typed
    /// `report.{imports,exports,functions}` fields, and the symbol-match index +
    /// offset map read them from there — so mirroring them was a pure duplicate
    /// of the (often huge) binary symbol table on every analyzed member.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub symbols: Vec<filefacts::Symbol>,
    /// Recoverable parse errors filefacts collected — see
    /// `filefacts::ParseError`. Emitted in compact output.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub errors: Vec<serde_json::Value>,
    /// External references this file's content *declares* — package
    /// dependencies, lockfile pins, `.SRCINFO` `source=` URLs — as parsed by
    /// filefacts. An intrinsic content fact, carried per file (including archive
    /// members) so a downstream composer (scan + fletch) can fetch and scan
    /// them without re-extracting member bytes. Imperative/undeclared discovery
    /// (install-hook `curl|sh`, npm `scripts`) is fletch's job and is not
    /// surfaced here — only what filefacts declares.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub references: Vec<filefacts::Reference>,
    /// Byte spans (`start`, `len`) of source-comment bodies, so text rules can
    /// opt out of matching inside comments (`exclude_comments`). Only spans
    /// whose bytes equal filefacts' recorded comment are kept.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub comment_spans: Vec<(usize, usize)>,
}

impl FilefactsView {
    /// Project an `AnalysisContext`
    /// into the report-side shape.
    ///
    /// Only the fields downstream actually consumes are retained: call/member
    /// symbols (eval + `ff.ct`/`ff.mc`) and parse errors. The former
    /// `values`/`metrics`/`sections`/`literals`/`text` mirrors were dead
    /// weight — `kv`/strings/metrics/sections reach output and the trait
    /// engine through the typed `FileAnalysis` fields, not this view.
    #[must_use]
    pub fn from_ctx(ctx: &crate::analysis_context::AnalysisContext<'_>) -> Self {
        Self::of(ctx, false)
    }

    /// Project a context for a report; `compact` is set when the report will
    /// be folded into compact output.
    ///
    /// Compact files serialize structural values through their flattened `kv`
    /// facts, so retaining the complete native tree there duplicates that data.
    /// Dependency identity/scripts, runtime imports, and Maven coverage gaps
    /// have post-evaluation readers; the remaining fields are still required by the
    /// symbol/flow evaluators and compact reference projection.
    #[must_use]
    pub(crate) fn of(ctx: &crate::analysis_context::AnalysisContext<'_>, compact: bool) -> Self {
        let values = ctx.parsed.values();
        let values = if compact {
            retained_dependency_values(values.as_json()).into()
        } else {
            values.clone()
        };
        Self::from_ctx_with_values(ctx, values)
    }

    fn from_ctx_with_values(
        ctx: &crate::analysis_context::AnalysisContext<'_>,
        values: filefacts::Values,
    ) -> Self {
        let parsed = &ctx.parsed;
        Self {
            flow: parsed.flow().cloned(),
            values,
            symbols: retained_symbols(parsed),
            errors: serialize_to_array(parsed.errors()),
            references: parsed.references().to_vec(),
            comment_spans: comment_spans(ctx),
        }
    }

    /// True when every field is empty. Used by callers that want to
    /// skip attaching a `FilefactsView` to a report when filefacts
    /// produced nothing of substance.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        is_null_or_empty_object(&self.values)
            && self.flow.is_none()
            && self.symbols.is_empty()
            && self.errors.is_empty()
            && self.references.is_empty()
            && self.comment_spans.is_empty()
    }

    /// Release native values with no compact-output reader after evaluation.
    pub(crate) fn retain_compact_values(&mut self) {
        self.values = retained_dependency_values(self.values.as_json()).into();
    }
}

/// Source-comment body spans of a non-executable file. A comment whose
/// recorded text is not its own bytes (a decoded or re-encoded file) is left
/// out rather than masked at the wrong place.
fn comment_spans(ctx: &crate::analysis_context::AnalysisContext<'_>) -> Vec<(usize, usize)> {
    if ctx.parsed.fileid().file_type().is_executable_code() {
        return Vec::new();
    }
    ctx.parsed
        .comments()
        .iter()
        .filter_map(|comment| {
            let start = usize::try_from(comment.offset).ok()?;
            let len = comment.value.len();
            let bytes = ctx.content.get(start..start.checked_add(len)?)?;
            (len > 0 && bytes == comment.value.as_bytes()).then_some((start, len))
        })
        .collect()
}

pub(super) fn retained_dependency_values(tree: &serde_json::Value) -> serde_json::Value {
    let mut npm = serde_json::Map::new();
    for key in ["name", "version", "scripts"] {
        if let Some(value) = tree.get("npm").and_then(|npm| npm.get(key)) {
            npm.insert(key.to_owned(), value.clone());
        }
    }
    let mut retained = serde_json::Map::new();
    // Workspace ownership is needed after compaction to avoid resolving local
    // Yarn packages against unrelated registry records. Retain only a bounded,
    // complete string list; truncated or malformed declarations prove nothing.
    if tree.get("private").and_then(serde_json::Value::as_bool) == Some(true)
        && let Some(workspaces) = tree.get("workspaces").and_then(serde_json::Value::as_array)
        && workspaces.len() <= 512
        && workspaces
            .iter()
            .all(|v| v.as_str().is_some_and(|s| s.len() <= 512))
        && tree
            .get("packageManager")
            .is_none_or(|v| v.as_str().is_some_and(|s| s.len() <= 512))
    {
        retained.insert("private".into(), serde_json::Value::Bool(true));
        // Preserve the manager claim when present so consumers do not
        // mistake an unsupported manager for absence.
        if let Some(manager) = tree.get("packageManager") {
            retained.insert("packageManager".into(), manager.clone());
        }
        retained.insert(
            "workspaces".into(),
            serde_json::Value::Array(workspaces.clone()),
        );
    }
    // Typed references carry resolved declarations; unsupported POM model
    // operations must also survive compact archive reports as coverage gaps.
    if let Some(gaps) = tree.pointer("/jar/pom/dependency_gaps") {
        retained.insert(
            "jar".into(),
            serde_json::json!({"pom":{"dependency_gaps":gaps}}),
        );
    }
    if !npm.is_empty() {
        retained.insert("npm".into(), serde_json::Value::Object(npm));
    }
    // A manifest over filefacts' size cap is left unparsed and says so;
    // discovery reports it as cut off, so padding cannot pass for a
    // manifest that names nothing.
    if let Some(skipped) = tree.pointer("/json/parse/skipped") {
        retained.insert(
            "json".into(),
            serde_json::json!({"parse": {"skipped": skipped}}),
        );
    }
    if let Some(imports) = tree.pointer("/source/js/runtime_imports") {
        retained.insert(
            "source".into(),
            serde_json::json!({"js": {"runtime_imports": imports}}),
        );
    }
    // Fixed Batch program recipes need their complete source after archive or
    // decoded-layer folding. Never retain unrelated source/Batch properties.
    for key in ["command_sites", "command_sites_truncated"] {
        if let Some(value) = tree.pointer(&format!("/source/batch/{key}")) {
            let source = retained
                .entry("source")
                .or_insert_with(|| serde_json::json!({}));
            if let Some(source) = source.as_object_mut() {
                let batch = source
                    .entry("batch")
                    .or_insert_with(|| serde_json::json!({}));
                if let Some(batch) = batch.as_object_mut() {
                    batch.insert(key.to_owned(), value.clone());
                }
            }
        }
    }
    // PE augmentation reads this path after the view is attached so it can
    // derive a high-confidence builder username. Keep it through evaluation;
    // compact folding drops it with the other non-dependency values later.
    if let Some(path) = tree
        .get("pe")
        .and_then(|pe| pe.get("debug"))
        .and_then(|debug| debug.get("pdb"))
        .and_then(|pdb| pdb.get("path"))
    {
        retained.insert(
            "pe".into(),
            serde_json::json!({"debug": {"pdb": {"path": path}}}),
        );
    }
    if retained.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Object(retained)
    }
}

fn is_null_or_empty_object(v: &filefacts::Values) -> bool {
    let v = v.as_json();
    v.is_null() || v.as_object().is_some_and(serde_json::Map::is_empty)
}

/// Retain only the source-AST symbol kinds — `Call`, `Member`, `Bind`,
/// `Identifier` — that the `type: symbol, kind: …` evaluators read back from
/// this view. Python imports and Ruby process-method definitions also have
/// post-fold dependency readers: compact members drop the ordinary import and
/// function vectors. Other Import/Export/Function records are already carried
/// by the report; do not duplicate native symbol tables here.
fn retained_symbols(parsed: &filefacts::ParsedFile<'_>) -> Vec<filefacts::Symbol> {
    retain_symbols(
        parsed.symbols().as_slice(),
        parsed.fileid().file_type().label(),
    )
}

/// Fewest symbols for a table to be read on more than one thread.
const PARALLEL_SYMBOLS: usize = 1 << 16;

/// Those of `all`, the symbols of a file of `file_type`, that
/// [`retained_symbols`] keeps, in their order.
fn retain_symbols(all: &[filefacts::Symbol], file_type: &str) -> Vec<filefacts::Symbol> {
    let retained = |s: &&filefacts::Symbol| {
        matches!(
            s,
            filefacts::Symbol::Call { .. }
                | filefacts::Symbol::Member { .. }
                | filefacts::Symbol::Bind { .. }
                | filefacts::Symbol::Identifier { .. }
        ) || super::core::is_dependency_symbol(s, file_type)
    };
    // The parsed symbols stay live while the report is evaluated. The
    // retained ones are found before any is cloned, so a large filtered
    // table never has to grow alongside the original or retain unused
    // capacity through the rest of analysis.
    //
    // A large native binary's table is its recovered call sites: a 148 MB Go
    // ELF's was 0.3 s here, read once to count and once to clone on the one
    // thread its analysis waited for.
    if all.len() >= PARALLEL_SYMBOLS && crate::rayon_nest::inner_work_parallel() {
        use rayon::prelude::*;
        let kept: Vec<&filefacts::Symbol> = all.par_iter().filter(retained).collect();
        let mut symbols = Vec::new();
        kept.par_iter()
            .map(|&symbol| symbol.clone())
            .collect_into_vec(&mut symbols);
        return symbols;
    }
    let kept = all.iter().filter(retained);
    let count = kept.clone().count();
    let mut symbols = Vec::with_capacity(count);
    if count != 0 {
        symbols.extend(kept.cloned());
    }
    symbols
}

/// Serialize a `#[serde(transparent)] Vec<T>` wrapper (e.g.
/// `filefacts::Sections`) to a `Vec<serde_json::Value>` matching the
/// native JSON shape. Returns an empty Vec if serialization fails
/// or the value isn't an array — neither is expected in practice.
fn serialize_to_array<T: Serialize>(view: &T) -> Vec<serde_json::Value> {
    match serde_json::to_value(view) {
        Ok(serde_json::Value::Array(arr)) => arr,
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn filefacts_view_round_trips_through_serde_json() {
        let view = FilefactsView {
            symbols: vec![filefacts::Symbol::Member {
                path: "window.localStorage".to_string(),
                offset: Some(0),
            }],
            ..Default::default()
        };

        let json_str = serde_json::to_string(&view).expect("serialize");
        let round_tripped: FilefactsView = serde_json::from_str(&json_str).expect("deserialize");
        assert_eq!(round_tripped.symbols.len(), 1);
        assert!(round_tripped.errors.is_empty());
    }

    /// A table large enough to be read on several threads keeps the symbols
    /// a small one would, in the same order.
    #[test]
    fn a_large_symbol_table_keeps_what_a_small_one_would() {
        let symbol = |i: usize| match i % 3 {
            0 => filefacts::Symbol::Identifier {
                name: format!("id{i}"),
                offset: Some(i as u64),
            },
            1 => filefacts::Symbol::Function {
                name: format!("f{i}"),
                offset: None,
                complexity: None,
                callees: Vec::new(),
            },
            _ => filefacts::Symbol::Member {
                path: format!("a.b{i}"),
                offset: None,
            },
        };
        let all: Vec<filefacts::Symbol> = (0..PARALLEL_SYMBOLS + 5).map(symbol).collect();
        let kept = retain_symbols(&all, "elf");
        let expected: Vec<filefacts::Symbol> = all
            .chunks(PARALLEL_SYMBOLS / 4)
            .flat_map(|few| retain_symbols(few, "elf"))
            .collect();
        assert_eq!(kept.len(), all.len() - all.len() / 3);
        assert!(kept == expected);
        assert_eq!(kept.capacity(), kept.len());
    }

    #[test]
    fn compact_values_keep_runtime_imports_without_unrelated_source_values() {
        let tree = serde_json::json!({"source":{"js":{"runtime_imports":[{"specifier":"axios","offset":4}]},"other":"discard"}});
        let retained = retained_dependency_values(&tree);
        assert_eq!(
            retained
                .pointer("/source/js/runtime_imports/0/specifier")
                .and_then(|v| v.as_str()),
            Some("axios")
        );
        assert!(retained.pointer("/source/other").is_none());
    }

    #[test]
    fn compact_values_keep_batch_program_source_and_coverage_after_roundtrip() {
        let tree = serde_json::json!({"source":{"batch":{
            "command_sites":[{"name":"mshta", "text":"mshta https://program.test/a.hta", "offset":0,"name_offset":0,"name_end":5}],
            "command_sites_truncated":true, "unrelated":"discard"}, "other":"discard"}});
        let retained = retained_dependency_values(&tree);
        let view = FilefactsView {
            values: retained.into(),
            ..Default::default()
        };
        let view: FilefactsView =
            serde_json::from_slice(&serde_json::to_vec(&view).unwrap()).unwrap();
        assert_eq!(
            view.values
                .as_json()
                .pointer("/source/batch/command_sites/0/name"),
            Some(&"mshta".into())
        );
        assert_eq!(
            view.values
                .as_json()
                .pointer("/source/batch/command_sites_truncated"),
            Some(&true.into())
        );
        assert!(
            view.values
                .as_json()
                .pointer("/source/batch/unrelated")
                .is_none()
        );
        assert!(view.values.as_json().pointer("/source/other").is_none());
    }

    #[test]
    fn compact_values_preserve_maven_coverage_gaps_without_duplicate_declarations() {
        let mut view = FilefactsView {
            values: serde_json::json!({"jar":{"pom":{
                "group_id":"g", "dependencies":[{"purl":"pkg:maven/g/a@1"}],
                "dependency_gaps":[{"member":"META-INF/maven/g/a/pom.xml","reason":"version unresolved"}]
            }}})
            .into(),
            ..Default::default()
        };
        view.retain_compact_values();
        assert_eq!(
            view.values
                .as_json()
                .pointer("/jar/pom/dependency_gaps/0/reason")
                .and_then(|v| v.as_str()),
            Some("version unresolved")
        );
        assert!(
            view.values
                .as_json()
                .pointer("/jar/pom/dependencies")
                .is_none()
        );
        assert!(view.values.as_json().pointer("/jar/pom/group_id").is_none());
    }

    #[test]
    fn filefacts_view_is_empty_for_default() {
        assert!(FilefactsView::default().is_empty());
    }

    #[test]
    fn filefacts_view_serializes_with_skip_empty() {
        let empty = FilefactsView::default();
        let json_str = serde_json::to_string(&empty).expect("serialize");
        assert_eq!(
            json_str, "{}",
            "default FilefactsView should serialize to an empty object"
        );
    }

    #[test]
    fn filefacts_view_from_ctx_populates_symbols_for_source() {
        let path = std::path::Path::new("sample.js");
        let bytes = b"function main() { fetch(\"https://example.com\"); }";
        let ctx = crate::analysis_context::AnalysisContext::open(path, bytes);

        let view = FilefactsView::from_ctx(&ctx);
        let call_target = view.symbols.iter().find_map(|s| match s {
            filefacts::Symbol::Call {
                target: Some(t), ..
            } => Some(t.clone()),
            _ => None,
        });
        assert_eq!(call_target.as_deref(), Some("fetch"));
        let flow = view.flow.as_ref().expect("source flow available");
        assert_eq!(flow.producer, "tree-sitter");
        let json = serde_json::to_value(&view).expect("serialize flow");
        assert!(json.get("flow").is_some());
        let decoded: FilefactsView = serde_json::from_value(json).expect("deserialize flow");
        assert_eq!(decoded.flow.unwrap().values.len(), flow.values.len());
    }
}

#[cfg(test)]
mod workspace_compaction_tests {
    use super::retained_dependency_values;
    use serde_json::json;

    #[test]
    fn compact_preserves_only_complete_private_workspace_declarations() {
        let input = json!({"private":true,"workspaces":["app","lib"],"unrelated":"discard"});
        assert_eq!(
            retained_dependency_values(&input),
            json!({"private":true,"workspaces":["app","lib"]})
        );
        assert_eq!(
            retained_dependency_values(
                &json!({"private":true,"workspaces":["app"],"packageManager":"npm@10"})
            ),
            json!({"private":true,"workspaces":["app"],"packageManager":"npm@10"})
        );
        assert_eq!(
            retained_dependency_values(
                &json!({"private":true,"workspaces":["app"],"packageManager":7,"npm":{"name":"fixture"}})
            ),
            json!({"npm":{"name":"fixture"}})
        );
        assert!(retained_dependency_values(&json!({"workspaces":["app"]})).is_null());
        assert!(
            retained_dependency_values(&json!({"private":true,"workspaces":["app", 1]})).is_null()
        );
        assert!(
            retained_dependency_values(&json!({"private":true,"workspaces":vec!["x"; 513]}))
                .is_null()
        );
    }
}
