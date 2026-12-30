//! Analysis input types for unified data flow.
//!
//! This module provides the `AnalysisInput` struct that carries pre-extracted
//! data to analyzers, eliminating redundant file reads and string extraction.

use crate::analyzers::FileType;
use crate::types::ExtractedPayload;
use std::path::Path;
use std::sync::Arc;

/// Pre-extracted data passed to analyzers.
///
/// All analyzers receive the same input, using what they need:
/// - Binary analyzers use `data` for parsing structures
/// - Source analyzers use `strings` for trait matching
/// - Manifest analyzers parse `data` as JSON/XML
///
/// This eliminates:
/// - Multiple file reads (data read once at entry point)
/// - Duplicate string extraction (stng called once)
/// - Duplicate payload extraction (encoded_payload extractor called once)
/// - Inconsistent behavior between entry points
#[derive(Debug)]
pub struct AnalysisInput<'a> {
    /// Path to the file (may be virtual for archive entries)
    pub path: &'a Path,

    /// Backing filesystem path for tool integrations that need to reopen the file.
    /// For top-level files this is usually the same as `path`; for archive members it
    /// points at the extracted temporary file while `path` remains the logical member path.
    pub backing_path: Option<&'a Path>,

    /// Raw file bytes (already read from disk or extracted from archive)
    pub data: &'a [u8],

    /// Pre-extracted strings from stng library
    pub strings: &'a [stng::ExtractedString],

    /// Pre-extracted encoded payloads
    pub payloads: &'a [ExtractedPayload],

    /// Detected file type
    pub file_type: FileType,

    /// Optional SHA256 hash (memoized if computed during extraction)
    pub sha256: Option<String>,

    /// Nesting depth (0 for top-level, incremented for archives/encoded payloads)
    pub depth: u32,

    /// Per-request cancellation flag. When set to true by the caller (e.g. on timeout), analyzers that
    /// check it should abort long-running loops and return a partial result.
    pub cancellation: Option<Arc<std::sync::atomic::AtomicBool>>,

    /// Filefacts context opened once on `data` by the caller and threaded in
    /// so the analyzer reuses it instead of re-parsing. When `None` the
    /// analyzer opens its own. Borrowed, so `strings` can borrow the same
    /// context's rows without copying them.
    pub parsed_ctx: Option<&'a crate::analysis_context::AnalysisContext<'a>>,

    /// Where the input sits when it is a leaf of another file.
    pub lineage: Option<Lineage>,

    /// Directories that may hold the originals of the files a patch changes.
    /// Set only for the file a scan was asked for: a member's path names
    /// nothing on disk.
    pub(crate) trees: &'a [std::path::PathBuf],
}

/// Where a file inside another sits: the type of the file it is part of,
/// which its rules read as `parent.type`, and how it was had from that file.
/// A leaf decoded out of it records the chain (`["base64", "zlib"]`), read
/// as `file.encoding`; a named member (an archive entry, a document's
/// attachment) records that it is one, read as `file.member`; a leaf that is
/// neither is quoted or carved where it lies. Whoever makes the file knows
/// all of it and says so; nothing derives it from a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    /// The type of the file the leaf is part of.
    pub parent: FileType,
    /// The chain the leaf was decoded through, when it was decoded.
    pub encoding: Option<Vec<String>>,
    /// Whether it is a named member of the parent, never with `encoding`.
    member: bool,
}

impl Lineage {
    /// A leaf of a `parent` file, decoded out of it through `encoding`.
    #[must_use]
    pub fn new(parent: FileType, encoding: Option<Vec<String>>) -> Self {
        Self {
            parent,
            encoding,
            member: false,
        }
    }

    /// A named member of a `parent` file: a file of its own the parent
    /// holds, not text it quotes.
    #[must_use]
    pub fn member(parent: FileType) -> Self {
        Self {
            parent,
            encoding: None,
            member: true,
        }
    }

    /// Record the lineage on the `report` an analyzer built for the leaf,
    /// before the report's rules run.
    pub(crate) fn mark(lineage: Option<&Self>, report: &mut crate::types::AnalysisReport) {
        report.parent_type =
            lineage.map(|l| crate::composite_rules::FileType::from_str(l.parent.label()));
        report.encoding = lineage.and_then(|l| l.encoding.clone());
        report.member = lineage.is_some_and(|l| l.member);
    }

    /// What the lineage adds to a cache key: a leaf's findings depend on it,
    /// so one in a zip and the same bytes on their own are cached apart.
    #[must_use]
    pub(crate) fn cache_key(lineage: Option<&Self>, file_type_key: &str) -> String {
        match lineage {
            None => file_type_key.to_owned(),
            Some(l) if l.member => format!("{file_type_key}<{}!!", l.parent.label()),
            Some(l) => match &l.encoding {
                None => format!("{file_type_key}<{}", l.parent.label()),
                Some(chain) => format!("{file_type_key}<{}#{}", l.parent.label(), chain.join("+")),
            },
        }
    }

    /// Rule-aware cache key for a member: when no rule in `rules` distinguishes
    /// the member's parent type by value (e.g. `zip` vs `tar`), fold it to one
    /// canonical `"member"` label so identical files shared across a release's
    /// wheel and sdist reuse the same cache entry.
    #[must_use]
    pub(crate) fn cache_key_for_rules(
        lineage: Option<&Self>,
        file_type_key: &str,
        rules: &crate::capabilities::CapabilityMapper,
    ) -> String {
        match lineage {
            Some(l) if l.member => {
                let parent = rules.canonical_member_parent_label(l.parent.label());
                format!("{file_type_key}<{parent}!!")
            }
            _ => Self::cache_key(lineage, file_type_key),
        }
    }
}

impl<'a> AnalysisInput<'a> {
    /// Create new input with required fields and empty strings.
    #[must_use]
    pub fn new(path: &'a Path, data: &'a [u8], file_type: FileType) -> Self {
        Self {
            path,
            backing_path: Some(path),
            data,
            strings: &[],
            payloads: &[],
            file_type,
            sha256: None,
            depth: 0,
            cancellation: None,
            parsed_ctx: None,
            lineage: None,
            trees: &[],
        }
    }

    /// Create input with all fields specified (except payloads).
    #[must_use]
    pub fn with_strings(
        path: &'a Path,
        data: &'a [u8],
        strings: &'a [stng::ExtractedString],
        file_type: FileType,
    ) -> Self {
        Self {
            path,
            backing_path: Some(path),
            data,
            strings,
            payloads: &[],
            file_type,
            sha256: None,
            depth: 0,
            cancellation: None,
            parsed_ctx: None,
            lineage: None,
            trees: &[],
        }
    }

    /// Create input with strings and payloads.
    #[must_use]
    pub fn with_payloads(
        path: &'a Path,
        data: &'a [u8],
        strings: &'a [stng::ExtractedString],
        payloads: &'a [ExtractedPayload],
        file_type: FileType,
    ) -> Self {
        Self {
            path,
            backing_path: Some(path),
            data,
            strings,
            payloads,
            file_type,
            sha256: None,
            depth: 0,
            cancellation: None,
            parsed_ctx: None,
            lineage: None,
            trees: &[],
        }
    }

    /// Add memoized SHA256 hash.
    #[must_use]
    pub fn with_sha256(mut self, sha256: String) -> Self {
        self.sha256 = Some(sha256);
        self
    }

    /// Override the backing filesystem path used by external tools.
    #[must_use]
    pub fn with_backing_path(mut self, backing_path: &'a Path) -> Self {
        self.backing_path = Some(backing_path);
        self
    }

    /// Thread in a filefacts context the caller already opened on `data`, so
    /// the analyzer reuses it instead of re-parsing the same bytes.
    #[must_use]
    pub fn with_parsed_ctx(
        mut self,
        ctx: &'a crate::analysis_context::AnalysisContext<'a>,
    ) -> Self {
        self.parsed_ctx = Some(ctx);
        self
    }

    /// Opens a context on `data` only when one was not threaded in via
    /// `with_parsed_ctx` (and `None` if filefacts rejects the bytes). Pair it
    /// with [`parsed_ctx`](Self::parsed_ctx) to get the effective context:
    ///
    /// ```ignore
    /// let fallback = input.open_ctx_fallback();
    /// let ctx = input.parsed_ctx.or(fallback.as_ref());
    /// ```
    ///
    /// The owned fallback lives in the caller's scope so the borrow can point at
    /// it — hence the two-step pairing rather than returning `Option<&_>`.
    #[must_use]
    pub fn open_ctx_fallback(&self) -> Option<crate::analysis_context::AnalysisContext<'a>> {
        match self.parsed_ctx {
            Some(_) => None,
            None => Some(self.open_ctx()),
        }
    }

    /// Open a fresh context on `data` with filefacts' default settings.
    /// Analyzers holding an engine use [`Self::open_ctx_with`] and its options
    /// instead.
    #[must_use]
    pub fn open_ctx(&self) -> crate::analysis_context::AnalysisContext<'a> {
        self.open_ctx_with(crate::engine::filefacts_options(
            &crate::engine::Settings::default(),
        ))
    }

    /// Open a fresh context on `data` under `options` (an engine's, normally).
    /// Prefer [`Self::parsed_ctx`] when a caller threaded one in: a second open
    /// repeats the whole extraction.
    #[must_use]
    pub fn open_ctx_with(
        &self,
        options: filefacts::OpenOptions<'a>,
    ) -> crate::analysis_context::AnalysisContext<'a> {
        crate::analysis_context::AnalysisContext::open_with(options, self.path, self.data)
    }

    /// Open a fresh context under `engine`'s options, sweeping the
    /// raw-content gate of a native binary (`label`: `elf`, `pe`) beside the
    /// parse when it is too large to get one within its evaluation.
    ///
    /// An embedded binary is opened here, not by the pipeline that sweeps a
    /// top-level one: the two 35 MB libraries inside a 148 MB Go addon each
    /// parsed for ~3 s on one thread and then swept themselves once per raw
    /// regex, 39% of the cycles of the busiest quarter second of that file's
    /// scan. The context holds the hits for the evaluation, as an archive's
    /// large members hold theirs; presence only, so results are unchanged.
    #[must_use]
    pub(crate) fn open_ctx_beside_raw_gate(
        &self,
        engine: &crate::Engine,
        label: &str,
    ) -> crate::analysis_context::AnalysisContext<'a> {
        let open = || self.open_ctx_with(engine.filefacts_options());
        if self.data.len() <= crate::capabilities::RAW_GATE_MAX_BYTES
            || !crate::rayon_nest::inner_work_parallel()
        {
            return open();
        }
        // The YARA scan reads the same bytes and nothing of the parse, and
        // the evaluation ran it last: each of the two libraries above
        // scanned for 0.3 s after everything else of its own was done, and
        // their host's evaluation waited for them. Beside the parse, the
        // evaluation takes it from the context (`Engine::
        // evaluate_and_merge_findings_with_precomputed`), which scans for
        // itself whenever these are not the bytes and buckets it wants.
        use crate::analyzers::FileTypeExt;
        let filters = self.file_type.yara_filetypes();
        let yara = engine.yara().filter(|yara| yara.is_loaded()).filter(|_| {
            crate::engine::yara_skip_reason(
                &self.path.to_string_lossy(),
                self.file_type,
                self.data.len(),
            )
            .is_none()
        });
        let gate = || {
            let rules = engine.rules();
            let gate_type = rules.detect_file_type(label);
            rules
                .sweep_raw_gate(self.data, &gate_type)
                .map(|hits| (gate_type, hits))
        };
        let (ctx, (scan, gate)) = rayon::join(open, || {
            rayon::join(
                || yara.map(|yara| yara.scan_bytes(self.data, Some(filters.as_slice()))),
                gate,
            )
        });
        if let Some(scan) = scan {
            ctx.hold_yara(filters, scan);
        }
        if let Some((gate_type, hits)) = gate {
            ctx.hold_raw_gate(gate_type, hits);
        }
        ctx
    }

    /// Get SHA256 (computes if not already memoized).
    #[must_use]
    pub fn sha256(&self) -> String {
        if let Some(ref hash) = self.sha256 {
            hash.clone()
        } else {
            crate::analyzers::utils::calculate_sha256(self.data)
        }
    }

    /// Mark the input as a leaf of a `parent` file, decoded from it through
    /// `encoding` (`["base64", "zlib"]`) when it was.
    #[must_use]
    pub fn with_parent(mut self, parent: FileType, encoding: Option<Vec<String>>) -> Self {
        self.lineage = Some(Lineage::new(parent, encoding));
        self
    }

    /// Record the input's lineage on the `report` its analyzer built, before
    /// the report's rules run.
    pub(crate) fn mark_parent(&self, report: &mut crate::types::AnalysisReport) {
        Lineage::mark(self.lineage.as_ref(), report);
    }

    /// Set nesting depth (for archive members or encoded payloads).
    #[must_use]
    pub fn at_depth(mut self, depth: u32) -> Self {
        self.depth = depth;
        self
    }

    /// Filesystem path to use for tools that require reopening the file.
    #[must_use]
    pub fn backing_path(&self) -> &'a Path {
        self.backing_path.unwrap_or(self.path)
    }

    /// Get file content as UTF-8 string (lossy conversion).
    #[must_use]
    pub fn content_lossy(&self) -> std::borrow::Cow<'a, str> {
        String::from_utf8_lossy(self.data)
    }

    /// Check if strings were provided.
    #[must_use]
    pub fn has_strings(&self) -> bool {
        !self.strings.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_analysis_input_new() {
        let path = PathBuf::from("test.py");
        let data = b"print('hello')";
        let input = AnalysisInput::new(&path, data, FileType::Python);

        assert_eq!(input.path, Path::new("test.py"));
        assert_eq!(input.backing_path(), Path::new("test.py"));
        assert_eq!(input.data, b"print('hello')");
        assert!(input.strings.is_empty());
        assert_eq!(input.file_type, FileType::Python);
        assert_eq!(input.depth, 0);
    }

    #[test]
    fn test_analysis_input_at_depth() {
        let path = PathBuf::from("nested.js");
        let data = b"console.log('hi')";
        let input = AnalysisInput::new(&path, data, FileType::JavaScript).at_depth(2);

        assert_eq!(input.depth, 2);
    }

    #[test]
    fn test_content_lossy() {
        let path = PathBuf::from("test.txt");
        let data = b"hello world";
        let input = AnalysisInput::new(&path, data, FileType::Unknown);

        assert_eq!(input.content_lossy(), "hello world");
    }

    /// A member, a quoted leaf and a decoded leaf of the same parent are
    /// told apart by their rules, so their cache keys differ too.
    #[test]
    fn lineage_cache_keys_tell_how_a_file_was_had() {
        let key = |lineage: &Lineage| Lineage::cache_key(Some(lineage), "shell");
        assert_eq!(Lineage::cache_key(None, "shell"), "shell");
        assert_eq!(key(&Lineage::member(FileType::Tar)), "shell<tar!!");
        assert_eq!(key(&Lineage::new(FileType::Elf, None)), "shell<elf");
        assert_eq!(
            key(&Lineage::new(
                FileType::Elf,
                Some(vec!["base64".into(), "xor".into()])
            )),
            "shell<elf#base64+xor"
        );
    }
}
