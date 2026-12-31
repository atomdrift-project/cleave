//! Evaluation context and result types for composite rules.

use super::condition::StringValidator;
use super::debug::{DebugCollector, EvaluationDebug, SkipReason};
use super::section_map::SectionMap;
use super::types::{Arch, FileType, Platform, TypeMask};
use crate::types::{AnalysisReport, Evidence, Finding};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::hash_str;
use exact_index::ExactIndex;

/// Only matching nodes need report-form evidence. Store the fields the AST
/// matcher reads and defer formatting locations and allocating offset lists.
#[derive(Debug)]
pub(crate) struct AstKindNode {
    pub alt_value: Option<Box<str>>,
    // Tree-sitter reports offsets, rows, and byte columns as uint32_t.
    pub start: u32,
    pub row: u32,
    pub column: u32,
    pub prefix_bytes: u16,
    pub truncated: bool,
}

impl AstKindNode {
    /// Borrow the same bounded prefix the walker indexed. Long nodes reuse a
    /// per-query buffer for the ellipsis, which is part of the matched value.
    pub(crate) fn value<'a>(&self, source: &'a str, scratch: &'a mut String) -> &'a str {
        let start = self.start as usize;
        let prefix = &source[start..start + usize::from(self.prefix_bytes)];
        if self.truncated {
            scratch.clear();
            scratch.push_str(prefix);
            scratch.push_str("...");
            scratch
        } else {
            prefix
        }
    }

    pub(crate) fn evidence(&self, value: &str) -> Evidence {
        Evidence {
            method: "ast".into(),
            source: "tree-sitter".into(),
            value: value.to_owned(),
            alt_value: self.alt_value.as_deref().map(str::to_owned),
            location: Some(format!(
                "{}:{}",
                u64::from(self.row) + 1,
                u64::from(self.column) + 1
            )),
            offsets: vec![u64::from(self.start)],
            ..Default::default()
        }
    }
}

pub(crate) type AstKindCache = FxHashMap<String, Vec<AstKindNode>>;

/// Every finding an evaluation may match against, as one value.
///
/// Two sources feed it: the report's own findings, and findings that are not on
/// the report — the output of an earlier fixed-point iteration, or an archive's
/// member findings raised into container scope. Consumers only ever want the
/// union, so the union is what this hands out. As two separate fields, every
/// read site re-derived that union by hand; a site that forgot the second half
/// produced a silent detection miss in precisely the cases hardest to notice
/// (container and fixed-point evaluation, never a plain single-file scan).
#[derive(Debug, Clone)]
pub(crate) struct FindingScope<'a> {
    own: &'a [Finding],
    /// Findings inserted between `own` and `extra` in scope order. Used by the
    /// container cross-scope reeval, where each member's own findings join a
    /// scope whose other two halves are shared across all members — carrying
    /// them as a third borrowed slice replaces a per-member deep clone of the
    /// container snapshot (Finding + Evidence vectors × member count).
    mid: &'a [Finding],
    extra: &'a [Finding],
    /// Findings borrowed from disjoint report members, before `extra`.
    /// Package evaluation can pool them without cloning their evidence.
    pooled: &'a [&'a Finding],
    /// Hashed ids of all halves mapped to their scope positions (see
    /// [`scope_pos`]), so an exact-id lookup costs one hash plus a check of the
    /// candidate positions instead of a scan over every finding in scope — the
    /// scan was a hot leaf on member-heavy archives, where thousands of pooled
    /// findings are in scope for every `trait:` reference of every rule.
    /// `None` means always scan.
    id_hashes: Option<Arc<FxHashMap<u64, SmallVec<[u32; 2]>>>>,
}

/// Which half of a [`FindingScope`] a position addresses, ordered as
/// [`FindingScope::iter`] walks them.
const HALF_OWN: u32 = 0;
const HALF_MID: u32 = 1;
const HALF_POOLED: u32 = 2;
const HALF_EXTRA: u32 = 3;

#[allow(clippy::cast_possible_truncation)]
fn scope_pos(half: u32, idx: usize) -> u32 {
    (half << 30) | (idx as u32 & ((1 << 30) - 1))
}

fn index_half(
    index: &mut FxHashMap<u64, SmallVec<[u32; 2]>>,
    half: u32,
    findings: impl Iterator<Item = impl std::ops::Deref<Target = Finding>>,
) {
    for (idx, finding) in findings.enumerate() {
        index
            .entry(hash_str(&finding.id))
            .or_default()
            .push(scope_pos(half, idx));
    }
}

impl<'a> FindingScope<'a> {
    /// The id index for a scope made of `own` findings only (see
    /// [`Self::with_index`]).
    #[cfg(feature = "lint")]
    pub(crate) fn own_index(own: &[Finding]) -> FxHashMap<u64, SmallVec<[u32; 2]>> {
        let mut index = FxHashMap::default();
        index_half(&mut index, HALF_OWN, own.iter());
        index
    }

    /// Scope over `own` plus `extra`, indexed for fast negative lookups.
    pub(crate) fn new(own: &'a [Finding], extra: Option<&'a [Finding]>) -> Self {
        let extra = extra.unwrap_or(&[]);
        let mut id_hashes = FxHashMap::default();
        index_half(&mut id_hashes, HALF_OWN, own.iter());
        index_half(&mut id_hashes, HALF_EXTRA, extra.iter());
        Self {
            own,
            mid: &[],
            extra,
            pooled: &[],
            id_hashes: Some(Arc::new(id_hashes)),
        }
    }

    /// Scope with a caller-supplied index — or `None` to skip the shortcut and
    /// scan every lookup, which is what the rule-authoring tools want.
    #[cfg(feature = "lint")]
    pub(crate) fn with_index(
        own: &'a [Finding],
        extra: Option<&'a [Finding]>,
        id_hashes: Option<Arc<FxHashMap<u64, SmallVec<[u32; 2]>>>>,
    ) -> Self {
        Self {
            own,
            mid: &[],
            extra: extra.unwrap_or(&[]),
            pooled: &[],
            id_hashes,
        }
    }

    /// Borrow a pooled seed followed by findings from earlier fixed-point
    /// iterations. Preserve duplicates and order exactly as a concatenated
    /// owned vector would, without copying any finding or evidence storage.
    pub(crate) fn from_pooled(pooled: &'a [&'a Finding], extra: &'a [Finding]) -> Self {
        Self::with_pooled(&[], pooled, extra)
    }

    /// Borrow the report's own findings, disjoint member findings, and the
    /// findings produced so far, in the same order as an owned concatenation.
    pub(crate) fn with_pooled(
        own: &'a [Finding],
        pooled: &'a [&'a Finding],
        extra: &'a [Finding],
    ) -> Self {
        let mut id_hashes = FxHashMap::default();
        index_half(&mut id_hashes, HALF_OWN, own.iter());
        index_half(&mut id_hashes, HALF_POOLED, pooled.iter().copied());
        index_half(&mut id_hashes, HALF_EXTRA, extra.iter());
        Self {
            own,
            mid: &[],
            extra,
            pooled,
            id_hashes: Some(Arc::new(id_hashes)),
        }
    }

    /// This scope with `extra` as its last half, which must be empty here.
    /// The other halves keep the index they have: `extra` comes last in
    /// scope order, so its positions follow theirs in every bucket, as they
    /// would in a scope built with all of them at once.
    pub(crate) fn with_extra<'b>(&self, extra: &'b [Finding]) -> FindingScope<'b>
    where
        'a: 'b,
    {
        debug_assert!(self.extra.is_empty(), "extra findings already set");
        let mut scope: FindingScope<'b> = self.clone();
        scope.extra = extra;
        if !extra.is_empty()
            && let Some(hashes) = scope.id_hashes.take()
        {
            let mut owned = (*hashes).clone();
            index_half(&mut owned, HALF_EXTRA, extra.iter());
            scope.id_hashes = Some(Arc::new(owned));
        }
        scope
    }

    /// Exclude derived diff findings. Indexed positions in `extra` no longer resolve.
    pub(crate) fn without_extra(&self) -> Self {
        Self {
            extra: &[],
            ..self.clone()
        }
    }

    /// The same scope with `mid` spliced in between `own` and `extra`,
    /// its ids folded into the index. The id-set clone is a flat `u64` copy —
    /// the cheap alternative to cloning the findings themselves.
    pub(crate) fn with_mid_findings(mut self, mid: &'a [Finding]) -> Self {
        debug_assert!(self.mid.is_empty(), "mid findings already set");
        self.mid = mid;
        if let Some(hashes) = self.id_hashes.take() {
            let mut owned = (*hashes).clone();
            index_half(&mut owned, HALF_MID, mid.iter());
            // Keep each bucket in scope order: mid sits between own and pooled.
            for positions in owned.values_mut() {
                if positions.len() > 1 {
                    positions.sort_unstable();
                }
            }
            self.id_hashes = Some(Arc::new(owned));
        }
        self
    }

    fn at(&self, pos: u32) -> Option<&'a Finding> {
        let idx = (pos & ((1 << 30) - 1)) as usize;
        match pos >> 30 {
            HALF_OWN => self.own.get(idx),
            HALF_MID => self.mid.get(idx),
            HALF_POOLED => self.pooled.get(idx).copied(),
            _ => self.extra.get(idx),
        }
    }

    /// Every finding in scope with exactly this id, in scope order.
    pub(crate) fn exact<'s>(&'s self, id: &'s str) -> impl Iterator<Item = &'a Finding> + 's {
        let indexed: Option<SmallVec<[u32; 2]>> = self
            .id_hashes
            .as_ref()
            .map(|index| index.get(&hash_str(id)).cloned().unwrap_or_default());
        let scan = indexed.is_none();
        indexed
            .into_iter()
            .flatten()
            .filter_map(move |pos| self.at(pos))
            .chain(self.iter_if(scan))
            .filter(move |f| f.id == id)
    }

    fn iter_if<'s>(&'s self, scan: bool) -> impl Iterator<Item = &'a Finding> + 's {
        self.own
            .iter()
            .chain(self.mid)
            .chain(self.pooled.iter().copied())
            .chain(self.extra)
            .take(if scan { usize::MAX } else { 0 })
    }

    /// Every finding in scope, all halves, in report-then-mid-then-extra order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Finding> {
        self.own
            .iter()
            .chain(self.mid)
            .chain(self.pooled.iter().copied())
            .chain(self.extra)
    }

    /// Whether any finding in scope has exactly this id.
    /// Whether any finding in scope has exactly this id. One hash probe when
    /// nothing carries it (the common case); otherwise only the candidate
    /// positions are compared.
    pub(crate) fn contains_id(&self, id: &str) -> bool {
        match self.id_hashes.as_ref() {
            Some(index) => index.get(&hash_str(id)).is_some_and(|positions| {
                positions
                    .iter()
                    .filter_map(|&pos| self.at(pos))
                    .any(|f| f.id == id)
            }),
            None => self.iter().any(|f| f.id == id),
        }
    }
}

/// A file's short texts (its function names, its extracted strings) laid end
/// to end, so that a literal a rule needs is searched for once across all of
/// them and not once inside each.
///
/// A rule that reaches the per-text loop has already passed its gate: some
/// text holds its literal, and the loop then asks every text in turn which
/// one. On a 148 MB Go library that was 900 symbol rules each walking up to
/// 248,000 function names (4.8 CPU-seconds) and 420 `substr:` rules each
/// walking every string. One `memmem` over the joined bytes names the few
/// texts worth asking; the loop visits those, in the same order, with the
/// same matcher, so what it reports cannot change.
#[derive(Debug)]
pub(crate) struct JoinedTexts {
    /// Every text followed by [`Self::END`].
    joined: Vec<u8>,
    /// Where text `i` starts in `joined`, then one entry for where it ends.
    starts: Vec<u32>,
}

impl JoinedTexts {
    /// A byte no UTF-8 text holds: a needle that is text itself never
    /// matches across two neighbours.
    const END: u8 = 0xFF;
    /// Below this many texts the walk is as cheap as building this.
    const MIN_TEXTS: usize = 1024;

    /// `None` when there are too few texts to be worth it, or more bytes
    /// than a `u32` offset reaches.
    fn of<'t>(texts: impl ExactSizeIterator<Item = &'t str> + Clone) -> Option<Self> {
        if texts.len() < Self::MIN_TEXTS {
            return None;
        }
        let bytes: usize = texts.clone().map(|text| text.len() + 1).sum();
        u32::try_from(bytes).ok()?;
        let mut joined = Vec::with_capacity(bytes);
        let mut starts = Vec::with_capacity(texts.len() + 1);
        for text in texts {
            starts.push(u32::try_from(joined.len()).ok()?);
            joined.extend_from_slice(text.as_bytes());
            joined.push(Self::END);
        }
        starts.push(u32::try_from(joined.len()).ok()?);
        Some(Self { joined, starts })
    }

    /// How many texts were joined.
    fn len(&self) -> usize {
        self.starts.len().saturating_sub(1)
    }

    /// The indices of the texts that hold `needle`, ascending. `None` for a
    /// needle that could match across texts or in all of them.
    pub(crate) fn holding(&self, needle: &[u8]) -> Option<Vec<u32>> {
        if needle.is_empty() || needle.contains(&Self::END) {
            return None;
        }
        let finder = memchr::memmem::Finder::new(needle);
        let mut holding = Vec::new();
        let mut from = 0usize;
        while let Some(hit) = self.joined.get(from..).and_then(|rest| finder.find(rest)) {
            let at = u32::try_from(from + hit).ok()?;
            // The text a hit lies in is the last one starting at or before it.
            let index = self
                .starts
                .partition_point(|&start| start <= at)
                .checked_sub(1)?;
            holding.push(u32::try_from(index).ok()?);
            // One hit names the text; the next search starts at its neighbour.
            from = usize::try_from(*self.starts.get(index + 1)?).ok()?;
        }
        Some(holding)
    }
}

/// The [`JoinedTexts`] of one file, each built when a rule first needs it.
#[derive(Debug, Default)]
pub(crate) struct JoinedTextCaches {
    function_names: OnceLock<Option<JoinedTexts>>,
    string_values: OnceLock<Option<JoinedTexts>>,
    non_ascii_bytes: OnceLock<[u64; 2]>,
}

/// Bitset of all bytes `>= 0x80` occurring in `data` (bit `b - 0x80`).
/// Fast-skips 8 ASCII bytes per word on predominantly ASCII source files.
pub(crate) fn compute_non_ascii_byte_mask(data: &[u8]) -> [u64; 2] {
    let mut mask = [0u64; 2];
    let (chunks, remainder) = data.as_chunks::<8>();
    for &chunk in chunks {
        if (u64::from_ne_bytes(chunk) & 0x8080_8080_8080_8080) != 0 {
            for b in chunk {
                if b >= 0x80 {
                    let idx = usize::from(b - 0x80);
                    mask[idx >> 6] |= 1u64 << (idx & 63);
                }
            }
        }
    }
    for &b in remainder {
        if b >= 0x80 {
            let idx = usize::from(b - 0x80);
            mask[idx >> 6] |= 1u64 << (idx & 63);
        }
    }
    mask
}

/// Per-file lazy caches shared by every [`EvaluationContext`] built for one
/// member. A member's evaluation constructs several contexts (the trait pass,
/// then each composite fixed-point iteration, then downgrade re-evaluation);
/// each used to start with fresh `OnceLock`s, so the string exact indexes, KV
/// key offsets, lowercased binary, and lossy-UTF-8 projections were rebuilt per
/// context even though the underlying bytes and `report.strings` are fixed
/// for the member's lifetime. One `FileEvalCaches` per member makes every
/// later context a cache hit.
#[derive(Debug, Default, Clone)]
pub(crate) struct FileEvalCaches {
    kv_offsets: Arc<OnceLock<FxHashMap<String, u64>>>,
    lossy_utf8: Arc<OnceLock<Scanned<String>>>,
    string_exact_index: Arc<OnceLock<ExactIndex>>,
    string_exact_index_ci: Arc<OnceLock<ExactIndex>>,
    encoded_string_indices: Arc<OnceLock<Vec<u32>>>,
    literal_string_indices: Arc<OnceLock<Vec<u32>>>,
    flow_call_index: Arc<OnceLock<FxHashMap<(u64, usize), Vec<usize>>>>,
    call_sites: Arc<OnceLock<CallSites>>,
    flow_targets: Arc<OnceLock<Vec<String>>>,
    html_comment_free_source: Arc<OnceLock<Scanned<Option<Vec<u8>>>>>,
    comment_free_source: Arc<OnceLock<Scanned<Option<Vec<u8>>>>>,
    commentless_ast: Arc<once_cell::sync::OnceCell<Option<super::evaluators::CommentFreeAst>>>,
    line_starts: Arc<OnceLock<Vec<usize>>>,
    joined_texts: Arc<JoinedTextCaches>,
}

/// Pre-order index of named AST nodes in a parsed `tree_sitter::Tree`,
/// bucketed by `node.kind_id()`. Regular grammar symbols (`0..node_kind_count`)
/// live in `by_kind`; builtin symbols (`ERROR = u16::MAX`, `ERROR_REPEAT`, etc.)
/// live in `overflow` (empty for error-free parses).
/// A file's call symbols by target, each list in symbol order, so a call rule
/// reads the calls its name selects and not every symbol (see `eval_call`).
#[derive(Debug, Default)]
pub(crate) struct CallSites {
    /// By the target as written.
    pub written: FxHashMap<Box<str>, Vec<usize>>,
    /// By the target as written and by the one the flow graph resolves it to,
    /// where that differs. Built when the first flow-constrained rule asks.
    pub resolved: OnceLock<FxHashMap<Box<str>, Vec<usize>>>,
}

#[derive(Debug, Default)]
pub(crate) struct AstNodesByKind<'a> {
    by_kind: Box<[Vec<tree_sitter::Node<'a>>]>,
    overflow: rustc_hash::FxHashMap<u16, Vec<tree_sitter::Node<'a>>>,
}

impl<'a> AstNodesByKind<'a> {
    /// Allocate empty per-`kind_id` buckets for `language`.
    pub(crate) fn for_language(language: &tree_sitter::Language) -> Self {
        Self {
            by_kind: vec![Vec::new(); language.node_kind_count()].into_boxed_slice(),
            overflow: rustc_hash::FxHashMap::default(),
        }
    }

    /// Record one named pre-order node into its `kind_id` bucket.
    #[inline]
    pub(crate) fn record_named(&mut self, node: tree_sitter::Node<'a>) {
        let kind_id = node.kind_id();
        if let Some(slot) = self.by_kind.get_mut(usize::from(kind_id)) {
            slot.push(node);
        } else {
            self.overflow.entry(kind_id).or_default().push(node);
        }
    }

    /// Finish building by converting inner vectors if needed.
    /// Named nodes with `kind_id` in pre-order.
    pub(crate) fn get(&self, kind_id: u16) -> &[tree_sitter::Node<'a>] {
        if let Some(nodes) = self.by_kind.get(usize::from(kind_id)) {
            nodes.as_slice()
        } else {
            self.overflow.get(&kind_id).map_or(&[], Vec::as_slice)
        }
    }
}

/// Context for evaluating composite rules
#[derive(Debug, Clone)]
pub(crate) struct EvaluationContext<'a> {
    /// The analysis report produced for this file
    pub report: &'a AnalysisReport,
    /// Local member path during archive downgrade re-evaluation.
    pub target_path_override: Option<&'a str>,
    /// A container assembled from existing file nodes can borrow its immediate
    /// members for sibling-value lookups instead of cloning their reports.
    /// `None` uses `report.files`; `Some(&[])` intentionally has no members.
    pub member_files: Option<&'a [&'a crate::types::FileAnalysis]>,
    /// Raw binary data of the file being analyzed
    pub binary_data: &'a [u8],
    /// Detected file type
    pub file_type: FileType,
    /// Platform filter(s) from CLI - rules match if their platforms intersect with these
    pub platforms: &'a [Platform],
    /// CPU architecture(s) of the file being analyzed (derived from report.target.architectures)
    pub arch: Arc<[Arch]>,
    /// Every finding in scope for this evaluation — the report's own plus any
    /// not stored on it. Read through this, never `report.findings`.
    pub findings: FindingScope<'a>,
    /// Cached parsed AST (to avoid re-parsing for each ast_pattern trait)
    pub cached_ast: Option<&'a tree_sitter::Tree>,
    /// Optional debug collector - None for hot path, Some during test-rules
    pub debug_collector: Option<&'a DebugCollector>,
    /// Where `unless:`/`downgrade:` suppressions of notable-or-above traits are
    /// recorded, so the report can say what it decided not to report. `None`
    /// for callers that don't collect them.
    pub suppressions: Option<&'a crate::types::SuppressionSink>,
    /// Section map for location-constrained matching (lazy-initialized)
    pub section_map: Option<&'a SectionMap>,
    /// Pre-scanned inline YARA results from the combined engine
    pub inline_yara_results: Option<&'a HashMap<String, Vec<Evidence>>>,
    /// Cached map of structured-key dotted path → byte offset in the raw file,
    /// built once per file (lazily, only when a KV match needs to anchor) so
    /// value-match findings carry a real location instead of re-scanning the
    /// content per match. Empty for formats without an offset indexer.
    pub cached_kv_offsets: Arc<OnceLock<FxHashMap<String, u64>>>,
    /// Cached AST nodes by kind (for batch evaluation)
    pub ast_kind_cache: Option<&'a AstKindCache>,
    /// Precomputed `query:` results for this file (one combined QueryCursor).
    /// Keyed by the original query string. Missing key → `eval_ast_query`
    /// runs that pattern itself (compile fail, or the batch was declined).
    pub ast_query_cache: Option<&'a FxHashMap<String, ConditionResult>>,
    /// Rule-performance validation of an edit: alongside `ast_query_cache`,
    /// the queries whose cost is judged on this file. Another query that runs
    /// alone here is not recorded: its peers would be only the queries the
    /// batch did not answer, which are no measure of this file.
    pub(crate) measured_ast_queries: Option<&'a rustc_hash::FxHashSet<String>>,
    /// Node kinds and short node texts collected during the source walk.
    pub(crate) ast_node_text: Option<&'a super::evaluators::NodeTextIndex<'a>>,
    /// Which of `report.strings` equal a value: see
    /// [`Self::strings_equal_to`].
    pub(crate) string_exact_index: Arc<OnceLock<ExactIndex>>,
    /// Which of `report.strings` lowercase to a value: see
    /// [`Self::strings_lowercasing_to`].
    pub(crate) string_exact_index_ci: Arc<OnceLock<ExactIndex>>,
    /// Lazily-built list of `report.strings` indices whose value is a decoded
    /// layer (non-empty `encoding_chain`). `type: text`'s second pass scans only
    /// these so a pattern can match content that appears only after base64/xor/…
    /// decoding — e.g. a `jsonkeeper.com` URL hidden in a base64 literal —
    /// without the raw pass ever seeing it. Built once per file; empty (the
    /// common case) makes the encoded pass a single is-empty check.
    pub encoded_string_indices: Arc<OnceLock<Vec<u32>>>,
    /// Source/format literals only, in original report order.
    pub literal_string_indices: Arc<OnceLock<Vec<u32>>>,
    /// Call candidates by source offset and arity, in flow-value order.
    pub flow_call_index: Arc<OnceLock<FxHashMap<(u64, usize), Vec<usize>>>>,
    /// The file's call symbols by target (see `eval_call`).
    pub call_sites: Arc<OnceLock<CallSites>>,
    /// Distinct, sorted call targets of the filefacts flow graph (see
    /// `origin_matches`).
    pub flow_targets: Arc<OnceLock<Vec<String>>>,
    /// Lazily masked copy used only by `type: text` rules that explicitly
    /// ignore markup comments. `None` means the file had no such comments.
    pub cached_html_comment_free_source: Arc<OnceLock<Scanned<Option<Vec<u8>>>>>,
    /// Lazily masked copy used only by `type: text` rules that ignore source
    /// comments. `None` means the file had no comment spans to mask.
    pub cached_comment_free_source: Arc<OnceLock<Scanned<Option<Vec<u8>>>>>,
    /// Offset-preserving AST view for queries that explicitly ignore comments.
    /// Only successful views (including no comments) are cached per input.
    pub cached_commentless_ast:
        Arc<once_cell::sync::OnceCell<Option<super::evaluators::CommentFreeAst>>>,
    /// Named AST nodes of `cached_ast` (with `start_byte < AST_QUERY_BYTE_LIMIT`)
    /// bucketed by `node.kind_id()` in pre-order. Built once per file when
    /// per-query AST evaluation runs so unanchored `root_kinds` queries jump
    /// directly to their candidate roots instead of re-walking the whole tree.
    pub ast_nodes_by_kind: Option<&'a AstNodesByKind<'a>>,
    /// Hard deadline for rule evaluation.
    pub deadline: Option<Instant>,
    /// Cooperative cancellation flag, set by the caller (e.g. on a timeout).
    pub cancellation: Option<&'a std::sync::atomic::AtomicBool>,
    /// Per-architecture byte ranges for fat/universal binaries.
    pub arch_ranges: Option<&'a [(Arch, std::ops::Range<usize>)]>,
    /// Warn threshold for slow rule evaluation in milliseconds
    pub slow_rule_ms: u64,
    /// Pre-computed evidence from indexed string/symbol matching
    pub cached_evidence: Option<&'a FxHashMap<usize, Vec<Evidence>>>,
    /// Current trait index being evaluated
    pub current_trait_idx: Option<usize>,
    /// Which file types each finding in scope came from, keyed by finding id
    /// (the OR of every origin's `type_bit`). Present only for container-level
    /// evaluation, where findings arrive from members of differing types.
    ///
    /// `None` means "origins unknown" and disables the `for:` filter for this
    /// evaluation -- the per-file passes, where every finding came from the one
    /// file being analyzed, and the office/pdf container paths, which do not
    /// stamp origins yet. A call site that cannot stamp opts out visibly here
    /// rather than leaving individual findings to silently default.
    pub finding_origins: Option<&'a rustc_hash::FxHashMap<String, TypeMask>>,
    /// The `for:` mask of the composite currently being evaluated, set per rule
    /// by the container loop. `TypeMask::ALL` (the default) admits everything,
    /// which is what every non-composite evaluation wants.
    pub for_mask: TypeMask,
    /// Atom-hit offsets from the raw-content gate, keyed by trait index.
    /// Present only when that gate ran (source members ≤3 MiB). `eval_raw`
    /// windows bounded regexes around these; it must not memmem the haystack
    /// again. Missing key → full scan (no-literal / overflow / ungated).
    pub raw_atom_offsets: Option<&'a rustc_hash::FxHashMap<usize, Vec<u32>>>,
    /// Indexed `type: text` traits (by index, with their `if:` pattern text)
    /// whose atoms are absent from every decoded string layer of this member.
    /// `eval_text` skips its decoded-layer pass for exactly that pattern.
    pub decoded_skip: Option<&'a rustc_hash::FxHashMap<usize, &'a str>>,
    /// Indexed `type: text` traits (by index, with their `if:` pattern text)
    /// whose mandatory raw-byte atoms are absent from `binary_data` (admitted
    /// only via decoded string layers). `eval_text` skips `eval_raw` for that pattern.
    pub raw_skip: Option<&'a rustc_hash::FxHashMap<usize, &'a str>>,
    /// Literal-bearing regex `type: text` traits (by index, with their `if:`
    /// pattern text) and the ascending `report.strings` indices that hold
    /// the regex's prefix literal. `eval_text` runs exactly that pattern
    /// over exactly those strings. Missing key → full sweep.
    pub regex_candidate_strings: Option<&'a rustc_hash::FxHashMap<usize, (&'a str, &'a [u32])>>,
    /// Indexed `type: literal` traits (by index, with their `if:` primary pattern
    /// text) and the ascending `report.strings` literal indices whose value
    /// matched the trait's needle/atoms. `eval_string_literal_with_options`
    /// sweeps only those indices when the pattern matches. Missing key → full sweep.
    pub literal_candidate_strings: Option<&'a rustc_hash::FxHashMap<usize, (&'a str, &'a [u32])>>,
    /// Validated UTF-8 view of `binary_data`, populated once per file for source-code
    /// file types. Lets AST/text evaluators skip the per-rule O(N) `from_utf8` check.
    pub cached_source_utf8: Option<&'a str>,
    /// Lossy UTF-8 view of the *whole* `binary_data`, built at most once per
    /// file and shared across every full-range Unicode condition. Only used
    /// where `cached_source_utf8` is absent — i.e. non-source content, which is
    /// where `from_utf8_lossy` actually allocates. Rebuilding it per rule cost
    /// both CPU (a 487 MB disk image spent ~185 CPU-s re-transcoding) and peak
    /// RSS (one transient copy per concurrent rule instead of one shared).
    pub cached_lossy_utf8: Arc<OnceLock<Scanned<String>>>,
    /// Where each line of `binary_data` starts, for `near_lines:` (see
    /// [`Self::line_starts`]).
    pub cached_line_starts: Arc<OnceLock<Vec<usize>>>,
    /// The report's function names and string values, joined for one search
    /// (see [`JoinedTexts`]).
    pub(crate) joined_texts: Arc<JoinedTextCaches>,
    /// Byte-preserving source normalization used by filefacts AST parsing.
    pub cached_ast_source_utf8: Arc<OnceLock<String>>,
    /// True while evaluating a `crit: exception` composite. A directory trait
    /// reference normally excludes `crit: exception` members (so dropping an
    /// `objectives/` directory into `all:`/`any:` can't inherit a suppressor), but
    /// an exception composite is allowed to assemble a directory of exceptions, so
    /// this re-includes them for that case. See [`super::evaluators::misc::eval_trait`].
    pub parent_is_exception: bool,
    /// The old file's findings, while a diff is being judged: what `gained:`
    /// and `lost:` compare [`Self::findings`] with. `None` everywhere else,
    /// where neither matches.
    pub old_findings: Option<FindingScope<'a>>,
}

impl<'a> EvaluationContext<'a> {
    /// Create a new evaluation context
    #[must_use]
    pub(crate) fn new(
        report: &'a AnalysisReport,
        binary_data: &'a [u8],
        file_type: FileType,
        platforms: &'a [Platform],
        additional_findings: Option<&'a [Finding]>,
        cached_ast: Option<&'a tree_sitter::Tree>,
    ) -> Self {
        Self::new_with_findings(
            report,
            binary_data,
            file_type,
            platforms,
            FindingScope::new(&report.findings, additional_findings),
            cached_ast,
        )
    }

    /// Borrow report metadata with an explicit finding scope. Parent contexts
    /// can exclude root findings without copying the report or indexing a
    /// large root finding set that will immediately be discarded.
    #[must_use]
    pub(crate) fn new_with_findings(
        report: &'a AnalysisReport,
        binary_data: &'a [u8],
        file_type: FileType,
        platforms: &'a [Platform],
        findings: FindingScope<'a>,
        cached_ast: Option<&'a tree_sitter::Tree>,
    ) -> Self {
        let arch: Arc<[Arch]> = report
            .target
            .architectures
            .as_ref()
            .map(|archs| {
                archs
                    .iter()
                    .map(|a| Arch::from_report_str(a))
                    .collect::<Vec<_>>()
                    .into()
            })
            .unwrap_or_else(|| vec![Arch::All].into());

        // Pre-validate UTF-8 once for source-code file types. AST/text evaluators
        // otherwise re-run from_utf8 on the full file for every rule they touch,
        // which dominates CPU time on large source archives.
        let cached_source_utf8 = if file_type.uses_raw_text_search_in(report) {
            std::str::from_utf8(binary_data).ok()
        } else {
            None
        };

        Self {
            report,
            target_path_override: None,
            member_files: None,
            binary_data,
            file_type,
            platforms,
            arch,
            findings,
            cached_ast,
            debug_collector: None,
            suppressions: None,
            section_map: None,
            inline_yara_results: None,
            cached_kv_offsets: Arc::new(OnceLock::new()),
            cached_lossy_utf8: Arc::new(OnceLock::new()),
            cached_line_starts: Arc::new(OnceLock::new()),
            joined_texts: Arc::default(),
            cached_ast_source_utf8: Arc::new(OnceLock::new()),
            ast_kind_cache: None,
            ast_query_cache: None,
            measured_ast_queries: None,
            ast_node_text: None,
            string_exact_index: Arc::new(OnceLock::new()),
            string_exact_index_ci: Arc::new(OnceLock::new()),
            encoded_string_indices: Arc::new(OnceLock::new()),
            literal_string_indices: Arc::new(OnceLock::new()),
            flow_call_index: Arc::new(OnceLock::new()),
            call_sites: Arc::new(OnceLock::new()),
            flow_targets: Arc::new(OnceLock::new()),
            cached_html_comment_free_source: Arc::new(OnceLock::new()),
            cached_comment_free_source: Arc::new(OnceLock::new()),
            cached_commentless_ast: Arc::new(once_cell::sync::OnceCell::new()),
            ast_nodes_by_kind: None,
            deadline: None,
            cancellation: None,
            arch_ranges: None,
            slow_rule_ms: 4000,
            cached_evidence: None,
            current_trait_idx: None,
            finding_origins: None,
            for_mask: TypeMask::ALL,
            raw_atom_offsets: None,
            decoded_skip: None,
            raw_skip: None,
            regex_candidate_strings: None,
            literal_candidate_strings: None,
            cached_source_utf8,
            parent_is_exception: false,
            old_findings: None,
        }
    }

    /// Share one member's lazy per-file caches across every context built
    /// for it (see [`FileEvalCaches`]). Must only be used for contexts over
    /// the same `binary_data`, `report.strings`, and filefacts flow graph.
    pub(crate) fn with_file_caches(mut self, caches: &FileEvalCaches) -> Self {
        self.cached_kv_offsets = Arc::clone(&caches.kv_offsets);
        self.cached_lossy_utf8 = Arc::clone(&caches.lossy_utf8);
        self.string_exact_index = Arc::clone(&caches.string_exact_index);
        self.string_exact_index_ci = Arc::clone(&caches.string_exact_index_ci);
        self.encoded_string_indices = Arc::clone(&caches.encoded_string_indices);
        self.literal_string_indices = Arc::clone(&caches.literal_string_indices);
        self.flow_call_index = Arc::clone(&caches.flow_call_index);
        self.call_sites = Arc::clone(&caches.call_sites);
        self.flow_targets = Arc::clone(&caches.flow_targets);
        self.cached_html_comment_free_source = Arc::clone(&caches.html_comment_free_source);
        self.cached_comment_free_source = Arc::clone(&caches.comment_free_source);
        self.cached_commentless_ast = Arc::clone(&caches.commentless_ast);
        self.cached_line_starts = Arc::clone(&caches.line_starts);
        self.joined_texts = Arc::clone(&caches.joined_texts);
        self
    }

    /// The function names of the report, joined, when there are enough of
    /// them (see [`JoinedTexts`]). `None` also when the cell was filled from
    /// another list of functions, which no caller should arrange: the walk
    /// over every name is always right.
    pub(crate) fn joined_function_names(&self) -> Option<&JoinedTexts> {
        let functions = &self.report.functions;
        self.joined_texts
            .function_names
            .get_or_init(|| JoinedTexts::of(functions.iter().map(|f| f.name.as_str())))
            .as_ref()
            .filter(|joined| joined.len() == functions.len())
    }

    /// The string values of the report, joined: as
    /// [`Self::joined_function_names`].
    pub(crate) fn joined_string_values(&self) -> Option<&JoinedTexts> {
        let strings = &self.report.strings;
        self.joined_texts
            .string_values
            .get_or_init(|| JoinedTexts::of(strings.iter().map(|s| s.value.as_str())))
            .as_ref()
            .filter(|joined| joined.len() == strings.len())
    }

    /// Bitset of all non-ASCII bytes (`0x80..=0xFF`) present in `binary_data`,
    /// computed once per file and shared across contexts.
    pub(crate) fn non_ascii_byte_mask(&self) -> [u64; 2] {
        *self
            .joined_texts
            .non_ascii_bytes
            .get_or_init(|| compute_non_ascii_byte_mask(self.binary_data))
    }

    /// The byte offset each line of `binary_data` starts at, built on first
    /// use and kept for the file.
    ///
    /// Every `near_lines:` composite that reached its proximity check built
    /// this for itself: on a 148 MB binary that was 0.9 s on one thread at
    /// the end of the evaluation, a dozen byte-at-a-time walks of the same
    /// bytes one after another.
    pub(crate) fn line_starts(&self) -> &[usize] {
        self.cached_line_starts
            .get_or_init(|| super::traits::build_line_index(self.binary_data))
    }

    /// Raw bytes with HTML / ASP.NET comments masked, computed once per file
    /// and only when an opted-in text condition asks for them.
    ///
    /// A build cut short by cancellation yields an empty view, so the asking
    /// condition matches nothing (never the unmasked bytes), and the report
    /// is marked incomplete.
    pub(crate) fn html_comment_free_source(&self) -> Option<&[u8]> {
        let masked = self
            .cached_html_comment_free_source
            .get_or_init(|| mask_markup_comments(self.binary_data, self.cancellation));
        self.masked_view(masked)
    }

    /// Raw bytes with source-comment bodies masked (filefacts' comment spans),
    /// computed once per file and only when an opted-in text condition asks.
    /// Cancellation is handled as in [`Self::html_comment_free_source`].
    pub(crate) fn comment_free_source(&self) -> Option<&[u8]> {
        let masked = self.cached_comment_free_source.get_or_init(|| {
            let Some(facts) = self.report.filefacts.as_ref() else {
                return Ok(None);
            };
            mask_spans(self.binary_data, &facts.comment_spans, self.cancellation)
        });
        self.masked_view(masked)
    }

    fn masked_view<'s>(&self, masked: &'s Scanned<Option<Vec<u8>>>) -> Option<&'s [u8]> {
        match masked {
            Ok(view) => view.as_deref(),
            Err(Cancelled) => {
                self.record_cancelled();
                Some(&[])
            }
        }
    }

    /// Mark this file's report incomplete because the analysis was cancelled
    /// partway through evaluation: the rules skipped or cut short report no
    /// match, so the report must not read as complete or be cached. Shares the
    /// deadline gap, which carries exactly that meaning for a run that stopped
    /// early.
    pub(crate) fn record_cancelled(&self) {
        self.report
            .analysis_gaps
            .record(crate::types::AnalysisGap::EvaluationDeadline);
    }

    /// This context over `source`, a masked copy of the file (comments
    /// blanked). Text views derived from the original bytes are dropped so
    /// every matcher reads the masked bytes; the masks keep byte offsets and
    /// UTF-8 boundaries, so offsets into the original stay valid.
    pub(crate) fn with_masked_source<'s>(&'s self, source: &'s [u8]) -> EvaluationContext<'s>
    where
        'a: 's,
    {
        let mut masked: EvaluationContext<'s> = self.clone();
        masked.binary_data = source;
        masked.cached_source_utf8 = self
            .cached_source_utf8
            .and_then(|_| std::str::from_utf8(source).ok());
        masked.cached_lossy_utf8 = Arc::new(OnceLock::new());
        masked.cached_line_starts = Arc::new(OnceLock::new());
        masked
    }

    /// Set the slow rule threshold
    pub(crate) fn with_slow_rule_ms(mut self, slow_rule_ms: u64) -> Self {
        self.slow_rule_ms = slow_rule_ms;
        self
    }

    /// Mark (or unmark) that the rule currently being evaluated is a
    /// `crit: exception` composite, so directory references may reach exceptions.
    pub(crate) fn with_parent_exception(mut self, parent_is_exception: bool) -> Self {
        self.parent_is_exception = parent_is_exception;
        self
    }

    /// Set the AST kind cache
    pub(crate) fn with_ast_kind_cache(mut self, cache: &'a AstKindCache) -> Self {
        self.ast_kind_cache = Some(cache);
        self
    }

    /// Set the batched `query:` result cache
    pub(crate) fn with_ast_query_cache(
        mut self,
        cache: &'a FxHashMap<String, ConditionResult>,
    ) -> Self {
        self.ast_query_cache = Some(cache);
        self
    }

    /// Judge only these queries' costs (see `measured_ast_queries`).
    pub(crate) fn with_measured_ast_queries(
        mut self,
        measured: Option<&'a rustc_hash::FxHashSet<String>>,
    ) -> Self {
        self.measured_ast_queries = measured;
        self
    }

    /// Set the deadline
    pub(crate) fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Set the cooperative cancellation flag.
    pub(crate) fn with_cancellation(mut self, flag: &'a std::sync::atomic::AtomicBool) -> Self {
        self.cancellation = Some(flag);
        self
    }

    /// Returns true if cancellation has been requested.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancellation
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Set the inline YARA results
    pub(crate) fn with_inline_yara(mut self, results: &'a HashMap<String, Vec<Evidence>>) -> Self {
        self.inline_yara_results = Some(results);
        self
    }

    /// Set the section map
    pub(crate) fn with_section_map(mut self, section_map: &'a SectionMap) -> Self {
        self.section_map = Some(section_map);
        self
    }

    /// Attach per-architecture byte ranges for fat/universal binary evaluation.
    #[must_use]
    pub(crate) fn with_arch_ranges(mut self, ranges: &'a [(Arch, std::ops::Range<usize>)]) -> Self {
        self.arch_ranges = Some(ranges);
        self
    }

    /// Set the cached evidence from indexed matching
    #[must_use]
    pub(crate) fn with_cached_evidence(
        mut self,
        evidence: Option<&'a FxHashMap<usize, Vec<Evidence>>>,
    ) -> Self {
        self.cached_evidence = evidence;
        self
    }

    /// Set additional findings and rebuild index
    #[must_use]
    #[cfg(test)]
    pub(crate) fn with_additional_findings(mut self, findings: &'a [Finding]) -> Self {
        self.findings = FindingScope::new(&self.report.findings, Some(findings));
        self
    }

    /// Splice `mid` between the report's findings and the additional slice in
    /// scope order (see [`FindingScope::with_mid_findings`]).
    #[must_use]
    pub(crate) fn with_mid_findings(mut self, mid: &'a [Finding]) -> Self {
        self.findings = self.findings.with_mid_findings(mid);
        self
    }

    /// Compute the search clamp range for a trait with a specific arch restriction.
    #[must_use]
    pub(crate) fn arch_clamp_range(&self, trait_arch: &[Arch]) -> Option<(usize, usize)> {
        let ranges = self.arch_ranges.as_ref()?;
        if trait_arch.contains(&Arch::All) {
            return None;
        }
        let mut clamp_start = usize::MAX;
        let mut clamp_end = 0usize;
        for (arch, range) in *ranges {
            if trait_arch.contains(arch) {
                clamp_start = clamp_start.min(range.start);
                clamp_end = clamp_end.max(range.end);
            }
        }
        if clamp_start < clamp_end {
            Some((clamp_start, clamp_end))
        } else {
            None
        }
    }

    /// The exact byte-preserving text view for the cached filefacts AST.
    /// This differs from lossy decoding, which can expand invalid bytes and
    /// would make tree offsets point at the wrong source locations.
    pub(crate) fn ast_source(&self) -> Option<&str> {
        self.cached_ast?;
        if let Some(source) = self.cached_source_utf8 {
            return Some(source);
        }
        Some(
            self.cached_ast_source_utf8
                .get_or_init(|| filefacts::source_text_for_ast(self.binary_data).into_owned()),
        )
    }

    /// UTF-8 view of the entire `binary_data`, built at most once per file.
    ///
    /// Byte-identical to `evaluators::utf8_view(binary_data, (0, len))`: valid
    /// UTF-8 borrows, invalid bytes get the same U+FFFD substitutions, so match
    /// spans and offsets are unchanged — only the number of times the
    /// conversion runs differs. Sub-ranges must keep calling `utf8_view`: a
    /// lossy conversion of a slice is not in general a slice of the lossy
    /// conversion (an invalid sequence straddling the boundary transcodes
    /// differently).
    pub(crate) fn full_utf8(&self) -> &str {
        if let Some(s) = self.cached_source_utf8 {
            return s;
        }
        match self
            .cached_lossy_utf8
            .get_or_init(|| lossy_utf8(self.binary_data, self.cancellation))
        {
            Ok(text) => text,
            Err(Cancelled) => {
                self.record_cancelled();
                ""
            }
        }
    }

    /// Indices into `report.strings`, ascending, of the values equal to
    /// `exact`.
    pub(crate) fn strings_equal_to<'s>(&'s self, exact: &'s str) -> impl Iterator<Item = u32> + 's {
        let strings = &self.report.strings;
        self.string_exact_index
            .get_or_init(|| {
                ExactIndex::build(strings.iter().map(|s| s.value.as_str()), |value, _| {
                    value.as_bytes()
                })
            })
            .candidates(exact.as_bytes())
            .filter(move |&at| strings.get(at as usize).is_some_and(|s| s.value == exact))
    }

    /// Indices into `report.strings`, ascending, of the values that lowercase
    /// to `lowered`, itself the result of [`str::to_lowercase`].
    pub(crate) fn strings_lowercasing_to<'s>(
        &'s self,
        lowered: &'s str,
    ) -> impl Iterator<Item = u32> + 's {
        let strings = &self.report.strings;
        self.string_exact_index_ci
            .get_or_init(|| {
                ExactIndex::build(
                    strings.iter().map(|s| s.value.as_str()),
                    exact_index::lowercased,
                )
            })
            .candidates(lowered.as_bytes())
            .filter(move |&at| {
                strings
                    .get(at as usize)
                    .is_some_and(|s| s.value.to_lowercase() == lowered)
            })
    }

    /// Get or build the list of `report.strings` indices that carry a decoded
    /// encoding layer (non-empty `encoding_chain`). `type: text`'s encoded pass
    /// scans only these; see [`Self::encoded_string_indices`]. The result is
    /// usually empty, so callers should gate on `is_empty()` before resolving a
    /// matcher.
    pub(crate) fn encoded_strings(&self) -> &[u32] {
        self.encoded_string_indices.get_or_init(|| {
            self.report
                .strings
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.encoding_chain.is_empty())
                .map(|(i, _)| i as u32)
                .collect()
        })
    }

    /// Literal rules need none of the other strings extracted from a binary.
    /// Partition once per file rather than rechecking every section per rule.
    pub(crate) fn literal_strings(&self) -> &[u32] {
        self.literal_string_indices.get_or_init(|| {
            self.report
                .strings
                .iter()
                .enumerate()
                .filter(|(_, string)| {
                    matches!(
                        string.section.as_deref(),
                        Some("ast" | "literal" | "ast-docstring")
                    )
                })
                .map(|(i, _)| i as u32)
                .collect()
        })
    }

    /// Run a closure against the debug collector if one is present.
    pub(crate) fn with_debug(&self, f: impl FnOnce(&mut EvaluationDebug)) {
        if let Some(collector) = self.debug_collector
            && let Ok(mut debug) = collector.write()
        {
            f(&mut debug);
        }
    }

    /// Attach the sink that collects `unless:`/`downgrade:` suppressions.
    #[must_use]
    pub(crate) fn with_suppressions(
        mut self,
        sink: Option<&'a crate::types::SuppressionSink>,
    ) -> Self {
        self.suppressions = sink;
        self
    }

    /// Record a skip reason to the debug collector if one is present.
    ///
    /// Takes a closure so the reason — which typically clones platform/type
    /// vectors — is only built when a debug collector is attached. These fire
    /// for most (rule x member) pairs on big archives; eager construction was
    /// a measurable allocation tax on scans that never collect debug info.
    pub(crate) fn record_skip(&self, reason: impl FnOnce() -> SkipReason) {
        self.with_debug(|debug| debug.skip_reason = Some(reason()));
    }

    /// Record that `unless:`/`downgrade:` legs withheld or demoted a trait.
    ///
    /// Takes a closure so the record — which clones ids and copies spans — is
    /// built only when a sink is attached. Suppressions below
    /// [`crate::types::MIN_RECORDED_SUPPRESSION`] are the engine's constant
    /// background noise and are the caller's job to filter.
    pub(crate) fn record_suppression(
        &self,
        suppression: impl FnOnce() -> crate::types::Suppression,
    ) {
        if let Some(sink) = self.suppressions {
            sink.push(suppression());
        }
    }

    pub(crate) fn files(&self) -> impl Iterator<Item = &'a crate::types::FileAnalysis> + '_ {
        self.report
            .files
            .iter()
            .take(if self.member_files.is_none() {
                usize::MAX
            } else {
                0
            })
            .chain(self.member_files.into_iter().flatten().copied())
    }

    /// May a finding with this id satisfy the composite currently being
    /// evaluated -- i.e. did it come from a file whose type that composite
    /// declared in `for:`?
    ///
    /// True whenever origins are unknown (`finding_origins: None`, every
    /// per-file evaluation) or the rule declared `for: [all]`. A finding whose
    /// id is absent from a *stamped* map came from no member this pass knows
    /// about, so it is excluded: a missed stamp shows up as a rule that stops
    /// firing, never as one that fires on anything.
    pub(crate) fn origin_allows(&self, id: &str) -> bool {
        if self.for_mask == TypeMask::ALL {
            return true;
        }
        let Some(origins) = self.finding_origins else {
            return true;
        };
        origins
            .get(id)
            .is_some_and(|origin_mask| origin_mask.intersects(self.for_mask))
    }

    /// Create a dummy context for tests
    #[cfg(test)]
    #[must_use]
    pub(crate) fn test_only_new(
        report: &'a AnalysisReport,
        binary_data: &'a [u8],
        file_type: FileType,
    ) -> Self {
        Self {
            report,
            target_path_override: None,
            member_files: None,
            binary_data,
            file_type,
            platforms: &[],
            arch: vec![Arch::All].into(),
            findings: FindingScope::with_index(&report.findings, None, None),
            cached_ast: None,
            debug_collector: None,
            suppressions: None,
            section_map: None,
            inline_yara_results: None,
            cached_kv_offsets: Arc::new(OnceLock::new()),
            cached_lossy_utf8: Arc::new(OnceLock::new()),
            cached_line_starts: Arc::new(OnceLock::new()),
            joined_texts: Arc::default(),
            cached_ast_source_utf8: Arc::new(OnceLock::new()),
            ast_kind_cache: None,
            ast_query_cache: None,
            measured_ast_queries: None,
            ast_node_text: None,
            string_exact_index: Arc::new(OnceLock::new()),
            string_exact_index_ci: Arc::new(OnceLock::new()),
            encoded_string_indices: Arc::new(OnceLock::new()),
            literal_string_indices: Arc::new(OnceLock::new()),
            flow_call_index: Arc::new(OnceLock::new()),
            call_sites: Arc::new(OnceLock::new()),
            flow_targets: Arc::new(OnceLock::new()),
            cached_html_comment_free_source: Arc::new(OnceLock::new()),
            cached_comment_free_source: Arc::new(OnceLock::new()),
            cached_commentless_ast: Arc::new(once_cell::sync::OnceCell::new()),
            ast_nodes_by_kind: None,
            deadline: None,
            cancellation: None,
            arch_ranges: None,
            slow_rule_ms: 4000,
            cached_evidence: None,
            current_trait_idx: None,
            finding_origins: None,
            for_mask: TypeMask::ALL,
            raw_atom_offsets: None,
            decoded_skip: None,
            raw_skip: None,
            regex_candidate_strings: None,
            literal_candidate_strings: None,
            cached_source_utf8: None,
            parent_is_exception: false,
            old_findings: None,
        }
    }

    /// Attach the candidate string lists (see `regex_candidate_strings`).
    #[must_use]
    pub(crate) fn with_regex_candidate_strings(
        mut self,
        lists: Option<&'a rustc_hash::FxHashMap<usize, (&'a str, &'a [u32])>>,
    ) -> Self {
        self.regex_candidate_strings = lists;
        self
    }

    /// Attach the candidate literal string lists (see `literal_candidate_strings`).
    #[must_use]
    pub(crate) fn with_literal_candidate_strings(
        mut self,
        lists: Option<&'a rustc_hash::FxHashMap<usize, (&'a str, &'a [u32])>>,
    ) -> Self {
        self.literal_candidate_strings = lists;
        self
    }

    /// Attach pre-indexed named AST nodes by `kind_id`.
    #[must_use]
    pub(crate) fn with_ast_nodes_by_kind(
        mut self,
        by_kind: Option<&'a AstNodesByKind<'a>>,
    ) -> Self {
        self.ast_nodes_by_kind = by_kind;
        self
    }

    /// Build a per-`kind_id` pre-order index of named nodes in `tree` whose
    /// `start_byte < byte_limit`.
    pub(crate) fn index_ast_nodes_by_kind(
        tree: &'a tree_sitter::Tree,
        byte_limit: usize,
    ) -> AstNodesByKind<'a> {
        let kind_count = tree.language().node_kind_count();
        let mut by_kind: Vec<Vec<tree_sitter::Node<'a>>> = vec![Vec::new(); kind_count];
        let mut overflow: rustc_hash::FxHashMap<u16, Vec<tree_sitter::Node<'a>>> =
            rustc_hash::FxHashMap::default();
        let mut walk = tree.walk();
        'walk: loop {
            let node = walk.node();
            if node.start_byte() < byte_limit {
                if node.is_named() {
                    let kind_id = node.kind_id();
                    if let Some(slot) = by_kind.get_mut(usize::from(kind_id)) {
                        slot.push(node);
                    } else {
                        overflow.entry(kind_id).or_default().push(node);
                    }
                }
                if walk.goto_first_child() {
                    continue;
                }
            }
            loop {
                if walk.goto_next_sibling() {
                    continue 'walk;
                }
                if !walk.goto_parent() {
                    break 'walk;
                }
            }
        }
        AstNodesByKind {
            by_kind: by_kind.into_boxed_slice(),
            overflow,
        }
    }

    /// Attach the decoded-layer skip map (see `decoded_skip`).
    #[must_use]
    pub(crate) fn with_decoded_skip(
        mut self,
        skip: Option<&'a rustc_hash::FxHashMap<usize, &'a str>>,
    ) -> Self {
        self.decoded_skip = skip;
        self
    }

    /// Attach the raw-byte skip map (see `raw_skip`).
    #[must_use]
    pub(crate) fn with_raw_skip(
        mut self,
        skip: Option<&'a rustc_hash::FxHashMap<usize, &'a str>>,
    ) -> Self {
        self.raw_skip = skip;
        self
    }

    /// Attach gate-supplied atom offsets for windowed `eval_raw` on source.
    #[must_use]
    pub(crate) fn with_raw_atom_offsets(
        mut self,
        offsets: Option<&'a rustc_hash::FxHashMap<usize, Vec<u32>>>,
    ) -> Self {
        self.raw_atom_offsets = offsets;
        self
    }
}

/// Warning types for anti-analysis detection
#[derive(Debug, Clone)]
pub(crate) enum AnalysisWarning {
    AstTooDeep { max_depth: usize },
    AstParseError,
    AstQueryLimited { limit: usize },
    PatternTruncated { pattern: String, limit: usize },
    HexPatternTooShort { concrete: usize },
}

impl std::fmt::Display for AnalysisWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AstTooDeep { max_depth } => {
                write!(f, "AST nesting limit hit (depth: {})", max_depth)
            }
            Self::AstParseError => {
                write!(f, "AST has parse errors (results may be incomplete)")
            }
            Self::AstQueryLimited { limit } => {
                write!(f, "AST query match limit hit (limit: {})", limit)
            }
            Self::HexPatternTooShort { concrete } => {
                write!(
                    f,
                    "hex pattern has {concrete} concrete byte(s); the floor is 3 unless the \
                     search space is pinned (offset/offset_range, or section + section_offset/size_max)"
                )
            }
            Self::PatternTruncated { pattern, limit } => {
                write!(
                    f,
                    "Pattern '{}' matched {}+ times, truncated",
                    pattern, limit
                )
            }
        }
    }
}

/// Result of evaluating a condition
#[derive(Debug, Clone, Default)]
pub(crate) struct ConditionResult {
    pub matched: bool,
    pub evidence: Vec<Evidence>,
    pub match_count: usize,
    pub warnings: Vec<AnalysisWarning>,
    pub precision: f32,
    pub matched_trait_ids: Vec<crate::types::Istr>,
}

impl ConditionResult {
    #[must_use]
    pub(crate) fn no_match() -> Self {
        Self::default()
    }

    #[must_use]
    pub(crate) fn matched_with(evidence: Vec<Evidence>) -> Self {
        let count = evidence.len();
        Self {
            matched: true,
            evidence,
            match_count: count,
            ..Default::default()
        }
    }
}

/// Parameters for string condition evaluation
#[derive(Debug)]
pub(crate) struct StringParams<'a> {
    /// Restrict which text layers may match; see `TextEncodingScope`. Only
    /// consulted by `eval_text`; other evaluators have no decoded pass.
    pub encoding: Option<crate::composite_rules::condition::TextEncodingScope>,
    pub exact: Option<&'a String>,
    pub substr: Option<&'a String>,
    pub regex: Option<&'a String>,
    pub word: Option<&'a String>,
    pub case_insensitive: bool,
    /// Byte-length bounds on the matched span; requires `regex:`.
    pub length_min: Option<usize>,
    pub length_max: Option<usize>,
    pub exclude_html_comments: bool,
    pub exclude_comments: bool,
    /// For CI conditions this finder was built from the lowercased pattern.
    pub is_check: Option<StringValidator>,
    pub section: Option<&'a String>,
    pub offset: Option<i64>,
    pub offset_range: Option<(i64, Option<i64>)>,
    pub section_offset: Option<i64>,
    pub section_offset_range: Option<(i64, Option<i64>)>,
    pub arch_clamp: Option<(usize, usize)>,
}

/// A whole-file scan was abandoned because the analysis was cancelled. Kept
/// distinct from every real result so a partial scan is never mistaken for —
/// or cached as — a complete one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cancelled;

/// The result of a whole-file scan that polls for cancellation.
pub(crate) type Scanned<T> = Result<T, Cancelled>;

/// Bytes a whole-file scan covers between polls of the cancellation flag:
/// one relaxed load per few MB is free, and even an unoptimized scan answers
/// within milliseconds.
const CANCEL_POLL_BYTES: usize = 4 << 20;

/// Fails once `flag` is raised.
fn poll(flag: Option<&std::sync::atomic::AtomicBool>) -> Scanned<()> {
    if flag.is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed)) {
        Err(Cancelled)
    } else {
        Ok(())
    }
}

/// `String::from_utf8_lossy(data).into_owned()`, byte for byte, polling
/// `cancel` as it goes: input dense with invalid bytes transcodes a sequence at
/// a time, so a large one is not a single fast copy.
fn lossy_utf8(data: &[u8], cancel: Option<&std::sync::atomic::AtomicBool>) -> Scanned<String> {
    let mut text = String::with_capacity(data.len());
    let mut since_poll = 0usize;
    for chunk in data.utf8_chunks() {
        text.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            text.push(char::REPLACEMENT_CHARACTER);
        }
        since_poll += chunk.valid().len() + chunk.invalid().len();
        if since_poll >= CANCEL_POLL_BYTES {
            since_poll = 0;
            poll(cancel)?;
        }
    }
    Ok(text)
}

/// `source` with every span's bytes blanked to spaces, keeping line breaks so
/// line-based matching and evidence lines are unchanged. `None` when there is
/// nothing to mask; spans past the end are clipped.
///
/// Each byte is visited at most once whatever the spans: overlapping or
/// nested spans (a comment inside a comment, spans listed out of order) skip
/// what an earlier span already blanked, so the work is linear in the input.
fn mask_spans(
    source: &[u8],
    spans: &[(usize, usize)],
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Scanned<Option<Vec<u8>>> {
    if spans.is_empty() {
        return Ok(None);
    }
    let mut ordered = spans.to_vec();
    ordered.sort_unstable();
    let mut masked = source.to_vec();
    let (mut covered, mut since_poll) = (0usize, 0usize);
    for (start, len) in ordered {
        let end = start.saturating_add(len).min(masked.len());
        let start = start.max(covered);
        let Some(span) = masked.get_mut(start..end) else {
            continue;
        };
        for byte in span.iter_mut() {
            if !matches!(*byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
        covered = end;
        since_poll += end - start;
        if since_poll >= CANCEL_POLL_BYTES {
            since_poll = 0;
            poll(cancel)?;
        }
    }
    Ok(Some(masked))
}

/// Elements whose contents the HTML tokenizer reads as raw text, so a `<!--`
/// inside them is content rather than a comment.
const RAW_TEXT_ELEMENTS: [&[u8]; 9] = [
    b"script",
    b"style",
    b"textarea",
    b"title",
    b"xmp",
    b"iframe",
    b"noembed",
    b"noframes",
    b"plaintext",
];

/// Return a same-length copy with HTML and ASP.NET server-side comments
/// replaced by spaces, preserving line endings and all source offsets. Files
/// without either opener return `None` and allocate nothing.
///
/// Runs in time linear in `source`: every scan either advances past what it
/// read or ends the walk. Text such as `<-- E` repeated across a 70 MB
/// simulation log with no `>` anywhere once made this quadratic — a closing
/// `>` was sought from every `<` — and held one analysis for hours.
///
/// Polls `cancel` every few MB of progress and abandons the walk once it is
/// raised.
fn mask_markup_comments(
    source: &[u8],
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Scanned<Option<Vec<u8>>> {
    /// End of the tag whose attributes start at `at`: just past the first
    /// `>` outside quotes, or `None` when the tag runs to end of input.
    fn tag_end(source: &[u8], mut at: usize) -> Option<usize> {
        let mut quote = None;
        while at < source.len() {
            let byte = source[at];
            match (quote, byte) {
                (Some(q), b) if q == b => quote = None,
                (None, b'\'' | b'"') => quote = Some(byte),
                (None, b'>') => return Some(at + 1),
                _ => {}
            }
            at += 1;
        }
        None
    }

    /// The raw-text element whose start tag opens at the `<` at `at`, and
    /// where its name ends. Only the name is read: whether the tag is closed
    /// is decided once, and only for these elements.
    fn raw_text_open(source: &[u8], at: usize) -> Option<(&'static [u8], usize)> {
        let start = at + 1;
        let len = source[start..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(**b, b'-' | b':'))
            .count();
        let name = &source[start..start + len];
        RAW_TEXT_ELEMENTS
            .into_iter()
            .find(|raw| name.eq_ignore_ascii_case(raw))
            .map(|raw| (raw, start + len))
    }

    fn raw_text_close(source: &[u8], mut at: usize, name: &[u8]) -> Option<usize> {
        while let Some(rel) = memchr::memchr(b'<', source.get(at..)?) {
            let start = at + rel;
            let name_start = start.checked_add(2)?;
            if source.get(start..name_start) == Some(b"</")
                && source
                    .get(name_start..name_start + name.len())
                    .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name))
                && source
                    .get(name_start + name.len())
                    .is_some_and(|b| b.is_ascii_whitespace() || matches!(*b, b'>' | b'/'))
            {
                return tag_end(source, name_start + name.len());
            }
            at = start + 1;
        }
        None
    }

    let mut source_pos = 0usize;
    let mut next_poll = CANCEL_POLL_BYTES;
    let mut output: Option<Vec<u8>> = None;
    // Everything below starts at a `<`; skip straight to the next one.
    while let Some(rel) = memchr::memchr(b'<', &source[source_pos..]) {
        source_pos += rel;
        if source_pos >= next_poll {
            poll(cancel)?;
            next_poll = source_pos + CANCEL_POLL_BYTES;
        }
        if source[source_pos..].starts_with(b"<!--") {
            let body_start = source_pos + 4;
            let body_end = memchr::memmem::find(&source[body_start..], b"-->")
                .map_or(source.len(), |i| body_start + i + 3);
            let bytes = output.get_or_insert_with(|| source.to_vec());
            for byte in &mut bytes[source_pos..body_end] {
                if !matches!(*byte, b'\r' | b'\n') {
                    *byte = b' ';
                }
            }
            source_pos = body_end;
            continue;
        }
        if source[source_pos..].starts_with(b"<%--") {
            let body_start = source_pos + 4;
            let body_end = memchr::memmem::find(&source[body_start..], b"--%>")
                .map_or(source.len(), |i| body_start + i + 4);
            let bytes = output.get_or_insert_with(|| source.to_vec());
            for byte in &mut bytes[source_pos..body_end] {
                if !matches!(*byte, b'\r' | b'\n') {
                    *byte = b' ';
                }
            }
            source_pos = body_end;
            continue;
        }
        if let Some((name, name_end)) = raw_text_open(source, source_pos) {
            // A start tag left open swallows the rest of the input, as in the
            // HTML tokenizer, so nothing after it can be a comment.
            let Some(end) = tag_end(source, name_end) else {
                break;
            };
            if name == b"plaintext" {
                break;
            }
            match raw_text_close(source, end, name) {
                Some(close) => source_pos = close,
                None => break,
            }
            continue;
        }
        source_pos += 1;
    }
    Ok(output)
}

mod exact_index;

#[cfg(test)]
mod joined_texts_tests;

#[cfg(test)]
mod markup_comment_tests;

#[cfg(test)]
mod adversarial_text_tests;

#[cfg(test)]
mod pooled_finding_tests;
