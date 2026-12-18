//! Persistent memo of pure regex-pattern derivations used by the match-index
//! builds: prefix literals ([`super::indexes::StringMatchIndex::extract_regex_literal`])
//! and mandatory atoms ([`crate::composite_rules::evaluators::best_mandatory_atom`],
//! UTF-8 side). Both derive from the pattern string alone, so entries are
//! content-addressed by the pattern itself and survive traits updates unchanged —
//! a ruleset update only computes derivations for patterns it actually added.
//!
//! Why this exists: the four match indexes re-derived every pattern on every
//! process start (~2.3 s wall of regex_syntax parsing per invocation), which
//! dominated cold-start for single-sample scans. With the memo warm the same
//! work is a hash lookup.
//!
//! It also keeps what tree-sitter queries need ([`with_ast_literals`],
//! [`with_ast_analysis`]), so a later process can rule a query out for a file
//! without compiling it, and compile one without re-analyzing it.
//!
//! The two halves live in separate files, each read on first use: the index
//! builds need only the regex half, and a file type with no tree-sitter
//! queries never needs the other. Both are bincode, which reads several times
//! faster than the JSON they replaced (one 17.5 MB file, ~36 ms of every run).
//!
//! Invalidation: an *algorithm* change to any derivation function must bump
//! the version in that half's file name; stale files are simply abandoned.
//! Corrupt or unreadable files degrade to an empty memo (everything
//! recomputes, correctness unaffected). Writes are atomic (tempfile + rename);
//! concurrent processes last-writer-wins over equivalent content.

use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

// The regex half's history: v2 landed mandatory_atom_set (any-of alternation
// atoms, CI runs, anchored prefix composition, engine-mirrored parse mode);
// v3 stopped prefix literals at the last whole UTF-8 character; v4 is v3's
// content as bincode, split from the tree-sitter half; v5 picks atom sets by
// expected hit rate.
const REGEX_FILE: &str = "regex-derivations-v6.bin";
/// The regex half's version, which derivations shipped in `rules.compiled`
/// carry: a build reads only its own. Bump it with [`REGEX_FILE`].
pub(crate) const REGEX_VERSION: &str = "regex-derivations-v6";
const AST_FILE: &str = "ast-derivations-v1.bin";
/// The single JSON file both halves were read from before the split. Read
/// once to migrate, then removed.
const LEGACY_FILE: &str = "regex-derivations-v3.json";

/// Largest memo file read back. The cache directory is writable by other
/// processes, so a planted length prefix must not allocate without bound.
const MAX_FILE_BYTES: usize = 512 << 20;

type AtomSet = Arc<[(String, bool)]>;

/// The regex half.
#[derive(Default, Serialize, Deserialize)]
struct RegexData {
    /// pattern -> guaranteed match prefix (>= 3 chars), or None if inextractable.
    prefix: FxHashMap<String, Option<String>>,
    /// pattern -> longest mandatory UTF-8 literal atom, or None if inextractable.
    atom: FxHashMap<String, Option<String>>,
    /// pattern -> mandatory any-of atom set (atom, case_insensitive), or None.
    atom_set: FxHashMap<String, Option<AtomSet>>,
}

/// The tree-sitter half.
#[derive(Default, Serialize, Deserialize)]
struct AstData {
    /// tree-sitter query text -> per pattern, the any-of literal sets every
    /// match contains (`ast_gate::RequiredLiterals`). A pure function of the
    /// query text: capture quantifiers come from the pattern's own structure,
    /// not the grammar. Only queries that compiled are recorded; a query that
    /// did not is always compiled again.
    ast_literals: FxHashMap<String, AstLiterals>,
    /// [`ast_analysis_key`] -> the pattern analysis tree-sitter computed when
    /// it compiled that query (`tree_sitter::Query::analysis`), which is most
    /// of what compiling it costs. Depends on the grammar as well as the
    /// query text, so unlike the rest of the memo it is keyed by both.
    ast_analysis: FxHashMap<String, Vec<u8>>,
}

/// The legacy JSON file's layout, both halves in one.
#[derive(Default, Deserialize)]
struct LegacyData {
    #[serde(default)]
    prefix: FxHashMap<String, Option<String>>,
    #[serde(default)]
    atom: FxHashMap<String, Option<String>>,
    #[serde(default)]
    atom_set: FxHashMap<String, Option<AtomSet>>,
    #[serde(default)]
    ast_literals: FxHashMap<String, AstLiterals>,
    /// Hex in the JSON form.
    #[serde(default)]
    ast_analysis: FxHashMap<String, String>,
}

/// The stored form of `ast_gate::RequiredLiterals`.
pub(crate) type AstLiterals = Vec<Vec<Vec<(Vec<u8>, bool)>>>;

/// One half: what was loaded from disk, which never changes afterwards and so
/// is read without a lock, and what this process derived since, behind one.
/// The index builds read it from every pool thread at once; a shared lock on
/// the loaded entries measured ~5% of a small-archive run as reader contention.
struct Memo<T> {
    loaded: T,
    added: RwLock<T>,
    dirty: AtomicBool,
}

impl<T: Default> Memo<T> {
    fn new(loaded: Option<T>, migrated: bool) -> Self {
        Self {
            loaded: loaded.unwrap_or_default(),
            added: RwLock::new(T::default()),
            // Migrated entries are owed to the new file.
            dirty: AtomicBool::new(migrated),
        }
    }
}

static REGEX: OnceLock<Memo<RegexData>> = OnceLock::new();
static AST: OnceLock<Memo<AstData>> = OnceLock::new();
static LEGACY: OnceLock<Option<LegacyData>> = OnceLock::new();

fn regex_memo() -> &'static Memo<RegexData> {
    REGEX.get_or_init(|| match load::<RegexData>(REGEX_FILE) {
        Some(data) => Memo::new(Some(data), false),
        None => {
            // A first run: what the installed rules shipped with, else the
            // pre-split JSON. Either is owed to the local file.
            let seeded = shipped_regex().or_else(|| {
                legacy().map(|old| RegexData {
                    prefix: old.prefix.clone(),
                    atom: old.atom.clone(),
                    atom_set: old.atom_set.clone(),
                })
            });
            let had = seeded.is_some();
            Memo::new(seeded, had)
        }
    })
}

/// The regex derivations the installed `rules.compiled` carries, if this
/// build trusts it and they are at [`REGEX_VERSION`].
fn shipped_regex() -> Option<RegexData> {
    let compiled = crate::compiled_rules::shipped(&crate::cache::traits_path())?;
    let bytes = match compiled.derivations(REGEX_VERSION) {
        Ok(bytes) => bytes?,
        Err(error) => {
            tracing::debug!(%error, "shipped derivations unreadable; deriving");
            return None;
        }
    };
    match bincode::serde::decode_from_slice::<RegexData, _>(&bytes, bincode_config()) {
        Ok((data, _)) => {
            tracing::debug!(bytes = bytes.len(), "loaded shipped regex derivations");
            Some(data)
        }
        Err(error) => {
            tracing::debug!(%error, "shipped derivations unreadable; deriving");
            None
        }
    }
}

/// The regex derivations `build` makes, encoded to ship in `rules.compiled`.
/// Run on an empty memo, they are exactly the entries the indexes `build`
/// warms need; a memo already in use adds whatever else it held.
pub(crate) fn recorded(build: impl FnOnce()) -> Result<Vec<u8>, bincode::error::EncodeError> {
    if REGEX.set(Memo::new(None, false)).is_err() {
        tracing::warn!("derivation memo already in use; shipping its other entries too");
    }
    build();
    // Sorted, so the same rules ship the same bytes: a publisher that compares
    // files sees no change where there is none. Read back as `RegexData`.
    let memo = regex_memo();
    let added = memo.added.read();
    #[derive(Serialize)]
    struct Shipped<'a> {
        prefix: std::collections::BTreeMap<&'a String, &'a Option<String>>,
        atom: std::collections::BTreeMap<&'a String, &'a Option<String>>,
        atom_set: std::collections::BTreeMap<&'a String, &'a Option<AtomSet>>,
    }
    bincode::serde::encode_to_vec(
        &Shipped {
            prefix: sorted(&memo.loaded.prefix, &added.prefix),
            atom: sorted(&memo.loaded.atom, &added.atom),
            atom_set: sorted(&memo.loaded.atom_set, &added.atom_set),
        },
        bincode_config(),
    )
}

/// `loaded` and `added` as one map in key order.
fn sorted<'a, T>(
    loaded: &'a FxHashMap<String, T>,
    added: &'a FxHashMap<String, T>,
) -> std::collections::BTreeMap<&'a String, &'a T> {
    loaded.iter().chain(added).collect()
}

/// The regex half as stored: what was loaded and what was added since.
fn encode_regex(memo: &Memo<RegexData>) -> Result<Vec<u8>, bincode::error::EncodeError> {
    #[derive(Serialize)]
    struct Union<'a> {
        prefix: Merged<'a, Option<String>>,
        atom: Merged<'a, Option<String>>,
        atom_set: Merged<'a, Option<AtomSet>>,
    }
    let added = memo.added.read();
    bincode::serde::encode_to_vec(
        &Union {
            prefix: Merged(&memo.loaded.prefix, &added.prefix),
            atom: Merged(&memo.loaded.atom, &added.atom),
            atom_set: Merged(&memo.loaded.atom_set, &added.atom_set),
        },
        bincode_config(),
    )
}

fn ast_memo() -> &'static Memo<AstData> {
    AST.get_or_init(|| match load::<AstData>(AST_FILE) {
        Some(data) => Memo::new(Some(data), false),
        None => {
            let migrated = legacy().map(|old| AstData {
                ast_literals: old.ast_literals.clone(),
                ast_analysis: old
                    .ast_analysis
                    .iter()
                    .filter_map(|(key, hex)| Some((key.clone(), hex::decode(hex).ok()?)))
                    .collect(),
            });
            let had = migrated.is_some();
            Memo::new(migrated, had)
        }
    })
}

/// Load both halves now, ahead of their first use.
pub(crate) fn preload() {
    rayon::join(
        || {
            regex_memo();
        },
        || {
            ast_memo();
        },
    );
}

fn memo_path(name: &str) -> Option<std::path::PathBuf> {
    if crate::cache::skip_mapper_cache() {
        return None;
    }
    crate::cache::cache_dir().ok().map(|d| d.join(name))
}

fn bincode_config() -> impl bincode::config::Config {
    bincode::config::standard().with_limit::<MAX_FILE_BYTES>()
}

fn load<T: DeserializeOwned>(name: &str) -> Option<T> {
    let bytes = std::fs::read(memo_path(name)?).ok()?;
    match bincode::serde::decode_from_slice::<T, _>(&bytes, bincode_config()) {
        Ok((data, _)) => {
            tracing::debug!(file = name, bytes = bytes.len(), "loaded derivation memo");
            Some(data)
        }
        Err(e) => {
            tracing::debug!(file = name, error = %e, "derivation memo unreadable; recomputing");
            None
        }
    }
}

/// The pre-split JSON memo, read at most once per process.
fn legacy() -> Option<&'static LegacyData> {
    LEGACY
        .get_or_init(|| {
            let mut bytes = std::fs::read(memo_path(LEGACY_FILE)?).ok()?;
            simd_json::from_slice::<LegacyData>(&mut bytes).ok()
        })
        .as_ref()
}

/// The memoized value of `pattern` in `field`, computing and recording it with
/// `compute` on a miss.
fn memoized<T: Clone>(
    pattern: &str,
    field: fn(&RegexData) -> &FxHashMap<String, T>,
    field_mut: fn(&mut RegexData) -> &mut FxHashMap<String, T>,
    compute: impl FnOnce() -> T,
) -> T {
    let memo = regex_memo();
    if let Some(hit) = field(&memo.loaded).get(pattern) {
        return hit.clone();
    }
    if let Some(hit) = field(&memo.added.read()).get(pattern) {
        return hit.clone();
    }
    let computed = compute();
    field_mut(&mut memo.added.write()).insert(pattern.to_owned(), computed.clone());
    memo.dirty.store(true, Ordering::Relaxed);
    computed
}

/// Memoized [`super::indexes::StringMatchIndex::extract_regex_literal`].
pub(crate) fn prefix_literal(pattern: &str) -> Option<String> {
    memoized(
        pattern,
        |d| &d.prefix,
        |d| &mut d.prefix,
        || super::indexes::StringMatchIndex::extract_regex_literal(pattern),
    )
}

/// Memoized UTF-8 projection of
/// [`crate::composite_rules::evaluators::best_mandatory_atom`] — every index
/// call site immediately discards non-UTF-8 atoms, so only the string form is
/// stored.
pub(crate) fn mandatory_atom_utf8(pattern: &str) -> Option<String> {
    memoized(
        pattern,
        |d| &d.atom,
        |d| &mut d.atom,
        || {
            crate::composite_rules::evaluators::best_mandatory_atom(pattern)
                .and_then(|b| String::from_utf8(b).ok())
        },
    )
}

/// Memoized [`crate::composite_rules::evaluators::mandatory_atom_set`].
pub(crate) fn mandatory_atom_set(pattern: &str) -> Option<Vec<(String, bool)>> {
    shared_atom_set(pattern).map(|atoms| atoms.to_vec())
}

/// [`mandatory_atom_set`] as the memo holds it, shared rather than copied:
/// the index builds read ~100k of these and only iterate them.
pub(crate) fn shared_atom_set(pattern: &str) -> Option<AtomSet> {
    memoized(
        pattern,
        |d| &d.atom_set,
        |d| &mut d.atom_set,
        || crate::composite_rules::evaluators::mandatory_atom_set(pattern).map(Arc::from),
    )
}

thread_local! {
    /// Per-thread view of `atom_set`, handing out borrows instead of clones.
    static LOCAL_ATOM_SETS: std::cell::RefCell<FxHashMap<Box<str>, Option<AtomSet>>> =
        std::cell::RefCell::new(FxHashMap::default());
}

/// Run `f` over the memoized atom set of `pattern` without cloning it.
///
/// Each worker looks up the shared literals once per pattern and borrows them
/// from its local map for subsequent archive members.
pub(crate) fn with_mandatory_atom_set<R>(
    pattern: &str,
    f: impl FnOnce(Option<&[(String, bool)]>) -> R,
) -> R {
    LOCAL_ATOM_SETS.with(|cell| {
        let mut map = cell.borrow_mut();
        if !map.contains_key(pattern) {
            let shared = shared_atom_set(pattern);
            map.insert(Box::from(pattern), shared);
        }
        f(map.get(pattern).and_then(Option::as_deref))
    })
}

/// Process-wide memo of [`crate::composite_rules::evaluators::extended_index_atom_set`]
/// for patterns where [`shared_atom_set`] returned `None`.
pub(crate) fn shared_extended_atom_set(pattern: &str) -> Option<AtomSet> {
    static EXT_SETS: OnceLock<RwLock<FxHashMap<Box<str>, Option<AtomSet>>>> = OnceLock::new();
    let cache = EXT_SETS.get_or_init(|| RwLock::new(FxHashMap::default()));
    if let Some(hit) = cache.read().get(pattern) {
        return hit.clone();
    }
    let computed =
        crate::composite_rules::evaluators::extended_index_atom_set(pattern).map(Arc::from);
    cache
        .write()
        .entry(Box::from(pattern))
        .or_insert_with(|| computed.clone())
        .clone()
}

thread_local! {
    static LOCAL_EXT_ATOM_SETS: std::cell::RefCell<FxHashMap<Box<str>, Option<AtomSet>>> =
        std::cell::RefCell::new(FxHashMap::default());
}

/// Borrow the memoized extended atom set of `pattern` from thread-local storage.
pub(crate) fn with_extended_atom_set<R>(
    pattern: &str,
    f: impl FnOnce(Option<&[(String, bool)]>) -> R,
) -> R {
    LOCAL_EXT_ATOM_SETS.with(|cell| {
        let mut map = cell.borrow_mut();
        if !map.contains_key(pattern) {
            let shared = shared_extended_atom_set(pattern);
            map.insert(Box::from(pattern), shared);
        }
        f(map.get(pattern).and_then(Option::as_deref))
    })
}

/// Run `f` over the literals `query` requires, if a process that compiled it
/// recorded them.
pub(crate) fn with_ast_literals<R>(query: &str, f: impl FnOnce(&AstLiterals) -> R) -> Option<R> {
    let memo = ast_memo();
    if let Some(hit) = memo.loaded.ast_literals.get(query) {
        return Some(f(hit));
    }
    memo.added.read().ast_literals.get(query).map(f)
}

/// Record the literals `query` requires, derived from its compiled form.
pub(crate) fn record_ast_literals(query: &str, literals: AstLiterals) {
    let memo = ast_memo();
    if memo.loaded.ast_literals.contains_key(query)
        || memo.added.read().ast_literals.contains_key(query)
    {
        return;
    }
    memo.added
        .write()
        .ast_literals
        .insert(query.to_owned(), literals);
    memo.dirty.store(true, Ordering::Relaxed);
}

/// The memo key of `query` compiled for `grammar`: fixed-size, because a
/// combined query bank runs to hundreds of kilobytes of source.
fn ast_analysis_key(grammar: &str, query: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(grammar.as_bytes());
    hasher.update([0]);
    hasher.update(query.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compile `query` with `compile`, handing it the pattern analysis an earlier
/// process recorded for this grammar and query (empty when none did), and
/// record the analysis of a query compiled without one.
pub(crate) fn with_ast_analysis(
    grammar: &str,
    query: &str,
    compile: impl FnOnce(&[u8]) -> Option<tree_sitter::Query>,
) -> Option<tree_sitter::Query> {
    let memo = ast_memo();
    let key = ast_analysis_key(grammar, query);
    if let Some(analysis) = memo.loaded.ast_analysis.get(&key) {
        return compile(analysis);
    }
    // Cloned out so the compile does not run under the lock.
    let recorded = memo.added.read().ast_analysis.get(&key).cloned();
    if let Some(analysis) = recorded {
        // tree-sitter analyzes a query handed an analysis that does not fit it.
        return compile(&analysis);
    }
    let compiled = compile(&[])?;
    memo.added
        .write()
        .ast_analysis
        .insert(key, compiled.analysis().to_vec());
    memo.dirty.store(true, Ordering::Relaxed);
    Some(compiled)
}

/// A map serialized as the union of what was loaded and what was added since,
/// without cloning the loaded one: entries are only ever added, so a key in
/// both carries the same value. bincode needs the length up front.
struct Merged<'a, T>(&'a FxHashMap<String, T>, &'a FxHashMap<String, T>);

impl<T: Serialize> Serialize for Merged<'_, T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let extra: Vec<_> = self
            .1
            .iter()
            .filter(|(k, _)| !self.0.contains_key(*k))
            .collect();
        let mut map = s.serialize_map(Some(self.0.len() + extra.len()))?;
        for (k, v) in self.0.iter().chain(extra) {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

/// Write `bytes` to the memo file `name`, atomically. False when it failed.
fn write_file(name: &str, bytes: &[u8]) -> bool {
    let Some(path) = memo_path(name) else {
        return true;
    };
    // pid+seq-suffixed so concurrent processes and concurrent workers in one
    // process never interleave writes into the same temporary path.
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let written = std::fs::write(&tmp, bytes).is_ok() && std::fs::rename(&tmp, &path).is_ok();
    if written {
        tracing::debug!(
            file = name,
            bytes = bytes.len(),
            "persisted derivation memo"
        );
    }
    written
}

/// Flush each half to disk if an entry was added since it was loaded. Called
/// after the match indexes finish building, and after each top-level
/// analysis, which is when tree-sitter queries first compile.
pub(crate) fn persist() {
    if let Some(memo) = REGEX.get()
        && memo.dirty.swap(false, Ordering::Relaxed)
    {
        // Serialized under the lock; written without it.
        let encoded = encode_regex(memo);
        let written = encoded.is_ok_and(|bytes| write_file(REGEX_FILE, &bytes));
        if !written {
            // Keep the entries owed to disk for the next flush.
            memo.dirty.store(true, Ordering::Relaxed);
        }
    }
    if let Some(memo) = AST.get()
        && memo.dirty.swap(false, Ordering::Relaxed)
    {
        #[derive(Serialize)]
        struct Union<'a> {
            ast_literals: Merged<'a, AstLiterals>,
            ast_analysis: Merged<'a, Vec<u8>>,
        }
        let encoded = {
            let added = memo.added.read();
            bincode::serde::encode_to_vec(
                &Union {
                    ast_literals: Merged(&memo.loaded.ast_literals, &added.ast_literals),
                    ast_analysis: Merged(&memo.loaded.ast_analysis, &added.ast_analysis),
                },
                bincode_config(),
            )
        };
        let written = encoded.is_ok_and(|bytes| write_file(AST_FILE, &bytes));
        if !written {
            memo.dirty.store(true, Ordering::Relaxed);
        }
    }
    // Once both halves have their own files, the JSON they came from is spent.
    if LEGACY.get().is_some_and(Option::is_some)
        && memo_path(REGEX_FILE).is_some_and(|p| p.is_file())
        && memo_path(AST_FILE).is_some_and(|p| p.is_file())
        && let Some(legacy) = memo_path(LEGACY_FILE)
    {
        let _ = std::fs::remove_file(legacy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map<T>(entries: impl IntoIterator<Item = (&'static str, T)>) -> FxHashMap<String, T> {
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect()
    }

    /// What `persist` writes reads back as the union of what was loaded and
    /// what was added, each key once.
    #[test]
    #[allow(clippy::expect_used)]
    fn persisted_union_reads_back() {
        let loaded = RegexData {
            prefix: map([("a+", Some("aaa".to_owned())), ("b", None)]),
            atom: map([("x", Some("xyz".to_owned()))]),
            atom_set: map([("c|d", Some(Arc::from(vec![("c".to_owned(), false)])))]),
        };
        let added = RegexData {
            prefix: map([("b", None), ("new", Some("new".to_owned()))]),
            atom: FxHashMap::default(),
            atom_set: map([("e", None)]),
        };
        #[derive(Serialize)]
        struct Union<'a> {
            prefix: Merged<'a, Option<String>>,
            atom: Merged<'a, Option<String>>,
            atom_set: Merged<'a, Option<AtomSet>>,
        }
        let bytes = bincode::serde::encode_to_vec(
            &Union {
                prefix: Merged(&loaded.prefix, &added.prefix),
                atom: Merged(&loaded.atom, &added.atom),
                atom_set: Merged(&loaded.atom_set, &added.atom_set),
            },
            bincode_config(),
        )
        .unwrap_or_default();
        let (back, _) = bincode::serde::decode_from_slice::<RegexData, _>(&bytes, bincode_config())
            .expect("persisted memo reads back");
        assert_eq!(back.prefix.len(), 3);
        assert_eq!(back.prefix.get("new"), Some(&Some("new".to_owned())));
        assert_eq!(back.prefix.get("b"), Some(&None));
        assert_eq!(back.atom.get("x"), Some(&Some("xyz".to_owned())));
        assert_eq!(back.atom_set.len(), 2);
        assert_eq!(
            back.atom_set
                .get("c|d")
                .and_then(|s| s.as_deref().map(<[_]>::to_vec)),
            Some(vec![("c".to_owned(), false)])
        );
    }

    /// A planted length prefix fails to decode instead of allocating it.
    #[test]
    fn oversized_length_prefix_is_refused() {
        let mut bytes = vec![0xFD];
        bytes.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(
            bincode::serde::decode_from_slice::<RegexData, _>(&bytes, bincode_config()).is_err()
        );
    }
}
