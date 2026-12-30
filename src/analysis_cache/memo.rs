//! In-process memo in front of the SQLite caches.
//!
//! Identical bytes recur constantly within one run — a corpus of npm packages
//! carrying the same worm payload, a vsix shipping per-language copies of every
//! DLL — and each copy re-ran the full analysis whenever the persistent cache
//! was disabled (`CLEAVE_SKIP_CACHE=1`, every benchmark and the worker) or
//! simply not yet written by a concurrent sibling on another thread. Measured
//! on a 510-package npm corpus: seven byte-identical 10 MB `bun_environment.js`
//! members cost ~33 CPU-seconds each, a quarter of the whole scan.
//!
//! The memo mirrors the persistent cache exactly — same keys (sha256, typed
//! options hash, traits revision), same serialized `FileAnalysis`/report
//! values, same path guards applied by the callers — so a memo hit is
//! indistinguishable from a warm-cache hit. It lives and dies with the process,
//! so it never reuses a previous run's results. Byte-budgeted LRU
//! (`CLEAVE_ANALYSIS_MEMO_MB`, default 64; `0` disables).
//!
//! 64, not 256: on the npm corpus the memo held 254 MB to serve 1,447 hits
//! against 17,844 misses, and at 64 MB it holds 63 MB and still serves 1,472 —
//! the duplicates that matter are the seven 10 MB `bun_environment.js` copies,
//! so the rest was retention with no hit behind it.

use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    Report,
    FileAnalysis,
}

#[derive(Clone)]
pub(super) enum MemoValue {
    Json(Arc<[u8]>),
    FileAnalysis(Arc<crate::types::FileAnalysis>, usize),
    Report(Arc<crate::types::AnalysisReport>, usize),
}

impl MemoValue {
    fn byte_len(&self) -> usize {
        match self {
            Self::Json(bytes) => bytes.len(),
            Self::FileAnalysis(_, bytes) | Self::Report(_, bytes) => *bytes,
        }
    }
}

struct Memo {
    entries: lru::LruCache<(Kind, String), MemoValue>,
    bytes: usize,
    budget: usize,
    hits: u64,
    misses: u64,
}

impl Memo {
    /// Insert `value`, then evict least-recently-used entries until the
    /// byte budget holds. Values over a quarter of the budget are skipped
    /// so one giant report cannot flush the whole cache. Returns evicted
    /// values so the caller drops them outside the mutex.
    fn insert(&mut self, kind: Kind, key: String, value: MemoValue) -> Vec<MemoValue> {
        let len = value.byte_len();
        if len > self.budget / 4 {
            return Vec::new();
        }
        let mut evicted = Vec::new();
        if let Some((_, old)) = self.entries.push((kind, key), value) {
            self.bytes = self.bytes.saturating_sub(old.byte_len());
            evicted.push(old);
        }
        self.bytes += len;
        while self.bytes > self.budget {
            let Some((_, old)) = self.entries.pop_lru() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(old.byte_len());
            evicted.push(old);
        }
        evicted
    }
}

static MEMO: OnceLock<Option<Mutex<Memo>>> = OnceLock::new();

pub(super) fn max_entry() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::env::parse::<usize>("CLEAVE_ANALYSIS_MEMO_MB")
            .unwrap_or(192)
            .saturating_mul(1024 * 1024)
            / 4
    })
}

fn memo() -> Option<&'static Mutex<Memo>> {
    MEMO.get_or_init(|| {
        let budget = max_entry() * 4;
        (budget > 0).then(|| {
            Mutex::new(Memo {
                entries: lru::LruCache::unbounded(),
                bytes: 0,
                budget,
                hits: 0,
                misses: 0,
            })
        })
    })
    .as_ref()
}

pub(super) fn get_entry(kind: Kind, key: &str) -> Option<MemoValue> {
    let m = memo()?;
    let mut m = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let hit = m.entries.get(&(kind, key.to_string())).cloned();
    if hit.is_some() {
        m.hits += 1;
    } else {
        m.misses += 1;
    }
    hit
}

#[cfg(test)]
pub(super) fn get(kind: Kind, key: &str) -> Option<Arc<[u8]>> {
    match get_entry(kind, key)? {
        MemoValue::Json(bytes) => Some(bytes),
        MemoValue::FileAnalysis(_, _) | MemoValue::Report(_, _) => None,
    }
}

pub(super) fn put_entry(kind: Kind, key: String, value: MemoValue) {
    let Some(m) = memo() else { return };
    let evicted = {
        let mut guard = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(kind, key, value)
    };
    drop(evicted);
}

pub(super) fn put(kind: Kind, key: String, value: Vec<u8>) {
    put_entry(kind, key, MemoValue::Json(Arc::from(value)));
}

/// `(entries, bytes, hits, misses)` for end-of-scan logging.
pub(crate) fn stats() -> (usize, usize, u64, u64) {
    memo().map_or((0, 0, 0, 0), |m| {
        let m = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (m.entries.len(), m.bytes, m.hits, m.misses)
    })
}

#[cfg(test)]
mod tests {
    use super::{Kind, get, put};
    use crate::types::{Evidence, FileAnalysis, Finding, traits_findings::finding_spans};

    #[test]
    fn file_analysis_memo_roundtrip_preserves_nul_match_span()
    -> Result<(), Box<dyn std::error::Error>> {
        let value = "parseInt\0\u{1}\u{16}(Ljava/lang/String;I)I";
        let finding = Finding {
            id: "test/java-parse-int".into(),
            evidence: vec![Evidence {
                method: "hex".into(),
                value: value.into(),
                offsets: vec![4243],
                ..Default::default()
            }],
            ..Default::default()
        };
        let file = FileAnalysis {
            sha256: "b292-nul-span-memo-regression".into(),
            findings: vec![finding],
            ..Default::default()
        };

        let key = "b292-nul-span-memo-regression";
        let bytes = serde_json::to_vec(&file)?;
        put(Kind::FileAnalysis, key.to_string(), bytes);
        let cached = get(Kind::FileAnalysis, key)
            .ok_or_else(|| std::io::Error::other("memo contains the entry"))?;
        let restored: FileAnalysis = serde_json::from_slice(&cached)?;

        let evidence = &restored.findings[0].evidence[0];
        assert!(!evidence.value.contains('\0'));
        assert_eq!(evidence.value.len(), 32);
        assert_eq!(evidence.match_len, Some(33));
        assert_eq!(finding_spans(&restored.findings[0]), [[4243, 33]]);
        Ok(())
    }
}
