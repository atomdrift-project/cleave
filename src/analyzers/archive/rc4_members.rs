//! Pair opaque APK assets with referenced DEX literals without retaining an APK.
//! Decoding and full container validation live in filefacts; this collector owns
//! bounded cross-member context, provenance, cancellation and archive limits.
use super::{FileType, MemoryArchiveMember, calculate_sha256};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

const MAX_DEX_BYTES: usize = 32 * 1024 * 1024;
const MAX_ASSET_BYTES: usize = 32 * 1024 * 1024;
const MAX_OUTPUT: usize = 16 * 1024 * 1024;
const MAX_KEYS: usize = 8192;
const MAX_ATTEMPTS: usize = 32768;

/// A DEX member's string literals of key length: the candidate keys it adds.
type Literals = Vec<Vec<u8>>;

/// A job [`Collector::read_ahead`] hands to its caller to run elsewhere.
pub(super) type KeyRead = Box<dyn FnOnce() + Send>;

/// A DEX member kept for its literals.
struct Dex {
    data: Arc<Vec<u8>>,
    /// Where its literals arrive, once they are being read ahead.
    ahead: Option<mpsc::Receiver<Literals>>,
}

impl Dex {
    /// Its literals: those read ahead, or read here when none were (or the
    /// thread reading them ended without any).
    fn literals(self, cancelled: &(impl Fn() -> bool + Sync)) -> Literals {
        self.ahead
            .and_then(|ahead| ahead.recv().ok())
            .unwrap_or_else(|| read_literals(&self.data, cancelled))
    }
}

/// The string literals of one DEX that could be a key, in the order
/// filefacts lists them.
fn read_literals(data: &[u8], cancelled: &impl Fn() -> bool) -> Literals {
    if cancelled() {
        return Vec::new();
    }
    let parsed = filefacts::OpenOptions::new()
        .cache(false)
        .file_type(filefacts::FileType::Dex)
        .open(data);
    parsed
        .literals()
        .into_iter()
        .map(|literal| literal.value.as_bytes())
        .filter(|key| (1..=64).contains(&key.len()))
        .map(<[u8]>::to_vec)
        .collect()
}

#[derive(Default)]
pub(super) struct Collector {
    /// DEX members in archive order, kept until an opaque asset makes their
    /// literals worth reading (see [`Collector::keys`]).
    dex: Vec<Dex>,
    /// No thread could be had to read a DEX ahead: the rest wait for
    /// [`Collector::keys`].
    ahead_refused: bool,
    sources: Vec<String>,
    assets: Vec<(String, Vec<u8>)>,
    dex_bytes: usize,
    asset_bytes: usize,
    limited: bool,
}

fn opaque_asset(path: &str, data: &[u8]) -> bool {
    if !path.starts_with("assets/")
        || !(128..=filefacts::recover::rc4::MAX_INPUT).contains(&data.len())
        || std::str::from_utf8(data).is_ok()
    {
        return false;
    }
    // Select by bytes rather than the attacker-controlled filename/extension.
    // Recognized resources remain on their ordinary analyzers.
    let known: &[&[u8]] = &[
        b"\x89PNG",
        b"\xff\xd8\xff",
        b"GIF8",
        b"RIFF",
        b"ID3",
        b"OggS",
        b"fLaC",
        b"OTTO",
        b"ttcf",
        b"wOFF",
        b"wOF2",
        b"\0\x01\0\0",
        b"PK\x03\x04",
        b"dex\n",
        b"\x7fELF",
    ];
    if known.iter().any(|prefix| data.starts_with(prefix)) {
        return false;
    }
    crate::entropy::shannon(&data[..data.len().min(4096)]) >= 6.5
}

impl Collector {
    pub(super) fn observe(&mut self, member: &MemoryArchiveMember, cancelled: &impl Fn() -> bool) {
        if cancelled() || member.relative_path.len() > 4096 {
            return;
        }
        let data: &[u8] = &member.data;
        if member.file_type == FileType::Dex {
            if self.sources.len() >= 16 || self.dex_bytes.saturating_add(data.len()) > MAX_DEX_BYTES
            {
                self.limited = true;
                return;
            }
            self.dex_bytes += data.len();
            self.sources.push(member.relative_path.clone());
            self.dex.push(Dex {
                data: Arc::new(data.to_vec()),
                ahead: None,
            });
        } else if opaque_asset(&member.relative_path, data) {
            if self.assets.len() >= 32
                || self.asset_bytes.saturating_add(data.len()) > MAX_ASSET_BYTES
            {
                self.limited = true;
                return;
            }
            self.asset_bytes += data.len();
            self.assets
                .push((member.relative_path.clone(), data.to_vec()));
        }
    }

    /// Begin reading the literals of the DEX members seen so far, once an
    /// opaque asset has made them worth reading: each read is a job handed
    /// to `spawn`, which runs it off this thread and says whether it could.
    /// Asked again after later members, it begins the DEX members seen since.
    ///
    /// [`Collector::recover`] needs the literals when the archive has been
    /// read through, which a walk that hands its members to the pool does
    /// only as the last of them are analysed: read then, the DEX members of
    /// a 65 MB APK kept the walking thread 0.5 s past the last of its 9,600
    /// members, with the pool idle and every pass over the members waiting.
    /// They are among an APK's first entries, so read as they are seen the
    /// literals are in hand long before.
    pub(super) fn read_ahead(
        &mut self,
        cancellation: Option<&Arc<AtomicBool>>,
        mut spawn: impl FnMut(KeyRead) -> bool,
    ) {
        if self.assets.is_empty() || self.ahead_refused {
            return;
        }
        for dex in self.dex.iter_mut().filter(|dex| dex.ahead.is_none()) {
            let (send, ahead) = mpsc::sync_channel(1);
            let (data, cancellation) = (Arc::clone(&dex.data), cancellation.cloned());
            let read = move || {
                let cancelled = || {
                    cancellation
                        .as_deref()
                        .is_some_and(|flag| flag.load(Ordering::Acquire))
                };
                // The collector may be gone: its walk ended early.
                let _ = send.send(read_literals(&data, &cancelled));
            };
            if !spawn(Box::new(read)) {
                self.ahead_refused = true;
                return;
            }
            dex.ahead = Some(ahead);
        }
    }

    /// Candidate keys: each DEX member's string literals, in archive order,
    /// deduplicated and capped as they were when read on arrival.
    ///
    /// Read only once an opaque asset exists to try them on. Reading each DEX
    /// as it arrived ran filefacts' whole DEX pipeline on the thread walking
    /// the archive, a second time over bytes the member's own analysis also
    /// parses: 0.4 s before the first member of a 62 MB APK could be queued,
    /// for an archive that held no opaque asset at all.
    fn keys(&mut self, cancelled: &(impl Fn() -> bool + Sync)) -> Vec<Vec<u8>> {
        use rayon::prelude::*;
        // One DEX reads independently of the next, so those not read ahead
        // are read side by side; the merge below then walks them in archive
        // order.
        let literals: Vec<Literals> = std::mem::take(&mut self.dex)
            .into_par_iter()
            .map(|dex| dex.literals(cancelled))
            .collect();
        let mut keys: Vec<Vec<u8>> = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        for dex in literals {
            for key in dex {
                if seen.contains(&key) {
                    continue;
                }
                if keys.len() >= MAX_KEYS {
                    self.limited = true;
                    break;
                }
                seen.insert(key.clone());
                keys.push(key);
            }
        }
        keys
    }

    pub(super) fn recover(
        mut self,
        diagnostic: impl FnMut(String),
        cancellation: Option<&AtomicBool>,
    ) -> Vec<MemoryArchiveMember> {
        let cancelled = || cancellation.is_some_and(|flag| flag.load(Ordering::Acquire));
        if self.assets.is_empty() {
            return Vec::new();
        }
        let keys = self.keys(&cancelled);
        self.try_keys(&keys, diagnostic, cancellation)
    }

    /// The assets that decode under one of `keys`, each tried on each within
    /// the probe and output budgets.
    fn try_keys(
        self,
        keys: &[Vec<u8>],
        mut diagnostic: impl FnMut(String),
        cancellation: Option<&AtomicBool>,
    ) -> Vec<MemoryArchiveMember> {
        let cancelled = || cancellation.is_some_and(|flag| flag.load(Ordering::Acquire));
        let mut out = Vec::new();
        if keys.is_empty() {
            return out;
        }
        if self.limited {
            diagnostic(
                "APK RC4 candidate search reached a DEX, key or asset retention budget".into(),
            );
        }
        let mut attempts = 0;
        let mut output = 0usize;
        for (path, data) in self.assets {
            for key in keys {
                if cancelled() {
                    return out;
                }
                attempts += 1;
                if attempts > MAX_ATTEMPTS {
                    diagnostic("APK RC4 candidate search reached its 32768-probe budget".into());
                    return out;
                }
                let Some(decoded) = filefacts::recover::rc4::recover(&data, key, cancellation)
                else {
                    continue;
                };
                if output.saturating_add(decoded.data.len()) > MAX_OUTPUT {
                    diagnostic("APK RC4 recovery reached its 16 MiB output budget".into());
                    return out;
                }
                output += decoded.data.len();
                let (file_type, suffix) = match decoded.kind {
                    filefacts::recover::rc4::Kind::Dex => (FileType::Dex, "dex"),
                    filefacts::recover::rc4::Kind::Zip => (FileType::Zip, "zip"),
                };
                out.push(MemoryArchiveMember {
                    relative_path: format!("{path}.rc4-decoded.{suffix}"),
                    sha256: calculate_sha256(&decoded.data),
                    data: decoded.data.into(),
                    file_type,
                    container_kind: Some("rc4-decoded-asset".into()),
                    fileid: None,
                });
                break;
            }
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn member(path: &str, bytes: &[u8], file_type: FileType) -> MemoryArchiveMember {
        MemoryArchiveMember {
            relative_path: path.into(),
            data: bytes.to_vec().into(),
            file_type,
            sha256: calculate_sha256(bytes),
            container_kind: None,
            fileid: None,
        }
    }

    #[test]
    fn pairs_referenced_dex_keys_with_assets_in_either_order() {
        for reverse in [false, true] {
            let dex = member(
                "classes.dex",
                include_bytes!("testdata/rc4-key.dex"),
                FileType::Dex,
            );
            let asset = member(
                "assets/renamed.jpg",
                include_bytes!("testdata/rc4-asset.bin"),
                FileType::Unknown,
            );
            let mut collector = Collector::default();
            let mut members = vec![dex, asset];
            if reverse {
                members.reverse();
            }
            for member in &members {
                collector.observe(member, &|| false);
            }
            let recovered = collector.recover(|_| {}, None);
            assert_eq!(recovered.len(), 1);
            assert_eq!(&*recovered[0].data, include_bytes!("testdata/rc4-key.dex"));
            assert_eq!(
                recovered[0].container_kind.as_deref(),
                Some("rc4-decoded-asset")
            );
        }
    }

    /// Keys read ahead of the walk's end recover what keys read at its end
    /// do, whether a thread took every read, none, or only the first.
    #[test]
    fn keys_read_ahead_recover_the_same_members() {
        let dex = || {
            member(
                "classes.dex",
                include_bytes!("testdata/rc4-key.dex"),
                FileType::Dex,
            )
        };
        let asset = member(
            "assets/renamed.jpg",
            include_bytes!("testdata/rc4-asset.bin"),
            FileType::Unknown,
        );
        for taken in [0, 1, 2] {
            let mut collector = Collector::default();
            collector.observe(&dex(), &|| false);
            // No asset yet: nothing is worth reading.
            let mut early = 0;
            collector.read_ahead(None, |_| {
                early += 1;
                false
            });
            assert_eq!(early, 0, "read before any asset");
            collector.observe(&asset, &|| false);
            let mut second = dex();
            second.relative_path = "classes2.dex".into();
            collector.observe(&second, &|| false);
            let mut asked = 0;
            std::thread::scope(|threads| {
                collector.read_ahead(None, |read| {
                    asked += 1;
                    if asked > taken {
                        return false;
                    }
                    threads.spawn(read);
                    true
                });
                // Refused once, it does not ask again.
                let mut again = 0;
                collector.read_ahead(None, |_| {
                    again += 1;
                    false
                });
                assert_eq!(again, 0, "asked after a refusal");
            });
            assert_eq!(asked, (taken + 1).min(2));
            assert_eq!(
                collector.dex.iter().filter(|d| d.ahead.is_some()).count(),
                taken
            );
            let recovered = collector.recover(|_| {}, None);
            assert_eq!(recovered.len(), 1);
            assert_eq!(&*recovered[0].data, include_bytes!("testdata/rc4-key.dex"));
        }
    }

    #[test]
    fn bounds_total_key_asset_probes() {
        let mut collector = Collector::default();
        collector.sources.push("classes.dex".into());
        let keys: Vec<Vec<u8>> = (0..MAX_KEYS)
            .map(|i| (i as u64).to_le_bytes().to_vec())
            .collect();
        for i in 0..5 {
            collector.assets.push((
                format!("assets/{i}"),
                include_bytes!("testdata/rc4-asset.bin").to_vec(),
            ));
        }
        let mut notes = Vec::new();
        assert!(
            collector
                .try_keys(&keys, |message| notes.push(message), None)
                .is_empty()
        );
        assert!(
            notes
                .iter()
                .any(|message| message.contains("32768-probe budget"))
        );
    }

    #[test]
    fn requires_dex_context_and_honors_cancellation_and_retention() {
        let asset = member(
            "assets/blob",
            include_bytes!("testdata/rc4-asset.bin"),
            FileType::Unknown,
        );
        let mut collector = Collector::default();
        collector.observe(&asset, &|| false);
        assert!(collector.recover(|_| {}, None).is_empty());
        let mut collector = Collector::default();
        let dex = member(
            "classes.dex",
            include_bytes!("testdata/rc4-key.dex"),
            FileType::Dex,
        );
        collector.observe(&dex, &|| false);
        collector.observe(&asset, &|| false);
        assert!(
            collector
                .recover(|_| {}, Some(&AtomicBool::new(true)))
                .is_empty()
        );
        let mut collector = Collector::default();
        for _ in 0..17 {
            collector.observe(&dex, &|| false);
        }
        assert!(collector.limited);
        assert_eq!(collector.sources.len(), 16);
        assert_eq!(collector.keys(&|| false).len(), 1);
        assert!(!opaque_asset("outside/blob", &asset.data));
        assert!(!opaque_asset(
            "assets/plain.txt",
            b"not an encrypted code container"
        ));
    }
}
