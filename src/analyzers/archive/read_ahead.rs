//! Decode a slow stream, or an archive's next large member, ahead of the
//! thread that reads it.

use super::guards::MIN_ZIP_BOMB_UNCOMPRESSED_SIZE;
use super::streams::{Codec, Streams};
use super::utils::calculate_sha256;
use crate::types::ArchiveEntry;
use std::io::{self, Read};
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::{Scope, ScopedJoinHandle};

/// Bytes decoded per hand-off to the reader.
const CHUNK: usize = 1 << 20;

/// A reader fed by a helper thread that decodes `source` up to `ahead` bytes
/// in front of it.
///
/// An archive's members are analyzed a window at a time, and the thread that
/// fills a window is the one that then waits for its analysis. An xz or bzip2
/// stream decodes at about 130 MB/s on that one thread, so the pool idled
/// while each window filled and the decoder idled while it was analyzed.
/// Decoded ahead, the next window is already in memory when the last one is
/// done.
///
/// The helper needs nothing but `source`: it never asks the rayon pool for
/// anything, so a pool worker may wait on it. Handing the *analysis* to a
/// helper instead, as this once did, has the worker wait on a thread that
/// waits for a worker; with one such archive per worker, all of them waited.
pub(super) struct ReadAhead {
    chunks: Receiver<io::Result<Vec<u8>>>,
    chunk: Vec<u8>,
    read: usize,
}

impl ReadAhead {
    /// Decode `source` on a thread of `scope`, at most `ahead` bytes in front
    /// of the returned reader. Dropping the reader stops the thread.
    ///
    /// # Errors
    /// When the thread cannot be started.
    pub(super) fn spawn<'scope, R: Read + Send + 'scope>(
        scope: &'scope Scope<'scope, '_>,
        mut source: R,
        ahead: usize,
    ) -> io::Result<Self> {
        let (tx, chunks) = sync_channel((ahead / CHUNK).max(1));
        std::thread::Builder::new()
            .name("archive-read-ahead".into())
            .spawn_scoped(scope, move || {
                loop {
                    let mut chunk = Vec::with_capacity(CHUNK);
                    let read = source.by_ref().take(CHUNK as u64).read_to_end(&mut chunk);
                    // What was decoded before an error is still the stream's:
                    // the reader gets those bytes, then the error.
                    let last = read.is_err() || chunk.len() < CHUNK;
                    if !chunk.is_empty() && tx.send(Ok(chunk)).is_err() {
                        return;
                    }
                    if let Err(error) = read {
                        let _ = tx.send(Err(error));
                    }
                    if last {
                        return;
                    }
                }
            })?;
        Ok(Self {
            chunks,
            chunk: Vec::new(),
            read: 0,
        })
    }
}

impl Read for ReadAhead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read == self.chunk.len() {
            match self.chunks.recv() {
                Ok(Ok(chunk)) => {
                    self.chunk = chunk;
                    self.read = 0;
                }
                Ok(Err(error)) => return Err(error),
                // The helper is done: the stream has ended.
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.chunk.len() - self.read);
        buf[..n].copy_from_slice(&self.chunk[self.read..self.read + n]);
        self.read += n;
        Ok(n)
    }
}

/// The xz stream of a `.tar.xz`, decoded for its walk and, with the same
/// bytes, for the parse of the same file.
///
/// The parse lists a compressed tar's members by inflating all of it, as
/// the walk does to unpack them: a 34 MB `.tar.xz` of 105 MB was decoded by
/// both, and its first 16 MiB a third time, 0.6 s of a core each. The parse
/// reads what is written to `sharing` in place of its own decoder's bytes
/// ([`filefacts::ParsedFile::inflating`]).
///
/// What the parse reports must be what it reports alone, so the bytes are
/// shared only while its decoder would yield them too. That one is held to
/// [`filefacts::Inflating::XZ_MEMORY`], so this one is as well, and where a
/// stream needs more the sharing ends and the walk goes on without the
/// limit, as it always has. Stopped anywhere short of a clean end at the
/// file's last byte, the parse inflates the rest itself.
pub(super) struct SharedXz<'a> {
    data: &'a [u8],
    shared: Option<SharedStream<'a>>,
    /// What the walk reads once nothing is shared.
    own: Streams<&'a [u8]>,
}

/// The file's first xz stream, decoded within the parse's memory limit.
struct SharedStream<'a> {
    decoder: xz2::bufread::XzDecoder<&'a [u8]>,
    sharing: filefacts::Inflating,
    /// Bytes yielded: where an unlimited decoder takes over.
    made: u64,
}

impl<'a> SharedXz<'a> {
    /// A decoder of `data` that writes what it yields to `sharing`.
    pub(super) fn new(data: &'a [u8], sharing: Option<filefacts::Inflating>) -> Self {
        let shared = sharing.and_then(|sharing| {
            let stream =
                xz2::stream::Stream::new_stream_decoder(filefacts::Inflating::XZ_MEMORY, 0).ok()?;
            Some(SharedStream {
                decoder: xz2::bufread::XzDecoder::new_stream(data, stream),
                sharing,
                made: 0,
            })
        });
        Self {
            data,
            shared,
            own: Streams::new(Codec::Xz, data),
        }
    }
}

impl Read for SharedXz<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(mut shared) = self.shared.take() else {
            return self.own.read(buf);
        };
        match shared.decoder.read(buf) {
            Ok(0) => {
                // The walk reads on into any stream after this one without
                // the limit; the parse, its bytes cut here, reads on alone.
                let rest = shared.decoder.into_inner();
                if rest.is_empty() {
                    shared.sharing.whole();
                }
                self.own = Streams::after(Codec::Xz, rest);
                self.own.read(buf)
            }
            Ok(n) => {
                if let Some(made) = buf.get(..n) {
                    shared.sharing.push(made);
                }
                shared.made += n as u64;
                self.shared = Some(shared);
                Ok(n)
            }
            Err(error) => {
                let limited = error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<xz2::stream::Error>())
                    .is_some_and(|inner| matches!(inner, xz2::stream::Error::MemLimit));
                if !limited {
                    self.own = Streams::after(Codec::Xz, &[]);
                    return Err(error);
                }
                // The limit was the parse's. A read that fails may have
                // decoded bytes it did not return, so the stream is taken
                // from its start, past what was returned.
                self.own = Streams::new(Codec::Xz, self.data);
                io::copy(&mut self.own.by_ref().take(shared.made), &mut io::sink())?;
                self.own.read(buf)
            }
        }
    }
}

/// The smallest member worth a thread of its own: below it, starting the
/// thread costs more of the walk than inflating the member does.
const MEMBER_AHEAD_MIN_BYTES: u64 = 4 << 20;

/// One ZIP member inflated to its declared size, as
/// [`super::zip::read_indexed_member_prefix`] gives it.
pub(super) struct MemberRead {
    /// The member's bytes, and whether it inflates past its declared size.
    pub(super) read: anyhow::Result<(Vec<u8>, bool)>,
    /// The SHA-256 of those bytes, when the helper thread read them.
    pub(super) sha256: Option<String>,
}

/// How far a member's inflation may run in front of its hashing.
const HASH_BEHIND_BYTES: usize = 8 << 20;

impl MemberRead {
    fn of(data: &[u8], entry: &ArchiveEntry, hashed: bool) -> Self {
        if hashed
            && entry.compression_method.as_deref() == Some("deflate")
            && let Some(read) = Self::hashed_beside(data, entry)
        {
            return read;
        }
        let read = super::zip::read_indexed_member_prefix(data, entry, entry.size_bytes);
        let sha256 = match &read {
            Ok((bytes, _)) if hashed => Some(calculate_sha256(bytes)),
            _ => None,
        };
        Self { read, sha256 }
    }

    /// [`Self::of`] a deflated member, hashed: inflated on a thread of its
    /// own while this one hashes each piece as it arrives. One after the
    /// other, the hash of a 40 MB library added 18 ms to the 55 ms its
    /// inflation takes, and no member of a window is analyzed before all of
    /// it is read. `None` when that thread cannot be started.
    fn hashed_beside(data: &[u8], entry: &ArchiveEntry) -> Option<Self> {
        use sha2::{Digest, Sha256};
        let failed = |error: anyhow::Error| Self {
            read: Err(error),
            sha256: None,
        };
        let compressed = match super::zip::member_extent(data, entry) {
            Ok(compressed) => compressed,
            Err(error) => return Some(failed(error)),
        };
        let cap = usize::try_from(entry.size_bytes).unwrap_or(usize::MAX);
        // One byte past the declared size says the member runs past it.
        let inflated =
            flate2::read::DeflateDecoder::new(compressed).take(entry.size_bytes.saturating_add(1));
        std::thread::scope(|scope| {
            let pieces = ReadAhead::spawn(scope, inflated, HASH_BEHIND_BYTES).ok()?;
            // The declared size is only a claim: no more is set aside for it
            // than for the largest member read ahead.
            let mut bytes = Vec::with_capacity(cap.min(MIN_ZIP_BOMB_UNCOMPRESSED_SIZE as usize));
            let mut hasher = Sha256::new();
            for piece in &pieces.chunks {
                match piece {
                    Ok(piece) => {
                        hasher.update(&piece);
                        bytes.extend_from_slice(&piece);
                    }
                    Err(error) => return Some(failed(error.into())),
                }
            }
            let overran = bytes.len() > cap;
            bytes.truncate(cap);
            let sha256 = if overran {
                calculate_sha256(&bytes)
            } else {
                hex::encode(hasher.finalize())
            };
            Some(Self {
                read: Ok((bytes, overran)),
                sha256: Some(sha256),
            })
        })
    }
}

/// Inflates a ZIP walk's large members one ahead of the walk.
///
/// The walk inflates and hashes members in order on one thread, and analyzes
/// none of a window until all of it is read: an archive of two 40 MB
/// libraries spent 130 ms there with the pool idle. The next large member is
/// inflated and hashed on a helper thread while the walk reads the one before
/// it. The helper asks the rayon pool for nothing (see [`ReadAhead`]).
///
/// The walk's guards have not judged a member when it is read ahead. So only
/// the large member after the one the walk is at is read ahead, none is as
/// large as the compression-ratio guard can reject
/// ([`MIN_ZIP_BOMB_UNCOMPRESSED_SIZE`]), and one the walk then passes over
/// is the last: an archive built to waste the reading wastes one member
/// below that size.
pub(super) struct MembersAhead<'scope, 'env> {
    scope: &'scope Scope<'scope, 'env>,
    data: &'env [u8],
    entries: &'env [ArchiveEntry],
    /// The members worth reading ahead that the walk has not reached, in order.
    large: std::iter::Peekable<std::vec::IntoIter<usize>>,
    pending: Option<(usize, ScopedJoinHandle<'scope, MemberRead>)>,
}

impl<'scope, 'env> MembersAhead<'scope, 'env> {
    /// Read the large members of `entries`, which index `data`, ahead on
    /// threads of `scope`; none when not `enabled`.
    pub(super) fn new(
        scope: &'scope Scope<'scope, 'env>,
        data: &'env [u8],
        entries: &'env [ArchiveEntry],
        enabled: bool,
    ) -> Self {
        let large: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                enabled
                    && !entry.encrypted
                    && entry.compression_method.as_deref() == Some("deflate")
                    && (MEMBER_AHEAD_MIN_BYTES..MIN_ZIP_BOMB_UNCOMPRESSED_SIZE)
                        .contains(&entry.size_bytes)
            })
            .map(|(index, _)| index)
            .collect();
        Self {
            scope,
            data,
            entries,
            large: large.into_iter().peekable(),
            pending: None,
        }
    }

    /// The member at `index` of the entries, read to its declared size. The
    /// walk asks in ascending order, for the members it reads.
    ///
    /// The next large member starts before this one is waited for or read
    /// here, so the two are inflated side by side.
    pub(super) fn read(&mut self, index: usize) -> MemberRead {
        let helper = match self.pending.take_if(|(at, _)| *at <= index) {
            Some((at, helper)) if at == index => Some(helper),
            Some(_) => {
                // Passed over by the walk: no more is read ahead.
                self.large = Vec::new().into_iter().peekable();
                None
            }
            None => None,
        };
        while self.large.next_if(|&at| at <= index).is_some() {}
        if self.pending.is_none()
            && let Some(&next) = self.large.peek()
        {
            let (data, entry) = (self.data, &self.entries[next]);
            self.pending = std::thread::Builder::new()
                .name("archive-read-ahead".into())
                .spawn_scoped(self.scope, move || MemberRead::of(data, entry, true))
                .ok()
                .map(|helper| (next, helper));
        }
        helper
            .and_then(|helper| helper.join().ok())
            .unwrap_or_else(|| MemberRead::of(self.data, &self.entries[index], false))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A reader that yields `good` bytes in small reads, then fails.
    struct Failing {
        good: usize,
    }

    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.good == 0 {
                return Err(io::Error::other("stream cut"));
            }
            let n = buf.len().min(self.good).min(4096);
            buf[..n].fill(7);
            self.good -= n;
            Ok(n)
        }
    }

    /// A two-member tar and the xz stream of it.
    fn tar_and_xz() -> (Vec<u8>, Vec<u8>) {
        use std::io::Write;
        let filler = vec![b'x'; 300_000];
        let mut builder = tar::Builder::new(Vec::new());
        for (path, body) in [
            ("pkg-1.0/configure.ac", &b"AC_INIT([pkg], [1.0])\n"[..]),
            ("pkg-1.0/main.c", filler.as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, body).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut xz = xz2::write::XzEncoder::new(Vec::new(), 1);
        xz.write_all(&tar).unwrap();
        (tar, xz.finish().unwrap())
    }

    /// `xz` with its first block's LZMA2 dictionary declared as `prop`
    /// encodes it (28 is 64 MiB, 29 is 96 MiB).
    fn with_dictionary(mut xz: Vec<u8>, prop: u8) -> Vec<u8> {
        // The block header follows the 12-byte stream header; its filter
        // flags read `21 01 <dict>` and it ends in its own CRC-32.
        let end = 12 + (usize::from(xz[12]) + 1) * 4;
        let at = xz[12..end]
            .windows(2)
            .position(|w| w == [0x21, 0x01])
            .unwrap();
        xz[12 + at + 2] = prop;
        let crc = crc32fast::hash(&xz[12..end - 4]);
        xz[end - 4..end].copy_from_slice(&crc.to_le_bytes());
        xz
    }

    /// What the parse of the `.tar.xz` `xz` reports, and what a walk reads
    /// of it: with the walk's decode shared with the parse, or each alone.
    fn parsed_and_walked(xz: &[u8], shared: bool) -> (String, usize, io::Result<Vec<u8>>) {
        let parsed = filefacts::OpenOptions::new()
            .cache(false)
            .path(std::path::Path::new("pkg-1.0.tar.xz"))
            .open(xz);
        let sharing = shared.then(|| parsed.inflating().unwrap());
        let mut walked = Vec::new();
        let read = SharedXz::new(xz, sharing).read_to_end(&mut walked);
        (
            serde_json::to_string(parsed.values()).unwrap(),
            parsed.archive_members().len(),
            read.map(|_| walked),
        )
    }

    /// Sharing the walk's decode changes neither what the walk reads nor
    /// what the parse reports: for a clean stream, one followed by another
    /// (which each then reads for itself), one that needs more memory than
    /// the parse allows (which only the walk decodes), and a corrupt one.
    #[test]
    fn a_shared_xz_decode_changes_nothing_for_the_walk_or_the_parse() {
        let (tar, xz) = tar_and_xz();
        let mut twice = xz.clone();
        twice.extend_from_slice(&xz);
        let mut corrupt = xz.clone();
        let middle = corrupt.len() / 2;
        corrupt[middle] ^= 0xff;
        let cases = [
            ("clean", xz.clone()),
            ("two streams", twice),
            ("at the memory limit", with_dictionary(xz.clone(), 28)),
            ("past the memory limit", with_dictionary(xz.clone(), 29)),
            ("corrupt", corrupt),
        ];
        for (name, bytes) in &cases {
            let (alone, alone_members, alone_walk) = parsed_and_walked(bytes, false);
            let (shared, shared_members, shared_walk) = parsed_and_walked(bytes, true);
            assert_eq!(shared, alone, "{name}: the parse");
            assert_eq!(shared_members, alone_members, "{name}: the members");
            assert_eq!(
                shared_walk.as_ref().map_err(ToString::to_string),
                alone_walk.as_ref().map_err(ToString::to_string),
                "{name}: the walk"
            );
            // What each case is here to show.
            match *name {
                "clean" | "at the memory limit" => {
                    assert_eq!(shared_walk.unwrap(), tar, "{name}");
                    assert_eq!(shared_members, 2, "{name}");
                }
                "past the memory limit" => {
                    assert_eq!(shared_walk.unwrap(), tar, "{name}");
                    assert_eq!(shared_members, 0, "{name}");
                }
                // The first stream's tar ends the listing; the walk's decoder
                // goes on.
                "two streams" => {
                    assert_eq!(shared_members, 2, "{name}");
                    assert_eq!(shared_walk.unwrap(), tar.repeat(2), "{name}");
                }
                _ => assert!(shared_walk.is_err(), "{name}"),
            }
        }
    }

    #[test]
    fn the_reader_sees_the_bytes_of_the_source_in_order() {
        // Sizes on both sides of a chunk boundary, and a small look-ahead so
        // the helper has to wait for the reader.
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut out = Vec::new();
            std::thread::scope(|scope| {
                let mut reader = ReadAhead::spawn(scope, data.as_slice(), CHUNK).unwrap();
                reader.read_to_end(&mut out).unwrap();
            });
            assert!(out == data, "{len} bytes arrive as they were");
        }
    }

    #[test]
    fn bytes_decoded_before_an_error_arrive_before_it() {
        let good = CHUNK + 4096;
        std::thread::scope(|scope| {
            let mut reader = ReadAhead::spawn(scope, Failing { good }, CHUNK).unwrap();
            let mut out = Vec::new();
            let error = reader.read_to_end(&mut out).unwrap_err();
            assert_eq!(error.to_string(), "stream cut");
            assert_eq!(out.len(), good, "the prefix is delivered whole");
        });
    }

    /// Deflated `members` laid end to end, and the entries that index them.
    fn deflated(members: &[(Vec<u8>, flate2::Compression)]) -> (Vec<u8>, Vec<ArchiveEntry>) {
        use std::io::Write as _;
        let mut data = Vec::new();
        let entries = members
            .iter()
            .map(|(bytes, level)| {
                let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), *level);
                encoder.write_all(bytes).unwrap();
                let packed = encoder.finish().unwrap();
                let entry = ArchiveEntry {
                    size_bytes: bytes.len() as u64,
                    compressed_size: Some(packed.len() as u64),
                    data_offset: Some(data.len() as u64),
                    compression_method: Some("deflate".into()),
                    ..Default::default()
                };
                data.extend_from_slice(&packed);
                entry
            })
            .collect();
        (data, entries)
    }

    /// `len` bytes that do not compress, so no member is a bomb by ratio.
    fn noise(len: u64, seed: u32) -> (Vec<u8>, flate2::Compression) {
        let mut state = seed;
        let bytes = (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        (bytes, flate2::Compression::none())
    }

    /// Hashed beside its inflation, a member reads as it does when it is
    /// hashed after it: whether its size is as declared, it runs past the
    /// declared size or ends short of it, or its stream or extent is damaged.
    #[test]
    fn a_member_hashed_beside_its_inflation_reads_as_one_hashed_after() {
        let (mut data, mut entries) = deflated(&[
            noise(3 * CHUNK as u64 + 17, 1),
            noise(3 * CHUNK as u64 + 17, 2),
            noise(CHUNK as u64, 3),
            noise(CHUNK as u64, 4),
            (vec![b'a'; 5 * CHUNK], flate2::Compression::best()),
            (Vec::new(), flate2::Compression::none()),
        ]);
        entries[1].size_bytes = CHUNK as u64; // runs past its declared size
        entries[2].size_bytes += 9; // ends short of it
        let cut = entries[3].data_offset.unwrap() as usize + CHUNK / 2;
        // A damaged stream: longer than a stored block, so a block header is hit.
        data[cut..cut + 70_000].fill(0xFF);
        entries.push(ArchiveEntry {
            data_offset: Some(data.len() as u64),
            ..entries[0].clone()
        }); // an extent past the archive
        let (mut overran, mut failed) = (Vec::new(), Vec::new());
        // A read as its digest and whether it overran, or its error.
        let outcome = |read: &anyhow::Result<(Vec<u8>, bool)>| match read {
            Ok((bytes, overran)) => Ok((calculate_sha256(bytes), *overran)),
            Err(error) => Err(error.to_string()),
        };
        for (at, entry) in entries.iter().enumerate() {
            let beside = MemberRead::hashed_beside(&data, entry).unwrap();
            let after =
                super::super::zip::read_indexed_member_prefix(&data, entry, entry.size_bytes);
            let expected = outcome(&after);
            assert_eq!(outcome(&beside.read), expected, "member {at}");
            match expected {
                Ok((sha256, ran_over)) => {
                    assert_eq!(beside.sha256, Some(sha256), "member {at}");
                    if ran_over {
                        overran.push(at);
                    }
                }
                Err(_) => {
                    assert_eq!(beside.sha256, None, "member {at}");
                    failed.push(at);
                }
            }
        }
        assert_eq!((overran, failed), (vec![1], vec![3, 6]));
    }

    /// Which of `asked`, read in that order, came back hashed by a helper.
    /// Every member read must be the member read in place.
    fn hashed(data: &[u8], entries: &[ArchiveEntry], enabled: bool, asked: &[usize]) -> Vec<usize> {
        std::thread::scope(|scope| {
            let mut ahead = MembersAhead::new(scope, data, entries, enabled);
            asked
                .iter()
                .filter(|&&index| {
                    let entry = &entries[index];
                    let got = ahead.read(index);
                    let want = super::super::zip::read_indexed_member_prefix(
                        data,
                        entry,
                        entry.size_bytes,
                    )
                    .unwrap();
                    assert!(got.read.unwrap() == want, "member {index} as read in place");
                    if let Some(sha256) = &got.sha256 {
                        assert_eq!(sha256, &calculate_sha256(&want.0), "member {index}");
                    }
                    got.sha256.is_some()
                })
                .copied()
                .collect()
        })
    }

    #[test]
    fn large_members_are_read_one_ahead_of_the_walk() {
        let floor = MEMBER_AHEAD_MIN_BYTES;
        let (data, entries) = deflated(&[
            noise(100, 1),
            noise(floor, 2),
            noise(floor + 1, 3),
            noise(10, 4),
            noise(floor - 1, 5),
            noise(floor, 6),
        ]);
        let all = [0, 1, 2, 3, 4, 5];
        assert_eq!(hashed(&data, &entries, true, &all), [1, 2, 5]);
        assert_eq!(hashed(&data, &entries, false, &all), [0usize; 0]);
        // The first member is read where it is asked for: nothing came before
        // it to read it under.
        assert_eq!(hashed(&data, &entries, true, &all[1..]), [2, 5]);
    }

    #[test]
    fn a_member_the_walk_passes_over_ends_the_reading_ahead() {
        let floor = MEMBER_AHEAD_MIN_BYTES;
        let (data, entries) = deflated(&[
            noise(100, 1),
            noise(floor, 2),
            noise(floor, 3),
            noise(floor, 4),
        ]);
        // Member 1 is read ahead under member 0, and never asked for.
        assert_eq!(hashed(&data, &entries, true, &[0, 2, 3]), [0usize; 0]);
    }

    #[test]
    fn dropping_the_reader_stops_the_helper() {
        // The scope ends only when the helper does: a helper still blocked on
        // a full queue after its reader was dropped would hang here.
        let data = vec![1u8; 8 * CHUNK];
        std::thread::scope(|scope| {
            let mut reader = ReadAhead::spawn(scope, data.as_slice(), CHUNK).unwrap();
            let mut first = [0u8; 16];
            reader.read_exact(&mut first).unwrap();
        });
    }
}
