//! Reading archive members back out by their in-archive path.
//!
//! A differential consumer needs the *old* text of a changed member to show
//! which lines a new release added; the diff carries only analysis metadata,
//! so the bytes have to come from the archive itself. Both entry points reuse
//! the decoders analysis does (gzip / bzip2 / xz / zstd tarballs, Alpine APK and zip),
//! detected by magic rather than extension so a mislabeled archive still
//! resolves.
//!
//! A member is absent — `Ok(None)`, never an error — when the archive lacks
//! it, the file is not a supported archive, or the path names a member of a
//! *nested* archive (a `!` in it), which would need recursive extraction.

use crate::analyzers::archive::streams::{Codec, Streams};
use crate::analyzers::archive::tar_repair::BlankFieldRepair;
use anyhow::{Context as _, Result};
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

/// A single member is exposed up to the same cap as before.
const MAX_EXTRACTED_MEMBER: u64 = 64 * 1024 * 1024;
/// Keep the current limit on indexing a tar in full.
const MAX_HELD: u64 = 512 * 1024 * 1024;
/// Large indexed tars go to a temporary file. Small ones stay in memory.
const TAR_MEMORY: usize = 8 * 1024 * 1024;

type Input = BufReader<File>;

/// Read one member of `archive`, at most its first 64 MiB. A caller reading
/// several members of one archive wants [ArchiveMembers].
pub fn extract_member(archive: &Path, member: &str) -> Result<Option<Vec<u8>>> {
    if member.contains('!') {
        return Ok(None);
    }
    let mut input = open_file(archive)?;
    if is_zip(input.fill_buf()?) {
        return match ::zip::ZipArchive::new(input) {
            Ok(mut zip) => zip_member(&mut zip, member),
            Err(_) => Ok(None),
        };
    }
    let apk = is_alpine_apk(archive, input.fill_buf()?);
    tar_stream(input, apk)?.map_or(Ok(None), |tar| scan(tar, member, apk))
}

/// An archive prepared for many member reads. Zip members come from the
/// original file. Tars are decoded once into a bounded memory buffer or a
/// temporary file, with offsets for the member reads.
pub struct ArchiveMembers(Store);

enum Store {
    Zip(Mutex<::zip::ZipArchive<Input>>),
    Tar(Arc<TarMembers>),
    /// Oversize tar, kept as its original open file for one-shot lookups.
    Stream {
        input: Mutex<Input>,
        apk: bool,
    },
}

struct TarMembers {
    /// The first member of a duplicated path wins, as a stream scan finds it.
    names: FxHashMap<String, TarMember>,
    data: TarData,
    baseline: Option<Arc<TarMembers>>,
}

enum TarMember {
    Local(Range<usize>),
    Shared,
}

enum TarData {
    Memory(Vec<u8>),
    Spill(Mutex<File>),
}

impl TarMembers {
    fn location(&self, name: &str) -> Option<(&TarData, &Range<usize>)> {
        match self.names.get(name)? {
            TarMember::Local(range) => Some((&self.data, range)),
            TarMember::Shared => self.baseline.as_deref()?.location(name),
        }
    }

    fn get(&self, name: &str) -> Result<Option<Cow<'_, [u8]>>> {
        let Some((data, range)) = self.location(name) else {
            return Ok(None);
        };
        let bytes = match data {
            TarData::Memory(data) => Cow::Borrowed(&data[range.clone()]),
            TarData::Spill(file) => {
                let mut bytes = vec![0; range.len()];
                let mut input = file.lock().unwrap_or_else(PoisonError::into_inner);
                input.seek(SeekFrom::Start(range.start as u64))?;
                input.read_exact(&mut bytes)?;
                drop(input);
                Cow::Owned(bytes)
            }
        };
        Ok(Some(bytes))
    }

    fn matches(&self, name: &str, bytes: &[u8]) -> io::Result<bool> {
        let Some((data, range)) = self.location(name) else {
            return Ok(false);
        };
        if range.len() != bytes.len() {
            return Ok(false);
        }
        match data {
            TarData::Memory(data) => Ok(data[range.clone()] == *bytes),
            TarData::Spill(file) => {
                let mut buffer = [0; 32 * 1024];
                let mut input = file.lock().unwrap_or_else(PoisonError::into_inner);
                input.seek(SeekFrom::Start(range.start as u64))?;
                for chunk in bytes.chunks(buffer.len()) {
                    let read = &mut buffer[..chunk.len()];
                    input.read_exact(read)?;
                    if read != chunk {
                        return Ok(false);
                    }
                }
                drop(input);
                Ok(true)
            }
        }
    }
}

impl ArchiveMembers {
    /// Open `archive`, or `None` when it is not a supported archive.
    ///
    /// # Errors
    /// When `archive` cannot be read, or temporary storage cannot be used.
    pub fn open(archive: &Path) -> Result<Option<Self>> {
        Self::open_holding(archive, MAX_HELD, TAR_MEMORY, None)
    }

    /// Open a second archive. Same-path tar members with identical decoded
    /// bytes can share the first archive's index and temporary storage.
    ///
    /// # Errors
    /// When the archive cannot be read, or temporary storage cannot be used.
    pub fn open_comparing(archive: &Path, baseline: &Self) -> Result<Option<Self>> {
        let old = match &baseline.0 {
            Store::Tar(old) => Some(Arc::clone(old)),
            _ => None,
        };
        Self::open_holding(archive, MAX_HELD, TAR_MEMORY, old)
    }

    fn open_holding(
        archive: &Path,
        limit: u64,
        memory_limit: usize,
        baseline: Option<Arc<TarMembers>>,
    ) -> Result<Option<Self>> {
        let mut input = open_file(archive)?;
        if is_zip(input.fill_buf()?) {
            return Ok(::zip::ZipArchive::new(input)
                .ok()
                .map(|zip| Self(Store::Zip(Mutex::new(zip)))));
        }
        let apk = is_alpine_apk(archive, input.fill_buf()?);
        let Some(tar) = tar_stream(&mut input, apk)? else {
            return Ok(None);
        };
        let store = match hold(tar, limit, memory_limit, baseline, apk)? {
            Some(members) => Store::Tar(Arc::new(members)),
            None => {
                input.seek(SeekFrom::Start(0))?;
                Store::Stream {
                    input: Mutex::new(input),
                    apk,
                }
            }
        };
        Ok(Some(Self(store)))
    }

    /// The members' paths, in no order. A tar too large to hold lists none.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        match &self.0 {
            Store::Tar(held) => held.names.keys().cloned().collect(),
            Store::Zip(zip) => zip
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .file_names()
                .filter_map(|name| Some(name.ok()?.into_owned()))
                .collect(),
            Store::Stream { .. } => Vec::new(),
        }
    }

    /// Whether two members can be proved equal without separate decoded reads.
    /// Shared tar entries were compared on indexing. For identical deflate
    /// streams, validate one decoded body. An inconclusive probe falls back
    /// to ordinary reads.
    #[must_use]
    pub fn same_member(&self, name: &str, other: &Self, other_name: &str) -> bool {
        if let (Store::Tar(old), Store::Tar(new)) = (&self.0, &other.0) {
            return name == other_name
                && new
                    .baseline
                    .as_ref()
                    .is_some_and(|base| Arc::ptr_eq(base, old))
                && matches!(new.names.get(other_name), Some(TarMember::Shared));
        }
        let (Store::Zip(old), Store::Zip(new)) = (&self.0, &other.0) else {
            return false;
        };
        let mut old = old.lock().unwrap_or_else(PoisonError::into_inner);
        // Readers are normally private to a comparison. A contended reader
        // (including a comparison with itself) can use ordinary reads.
        let Ok(mut new) = new.try_lock() else {
            return false;
        };
        same_deflated_member(&mut old, name, &mut new, other_name).unwrap_or(false)
    }

    /// Read one member, retaining the bytes after the reader is dropped.
    ///
    /// # Errors
    /// When a member fails to decode or cannot be read.
    pub fn member(&self, member: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.member_view(member)?.map(Cow::into_owned))
    }

    /// Read one member, borrowing the bytes when the tar index holds them in memory.
    ///
    /// # Errors
    /// When a member fails to decode or cannot be read.
    pub fn member_view(&self, member: &str) -> Result<Option<Cow<'_, [u8]>>> {
        if member.contains('!') {
            return Ok(None);
        }
        match &self.0 {
            Store::Tar(held) => held.get(member),
            Store::Zip(zip) => Ok(zip_member(
                &mut zip.lock().unwrap_or_else(PoisonError::into_inner),
                member,
            )?
            .map(Cow::Owned)),
            Store::Stream { input, apk } => {
                let mut original = input.lock().unwrap_or_else(PoisonError::into_inner);
                original.seek(SeekFrom::Start(0))?;
                Ok(tar_stream(&mut *original, *apk)?
                    .map_or(Ok(None), |tar| scan(tar, member, *apk))?
                    .map(Cow::Owned))
            }
        }
    }
}

impl std::fmt::Debug for ArchiveMembers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let store = match &self.0 {
            Store::Zip(_) => "zip",
            Store::Tar(_) => "indexed tar",
            Store::Stream { .. } => "streamed tar",
        };
        f.debug_tuple("ArchiveMembers").field(&store).finish()
    }
}

fn open_file(archive: &Path) -> Result<Input> {
    File::open(archive)
        .map(BufReader::new)
        .with_context(|| format!("opening archive {}", archive.display()))
}

fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK")
}

fn is_alpine_apk(path: &Path, data: &[u8]) -> bool {
    data.starts_with(&[0x1f, 0x8b])
        && filefacts::FileId::from_path_and_bytes(path, data).file_type()
            == filefacts::FileType::ApkAlpine
}

/// The uncompressed tar stream, detected by peeking at the file header.
fn tar_stream<'a>(mut input: impl BufRead + 'a, apk: bool) -> Result<Option<Box<dyn Read + 'a>>> {
    let data = input.fill_buf()?;
    Ok(Some(if apk {
        // APK v2 concatenates separate gzip members. Bound the decoded bytes
        // even when zero padding or duplicate entries do not enter the index.
        Box::new(
            flate2::bufread::MultiGzDecoder::new(input)
                .take(crate::analyzers::archive::MAX_TOTAL_SIZE),
        )
    } else if data.starts_with(&[0x1f, 0x8b]) {
        Box::new(Streams::new(Codec::Gzip, input))
    } else if data.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        Box::new(Streams::new(Codec::Xz, input))
    } else if data.starts_with(b"BZh") {
        Box::new(Streams::new(Codec::Bzip2, input))
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let Ok(decoder) = zstd::stream::read::Decoder::with_buffer(input) else {
            return Ok(None);
        };
        Box::new(decoder)
    } else if data.get(257..262) == Some(b"ustar") {
        Box::new(input)
    } else {
        return Ok(None);
    }))
}

fn same_deflated_member(
    old: &mut ::zip::ZipArchive<Input>,
    old_name: &str,
    new: &mut ::zip::ZipArchive<Input>,
    new_name: &str,
) -> Result<bool> {
    let (Some(old_index), Some(new_index)) =
        (old.index_for_name(old_name), new.index_for_name(new_name))
    else {
        return Ok(false);
    };
    let (before, after) = (old.by_index_data(old_index)?, new.by_index_data(new_index)?);
    let size = before.size();
    let compressed = before.compressed_size();
    // Leave small or poorly compressed files on the usual path. Reading
    // their compressed streams first would cost as much as the decode.
    if !(4096..=MAX_EXTRACTED_MEMBER).contains(&size)
        || compressed > size / 2
        || after.size() != size
        || after.compressed_size() != compressed
        || after.crc32() != before.crc32()
        || [&before, &after].into_iter().any(|entry| {
            entry.compression() != ::zip::CompressionMethod::DEFLATE
                || entry.encrypted()
                || !entry.is_file()
        })
    {
        return Ok(false);
    }
    let (mut before, mut after) = (old.by_index_raw(old_index)?, new.by_index_raw(new_index)?);
    let mut a = [0_u8; 8192];
    let mut b = [0_u8; 8192];
    let mut left = compressed;
    while left > 0 {
        let count = usize::try_from(left.min(a.len() as u64))?;
        before.read_exact(&mut a[..count])?;
        after.read_exact(&mut b[..count])?;
        if a[..count] != b[..count] {
            return Ok(false);
        }
        left -= count as u64;
    }
    drop(before);
    drop(after);
    // Open both decoded entries to verify their headers. The compressed
    // bytes and CRC are identical, so validating one body covers both.
    let before = old.by_index(old_index)?;
    let _after = new.by_index(new_index)?;
    Ok(io::copy(&mut before.take(size + 1), &mut io::sink())? == size)
}

fn zip_member<R: Read + Seek>(
    zip: &mut ::zip::ZipArchive<R>,
    member: &str,
) -> Result<Option<Vec<u8>>> {
    let Ok(entry) = zip.by_name(member) else {
        return Ok(None);
    };
    Ok(Some(read_capped(entry)?))
}

/// A member's bytes, at most [`MAX_EXTRACTED_MEMBER`] of them.
fn read_capped(entry: impl Read) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    read_capped_into(entry, &mut buf)?;
    Ok(buf)
}

fn read_capped_into(entry: impl Read, buf: &mut Vec<u8>) -> io::Result<()> {
    buf.clear();
    entry.take(MAX_EXTRACTED_MEMBER + 1).read_to_end(buf)?;
    if buf.len() as u64 > MAX_EXTRACTED_MEMBER {
        buf.truncate(MAX_EXTRACTED_MEMBER as usize);
        tracing::warn!(
            limit_bytes = MAX_EXTRACTED_MEMBER,
            "archive member truncated to the extraction limit"
        );
    }
    Ok(())
}

fn tar_archive<R: Read>(data: R, apk: bool) -> ::tar::Archive<BlankFieldRepair<R>> {
    let (data, _) = BlankFieldRepair::new(data);
    let mut archive = ::tar::Archive::new(data.with_concatenated_segments(apk));
    archive.set_ignore_zeros(apk);
    archive
}

/// Stream `tar` up to `member`.
fn scan(tar: impl Read, member: &str, apk: bool) -> Result<Option<Vec<u8>>> {
    let mut archive = tar_archive(tar, apk);
    let Ok(entries) = archive.entries() else {
        return Ok(None);
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let Ok(path) = entry.path() else { continue };
        // Tar entries may or may not carry a `./` prefix; the diff's member
        // path never does.
        let path = path.to_string_lossy();
        if path == member || path.strip_prefix("./") == Some(member) {
            return Ok(Some(read_capped(entry)?));
        }
    }
    Ok(None)
}

/// Index a tar in one pass, up to the existing catalogue limit. Entries
/// ahead of a decode error are kept, just as in a normal stream scan.
fn hold(
    tar: impl Read,
    limit: u64,
    memory_limit: usize,
    baseline: Option<Arc<TarMembers>>,
    apk: bool,
) -> Result<Option<TarMembers>> {
    let mut held = TarMembers {
        names: FxHashMap::default(),
        data: TarData::Memory(Vec::new()),
        baseline,
    };
    let mut archive = tar_archive(tar, apk);
    let Ok(entries) = archive.entries() else {
        return Ok(Some(held));
    };
    let mut total: u64 = 0;
    let mut written = 0;
    let mut reused = 0;
    let mut scratch = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let Ok(path) = entry.path() else { continue };
        let path = path.to_string_lossy();
        let path = path.strip_prefix("./").unwrap_or(&path).to_owned();
        if let Err(error) = read_capped_into(entry, &mut scratch) {
            tracing::warn!(%path, %error, "archive member failed to decode; later members are unreadable");
            break;
        }
        total += scratch.len() as u64;
        if total > limit {
            return Ok(None);
        }
        if held.names.contains_key(&path) {
            continue;
        }
        if let Some(old) = held.baseline.as_ref()
            && old.matches(&path, &scratch)?
        {
            reused += scratch.len();
            held.names.insert(path, TarMember::Shared);
            continue;
        }
        let end = written + scratch.len();
        if end > memory_limit
            && let TarData::Memory(data) = &held.data
        {
            let mut file = tempfile::tempfile().context("spooling large tar members")?;
            file.write_all(data)?;
            held.data = TarData::Spill(Mutex::new(file));
        }
        match &mut held.data {
            TarData::Memory(data) => {
                if end > data.capacity() {
                    let capacity = data
                        .capacity()
                        .max(4096)
                        .saturating_mul(2)
                        .max(end)
                        .min(memory_limit);
                    data.reserve_exact(capacity - data.len());
                }
                data.extend_from_slice(&scratch);
            }
            TarData::Spill(file) => file
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .write_all(&scratch)?,
        }
        held.names.insert(path, TarMember::Local(written..end));
        written = end;
    }
    tracing::debug!(
        members = held.names.len(),
        bytes = written,
        shared_bytes = reused,
        spilled = matches!(held.data, TarData::Spill(_)),
        "indexed archive members"
    );
    Ok(Some(held))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{ArchiveMembers, Store, TarData, extract_member};
    use std::io::Write as _;
    use std::path::Path;

    /// A gzip tarball of `members`, in order.
    fn tarball(dir: &Path, members: &[(&str, &str)]) -> std::path::PathBuf {
        let path = dir.join("members.tgz");
        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&path).unwrap(),
            flate2::Compression::fast(),
        );
        let mut tar = tar::Builder::new(gz);
        for (name, body) in members {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, name, body.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        path
    }

    fn text(bytes: Option<Vec<u8>>) -> Option<String> {
        bytes.map(|b| String::from_utf8(b).unwrap())
    }

    const MEMBERS: &[(&str, &str)] = &[
        ("./pkg/a.js", "first a"),
        ("pkg/b.js", "first b"),
        ("pkg/b.js", "second b"),
    ];

    /// Both readers agree on every lookup: what a one-shot stream scan finds
    /// is what the held archive returns.
    fn agree(members: &ArchiveMembers, path: &Path) {
        for (member, want) in [
            ("pkg/a.js", Some("first a")),
            ("pkg/b.js", Some("first b")),
            ("pkg/c.js", None),
            ("pkg/a.js!inner.js", None),
        ] {
            let want = want.map(str::to_owned);
            assert_eq!(text(members.member(member).unwrap()), want, "{member}");
            assert_eq!(
                text(extract_member(path, member).unwrap()),
                want,
                "{member}"
            );
        }
    }

    #[test]
    fn a_held_tar_reads_like_a_stream_scan() {
        let dir = tempfile::tempdir().unwrap();
        let path = tarball(dir.path(), MEMBERS);
        let members = ArchiveMembers::open(&path).unwrap().unwrap();
        assert!(matches!(members.0, Store::Tar(_)));
        agree(&members, &path);
    }

    #[test]
    fn a_spooled_tar_preserves_contents_and_duplicate_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = tarball(dir.path(), MEMBERS);
        let members = ArchiveMembers::open_holding(&path, 64, 9, None)
            .unwrap()
            .unwrap();
        assert!(matches!(&members.0, Store::Tar(tar) if matches!(tar.data, TarData::Spill(_))));
        agree(&members, &path);
    }

    #[test]
    fn a_second_tar_reuses_only_exact_matches_from_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = tarball(dir.path(), MEMBERS);
        let old = ArchiveMembers::open_holding(&path, 64, 9, None)
            .unwrap()
            .unwrap();
        let other = tempfile::tempdir().unwrap();
        let path = tarball(
            other.path(),
            &[("pkg/a.js", "first a"), ("pkg/b.js", "new b")],
        );
        let new = ArchiveMembers::open_comparing(&path, &old)
            .unwrap()
            .unwrap();
        assert!(old.same_member("pkg/a.js", &new, "pkg/a.js"));
        assert!(!old.same_member("pkg/b.js", &new, "pkg/b.js"));
        assert_eq!(
            text(new.member("pkg/a.js").unwrap()).as_deref(),
            Some("first a")
        );
        assert_eq!(
            text(new.member("pkg/b.js").unwrap()).as_deref(),
            Some("new b")
        );
        assert_eq!(new.names().len(), 2);
    }

    #[test]
    fn a_tar_past_the_hold_limit_is_scanned_per_member() {
        let dir = tempfile::tempdir().unwrap();
        let path = tarball(dir.path(), MEMBERS);
        let members = ArchiveMembers::open_holding(&path, 8, 8, None)
            .unwrap()
            .unwrap();
        assert!(matches!(members.0, Store::Stream { .. }));
        agree(&members, &path);
    }

    #[test]
    fn alpine_packages_read_control_and_data_after_the_signature() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.apk");
        let mut apk = std::fs::File::create(&path).unwrap();
        for entries in [
            &[(".SIGN.RSA256.builder.rsa.pub", "signature")][..],
            &[(".PKGINFO", "pkgname = test\n"), ("duplicate", "control")][..],
            &[("usr/bin/tool", "payload"), ("duplicate", "later")][..],
        ] {
            let gzip = tarball(dir.path(), entries);
            apk.write_all(&std::fs::read(gzip).unwrap()).unwrap();
        }
        drop(apk);

        let held = ArchiveMembers::open(&path).unwrap().unwrap();
        let streaming = ArchiveMembers::open_holding(&path, 8, 8, None)
            .unwrap()
            .unwrap();
        assert!(matches!(streaming.0, Store::Stream { .. }));
        for (name, expected) in [
            (".PKGINFO", "pkgname = test\n"),
            ("usr/bin/tool", "payload"),
            ("duplicate", "control"),
        ] {
            assert_eq!(text(held.member(name).unwrap()).as_deref(), Some(expected));
            assert_eq!(
                text(streaming.member(name).unwrap()).as_deref(),
                Some(expected)
            );
            assert_eq!(
                text(extract_member(&path, name).unwrap()).as_deref(),
                Some(expected)
            );
        }
        let renamed = dir.path().join("renamed.gz");
        std::fs::rename(&path, &renamed).unwrap();
        assert_eq!(
            text(extract_member(&renamed, "usr/bin/tool").unwrap()).as_deref(),
            Some("payload")
        );
    }

    #[test]
    fn a_zip_is_read_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("members.zip");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        zip.start_file("pkg/a.js", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"zipped a").unwrap();
        zip.finish().unwrap();
        let members = ArchiveMembers::open(&path).unwrap().unwrap();
        assert!(matches!(members.0, Store::Zip(_)));
        assert_eq!(
            text(members.member("pkg/a.js").unwrap()).as_deref(),
            Some("zipped a")
        );
        assert_eq!(members.member("pkg/b.js").unwrap(), None);
    }

    #[test]
    fn identical_deflate_streams_share_one_decode() {
        let dir = tempfile::tempdir().unwrap();
        let make_zip = |name: &str, body: &[u8]| {
            let path = dir.path().join(name);
            let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
            zip.start_file(
                "pkg/unchanged.py",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::DEFLATE),
            )
            .unwrap();
            zip.write_all(body).unwrap();
            zip.finish().unwrap();
            ArchiveMembers::open(&path).unwrap().unwrap()
        };
        let contents = b"def version(): return 1\n".repeat(2048);
        let a = make_zip("a.whl", &contents);
        let b = make_zip("b.whl", &contents);
        let c = make_zip("c.whl", &b"def version(): return 2\n".repeat(2048));
        assert!(a.same_member("pkg/unchanged.py", &b, "pkg/unchanged.py"));
        assert!(!a.same_member("pkg/unchanged.py", &c, "pkg/unchanged.py"));
        assert!(!a.same_member("pkg/unchanged.py", &a, "pkg/unchanged.py"));
    }

    #[test]
    fn a_plain_file_is_no_archive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.js");
        std::fs::write(&path, "console.log(1);\n").unwrap();
        assert!(ArchiveMembers::open(&path).unwrap().is_none());
        assert_eq!(extract_member(&path, "plain.js").unwrap(), None);
    }

    #[test]
    fn a_missing_archive_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ArchiveMembers::open(&dir.path().join("absent.tgz")).is_err());
    }
}
