//! Rule sources (`rules.source`): a traits tree's YAML and YARA, as written.
//!
//! Any build can compile rules from it; [`crate::compiled_rules`] is the fast
//! form only a build of the same version can load. A source pack is [`MAGIC`]
//! followed by a zstd-compressed tar of the rule sources, with every byte after
//! the magic XORed with [`mask`]. The mask is camouflage,
//! not secrecy: endpoint protection quarantines files whose text resembles the
//! malware the rules describe, and a scanner that unpacks zstd would still see
//! rule text without it. Integrity comes from the manifest's sha256.
//!
//! A pack is never extracted. Readers take regular files with plain relative
//! paths and nothing else, within [`MAX_ENTRIES`] and [`MAX_UNPACKED_BYTES`].
//! `third-party/config.yaml`, the one rule file read outside the rule loader,
//! is written first, so [`read_file`] finds it after a few kilobytes.

use anyhow::{Context, Result, bail};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

/// The rule sources inside an installed feed directory.
pub(crate) const SOURCE_FILE: &str = "rules.source";

/// The top-level license file carried in rule packs and written beside
/// installed rules.
pub(crate) const LICENSE_FILE: &str = "LICENSE";

/// The first eight bytes of every pack.
const MAGIC: &[u8; 8] = b"CLVSRC01";

/// Most entries and most unpacked bytes one tar may hold. A full rules tree is
/// under 300 MB in ~60k files.
pub(crate) const MAX_ENTRIES: usize = 500_000;
pub(crate) const MAX_UNPACKED_BYTES: u64 = 8 << 30;

/// Written ahead of every other entry; see the module docs.
const FIRST: &str = "third-party/config.yaml";

/// zstd level for packs pulsar publishes once and clients download many times.
pub(crate) const PUBLISH_LEVEL: i32 = 19;
/// zstd level for packs a client writes for itself, as fast as it can.
pub(crate) const LOCAL_LEVEL: i32 = 3;

/// Seed of the [`mask`] keystream. Changing it changes every pack's bytes.
const MASK_SEED: u64 = 0x6c65_6176_6572_756c;

/// One rule source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Path relative to the traits root, `/`-separated in the tar.
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    /// Modification time, Unix seconds: the commit time in a `git archive`.
    pub mtime: u64,
}

/// What [`walk_tar`] kept, and the newest mtime among them: the commit time,
/// which `git archive` stamps on every entry.
#[derive(Debug, Default)]
pub(crate) struct Unpacked {
    pub entries: Vec<Entry>,
    pub newest_mtime: Option<u64>,
}

fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The keystream word covering file offsets `8 * index .. 8 * index + 8`.
fn keystream(index: u64) -> u64 {
    splitmix64(index ^ MASK_SEED)
}

/// XOR `buf`, which sits at byte offset `pos` of its file, with the keystream.
/// Its own inverse, and position-based, so any range can be (un)masked alone.
pub(crate) fn mask(buf: &mut [u8], pos: u64) {
    let byte_at = |offset: u64| keystream(offset >> 3).to_le_bytes()[(offset & 7) as usize];
    let mut offset = pos;
    let mut rest = buf;
    while offset & 7 != 0 {
        let Some((byte, tail)) = rest.split_first_mut() else {
            return;
        };
        *byte ^= byte_at(offset);
        offset += 1;
        rest = tail;
    }
    let (words, tail) = rest.as_chunks_mut::<8>();
    for word in words {
        *word = (u64::from_le_bytes(*word) ^ keystream(offset >> 3)).to_le_bytes();
        offset += 8;
    }
    for byte in tail {
        *byte ^= byte_at(offset);
        offset += 1;
    }
}

/// A reader that unmasks what it reads, starting at file offset `pos`.
pub(crate) struct Unmask<R> {
    inner: R,
    pos: u64,
}

impl<R> Unmask<R> {
    pub(crate) fn new(inner: R, pos: u64) -> Self {
        Self { inner, pos }
    }
}

impl<R: Read> Read for Unmask<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        mask(&mut buf[..n], self.pos);
        self.pos += n as u64;
        Ok(n)
    }
}

/// A writer that masks what it writes, starting at file offset `pos`.
pub(crate) struct Masking<W> {
    inner: W,
    pos: u64,
    scratch: Vec<u8>,
}

impl<W> Masking<W> {
    pub(crate) fn new(inner: W, pos: u64) -> Self {
        Self {
            inner,
            pos,
            scratch: Vec::new(),
        }
    }

    pub(crate) fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for Masking<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.scratch.clear();
        self.scratch.extend_from_slice(buf);
        mask(&mut self.scratch, self.pos);
        self.inner.write_all(&self.scratch)?;
        self.pos += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Whether `path`, relative to a traits root, is a file a pack carries:
/// a rule source or the top-level [`LICENSE_FILE`].
pub(crate) fn is_pack_file(path: &Path) -> bool {
    path == Path::new(LICENSE_FILE) || is_rule_source(path)
}

/// Read the top-level [`LICENSE_FILE`] from `root`, when one exists as a
/// regular file, as a pack [`Entry`].
pub(crate) fn license_entry(root: &Path, fallback_mtime: Option<u64>) -> Result<Option<Entry>> {
    let path = root.join(LICENSE_FILE);
    let meta = match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or_else(|| fallback_mtime.unwrap_or(0), |d| d.as_secs());
    Ok(Some(Entry {
        path: PathBuf::from(LICENSE_FILE),
        bytes,
        mtime,
    }))
}

/// Return the bytes of [`LICENSE_FILE`] in `entries`, if present.
pub(crate) fn license_bytes(entries: &[Entry]) -> Option<Vec<u8>> {
    entries
        .iter()
        .find(|entry| entry.path == Path::new(LICENSE_FILE))
        .map(|entry| entry.bytes.clone())
}

/// Whether `path`, relative to a traits root, is a rule source a pack carries:
/// YAML or YARA under one of the rule directories, compiled YARA excluded.
pub(crate) fn is_rule_source(path: &Path) -> bool {
    let top = path.components().next().and_then(|c| match c {
        Component::Normal(name) => name.to_str(),
        _ => None,
    });
    top.is_some_and(|top| crate::traits_repo::RULE_SOURCE_DIRS.contains(&top))
        && !path.starts_with("third-party/compiled")
        && matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yaml" | "yml" | "yar" | "yara")
        )
}

/// Whether `dir` holds installed rules (`rules.source`, `rules.compiled` or
/// both) rather than a tree of rule files.
pub(crate) fn is_packed_root(dir: &Path) -> bool {
    has_source(dir) || dir.join(crate::compiled_rules::COMPILED_FILE).is_file()
}

/// Whether `dir` holds the full rule sources. A root without them has only
/// compiled rules, whose embedded sources are what is read without
/// compiling: enough to scan with, not to compile from.
pub(crate) fn has_source(dir: &Path) -> bool {
    dir.join(SOURCE_FILE).is_file()
}

/// The bytes of a `rules.source` for `root`: its own, else the one embedded in
/// its compiled rules.
pub(crate) fn source_bytes(root: &Path) -> Result<Vec<u8>> {
    if has_source(root) {
        let path = root.join(SOURCE_FILE);
        return std::fs::read(&path).with_context(|| format!("reading {}", path.display()));
    }
    let path = root.join(crate::compiled_rules::COMPILED_FILE);
    crate::compiled_rules::CompiledRules::open(&path)?
        .sources()?
        .with_context(|| format!("{} carries no rule sources", path.display()))
}

/// Write `entries` as a pack: [`FIRST`] first, the rest in path order, each
/// with its own mtime, uid/gid 0 and mode 0644, so equal input gives equal bytes.
pub(crate) fn write(out: impl Write, mut entries: Vec<Entry>, level: i32) -> Result<()> {
    entries.sort_by(|a, b| {
        (a.path != Path::new(FIRST), &a.path).cmp(&(b.path != Path::new(FIRST), &b.path))
    });
    if let Some(pair) = entries.windows(2).find(|pair| pair[0].path == pair[1].path) {
        bail!("duplicate pack entry: {}", pair[0].path.display());
    }
    let mut out = out;
    out.write_all(MAGIC)?;
    let encoder = zstd::stream::write::Encoder::new(Masking::new(out, MAGIC.len() as u64), level)?;
    let mut builder = tar::Builder::new(encoder);
    for entry in &entries {
        if !is_plain_relative(&entry.path) {
            bail!("unsafe pack entry path: {}", entry.path.display());
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(entry.bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(entry.mtime);
        header.set_uid(0);
        header.set_gid(0);
        // `append_data` spells the path with `/` and adds a GNU long-name
        // record for one that does not fit the header.
        builder
            .append_data(&mut header, &entry.path, entry.bytes.as_slice())
            .with_context(|| format!("packing {}", entry.path.display()))?;
    }
    let mut out = builder.into_inner()?.finish()?.into_inner();
    out.flush()?;
    Ok(())
}

/// [`write`] to `path`, atomically.
pub(crate) fn write_path(path: &Path, entries: Vec<Entry>, level: i32) -> Result<()> {
    let mut bytes = Vec::new();
    write(&mut bytes, entries, level)?;
    crate::cache::atomic_write(path, &bytes).with_context(|| format!("writing {}", path.display()))
}

/// Read every entry of a pack.
pub(crate) fn read(reader: impl Read) -> Result<Unpacked> {
    walk_tar(open(reader)?, |_| true)
}

/// Read every entry of the pack at `path`.
pub(crate) fn read_path(path: &Path) -> Result<Unpacked> {
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    read(io::BufReader::new(file)).with_context(|| format!("reading {}", path.display()))
}

/// The tar stream inside a pack, after checking its magic.
fn open(mut reader: impl Read) -> Result<impl Read> {
    let mut magic = [0u8; 8];
    reader
        .read_exact(&mut magic)
        .context("reading the pack header")?;
    if &magic != MAGIC {
        bail!("not a rule pack");
    }
    Ok(zstd::stream::read::Decoder::new(Unmask::new(
        reader,
        MAGIC.len() as u64,
    ))?)
}

/// One rule file under `root`: from its rule sources if `root` is a packed
/// root (see [`source_bytes`]), else from disk.
pub(crate) fn read_file(root: &Path, relative: &Path) -> io::Result<Vec<u8>> {
    if !is_packed_root(root) {
        return std::fs::read(root.join(relative));
    }
    let bytes = source_bytes(root).map_err(io::Error::other)?;
    let tar = open(&bytes[..]).map_err(io::Error::other)?;
    // Stops reading at the match; FIRST is the first entry.
    let unpacked =
        walk_tar_until(tar, &mut |path| path == relative, true).map_err(io::Error::other)?;
    unpacked
        .entries
        .into_iter()
        .next()
        .map(|entry| entry.bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, relative.display().to_string()))
}

/// Walk a tar, keeping the regular files `keep` accepts.
///
/// The archive is remote input even when its digest matched a manifest, so
/// anything but a regular file, a directory or a PAX global header (which
/// `git archive` writes) fails the walk, as does a path that is not plain and
/// relative, a duplicate, or a tar past the size limits.
pub(crate) fn walk_tar(reader: impl Read, keep: impl FnMut(&Path) -> bool) -> Result<Unpacked> {
    let mut keep = keep;
    walk_tar_until(reader, &mut keep, false)
}

fn walk_tar_until(
    reader: impl Read,
    keep: &mut dyn FnMut(&Path) -> bool,
    stop_at_first: bool,
) -> Result<Unpacked> {
    let mut archive = tar::Archive::new(reader);
    let mut unpacked = Unpacked::default();
    let mut seen = std::collections::HashSet::new();
    let mut total = 0u64;
    for (count, entry) in archive.entries()?.enumerate() {
        let mut entry = entry.context("reading tar entry")?;
        total = total.saturating_add(entry.size());
        if count >= MAX_ENTRIES || total > MAX_UNPACKED_BYTES {
            bail!("archive exceeds {MAX_ENTRIES} entries or {MAX_UNPACKED_BYTES} bytes");
        }
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            io::copy(&mut entry, &mut io::sink()).context("reading PAX global header")?;
            continue;
        }
        let path = entry.path().context("reading tar entry path")?.into_owned();
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            bail!("unsupported tar entry type {kind:?} at {}", path.display());
        }
        if !is_plain_relative(&path) {
            bail!("unsafe tar entry path: {}", path.display());
        }
        if !seen.insert(path.clone()) {
            bail!("duplicate tar entry: {}", path.display());
        }
        if !keep(&path) {
            continue;
        }
        let mtime = entry.header().mtime().unwrap_or(0);
        unpacked.newest_mtime = unpacked.newest_mtime.max(Some(mtime));
        let mut bytes = Vec::with_capacity(usize::try_from(entry.size()).unwrap_or(0));
        entry
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {}", path.display()))?;
        unpacked.entries.push(Entry { path, bytes, mtime });
        if stop_at_first {
            break;
        }
    }
    Ok(unpacked)
}

/// Whether `path` is relative and made only of ordinary names.
fn is_plain_relative(path: &Path) -> bool {
    path.components().next().is_some()
        && path.components().all(|c| matches!(c, Component::Normal(_)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn entry(path: &str, text: &str) -> Entry {
        Entry {
            path: PathBuf::from(path),
            bytes: text.as_bytes().to_vec(),
            mtime: 1_700_000_000,
        }
    }

    fn sample() -> Vec<Entry> {
        vec![
            entry("micro-behaviors/net/traits.yaml", "traits: []\n"),
            entry("third-party/config.yaml", "default_crit: notable\n"),
            entry("metadata/a/traits.yaml", "traits: [{id: x}]\n"),
            entry(
                "third-party/vendor/rules.yar",
                "rule r { condition: true }\n",
            ),
        ]
    }

    #[test]
    fn mask_is_its_own_inverse_from_any_offset() {
        let original: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        for pos in [0u64, 1, 7, 8, 13, 4096] {
            let mut buf = original.clone();
            mask(&mut buf, pos);
            assert_ne!(buf, original);
            mask(&mut buf, pos);
            assert_eq!(buf, original);
        }
        // Masking a range alone equals masking it as part of the whole.
        let mut whole = original.clone();
        mask(&mut whole, 0);
        let mut part = original[100..357].to_vec();
        mask(&mut part, 100);
        assert_eq!(part, whole[100..357]);
    }

    #[test]
    fn a_pack_round_trips_with_config_first_and_no_plain_text() {
        let mut bytes = Vec::new();
        write(&mut bytes, sample(), LOCAL_LEVEL).unwrap();
        assert!(bytes.starts_with(MAGIC));
        // Neither the zstd frame magic nor any rule text is visible.
        assert!(!bytes.windows(4).any(|w| w == [0x28, 0xb5, 0x2f, 0xfd]));
        assert!(!bytes.windows(9).any(|w| w == b"condition"));

        let unpacked = read(&bytes[..]).unwrap();
        let paths: Vec<_> = unpacked.entries.iter().map(|e| e.path.clone()).collect();
        assert_eq!(
            paths,
            [
                "third-party/config.yaml",
                "metadata/a/traits.yaml",
                "micro-behaviors/net/traits.yaml",
                "third-party/vendor/rules.yar",
            ]
            .map(PathBuf::from)
        );
        assert_eq!(unpacked.newest_mtime, Some(1_700_000_000));
        let mut expected = sample();
        expected.sort_by(|a, b| a.path.cmp(&b.path));
        let mut got = unpacked.entries;
        got.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(got, expected);
    }

    #[test]
    fn equal_input_gives_equal_bytes() {
        let mut a = Vec::new();
        let mut b = Vec::new();
        write(&mut a, sample(), LOCAL_LEVEL).unwrap();
        let mut reversed = sample();
        reversed.reverse();
        write(&mut b, reversed, LOCAL_LEVEL).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn read_file_finds_one_entry_in_a_pack_root_or_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        write_path(&dir.path().join(SOURCE_FILE), sample(), LOCAL_LEVEL).unwrap();
        assert!(is_packed_root(dir.path()));
        let config = read_file(dir.path(), Path::new("third-party/config.yaml")).unwrap();
        assert_eq!(config, b"default_crit: notable\n");
        let rule = read_file(dir.path(), Path::new("third-party/vendor/rules.yar")).unwrap();
        assert_eq!(rule, b"rule r { condition: true }\n");
        let missing = read_file(dir.path(), Path::new("nope.yaml")).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);

        let plain = tempfile::tempdir().unwrap();
        std::fs::write(plain.path().join("x.yaml"), "x").unwrap();
        assert_eq!(read_file(plain.path(), Path::new("x.yaml")).unwrap(), b"x");
    }

    #[test]
    fn a_non_pack_and_unsafe_entries_are_refused() {
        assert!(read(&b"PK\x03\x04 not a pack"[..]).is_err());
        let mut bytes = Vec::new();
        assert!(write(&mut bytes, vec![entry("../escape.yaml", "x")], LOCAL_LEVEL).is_err());
        assert!(
            write(
                &mut Vec::new(),
                vec![entry("a.yaml", "x"), entry("a.yaml", "y")],
                LOCAL_LEVEL
            )
            .is_err()
        );
    }

    #[test]
    fn walk_tar_rejects_links_and_keeps_only_what_is_asked() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        header.set_mtime(50);
        builder
            .append_data(&mut header, "testdata/x.bin", &b"x"[..])
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(2);
        header.set_mode(0o644);
        header.set_mtime(9);
        builder
            .append_data(&mut header, "metadata/a.yaml", &b"ok"[..])
            .unwrap();
        let archive = builder.into_inner().unwrap();
        let unpacked = walk_tar(&archive[..], is_rule_source).unwrap();
        assert_eq!(unpacked.entries.len(), 1);
        assert_eq!(unpacked.entries[0].path, Path::new("metadata/a.yaml"));
        assert_eq!(unpacked.newest_mtime, Some(9), "only kept entries count");

        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        builder
            .append_link(&mut header, ".cleave-rules.toml", "/etc/passwd")
            .unwrap();
        let archive = builder.into_inner().unwrap();
        let error = walk_tar(&archive[..], |_| true).unwrap_err();
        assert!(error.to_string().contains("unsupported tar entry type"));
    }

    #[test]
    fn rule_sources_are_yaml_and_yara_under_rule_directories() {
        assert!(is_rule_source(Path::new("metadata/a/traits.yaml")));
        assert!(is_rule_source(Path::new("third-party/config.yaml")));
        assert!(is_rule_source(Path::new("third-party/x/r.yar")));
        assert!(!is_rule_source(Path::new("third-party/compiled/pe.yrc")));
        assert!(!is_rule_source(Path::new(
            "third-party/compiled/manifest.yaml"
        )));
        assert!(!is_rule_source(Path::new("testdata/hostile/x.yaml")));
        assert!(!is_rule_source(Path::new("README.md")));
        assert!(!is_rule_source(Path::new("metadata/notes.md")));
        assert!(!is_rule_source(Path::new("LICENSE")));

        assert!(is_pack_file(Path::new("LICENSE")));
        assert!(is_pack_file(Path::new("metadata/a/traits.yaml")));
        assert!(!is_pack_file(Path::new("metadata/LICENSE")));
        assert!(!is_pack_file(Path::new("README.md")));
    }
}
