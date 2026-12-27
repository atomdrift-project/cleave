//! Compiled rules (`rules.compiled`): rules already parsed by one version of
//! cleave, readable one file type at a time.
//!
//! The YAML in `rules.source` is what the rules say; compiling it (parsing,
//! merging and checking ~160k rules) takes seconds. A compiled file holds the
//! result, so loading one takes milliseconds and reads no YAML. The price is
//! that it is only good for builds of the same [`COMPILED_VERSION`]: any other
//! build compiles `rules.source` itself. pulsar publishes one per version the
//! engines it runs speak; the same format is also the local mapper cache.
//!
//! ```text
//! MAGIC ‖ u32 header length ‖ mask(header JSON) ‖ sections
//! header  = version · commit · content_sha256 · parse_errors · groups · sources
//!           · tables · derivations · diff_rules
//! group   = mask(zstd(JSON lines [seq, defined_in, rule]))
//! sources = mask(a rules.source holding only what is read without parsing)
//! tables  = mask(zstd(bincode: the whole-set structures, `mapper::tables`))
//! diff_rules = mask(zstd(JSON [rules, trait defined_in, composite defined_in]))
//! ```
//!
//! There is one group per exact `for:` set, so every rule is stored once and
//! a reader can take only the groups a file type selects; `seq` restores load
//! order across them. `defined_in` is stored relative to the rules root and
//! joined to the reader's. The `sources` section carries the files read
//! directly rather than compiled (YARA, YAML with inline YARA, and
//! `third-party/config.yaml`), so a client whose version matches needs no
//! `rules.source` at all. Every byte after the magic is masked with
//! [`crate::source_pack::mask`] at its file offset.

use crate::capabilities::diff_rules::DiffRules;
use crate::composite_rules::{CompositeTrait, Condition, FileType, TraitDefinition};
use crate::source_pack::{Masking, mask};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Version of what a compiled file encodes: the serialized rule types and
/// every semantic the loader applies before serializing them. Bump it whenever
/// compiling the same rules would give different output; the golden test in
/// `tests/fixtures/compiled_rules.sha256` fails until you do. A new rule field
/// or type does too: a released build of the same version skips the rules that
/// use it, and the publisher withholds the file from both until they differ.
// 2: the `tables` section. 3: every trait's id in the tables, so a load of
// one file type's groups has the whole `TraitIdMap`. 4: a rule that states no
// confidence gets 0.7, not 1.0.
pub(crate) const COMPILED_VERSION: u32 = 4;

/// The compiled rules inside an installed feed directory.
pub(crate) const COMPILED_FILE: &str = "rules.compiled";

const MAGIC: &[u8; 8] = b"CLVCMP01";

/// Largest header accepted. traits-oss has ~5k sections, a few hundred KB.
const MAX_HEADER_BYTES: u32 = 64 << 20;

/// A trait file the loader left out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SkippedFile {
    /// The directory that prefixes the ids of its rules.
    pub dir: String,
    /// The parse failure, rendered for display.
    pub error: String,
    /// The file is sound YAML that uses a field or type this build does not
    /// know, as a rule written for a newer build does. `validate` reports it;
    /// an ordinary run has nothing to say about it.
    pub unknown: bool,
}

/// What the YAML loader produced for one rules tree.
#[derive(Debug, Default, Clone)]
pub(crate) struct RuleSet {
    pub traits: Vec<TraitDefinition>,
    pub composites: Vec<CompositeTrait>,
    /// The rules about a change between two versions, in neither list above.
    pub diff_rules: DiffRules,
    /// Files the loader could not parse. Their rules are missing from the set,
    /// and a reader must keep saying so of the malformed ones.
    pub skipped: Vec<SkippedFile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Header {
    version: u32,
    /// The traits commit, when the compiler was told it.
    #[serde(default)]
    commit: String,
    /// SHA-256 over the uncompressed canonical content: equal for any two
    /// builds that compile the same rules the same way.
    content_sha256: String,
    /// In a published file, only those written for a newer build: `rules
    /// compile` refuses to leave out a malformed one.
    #[serde(rename = "parse_errors")]
    skipped: Vec<SkippedFile>,
    groups: Vec<Group>,
    /// The embedded sources; absent from a local cache, which has its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sources: Option<Range>,
    /// The whole-set structures (`mapper::tables`), computed from these rules
    /// by the build that compiled them. Part of the content digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tables: Option<Range>,
    /// What the rules' match indexes derive from their patterns, so a first
    /// run need not (see `derivation_memo`). Absent from a local cache, and
    /// read only by a build whose derivations carry the same version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    derivations: Option<Derivations>,
    /// The diff rules, whole. Absent when there are none, and from any file
    /// written before they existed; a build that predates them ignores it, and
    /// scans exactly as it did, so adding it changed no [`COMPILED_VERSION`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    diff_rules: Option<Range>,
}

/// A derivations section: zstd over the memo's own encoding, and the memo
/// version that wrote it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Derivations {
    version: String,
    range: Range,
}

/// A byte range relative to the end of the header.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Range {
    offset: u64,
    len: u64,
}

/// Whether `path` (with contents `bytes`) is read directly rather than
/// compiled, and so travels inside a compiled file: YARA, YAML carrying
/// inline YARA, the third-party config, and the top-level `LICENSE`.
pub(crate) fn read_without_compiling(path: &Path, bytes: &[u8]) -> bool {
    if path == Path::new(crate::source_pack::LICENSE_FILE) {
        return true;
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some("yar" | "yara") => true,
        Some("yaml" | "yml") => {
            path == Path::new("third-party/config.yaml") || bytes.windows(4).any(|w| w == b"yara")
        }
        _ => false,
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Group {
    /// The exact `for:` set every rule in this section declares.
    r#for: Vec<FileType>,
    /// Byte range of the section, relative to the end of the header.
    offset: u64,
    len: u64,
    /// The section holds this many trait lines, then the composite lines.
    traits: usize,
    composites: usize,
}

/// `defined_in` as stored: relative to `root` when it lies under it.
fn relative_to(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| path.to_path_buf())
}

/// The sorted, de-duplicated `for:` set a section is keyed by.
fn group_key(for_types: &[FileType]) -> Vec<FileType> {
    let mut key = for_types.to_vec();
    key.sort_unstable();
    key.dedup();
    key
}

/// Write `set`, compiled from `root`, to `path` (atomically), carrying
/// `sources` (see [`read_without_compiling`]) when given, and return its
/// content digest.
pub(crate) fn write(
    path: &Path,
    root: &Path,
    set: &RuleSet,
    commit: &str,
    sources: Option<Vec<crate::source_pack::Entry>>,
    tables: Option<&[u8]>,
    derivations: Option<(&str, &[u8])>,
    level: i32,
) -> Result<String> {
    write_parts(
        path,
        root,
        set.parts(),
        commit,
        sources,
        tables,
        derivations,
        level,
    )
}

/// The rules a compiled file holds, borrowed: a [`RuleSet`]'s, or a mapper's.
#[derive(Clone, Copy)]
pub(crate) struct RuleParts<'a> {
    pub traits: &'a [TraitDefinition],
    pub composites: &'a [CompositeTrait],
    pub diff_rules: &'a DiffRules,
    pub skipped: &'a [SkippedFile],
}

impl RuleSet {
    pub(crate) fn parts(&self) -> RuleParts<'_> {
        RuleParts {
            traits: &self.traits,
            composites: &self.composites,
            diff_rules: &self.diff_rules,
            skipped: &self.skipped,
        }
    }
}

/// [`write`] for rules held elsewhere.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_parts(
    path: &Path,
    root: &Path,
    set: RuleParts<'_>,
    commit: &str,
    sources: Option<Vec<crate::source_pack::Entry>>,
    tables: Option<&[u8]>,
    derivations: Option<(&str, &[u8])>,
    level: i32,
) -> Result<String> {
    let (bytes, digest) = encode(root, set, commit, sources, tables, derivations, level)?;
    crate::cache::atomic_write(path, &bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(digest)
}

/// The compiled file's bytes for `set`, and its content digest.
fn encode(
    root: &Path,
    set: RuleParts<'_>,
    commit: &str,
    sources: Option<Vec<crate::source_pack::Entry>>,
    tables: Option<&[u8]>,
    derivations: Option<(&str, &[u8])>,
    level: i32,
) -> Result<(Vec<u8>, String)> {
    let canonical_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let rel = |p: &Path| {
        let first = relative_to(root, p);
        if first.is_absolute() {
            relative_to(&canonical_root, p)
        } else {
            first
        }
    };
    let trait_lines: Vec<(Vec<FileType>, Vec<u8>)> = set
        .traits
        .par_iter()
        .enumerate()
        .map(|(seq, t)| {
            serde_json::to_vec(&(seq, rel(&t.defined_in), t))
                .map(|line| (group_key(&t.r#for), line))
        })
        .collect::<serde_json::Result<_>>()?;
    let composite_lines: Vec<(Vec<FileType>, Vec<u8>)> = set
        .composites
        .par_iter()
        .enumerate()
        .map(|(seq, c)| {
            serde_json::to_vec(&(seq, rel(&c.defined_in), c))
                .map(|line| (group_key(&c.r#for), line))
        })
        .collect::<serde_json::Result<_>>()?;

    let mut groups: BTreeMap<Vec<FileType>, (Vec<Vec<u8>>, Vec<Vec<u8>>)> = BTreeMap::new();
    for (key, line) in trait_lines {
        groups.entry(key).or_default().0.push(line);
    }
    for (key, line) in composite_lines {
        groups.entry(key).or_default().1.push(line);
    }

    // The canonical content: every group's key and lines in key order, then
    // the parse errors. Compression, the commit, the embedded sources (which
    // are source, not compiled output) and the derivations (a cache of what
    // any build derives from the rules) are left out.
    let mut content = Sha256::new();
    let payloads: Vec<(Vec<FileType>, usize, usize, Vec<u8>)> = groups
        .into_iter()
        .map(|(key, (traits, composites))| {
            let mut payload = Vec::new();
            for line in traits.iter().chain(&composites) {
                if !payload.is_empty() {
                    payload.push(b'\n');
                }
                payload.extend_from_slice(line);
            }
            (key, traits.len(), composites.len(), payload)
        })
        .collect();
    for (key, traits, composites, payload) in &payloads {
        content.update(serde_json::to_vec(&(key, traits, composites))?);
        content.update((payload.len() as u64).to_le_bytes());
        content.update(payload);
    }
    content.update(serde_json::to_vec(&set.skipped)?);
    if let Some(tables) = tables {
        content.update(b"tables");
        content.update((tables.len() as u64).to_le_bytes());
        content.update(tables);
    }
    let diff_rules = (!set.diff_rules.is_empty())
        .then(|| {
            serde_json::to_vec(&(
                set.diff_rules,
                set.diff_rules
                    .traits
                    .iter()
                    .map(|rule| rel(&rule.defined_in))
                    .collect::<Vec<_>>(),
                set.diff_rules
                    .composites
                    .iter()
                    .map(|rule| rel(&rule.defined_in))
                    .collect::<Vec<_>>(),
            ))
        })
        .transpose()?;
    if let Some(diff_rules) = &diff_rules {
        content.update(b"diff_rules");
        content.update((diff_rules.len() as u64).to_le_bytes());
        content.update(diff_rules);
    }
    let content_sha256 = hex::encode(content.finalize());

    let mut compressed: Vec<Vec<u8>> = payloads
        .par_iter()
        .map(|(_, _, _, payload)| zstd::bulk::compress(payload, level))
        .collect::<std::io::Result<_>>()?;
    let mut offset = 0u64;
    let groups = payloads
        .into_iter()
        .zip(&compressed)
        .map(|((key, traits, composites, _), section)| {
            let group = Group {
                r#for: key,
                offset,
                len: section.len() as u64,
                traits,
                composites,
            };
            offset += section.len() as u64;
            group
        })
        .collect();
    let sources = match sources {
        Some(entries) => {
            let mut pack = Vec::new();
            crate::source_pack::write(&mut pack, entries, level)?;
            let range = Range {
                offset,
                len: pack.len() as u64,
            };
            offset += range.len;
            compressed.push(pack);
            Some(range)
        }
        None => None,
    };
    let tables = match tables {
        Some(bytes) => {
            let packed = zstd::bulk::compress(bytes, level)?;
            let range = Range {
                offset,
                len: packed.len() as u64,
            };
            offset += range.len;
            compressed.push(packed);
            Some(range)
        }
        None => None,
    };
    let derivations = match derivations {
        Some((version, bytes)) => {
            let packed = zstd::bulk::compress(bytes, level)?;
            let range = Range {
                offset,
                len: packed.len() as u64,
            };
            offset += range.len;
            compressed.push(packed);
            Some(Derivations {
                version: version.to_string(),
                range,
            })
        }
        None => None,
    };
    let diff_rules = match diff_rules {
        Some(bytes) => {
            let packed = zstd::bulk::compress(&bytes, level)?;
            let range = Range {
                offset,
                len: packed.len() as u64,
            };
            offset += range.len;
            compressed.push(packed);
            Some(range)
        }
        None => None,
    };
    let header = serde_json::to_vec(&Header {
        version: COMPILED_VERSION,
        commit: commit.to_string(),
        content_sha256: content_sha256.clone(),
        skipped: set.skipped.to_vec(),
        groups,
        sources,
        tables,
        derivations,
        diff_rules,
    })?;
    let header_len = u32::try_from(header.len()).context("compiled rules header too large")?;

    let mut out = Vec::with_capacity(12 + header.len() + usize::try_from(offset).unwrap_or(0));
    out.extend_from_slice(MAGIC);
    let mut masked = Masking::new(&mut out, MAGIC.len() as u64);
    masked.write_all(&header_len.to_le_bytes())?;
    masked.write_all(&header)?;
    for section in &compressed {
        masked.write_all(section)?;
    }
    drop(masked);
    Ok((out, content_sha256))
}

/// An open compiled file: its header, read and checked; sections are read on
/// demand.
#[derive(Debug)]
pub(crate) struct CompiledRules {
    path: PathBuf,
    header: Header,
    /// File offset of the first section.
    data_start: u64,
}

impl CompiledRules {
    /// Open the compiled file at `path` and read its header.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let mut file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut head = [0u8; 12];
        file.read_exact(&mut head)
            .with_context(|| format!("reading {}", path.display()))?;
        if &head[..8] != MAGIC {
            bail!("{} is not a compiled rules file", path.display());
        }
        mask(&mut head[8..], 8);
        let mut len = [0u8; 4];
        len.copy_from_slice(&head[8..]);
        let len = u32::from_le_bytes(len);
        if len > MAX_HEADER_BYTES {
            bail!(
                "{}: compiled rules header of {len} bytes is too large",
                path.display()
            );
        }
        let mut header = vec![0u8; len as usize];
        file.read_exact(&mut header)
            .with_context(|| format!("reading {}", path.display()))?;
        mask(&mut header, 12);
        let header: Header = serde_json::from_slice(&header)
            .with_context(|| format!("{}: unreadable compiled rules header", path.display()))?;
        let data_start = 12 + u64::from(len);
        let file_len = file.metadata()?.len();
        let ranges = header
            .groups
            .iter()
            .map(|group| Range {
                offset: group.offset,
                len: group.len,
            })
            .chain(header.sources)
            .chain(header.tables)
            .chain(
                header
                    .derivations
                    .as_ref()
                    .map(|derivations| derivations.range),
            );
        for range in ranges {
            let end = data_start
                .checked_add(range.offset)
                .and_then(|start| start.checked_add(range.len));
            if !end.is_some_and(|end| end <= file_len) {
                bail!(
                    "{}: compiled rules section extends beyond the file",
                    path.display()
                );
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            header,
            data_start,
        })
    }

    pub(crate) fn version(&self) -> u32 {
        self.header.version
    }

    pub(crate) fn commit(&self) -> &str {
        &self.header.commit
    }

    /// The bytes of the section at `range`, unmasked.
    fn section(&self, file: &mut std::fs::File, range: Range) -> Result<Vec<u8>> {
        let start = self.data_start + range.offset;
        let mut bytes = vec![0u8; usize::try_from(range.len)?];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut bytes)
            .with_context(|| format!("reading {}", self.path.display()))?;
        mask(&mut bytes, start);
        Ok(bytes)
    }

    /// The embedded sources (see [`read_without_compiling`]), as the bytes of
    /// a `rules.source`; `None` for a file that carries none.
    pub(crate) fn sources(&self) -> Result<Option<Vec<u8>>> {
        let Some(range) = self.header.sources else {
            return Ok(None);
        };
        let mut file = std::fs::File::open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        self.section(&mut file, range).map(Some)
    }

    /// The whole-set tables (`mapper::tables`), as encoded; `None` for a file
    /// that carries none.
    pub(crate) fn tables(&self) -> Result<Option<Vec<u8>>> {
        let Some(range) = self.header.tables else {
            return Ok(None);
        };
        let mut file = std::fs::File::open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        let packed = self.section(&mut file, range)?;
        Ok(Some(crate::cache::decode_cached_zstd(&packed[..])?))
    }

    /// The shipped derivations, when they were written at `version`.
    pub(crate) fn derivations(&self, version: &str) -> Result<Option<Vec<u8>>> {
        let Some(derivations) = self
            .header
            .derivations
            .as_ref()
            .filter(|d| d.version == version)
        else {
            return Ok(None);
        };
        let mut file = std::fs::File::open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        let packed = self.section(&mut file, derivations.range)?;
        Ok(Some(crate::cache::decode_cached_zstd(&packed[..])?))
    }

    /// Write the header, every group decompressed (one `NNNN.jsonl` each) and
    /// the embedded sources (under `sources/`) into `dir`. For inspection.
    pub(crate) fn unpack_to(&self, dir: &Path) -> Result<usize> {
        std::fs::write(
            dir.join("header.json"),
            serde_json::to_vec_pretty(&self.header)?,
        )?;
        let mut file = std::fs::File::open(&self.path)?;
        for (index, group) in self.header.groups.iter().enumerate() {
            let range = Range {
                offset: group.offset,
                len: group.len,
            };
            let payload = crate::cache::decode_cached_zstd(&self.section(&mut file, range)?[..])?;
            std::fs::write(dir.join(format!("{index:04}.jsonl")), payload)?;
        }
        let mut written = self.header.groups.len() + 1;
        if let Some(sources) = self.sources()? {
            for entry in crate::source_pack::read(&sources[..])?.entries {
                let path = dir.join("sources").join(&entry.path);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(path, entry.bytes)?;
                written += 1;
            }
        }
        Ok(written)
    }

    /// The rules in every section whose `for:` set `select` accepts, in load
    /// order, with `defined_in` under `root`.
    pub(crate) fn load(
        &self,
        root: &Path,
        select: impl Fn(&[FileType]) -> bool,
    ) -> Result<RuleSet> {
        let mut set = self.load_selected(root, select)?.set;
        set.diff_rules = self.diff_rules(root)?;
        Ok(set)
    }

    /// The diff rules, their files joined to `root`.
    fn diff_rules(&self, root: &Path) -> Result<DiffRules> {
        let Some(range) = self.header.diff_rules else {
            return Ok(DiffRules::default());
        };
        let mut file = std::fs::File::open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        let bytes = crate::cache::decode_cached_zstd(&self.section(&mut file, range)?[..])?;
        let (mut rules, traits, composites): (DiffRules, Vec<PathBuf>, Vec<PathBuf>) =
            serde_json::from_slice(&bytes)
                .with_context(|| format!("reading the diff rules of {}", self.path.display()))?;
        for (rule, file) in rules.traits.iter_mut().zip(&traits) {
            rule.defined_in = joined(root, file);
        }
        for (rule, file) in rules.composites.iter_mut().zip(&composites) {
            rule.defined_in = joined(root, file);
        }
        Ok(rules)
    }

    /// [`Self::load`], with each loaded rule's load-order index and how many
    /// rules the file holds in all, and without the diff rules.
    pub(crate) fn load_selected(
        &self,
        root: &Path,
        select: impl Fn(&[FileType]) -> bool,
    ) -> Result<Selected> {
        let started = std::time::Instant::now();
        let mut file = std::fs::File::open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        let mut sections = Vec::new();
        for group in self.header.groups.iter().filter(|g| select(&g.r#for)) {
            let range = Range {
                offset: group.offset,
                len: group.len,
            };
            sections.push((group, self.section(&mut file, range)?));
        }
        let read_ms = started.elapsed().as_millis() as u64;

        // Decompress every section, then parse each rule line straight into
        // its place in load order: the rules are large, and sorting or moving
        // them after the fact cost more than parsing them.
        let mut payloads: Vec<(&Group, Vec<u8>)> = sections
            .into_par_iter()
            .map(|(group, compressed)| {
                crate::cache::decode_cached_zstd(&compressed[..]).map(|payload| (group, payload))
            })
            .collect::<std::io::Result<_>>()?;
        type Lines<'a> = Vec<(usize, &'a mut [u8])>;
        let split: Vec<(Lines<'_>, Lines<'_>)> = payloads
            .par_iter_mut()
            .map(|(group, payload)| -> Result<_> {
                let mut lines = split_lines(payload);
                if lines.len() != group.traits + group.composites {
                    bail!(
                        "{}: a section holds {} lines; its header says {} traits and {} composites",
                        self.path.display(),
                        lines.len(),
                        group.traits,
                        group.composites
                    );
                }
                let composites = lines.split_off(group.traits);
                Ok((numbered(lines)?, numbered(composites)?))
            })
            .collect::<Result<_>>()
            .with_context(|| format!("reading {}", self.path.display()))?;
        let (trait_parts, composite_parts): (Vec<_>, Vec<_>) = split.into_iter().unzip();
        let mut trait_lines: Lines<'_> = trait_parts.into_iter().flatten().collect();
        let mut composite_lines: Lines<'_> = composite_parts.into_iter().flatten().collect();
        trait_lines.sort_unstable_by_key(|(seq, _)| *seq);
        composite_lines.sort_unstable_by_key(|(seq, _)| *seq);
        let positions = |lines: &Lines<'_>| -> Result<Vec<u32>> {
            lines
                .iter()
                .map(|(seq, _)| u32::try_from(*seq).context("rule position out of range"))
                .collect()
        };
        let (trait_index, composite_index) =
            (positions(&trait_lines)?, positions(&composite_lines)?);
        let trait_count: usize = self.header.groups.iter().map(|g| g.traits).sum();
        let composite_count: usize = self.header.groups.iter().map(|g| g.composites).sum();
        if trait_index
            .last()
            .is_some_and(|&i| i as usize >= trait_count)
            || composite_index
                .last()
                .is_some_and(|&i| i as usize >= composite_count)
        {
            bail!(
                "{}: a rule position is past the rules the header counts",
                self.path.display()
            );
        }
        let order_ms = started.elapsed().as_millis() as u64 - read_ms;

        let failed = parking_lot::Mutex::new(None);
        let traits: Vec<TraitDefinition> = parse_in_order(
            trait_lines,
            &failed,
            |t: &mut TraitDefinition, defined_in| {
                t.defined_in = joined(root, &defined_in);
                // Runtime YARA bindings are not serialized; restore them as a
                // YAML load would.
                if matches!(t.r#if, Condition::Yara { .. }) {
                    t.set_yara_if_namespace();
                }
            },
        );
        let composites: Vec<CompositeTrait> = parse_in_order(
            composite_lines,
            &failed,
            |c: &mut CompositeTrait, defined_in| {
                c.defined_in = joined(root, &defined_in);
                c.compile_yara();
            },
        );
        if let Some(error) = failed.into_inner() {
            return Err(error).with_context(|| format!("reading {}", self.path.display()));
        }
        tracing::debug!(
            read_ms,
            order_ms,
            parse_ms = started.elapsed().as_millis() as u64 - read_ms - order_ms,
            traits = traits.len(),
            composites = composites.len(),
            "compiled rules decoded"
        );
        Ok(Selected {
            set: RuleSet {
                traits,
                composites,
                diff_rules: DiffRules::default(),
                skipped: self.header.skipped.clone(),
            },
            trait_index,
            trait_count,
            composite_index,
            composite_count,
        })
    }
}

/// The rules of the groups a load selected, by load-order index.
pub(crate) struct Selected {
    pub set: RuleSet,
    /// Each of `set.traits`' load-order index, ascending.
    pub trait_index: Vec<u32>,
    /// How many traits the file holds, selected or not.
    pub trait_count: usize,
    pub composite_index: Vec<u32>,
    pub composite_count: usize,
}

/// `payload` split at its newlines, found with `memchr`.
fn split_lines(payload: &mut [u8]) -> Vec<&mut [u8]> {
    let mut lines = Vec::new();
    let mut rest = payload;
    while let Some(at) = memchr::memchr(b'\n', rest) {
        let (line, tail) = std::mem::take(&mut rest).split_at_mut(at);
        lines.push(line);
        rest = &mut tail[1..];
    }
    lines.push(rest);
    lines
}

/// `lines`, each with the load-order position it starts with.
fn numbered(lines: Vec<&mut [u8]>) -> Result<Vec<(usize, &mut [u8])>> {
    lines
        .into_iter()
        .map(|line| {
            line_seq(line)
                .map(|seq| (seq, line))
                .context("a rule line has no position")
        })
        .collect()
}

/// The load-order position a rule line starts with (`[seq, ...`), read
/// without parsing the rest of the line.
fn line_seq(line: &[u8]) -> Option<usize> {
    let digits = line.strip_prefix(b"[")?;
    let end = digits.iter().position(|b| !b.is_ascii_digit())?;
    std::str::from_utf8(&digits[..end]).ok()?.parse().ok()
}

/// `root.join(relative)` in an allocation of exactly its length. `join`
/// copies `root` and then grows the copy, which leaves spare capacity on
/// each of some 200k rules.
fn joined(root: &Path, relative: &Path) -> PathBuf {
    let mut path = PathBuf::with_capacity(root.as_os_str().len() + 1 + relative.as_os_str().len());
    path.push(root);
    path.push(relative);
    path
}

/// Parse `lines`, already in load order, into rules in that order, each
/// finished by `finish` with its stored `defined_in`. Collecting an indexed
/// parallel iterator writes each rule straight into its slot. The first
/// parse error is kept in `failed`, and its rule left as a default.
fn parse_in_order<T>(
    lines: Vec<(usize, &mut [u8])>,
    failed: &parking_lot::Mutex<Option<anyhow::Error>>,
    finish: impl Fn(&mut T, PathBuf) + Sync,
) -> Vec<T>
where
    T: serde::de::DeserializeOwned + Default + Send,
{
    lines
        .into_par_iter()
        .map_init(simd_json::Buffers::default, |buffers, (_, line)| {
            match simd_json::serde::from_slice_with_buffers::<(usize, PathBuf, T)>(line, buffers) {
                Ok((_, defined_in, mut rule)) => {
                    finish(&mut rule, defined_in);
                    rule
                }
                Err(error) => {
                    failed.lock().get_or_insert_with(|| {
                        anyhow::anyhow!("unreadable compiled rule: {error}")
                    });
                    T::default()
                }
            }
        })
        .collect()
}

/// Whether this build uses compiled rules other builds made. Debug builds are
/// where rule semantics change before [`COMPILED_VERSION`] is bumped, so they
/// always compile `rules.source` themselves, as does any build run with
/// `CLEAVE_COMPILED_RULES=0`.
pub(crate) fn trusts_published() -> bool {
    !cfg!(debug_assertions) && crate::env::bool_var("CLEAVE_COMPILED_RULES") != Some(false)
}

/// The installed compiled rules in `dir`, when this build may use them: it
/// [`trusts_published`] ones, their version is ours, and their commit is the
/// one the install sidecar names.
pub(crate) fn shipped(dir: &Path) -> Option<CompiledRules> {
    if !trusts_published() {
        return None;
    }
    let path = dir.join(COMPILED_FILE);
    if !path.is_file() {
        return None;
    }
    let compiled = match CompiledRules::open(&path) {
        Ok(compiled) => compiled,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "ignoring unreadable compiled rules");
            return None;
        }
    };
    let installed = crate::rule_update::installed(dir).map(|i| i.commit);
    if compiled.version() != COMPILED_VERSION || installed.as_deref() != Some(compiled.commit()) {
        tracing::info!(
            path = %path.display(),
            compiled_version = compiled.version(),
            our_version = COMPILED_VERSION,
            compiled_commit = compiled.commit(),
            installed_commit = installed.as_deref().unwrap_or(""),
            "installed compiled rules do not apply to this build; compiling rules.source"
        );
        return None;
    }
    Some(compiled)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
