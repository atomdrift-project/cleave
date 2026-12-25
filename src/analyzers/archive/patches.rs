//! Patches in an archive, applied to the files they were made for.
//!
//! A diff member is first analyzed on its own, as the fragments it shows (see
//! [`super::super::patched_files`]); that much depends on its bytes alone and
//! can be cached. Once the walk is over and every member is known, a fragment
//! whose original is in the archive, in an archive inside it (the upstream
//! tarball of a source RPM) or in one beside it (a Debian source package) is
//! replaced by the patched file, before the container's own rules run.
//!
//! A series is applied in order, each patch to the result of those before.
use super::analyzers::dispatch::par_filter_map_members;
use super::{ArchiveAnalyzer, guards::ExtractionGuard};
use crate::analyzers::FileType;
use crate::analyzers::patched_files::originals::{MAX_ORIGINAL, read_in};
use crate::analyzers::patched_files::{Host, member_name};
use crate::archive_members::ArchiveMembers;
use crate::types::{AnalysisReport, FileAnalysis};
use filefacts::PatchedFile;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

/// Patched bytes analyzed per archive. Files past it stay fragments.
const MAX_PATCHED_BYTES: usize = 32 * 1024 * 1024;

/// How many files of one name are tried as the original.
const MAX_CANDIDATES: usize = 8;

/// A file a patch made, and where its fragment is reported.
struct Applied {
    path: String,
    depth: u32,
    file: PatchedFile,
}

impl ArchiveAnalyzer {
    /// Replace the fragments in `report`, the walk of the archive `data`, by
    /// the patched files whose originals can be found.
    pub(super) fn apply_patches(
        &self,
        report: &mut AnalysisReport,
        data: &[u8],
        archive_path: &Path,
    ) {
        let (patches, names) = self.patches_and_names(report);
        if patches.is_empty() {
            return;
        }
        // The archive is read a second time only when a name says it is worth it.
        let named: HashSet<&str> = names.iter().map(|name| basename(name)).collect();
        let hinted = patches
            .values()
            .flatten()
            .any(|(member, _)| named.contains(basename(member)));
        if self.originals.is_empty() && !hinted {
            return;
        }
        let applied = match self.applied(&patches, names, data, archive_path) {
            Ok(applied) => applied,
            Err(error) => {
                tracing::debug!(
                    archive = %archive_path.display(),
                    error = format!("{error:#}"),
                    "originals of patches unreadable; keeping fragments"
                );
                return;
            }
        };
        let host = Host {
            file_type: FileType::Text,
            depth: u32::try_from(self.current_depth)
                .unwrap_or(u32::MAX)
                .saturating_add(2),
            engine: &self.engine,
            cancellation: self.cancelled.as_ref(),
        };
        let fragments: HashMap<&str, &FileAnalysis> = report
            .files
            .iter()
            .map(|entry| (entry.path.as_str(), entry))
            .collect();
        let parallel = self.members_run_parallel(applied.len());
        let analyzed: Vec<(String, Vec<FileAnalysis>)> =
            par_filter_map_members(&applied, parallel, |made| {
                if host.is_cancelled() {
                    return None;
                }
                let fragment = fragments.get(made.path.as_str()).copied();
                match host.analyze(&made.file, fragment, &made.path, made.depth) {
                    Ok(files) if !files.is_empty() => Some((made.path.clone(), files)),
                    Ok(_) => None,
                    Err(error) => {
                        tracing::debug!(path = %made.path, %error, "patched file not analyzed");
                        None
                    }
                }
            });
        tracing::debug!(
            archive = %archive_path.display(),
            patches = patches.len(),
            applied = applied.len(),
            "applied patches to their originals"
        );
        let mut analyzed: HashMap<String, Vec<FileAnalysis>> = analyzed.into_iter().collect();
        // In place of each fragment, and of what was decoded out of it.
        report.files = std::mem::take(&mut report.files)
            .into_iter()
            .flat_map(|entry| {
                if let Some(files) = analyzed.get_mut(&entry.path) {
                    return std::mem::take(files);
                }
                let inside = ["##", "!!"].iter().any(|mark| {
                    entry
                        .path
                        .match_indices(mark)
                        .any(|(at, _)| analyzed.contains_key(&entry.path[..at]))
                });
                if inside { Vec::new() } else { vec![entry] }
            })
            .collect();
    }

    /// The archive's diff members with the fragments (member name and depth)
    /// each has, and the paths of all its other files. Paths are relative to
    /// the archive and use `!` between an archive and its member.
    #[allow(clippy::type_complexity)]
    fn patches_and_names(
        &self,
        report: &AnalysisReport,
    ) -> (BTreeMap<String, Vec<(String, u32)>>, Vec<String>) {
        let prefix = self.format_entry_path("");
        let relative = |path: &str| -> Option<String> {
            let path = path.replace("!!", "!");
            path.strip_prefix(&prefix).map(str::to_owned)
        };
        let texts: HashSet<String> = report
            .files
            .iter()
            .filter(|file| file.file_type == "text")
            .filter_map(|file| relative(&file.path))
            .collect();
        let mut patches: BTreeMap<String, Vec<(String, u32)>> = BTreeMap::new();
        let mut names: Vec<String> = Vec::new();
        for file in &report.files {
            let Some(path) = relative(&file.path).filter(|path| !path.contains("##")) else {
                continue;
            };
            match path.split_once('!') {
                Some((host, member)) if texts.contains(host) => {
                    if !member.contains('!') {
                        patches
                            .entry(host.to_owned())
                            .or_default()
                            .push((member.to_owned(), file.depth));
                    }
                }
                _ => names.push(path),
            }
        }
        // Files nothing analyzes are only listed.
        names.extend(
            report
                .archive_contents
                .iter()
                .filter_map(|entry| relative(&entry.path)),
        );
        names.sort_unstable();
        names.dedup();
        (patches, names)
    }

    /// Every file of `patches` that applies to an original.
    fn applied(
        &self,
        patches: &BTreeMap<String, Vec<(String, u32)>>,
        names: Vec<String>,
        data: &[u8],
        archive_path: &Path,
    ) -> anyhow::Result<Vec<Applied>> {
        let dir = tempfile::Builder::new()
            .prefix("cleave-patches-")
            .tempdir()?;
        // The walk has charged these bytes to the shared budget already.
        let guard = ExtractionGuard::with_budget(self.cancelled.clone(), Arc::default());
        self.extract_from_data(data, archive_path, dir.path(), &guard, &[], None)?;

        let mut sources = Sources::new(dir.path(), names, &self.originals);
        let mut order: Vec<&String> = patches.keys().collect();
        let mut series: HashMap<&str, HashMap<String, usize>> = HashMap::new();
        order.sort_by_cached_key(|patch| {
            let (parent, name) = patch.rsplit_once('/').unwrap_or(("", patch));
            let listed = series
                .entry(parent)
                .or_insert_with(|| read_series(dir.path(), parent));
            let at = listed.get(name).copied().unwrap_or(usize::MAX);
            (parent, at, *patch)
        });

        let mut budget = MAX_PATCHED_BYTES;
        let mut applied = Vec::new();
        for patch in order {
            let Some(diff) = read_in(dir.path(), patch) else {
                continue;
            };
            let fragments = patches.get(patch).map_or(&[][..], Vec::as_slice);
            for file in filefacts::patched_files(&diff) {
                let Some(original) = file.original.clone() else {
                    // A later patch of the series may change this new file.
                    sources.add(file.path.clone(), file.source);
                    continue;
                };
                let Some(file) = sources.apply(&file, &original) else {
                    continue;
                };
                let member = member_name(&file.path);
                let Some(&(_, depth)) = fragments.iter().find(|(name, _)| *name == member) else {
                    continue;
                };
                let Some(left) = budget.checked_sub(file.source.len()) else {
                    return Ok(applied);
                };
                budget = left;
                let host = self.format_entry_path(patch).replace("!!", "!");
                applied.push(Applied {
                    path: format!("{}!!{member}", host.replace('!', "!!")),
                    depth,
                    file,
                });
            }
        }
        Ok(applied)
    }
}

/// The files patches may apply to: the archive's, those of the archives in
/// it, and those of the archives beside it.
struct Sources<'a> {
    dir: &'a Path,
    /// Paths by basename. A path in a neighbor starts with its index and `!`,
    /// under a `/` no member path starts with.
    named: HashMap<String, Vec<String>>,
    opened: HashMap<String, Option<ArchiveMembers>>,
    /// Files as the patches so far have left them.
    patched: HashMap<String, Vec<u8>>,
}

impl<'a> Sources<'a> {
    fn new(dir: &'a Path, names: Vec<String>, neighbors: &[std::path::PathBuf]) -> Self {
        let mut sources = Self {
            dir,
            named: HashMap::new(),
            opened: HashMap::new(),
            patched: HashMap::new(),
        };
        for (index, neighbor) in neighbors.iter().enumerate() {
            let key = format!("/{index}");
            let opened = open(neighbor);
            for name in opened.iter().flat_map(ArchiveMembers::names) {
                sources.name(format!("{key}!{name}"));
            }
            sources.opened.insert(key, opened);
        }
        for name in names {
            sources.name(name);
        }
        for paths in sources.named.values_mut() {
            // The shallowest first: the tree itself, before a copy inside it.
            paths.sort_by_cached_key(|path| (path.matches(['/', '!']).count(), path.clone()));
        }
        sources
    }

    fn name(&mut self, path: String) {
        self.named
            .entry(basename(&path).to_owned())
            .or_default()
            .push(path);
    }

    fn add(&mut self, path: String, bytes: Vec<u8>) {
        self.name(path.clone());
        self.patched.insert(path, bytes);
    }

    /// `file` applied to the first file named `original` that it fits, as
    /// patched so far or, for a patch outside the series, as shipped.
    fn apply(&mut self, file: &PatchedFile, original: &str) -> Option<PatchedFile> {
        let candidates: Vec<String> = self
            .named
            .get(basename(original))?
            .iter()
            .filter(|path| {
                path.strip_suffix(original)
                    .is_some_and(|tree| tree.is_empty() || tree.ends_with(['/', '!']))
            })
            .take(MAX_CANDIDATES)
            .cloned()
            .collect();
        candidates.into_iter().find_map(|path| {
            let made = self
                .patched
                .get(&path)
                .and_then(|bytes| file.apply(bytes))
                .or_else(|| file.apply(&self.read(&path)?))?;
            self.patched.insert(path, made.source.clone());
            Some(made)
        })
    }

    fn read(&mut self, path: &str) -> Option<Vec<u8>> {
        let Some((archive, member)) = path.split_once('!') else {
            return read_in(self.dir, path);
        };
        if !self.opened.contains_key(archive) {
            let members = open(&self.dir.join(archive));
            self.opened.insert(archive.to_owned(), members);
        }
        let bytes = self
            .opened
            .get(archive)?
            .as_ref()?
            .member(member)
            .ok()
            .flatten()?;
        (bytes.len() as u64 <= MAX_ORIGINAL).then_some(bytes)
    }
}

/// The archive at `path`, or `None` when it cannot be read as one.
fn open(path: &Path) -> Option<ArchiveMembers> {
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    ArchiveMembers::open(path)
        .inspect_err(|error| {
            tracing::debug!(path = %path.display(), %error, "original archive unreadable");
        })
        .ok()
        .flatten()
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '!']).next().unwrap_or(path)
}

/// The position of each patch the quilt `series` file in `parent` lists.
fn read_series(dir: &Path, parent: &str) -> HashMap<String, usize> {
    let series = Path::new(parent).join("series");
    let series = series.to_str().and_then(|path| read_in(dir, path));
    let series = series.unwrap_or_default();
    String::from_utf8_lossy(&series)
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| !name.starts_with('#'))
        .enumerate()
        .map(|(index, name)| (name.to_owned(), index))
        .collect()
}
