//! Finding, on this disk, the files a scanned patch was made for.
//!
//! Only the file a scan was asked for has neighbors: an archive member's
//! path names nothing here, and must never be looked up. What is found by
//! name proves nothing until the patch applies to it.
use crate::analyzers::FileType;
use std::path::{Component, Path, PathBuf};

/// Largest original a patch is applied to.
pub(in crate::analyzers) const MAX_ORIGINAL: u64 = 8 * 1024 * 1024;

/// Where the originals of one scanned file may be. A result that depends on
/// them is not a fact about the scanned bytes, so it is never cached.
#[derive(Debug, Default)]
pub(crate) struct Neighbors {
    /// Directories the names in a patch may be relative to.
    pub(crate) trees: Vec<PathBuf>,
    /// The upstream archives of a Debian source package.
    pub(crate) archives: Vec<PathBuf>,
}

impl Neighbors {
    /// Those of the file at `path`, holding `data`.
    pub(crate) fn of(path: &Path, file_type: FileType, data: &[u8]) -> Self {
        let mut found = Self::default();
        if file_type == FileType::Text {
            if memchr::memmem::find(data, b"\n@@ -").is_some() && path.is_file() {
                let names: Vec<String> = filefacts::patched_files(data)
                    .into_iter()
                    .filter_map(|file| file.original)
                    .collect();
                found.trees = tree_roots(path);
                found
                    .trees
                    .retain(|root| names.iter().any(|name| locate(root, name).is_some()));
            }
        } else if file_type.is_archive() && path.is_file() {
            found.archives = debian_originals(path);
        }
        found
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.trees.is_empty() && self.archives.is_empty()
    }
}

/// The directories a patch is applied from: its own, and the one that holds
/// the `patches/` or `debian/patches/` it is kept in.
fn tree_roots(patch: &Path) -> Vec<PathBuf> {
    let Some(dir) = patch.parent() else {
        return Vec::new();
    };
    let mut roots = vec![dir.to_path_buf()];
    let mut project = dir
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == "patches"))
        .and_then(Path::parent);
    if let Some(debian) = project.filter(|dir| dir.file_name().is_some_and(|n| n == "debian")) {
        project = debian.parent();
    }
    roots.extend(project.map(Path::to_path_buf));
    roots
}

/// The regular file `name` inside `root`, not through a link that leaves it.
fn locate(root: &Path, name: &str) -> Option<PathBuf> {
    let name = Path::new(name);
    if !name
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return None;
    }
    // The parent of a bare file name is the empty path: this directory.
    let root = if root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        root
    };
    let found = root.join(name).canonicalize().ok()?;
    let meta = found.metadata().ok()?;
    (found.starts_with(root.canonicalize().ok()?) && meta.is_file() && meta.len() <= MAX_ORIGINAL)
        .then_some(found)
}

/// The bytes of the file `name` inside `root`.
pub(in crate::analyzers) fn read_in(root: &Path, name: &str) -> Option<Vec<u8>> {
    std::fs::read(locate(root, name)?).ok()
}

/// The upstream archives beside `pkg_1.0-2.debian.tar.xz`: `pkg_1.0.orig.tar.gz`
/// and any `pkg_1.0.orig-<component>.tar.gz`.
fn debian_originals(path: &Path) -> Vec<PathBuf> {
    let Some((version, _)) = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.split_once(".debian.tar."))
    else {
        return Vec::new();
    };
    let Some((upstream, _revision)) = version.rsplit_once('-') else {
        return Vec::new();
    };
    let (whole, component) = (format!("{upstream}.orig.tar."), format!("{upstream}.orig-"));
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            (name.starts_with(&whole) || (name.starts_with(&component) && name.contains(".tar.")))
                && [".gz", ".xz", ".bz2", ".zst"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const DIFF: &[u8] = b"--- a/src/x.c\n+++ b/src/x.c\n@@ -1 +1 @@\n-a\n+b\n";

    #[test]
    fn a_patch_in_a_source_tree_finds_the_tree() {
        let dir = tempfile::tempdir().unwrap();
        let patches = dir.path().join("debian/patches/upstream");
        std::fs::create_dir_all(&patches).unwrap();
        let patch = patches.join("fix");
        std::fs::write(&patch, DIFF).unwrap();
        assert!(Neighbors::of(&patch, FileType::Text, DIFF).is_empty());
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/x.c"), "a\n").unwrap();
        assert_eq!(
            Neighbors::of(&patch, FileType::Text, DIFF).trees,
            [dir.path()]
        );
        assert!(Neighbors::of(Path::new("not/on/disk"), FileType::Text, DIFF).is_empty());
    }

    #[test]
    fn a_name_cannot_leave_the_tree() {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("tree");
        std::fs::create_dir(&tree).unwrap();
        std::fs::write(dir.path().join("secret"), "s").unwrap();
        std::fs::write(tree.join("x"), "x").unwrap();
        assert_eq!(read_in(&tree, "x").as_deref(), Some(&b"x"[..]));
        assert_eq!(read_in(&tree, "../secret"), None);
        let absolute = dir.path().join("secret");
        assert_eq!(read_in(&tree, absolute.to_str().unwrap()), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&absolute, tree.join("link")).unwrap();
            assert_eq!(read_in(&tree, "link"), None);
        }
    }

    #[test]
    fn a_debian_package_finds_its_upstream_archives() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "pkg_1.0-2.debian.tar.xz",
            "pkg_1.0.orig.tar.gz",
            "pkg_1.0.orig.tar.gz.asc",
            "pkg_1.0.orig-docs.tar.xz",
            "pkg_1.0.1.orig.tar.gz",
        ] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        let found = Neighbors::of(
            &dir.path().join("pkg_1.0-2.debian.tar.xz"),
            FileType::TarXz,
            b"",
        );
        let names: Vec<_> = found
            .archives
            .iter()
            .map(|path| path.file_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(names, ["pkg_1.0.orig-docs.tar.xz", "pkg_1.0.orig.tar.gz"]);
    }
}
