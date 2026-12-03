//! Where the bytes of leaves go.
//!
//! A leaf (a payload decoded out of a file, or a slice of it analyzed on its
//! own) exists in no file. A program that wants its bytes, to upload or to
//! read them, names a directory once, from main, and from then on every leaf
//! is written there under its SHA-256, before its analysis is cached. The
//! directory is a cache: a later analysis served from cache finds the bytes
//! the first one wrote, and nothing breaks when they are gone.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static SINK: OnceLock<PathBuf> = OnceLock::new();

/// Write the bytes of every leaf to `dir` from now on. Set once, by the
/// program; it reports false, and changes nothing, when a sink is already set.
pub fn set_sink(dir: PathBuf) -> bool {
    SINK.set(dir).is_ok()
}

/// Where the leaf with digest `sha256` is written, when a sink is set. The
/// file is there when a leaf with those bytes was analyzed since the sink was
/// first used.
#[must_use]
pub fn path(sha256: &str) -> Option<PathBuf> {
    let valid = sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| SINK.get().map(|dir| dir.join(sha256)))?
}

/// The SHA-256 a leaf is known by, once its bytes are in the sink.
pub(crate) fn digest(bytes: &[u8]) -> String {
    let sha256 = crate::analyzers::utils::calculate_sha256(bytes);
    if let Some(dir) = SINK.get() {
        store(dir, &sha256, bytes);
    }
    sha256
}

/// Write `bytes` to `dir/sha256` through a temporary file renamed into place,
/// so no reader sees part of a leaf. Content-addressed, so a file already
/// there is these bytes. A failure costs only the copy.
fn store(dir: &Path, sha256: &str, bytes: &[u8]) {
    let dest = dir.join(sha256);
    if dest.exists() {
        return;
    }
    let written = std::fs::create_dir_all(dir).and_then(|()| {
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        std::io::Write::write_all(&mut tmp, bytes)?;
        tmp.persist(&dest).map(drop).map_err(|e| e.error)
    });
    match written {
        Ok(()) => tracing::debug!(sha256, size = bytes.len(), "leaf bytes written"),
        Err(error) => {
            tracing::warn!(sha256, dir = %dir.display(), %error, "leaf bytes not written")
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_leaf_is_stored_once_under_its_digest() {
        let dir = tempfile::tempdir().unwrap();
        let sha256 = crate::analyzers::utils::calculate_sha256(b"leaf");
        store(dir.path(), &sha256, b"leaf");
        store(dir.path(), &sha256, b"leaf");
        assert_eq!(std::fs::read(dir.path().join(&sha256)).unwrap(), b"leaf");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
