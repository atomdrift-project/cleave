//! Bounded password hints bundled beside nested archives.
//!
//! Hints are local to the archive tree; this module does not emit findings.
use std::io::{Cursor, Read};
use std::path::Path;

const MAX_HINTS: usize = 4;
const MAX_HINT_BYTES: u64 = 256;

fn is_password_file(name: &str) -> bool {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    ["pass.txt", "password.txt", "passwd.txt", "pwd.txt"]
        .iter()
        .any(|expected| name.eq_ignore_ascii_case(expected))
}

fn parse_hint(name: &str, bytes: &[u8]) -> Option<String> {
    if !is_password_file(name) || bytes.len() as u64 > MAX_HINT_BYTES {
        return None;
    }
    let value = std::str::from_utf8(bytes).ok()?.trim();
    if value.is_empty() || value.len() > 128 || value.contains(['\0', '\r', '\n']) {
        return None;
    }
    Some(value.to_owned())
}

pub(super) fn from_directory(root: &Path) -> Vec<String> {
    let mut hints = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .max_depth(4)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .take(4096)
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() || !is_password_file(&entry.file_name().to_string_lossy()) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.len() > MAX_HINT_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        if let Some(hint) = parse_hint(&entry.file_name().to_string_lossy(), &bytes)
            && !hints.contains(&hint)
        {
            hints.push(hint);
            if hints.len() == MAX_HINTS {
                break;
            }
        }
    }
    hints
}

pub(super) fn from_zip(data: &[u8]) -> Vec<String> {
    let Ok(mut archive) = ::zip::ZipArchive::new(Cursor::new(data)) else {
        return Vec::new();
    };
    let mut hints = Vec::new();
    for i in 0..archive.len().min(4096) {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let Ok(name) = entry.name().map(std::borrow::Cow::into_owned) else {
            continue;
        };
        if entry.is_dir()
            || entry.encrypted()
            || entry.size() > MAX_HINT_BYTES
            || entry.compressed_size() > 64 * 1024
            || !is_password_file(&name)
            || name.split(['/', '\\']).any(|part| part == "..")
            || super::sanitize_entry_path(&name, Path::new("/__cleave_archive__")).is_none()
            || entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000)
        {
            continue;
        }
        let mut bytes = Vec::new();
        if entry
            .by_ref()
            .take(MAX_HINT_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_ok()
            && let Some(hint) = parse_hint(&name, &bytes)
            && !hints.contains(&hint)
        {
            hints.push(hint);
            if hints.len() == MAX_HINTS {
                break;
            }
        }
    }
    hints
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn password_hints_are_bounded_and_single_line() {
        assert_eq!(
            parse_hint("folder/PASS.txt", b"sample\r\n"),
            Some("sample".into())
        );
        assert!(parse_hint("notes.txt", b"sample").is_none());
        assert!(parse_hint("password.txt", b"two\nlines").is_none());
        assert!(parse_hint("password.txt", &[b'x'; 257]).is_none());
    }

    #[test]
    fn zip_hints_ignore_traversal_and_oversized_files() {
        use std::io::Write;
        let mut zip = ::zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = ::zip::write::FileOptions::<()>::default();
        zip.start_file("../pass.txt", options).unwrap();
        zip.write_all(b"unsafe").unwrap();
        zip.start_file("dir/password.txt", options).unwrap();
        zip.write_all(b"example\n").unwrap();
        zip.start_file("pwd.txt", options).unwrap();
        zip.write_all(&[b'x'; 257]).unwrap();
        let data = zip.finish().unwrap().into_inner();
        assert_eq!(from_zip(&data), vec!["example"]);
    }
}
