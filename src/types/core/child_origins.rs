//! Where a container's pooled findings came from, for the `for:` origin
//! filter of container composites.
//!
//! A leg is satisfied only by a finding from a file whose type the rule's
//! `for:` lists. A named archive member (`!!`) counts as its own type only,
//! so `for: [jar]` does not admit a leg found in a `.class` member. An
//! anonymous leaf (`##`: a decoded layer, quoted code, a carved binary) is
//! part of the file it came out of, so it counts as its own type and as its
//! named host's: an ELF's embedded Python script satisfies `for: [elf]`.
//!
//! Every container pass stamps origins through [`stamp_child_origins`], so
//! the passes cannot disagree about what a member contributes.

use crate::composite_rules::{FileType, TypeMask};
use crate::types::file_analysis::{ARCHIVE_DELIMITER, ENCODING_DELIMITER};
use crate::types::{FileAnalysis, TargetInfo};
use rustc_hash::FxHashMap;

/// The named file an anonymous leaf belongs to: `a.jar!!X.class##base64@0x10`
/// belongs to `a.jar!!X.class`, `x.elf##python@0x40##sh@0x0` to `x.elf`. A
/// path with no `##` after its last `!!` is its own host.
#[must_use]
pub(crate) fn named_host(path: &str) -> &str {
    let member_start = path
        .rfind(ARCHIVE_DELIMITER)
        .map_or(0, |i| i + ARCHIVE_DELIMITER.len());
    path[member_start..]
        .find(ENCODING_DELIMITER)
        .map_or(path, |i| &path[..member_start + i])
}

/// Stamp each of `children`'s findings with the type bits it may satisfy a
/// container composite's `for:` with: the child's own type, and for an
/// anonymous leaf its named host's type too. `files` is every file of the
/// analysis, where a host that is not `root` is looked up.
pub(crate) fn stamp_child_origins<'a>(
    root: &TargetInfo,
    files: &[FileAnalysis],
    children: impl IntoIterator<Item = &'a FileAnalysis>,
    origins: &mut FxHashMap<String, TypeMask>,
) {
    let host_type = |host: &str| -> Option<TypeMask> {
        if host == root.path {
            return Some(FileType::from_str(&root.file_type).type_bit());
        }
        files
            .iter()
            .find(|file| file.path == host)
            .map(|file| FileType::from_str(&file.file_type).type_bit())
    };
    // An id is one interned string, shared by every finding that carries
    // it, so what an id has been stamped with is remembered by its address:
    // a member repeats ids its siblings already stamped with the same bits,
    // and looking each up by its text, in a copy made to look it up with,
    // was 45 ms of a 10,400-member APK's two container passes.
    let mut stamped: FxHashMap<*const u8, TypeMask> = FxHashMap::default();
    for child in children {
        let mut bits = FileType::from_str(&child.file_type).type_bit();
        let host = named_host(&child.path);
        if host != child.path
            && let Some(host_bits) = host_type(host)
        {
            bits |= host_bits;
        }
        for finding in &child.findings {
            let seen = stamped.entry(finding.id.as_ptr()).or_default();
            let with = *seen | bits;
            if with == *seen {
                continue;
            }
            *seen = with;
            match origins.get_mut(finding.id.as_str()) {
                Some(mask) => *mask |= bits,
                None => {
                    origins.insert(finding.id.to_string(), bits);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Finding;

    fn file(path: &str, file_type: &str, id: &str) -> FileAnalysis {
        FileAnalysis {
            path: path.into(),
            file_type: file_type.into(),
            findings: vec![Finding {
                id: id.to_string().into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn root(path: &str, file_type: &str) -> TargetInfo {
        TargetInfo {
            path: path.into(),
            file_type: file_type.into(),
            size_bytes: 0,
            sha256: String::new(),
            architectures: None,
        }
    }

    fn bit(file_type: &str) -> TypeMask {
        FileType::from_str(file_type).type_bit()
    }

    #[test]
    fn named_host_strips_anonymous_steps_after_the_last_member() {
        assert_eq!(named_host("x.elf##python@0x40"), "x.elf");
        assert_eq!(named_host("x.elf##python@0x40##shell@0x0"), "x.elf");
        assert_eq!(named_host("a.jar!!X.class##base64@0x10"), "a.jar!!X.class");
        assert_eq!(named_host("a.jar!!X.class"), "a.jar!!X.class");
        assert_eq!(named_host("x.elf##zip@0x0!!m.py"), "x.elf##zip@0x0!!m.py");
        assert_eq!(named_host("plain.js"), "plain.js");
    }

    /// A named member counts as its own type only: `for: [jar]` must not
    /// admit a leg a `.class` member found.
    #[test]
    fn named_member_keeps_only_its_own_type() {
        let files = vec![file("a.jar!!X.class", "java_class", "leg")];
        let mut origins = FxHashMap::default();
        stamp_child_origins(&root("a.jar", "jar"), &files, &files, &mut origins);
        assert_eq!(origins["leg"], bit("java_class"));
    }

    /// An anonymous leaf is part of its host: an ELF's embedded Python
    /// counts for `for: [elf]`, and a member's decoded layer counts as the
    /// member, never as the archive around it.
    #[test]
    fn anonymous_leaf_also_counts_as_its_named_host() {
        let files = [
            file("x.elf##python@0x40", "python", "py-leg"),
            file("a.jar!!X.class", "java_class", "class-leg"),
            file("a.jar!!X.class##base64@0x10", "javascript", "decoded-leg"),
        ];
        let mut origins = FxHashMap::default();
        stamp_child_origins(
            &root("x.elf", "elf"),
            &files[..1],
            &files[..1],
            &mut origins,
        );
        assert_eq!(origins["py-leg"], bit("python") | bit("elf"));

        let mut origins = FxHashMap::default();
        stamp_child_origins(
            &root("a.jar", "jar"),
            &files[1..],
            &files[1..],
            &mut origins,
        );
        assert_eq!(
            origins["decoded-leg"],
            bit("javascript") | bit("java_class")
        );
        assert!(!origins["decoded-leg"].intersects(bit("jar")));
    }
}
