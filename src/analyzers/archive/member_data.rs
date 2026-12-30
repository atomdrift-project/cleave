//! Contiguous archive bytes without committing RAM for large zero-filled members.

use sha2::{Digest, Sha256};
use std::ops::Deref;
use std::path::Path;

const MAPPED_MEMBER_THRESHOLD: usize = 128 * 1024 * 1024;
const SPARSE_TEXT_MEMBER_THRESHOLD: usize = 64 * 1024 * 1024;
const SPARSE_TEXT_MEMBER_WINDOW: usize = 16 * 1024 * 1024;
const COPY_CHUNK: usize = 65536;
static ZERO_CHUNK: [u8; COPY_CHUNK] = [0; COPY_CHUNK];

fn is_sparse_text_member(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("json")
                || ext.eq_ignore_ascii_case("jsonl")
                || ext.eq_ignore_ascii_case("ndjson")
                || ext.eq_ignore_ascii_case("csv")
                || ext.eq_ignore_ascii_case("tsv")
                || ext.eq_ignore_ascii_case("txt")
                || ext.eq_ignore_ascii_case("log")
        })
}

pub(super) enum MemberData {
    Owned(Vec<u8>),
    Mapped {
        mapping: memmap2::MmapMut,
        len: usize,
    },
    /// Compact head + '\n' + tail buffer for `>= 64 MiB` plain-text/CSV/JSON
    /// TAR members: avoids both faulting hundreds of MiB of zero pages into
    /// macOS RSS and injecting synthetic NUL bytes between head and tail, while
    /// preserving the exact full-member SHA-256.
    Sampled {
        mapping: memmap2::MmapMut,
        total: usize,
        win: usize,
        len: usize,
        hasher: Option<Sha256>,
    },
}

impl MemberData {
    pub(super) fn for_tar_named(size: u64, name: &str) -> Self {
        let sparse_text =
            size >= SPARSE_TEXT_MEMBER_THRESHOLD as u64 && is_sparse_text_member(name);
        if let Ok(size) = usize::try_from(size) {
            if sparse_text && size > 2 * SPARSE_TEXT_MEMBER_WINDOW + 1 {
                let win = SPARSE_TEXT_MEMBER_WINDOW;
                if let Ok(mut mapping) = memmap2::MmapMut::map_anon(2 * win + 1) {
                    mapping[win] = b'\n';
                    return Self::Sampled {
                        mapping,
                        total: size,
                        win,
                        len: 0,
                        hasher: Some(Sha256::new()),
                    };
                }
            }
            if size >= MAPPED_MEMBER_THRESHOLD {
                // Anonymous mappings start zero-filled. Leave zero chunks
                // untouched so the OS keeps them unbacked.
                match memmap2::MmapMut::map_anon(size) {
                    Ok(mapping) => {
                        return Self::Mapped { mapping, len: 0 };
                    }
                    Err(error) => {
                        tracing::debug!(size, %error, "Anonymous member mapping unavailable");
                    }
                }
            }
        }
        Self::Owned(Vec::with_capacity(size.min(16 * 1024 * 1024) as usize))
    }

    pub(super) fn finalize_sha256(&mut self) -> Option<String> {
        match self {
            Self::Sampled { hasher, .. } => hasher.take().map(|h| hex::encode(h.finalize())),
            Self::Owned(_) | Self::Mapped { .. } => None,
        }
    }

    pub(super) fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Owned(data) => data.extend_from_slice(bytes),
            Self::Mapped { mapping, len } => {
                let total = mapping.len();
                let end = len
                    .checked_add(bytes.len())
                    .filter(|end| *end <= total)
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "TAR member exceeded its declared logical size",
                        )
                    })?;
                for (source, target) in bytes
                    .chunks(COPY_CHUNK)
                    .zip(mapping[*len..end].chunks_mut(COPY_CHUNK))
                {
                    if source != &ZERO_CHUNK[..source.len()] {
                        target.copy_from_slice(source);
                    }
                }
                *len = end;
            }
            Self::Sampled {
                mapping,
                total,
                win,
                len,
                hasher,
            } => {
                let end = len
                    .checked_add(bytes.len())
                    .filter(|end| *end <= *total)
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "TAR member exceeded its declared logical size",
                        )
                    })?;
                if let Some(h) = hasher.as_mut() {
                    h.update(bytes);
                }
                let head_from = *len;
                let head_to = (*win).min(end);
                if head_from < head_to {
                    mapping[head_from..head_to]
                        .copy_from_slice(&bytes[head_from - *len..head_to - *len]);
                }
                let tail_start = total.saturating_sub(*win);
                let tail_from = tail_start.max(*len);
                let tail_to = (*total).min(end);
                if tail_from < tail_to {
                    let dst_from = *win + 1 + (tail_from - tail_start);
                    let dst_to = *win + 1 + (tail_to - tail_start);
                    mapping[dst_from..dst_to]
                        .copy_from_slice(&bytes[tail_from - *len..tail_to - *len]);
                }
                *len = end;
            }
        }
        Ok(())
    }
}

impl From<Vec<u8>> for MemberData {
    fn from(data: Vec<u8>) -> Self {
        Self::Owned(data)
    }
}

impl Deref for MemberData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(data) => data,
            Self::Mapped { mapping, len } => &mapping[..*len],
            Self::Sampled {
                mapping,
                total,
                win,
                len,
                ..
            } => {
                let tail_start = total.saturating_sub(*win);
                if *len <= *win {
                    &mapping[..*len]
                } else if *len <= tail_start {
                    &mapping[..*win]
                } else {
                    &mapping[..*win + 1 + (*len - tail_start)]
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn mapped_member_preserves_zero_runs_and_unaligned_payloads() {
        let mut data = MemberData::Mapped {
            mapping: memmap2::MmapMut::map_anon(8 * COPY_CHUNK).unwrap(),
            len: 0,
        };
        let chunks = [
            vec![0; 37],
            vec![1; 79],
            vec![0; 2 * COPY_CHUNK + 11],
            (0..COPY_CHUNK + 3).map(|i| (i % 251) as u8).collect(),
            vec![0; COPY_CHUNK],
        ];
        let mut expected = Vec::new();
        for chunk in chunks {
            data.append(&chunk).unwrap();
            expected.extend(chunk);
            assert_eq!(&*data, expected.as_slice());
        }
        assert_eq!(
            crate::analyzers::archive::utils::calculate_sha256(&data),
            crate::analyzers::archive::utils::calculate_sha256(&expected)
        );
    }

    #[test]
    fn mapped_member_keeps_only_readable_prefix_on_overflow() {
        let mut data = MemberData::Mapped {
            mapping: memmap2::MmapMut::map_anon(10).unwrap(),
            len: 0,
        };
        data.append(b"payload").unwrap();
        assert!(data.append(b"too long").is_err());
        assert_eq!(&*data, b"payload");
    }
}
