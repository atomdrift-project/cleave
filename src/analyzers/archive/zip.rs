//! ZIP-based archive format handlers.
//!
//! This module handles ZIP files and ZIP-based formats including:
//! - Standard ZIP archives
//! - JAR/WAR/EAR (Java archives)
//! - APK/AAR (Android packages)
//! - Chrome extensions (.crx)
//! - Python packages (.egg, .whl)
//! - NuGet packages (.nupkg)
//! - VS Code extensions (.vsix)
//! - Firefox extensions (.xpi)

use super::guards::{
    CancellableReader, ExtractedMemberMetadata, ExtractionGuard, HostileArchiveReason,
    LimitedReader, MAX_FILE_SIZE, MAX_PATH_COMPONENT_LEN, sanitize_entry_path, symlink_escapes,
};
use crate::types::ArchiveEntry;
use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::{Read, Seek};
use std::path::Path;

/// Extract a ZIP archive from in-memory data.
pub(crate) fn extract_zip_from_data(
    data: &[u8],
    dest_dir: &Path,
    guard: &ExtractionGuard,
    zip_passwords: &[String],
) -> Result<()> {
    use std::io::Cursor;
    use tracing::{debug, info, trace};

    // A split or cut-off archive has no central directory; filefacts
    // rebuilds one from its local headers, so the password path below
    // (which needs the directory) still reads it.
    let rebuilt;
    let data = if zip::ZipArchive::new(Cursor::new(data)).is_err()
        && let Some(bytes) = filefacts::recover::zip::with_rebuilt_directory(data)
    {
        guard.add_extraction_note(
            "ZIP has no central directory; read through one rebuilt from its local headers"
                .to_string(),
        );
        rebuilt = bytes;
        rebuilt.as_slice()
    } else {
        data
    };
    let mut archive =
        zip::ZipArchive::new(Cursor::new(data)).context("Failed to read ZIP archive")?;
    if archive.len() > super::guards::MAX_ZIP_ENTRIES {
        anyhow::bail!(
            "ZIP central directory claims {} entries (max {})",
            archive.len(),
            super::guards::MAX_ZIP_ENTRIES
        );
    }

    debug!("Opening in-memory ZIP archive ({} entries)", archive.len());

    let is_encrypted = if !archive.is_empty() {
        let mut found_encrypted = false;
        for i in 0..archive.len() {
            match archive.by_index(i) {
                Ok(entry) => {
                    if !entry.is_dir() && entry.encrypted() {
                        found_encrypted = true;
                        break;
                    }
                }
                Err(_) => {
                    found_encrypted = true;
                    break;
                }
            }
        }
        found_encrypted
    } else {
        false
    };

    if is_encrypted {
        let password_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);

        for (idx, password) in zip_passwords.iter().enumerate() {
            if guard.is_cancelled() {
                anyhow::bail!("Request cancelled during password attempts");
            }
            if std::time::Instant::now() > password_deadline {
                info!(
                    "Password attempt budget exhausted after {}/{} passwords",
                    idx,
                    zip_passwords.len()
                );
                break;
            }

            trace!("Trying password {}/{}", idx + 1, zip_passwords.len());
            if !zip_password_opens(data, password.as_bytes()) {
                continue;
            }
            // Re-create the archive for each attempt (cheap — Cursor borrows data)
            let mut archive =
                zip::ZipArchive::new(Cursor::new(data)).context("Failed to read ZIP archive")?;
            extract_zip_entries_safe(
                &mut archive,
                dest_dir,
                Some(password.as_bytes()),
                guard,
                false,
            )?;
            info!("✓ Decrypted with password");
            return Ok(());
        }
        // Analyze readable members once. Password probes do not write members.
        extract_zip_entries_safe(&mut archive, dest_dir, None, guard, true)?;
        if zip_passwords.is_empty() {
            anyhow::bail!("Archive is encrypted but no passwords configured");
        }
        anyhow::bail!(
            "Password required to decrypt file (tried {} passwords)",
            zip_passwords.len()
        );
    }

    extract_zip_entries_safe(&mut archive, dest_dir, None, guard, false)
}

/// Whether `password` decrypts the archive, judged by reading its first
/// encrypted member with contents to the end and writing nothing.
///
/// A password is proven before it extracts anything. Extracting with each
/// candidate in turn left the members a wrong one had already created behind
/// it, one claimed name per failed attempt, and their count told the submitter
/// which built-in password had worked (ARTEX ATD-01-001). The header check
/// alone passes one wrong ZipCrypto password in 256; the CRC or HMAC at the end
/// of the member does not.
fn zip_password_opens(data: &[u8], password: &[u8]) -> bool {
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(data)) else {
        return false;
    };
    for i in 0..archive.len() {
        let Ok(raw) = archive.by_index_raw(i) else {
            return false;
        };
        if raw.is_dir() || !raw.encrypted() || raw.size() == 0 {
            continue;
        }
        drop(raw);
        let Ok(mut entry) = archive.by_index_decrypt(i, password) else {
            return false;
        };
        let mut limited = LimitedReader::new(&mut entry, MAX_FILE_SIZE);
        return std::io::copy(&mut limited, &mut std::io::sink()).is_ok();
    }
    true
}

/// Read an archive member from the offsets filefacts indexed for it (a ZIP
/// central directory, a phar manifest): the `[data_offset, +compressed_size)`
/// slice, decompressed by its method and capped at `limit` bytes. A member
/// past the cap is an error.
pub(crate) fn read_indexed_member(
    data: &[u8],
    entry: &ArchiveEntry,
    limit: u64,
) -> Result<Vec<u8>> {
    let (bytes, truncated) = read_indexed_member_prefix(data, entry, limit)?;
    if truncated {
        anyhow::bail!("member exceeds read limit");
    }
    Ok(bytes)
}

/// [`read_indexed_member`], keeping the first `cap` bytes of a member that
/// runs past them; the flag says whether it did. Decoding stops one byte past
/// the cap, so a bomb costs no more than the cap.
pub(crate) fn read_indexed_member_prefix(
    data: &[u8],
    entry: &ArchiveEntry,
    cap: u64,
) -> Result<(Vec<u8>, bool)> {
    read_indexed(data, entry, cap, false)
}

/// [`read_indexed_member_prefix`] for a member whose compressed stream is
/// damaged (a hole a partial download left): the bytes decoded before the
/// damage. `Ok(None)` when nothing decoded; `Err` when the listed extent
/// itself is unusable.
pub(crate) fn read_indexed_member_salvage(
    data: &[u8],
    entry: &ArchiveEntry,
    cap: u64,
) -> Result<Option<(Vec<u8>, bool)>> {
    let (bytes, overran) = read_indexed(data, entry, cap, true)?;
    Ok((!bytes.is_empty()).then_some((bytes, overran)))
}

/// The compressed bytes of the member `entry` lists in `data`.
pub(super) fn member_extent<'a>(data: &'a [u8], entry: &ArchiveEntry) -> Result<&'a [u8]> {
    let data_offset = entry
        .data_offset
        .ok_or_else(|| anyhow::anyhow!("missing member data offset"))?;
    let compressed_size = entry
        .compressed_size
        .ok_or_else(|| anyhow::anyhow!("missing member compressed size"))?;
    let start = usize::try_from(data_offset)
        .map_err(|e| anyhow::anyhow!("member offset too large: {e}"))?;
    let compressed_len = usize::try_from(compressed_size)
        .map_err(|e| anyhow::anyhow!("member compressed size too large: {e}"))?;
    let end = start
        .checked_add(compressed_len)
        .ok_or_else(|| anyhow::anyhow!("member range overflow"))?;
    data.get(start..end)
        .ok_or_else(|| anyhow::anyhow!("member range exceeds archive size"))
}

fn read_indexed(
    data: &[u8],
    entry: &ArchiveEntry,
    cap: u64,
    salvage: bool,
) -> Result<(Vec<u8>, bool)> {
    let cap_len = usize::try_from(cap).unwrap_or(usize::MAX);
    // Android reads a compression method it does not know as stored. The
    // compressed size beside an invented one is false too, often zero, so the
    // CRC is what shows these bytes are the member.
    if entry.compression_method.as_deref() == Some("other") {
        let stored = ArchiveEntry {
            compressed_size: Some(entry.size_bytes),
            ..entry.clone()
        };
        let bytes = member_extent(data, &stored)?;
        if entry.crc32 != Some(crc32fast::hash(bytes)) {
            anyhow::bail!("unknown compression method");
        }
        return Ok((
            bytes[..bytes.len().min(cap_len)].to_vec(),
            bytes.len() > cap_len,
        ));
    }
    let compressed = member_extent(data, entry)?;
    let inflate = |decoder: &mut dyn Read| -> Result<(Vec<u8>, bool)> {
        let mut out = Vec::with_capacity(entry.size_bytes.min(16 * 1024 * 1024) as usize);
        if let Err(error) = decoder.take(cap.saturating_add(1)).read_to_end(&mut out)
            && !salvage
        {
            return Err(error.into());
        }
        let truncated = out.len() > cap_len;
        out.truncate(cap_len);
        Ok((out, truncated))
    };
    match entry.compression_method.as_deref() {
        Some("stored") => Ok((
            compressed[..compressed.len().min(cap_len)].to_vec(),
            compressed.len() > cap_len,
        )),
        // Raw deflate, no zlib header: ZIP and phar both store it this way.
        Some("deflate") => inflate(&mut flate2::read::DeflateDecoder::new(compressed)),
        Some("bzip2") => inflate(&mut bzip2::read::BzDecoder::new(compressed)),
        Some(method) => anyhow::bail!("unsupported indexed compression method: {method}"),
        None => anyhow::bail!("missing member compression method"),
    }
}

/// Extract a CRX (Chrome extension) archive from in-memory data, its ZIP
/// payload starting at `zip_offset` (filefacts' `crx.archive_offset`).
pub(crate) fn extract_crx_from_data(
    data: &[u8],
    zip_offset: usize,
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    use std::io::Cursor;

    let payload = data
        .get(zip_offset..)
        .context("CRX archive offset past end of file")?;
    let mut archive =
        zip::ZipArchive::new(Cursor::new(payload)).context("Failed to read ZIP from CRX")?;
    if archive.len() > super::guards::MAX_ZIP_ENTRIES {
        anyhow::bail!(
            "CRX ZIP central directory claims {} entries (max {})",
            archive.len(),
            super::guards::MAX_ZIP_ENTRIES
        );
    }

    extract_zip_entries_safe(&mut archive, dest_dir, None, guard, false)
}

/// Extract ZIP entries with optional password.
pub(crate) fn extract_zip_entries_safe<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    dest_dir: &Path,
    password: Option<&[u8]>,
    guard: &ExtractionGuard,
    skip_encrypted: bool,
) -> Result<()> {
    use tracing::{debug, trace};
    use zip::result::ZipError;

    let password_display = password.map(|_| "***").unwrap_or("none");
    debug!(
        "Extracting {} entries with password: {}",
        archive.len(),
        password_display
    );

    for i in 0..archive.len() {
        // Check file count limit
        if !guard.check_file_count() {
            anyhow::bail!(
                "Exceeded maximum file count ({})",
                super::guards::MAX_FILE_COUNT
            );
        }

        trace!("Processing entry {}/{}", i + 1, archive.len());

        let mut entry = match password {
            Some(pw) => match archive.by_index_decrypt(i, pw) {
                Ok(file) => {
                    trace!("Entry {} decrypted successfully", i);
                    file
                }
                Err(e) => {
                    debug!("Failed to decrypt entry {}: {}", i, e);
                    return Err(e.into());
                }
            },
            None => match archive.by_index(i) {
                Err(ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED))
                    if skip_encrypted =>
                {
                    continue;
                }
                result => result?,
            },
        };

        let entry_name = entry.name().map_or_else(
            |_| String::from_utf8_lossy(entry.name_raw()).into_owned(),
            std::borrow::Cow::into_owned,
        );
        trace!("Entry {}: {}", i, entry_name);

        let is_dir_flag = entry.is_dir();
        let is_symlink_flag = entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000);
        let entry_type_str = if is_dir_flag {
            "directory"
        } else if is_symlink_flag {
            "symlink"
        } else {
            "regular"
        };

        if entry_name.len() > MAX_PATH_COMPONENT_LEN {
            guard.add_hostile_reason(HostileArchiveReason::ExcessiveEntryName {
                len: entry_name.len(),
                preview: entry_name.chars().take(80).collect(),
            });
        }

        // Sanitize path to prevent zip slip
        let Some(outpath) = sanitize_entry_path(&entry_name, dest_dir) else {
            guard.add_hostile_reason(HostileArchiveReason::PathTraversal(entry_name));
            continue; // Skip this file but continue extraction
        };

        // A file whose name a previous member already claimed
        // (case-insensitively) is renamed rather than left to overwrite it.
        // Directories keep their sanitized name so members extracted beneath
        // them still resolve.
        let outpath = if entry.is_dir() {
            outpath
        } else {
            guard.claim_output_path(outpath)
        };

        let rel_path = outpath
            .strip_prefix(dest_dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| entry_name.clone());

        // Check for symlinks (zip files can contain them via external attributes)
        // S_IFLNK = 0o120000, S_IFMT = 0o170000
        if let Some(mode) = entry.unix_mode()
            && mode & 0o170000 == 0o120000
        {
            // Symlink target is stored as file content in ZIP
            // Use LimitedReader to prevent unbounded allocation from malicious entries
            let mut target_buf = Vec::new();
            let mut limited = LimitedReader::new(&mut entry, 4096);
            if let Ok(read_size) = limited.read_to_end(&mut target_buf)
                && read_size > 0
                && read_size < 4096
                && let Ok(target_str) = String::from_utf8(target_buf)
                && symlink_escapes(&outpath, &target_str, dest_dir)
            {
                guard.add_hostile_reason(HostileArchiveReason::SymlinkEscape(format!(
                    "{entry_name} -> {target_str}"
                )));
            }
            guard.record_member_metadata(ExtractedMemberMetadata {
                archive_path: rel_path,
                entry_type: Some(entry_type_str.to_string()),
            });
            // No link is created. But the JVM, Android and pip ignore unix
            // modes and load this entry as an ordinary file, so its bytes are
            // extracted and analyzed like any other member's.
            drop(entry);
            entry = match password {
                Some(pw) => archive.by_index_decrypt(i, pw)?,
                None => archive.by_index(i)?,
            };
        } else {
            guard.record_member_metadata(ExtractedMemberMetadata {
                archive_path: rel_path,
                entry_type: Some(entry_type_str.to_string()),
            });
        }

        if entry.is_dir() {
            fs::create_dir_all(&outpath)?;
        } else {
            // Check compression ratio before extraction (zip bomb detection)
            let compressed = entry.compressed_size();
            let uncompressed = entry.size();
            if !guard.check_compression_ratio(compressed, uncompressed) {
                continue; // Skip but continue
            }

            // Check if this single file would exceed limits
            if uncompressed > MAX_FILE_SIZE {
                guard.add_hostile_reason(HostileArchiveReason::ExcessiveFileSize {
                    file: entry_name.clone(),
                    size: uncompressed,
                });
                continue;
            }

            // A member named beneath another member's file (`a` then `a/b`)
            // has nowhere to go on disk. It costs itself, not the archive.
            if let Some(parent) = outpath.parent()
                && let Err(error) = fs::create_dir_all(parent)
            {
                if parent.ancestors().any(Path::is_file) {
                    guard.add_extraction_note(format!(
                        "{entry_name}: named beneath another member's file, skipped"
                    ));
                    continue;
                }
                return Err(error.into());
            }

            // Extract with size limit and cancellation support
            let mut outfile = File::create(&outpath)?;
            let written = if let Some(c) = guard.cancellation() {
                let mut cancellable = CancellableReader::new(&mut entry, c);
                let mut limited = LimitedReader::new(&mut cancellable, MAX_FILE_SIZE);
                let w = std::io::copy(&mut limited, &mut outfile)
                    .with_context(|| format!("Failed to extract: {}", entry_name))?;

                if limited.is_limited() {
                    drop(outfile);
                    let _ = std::fs::remove_file(&outpath);
                    guard.add_hostile_reason(HostileArchiveReason::ExcessiveFileSize {
                        file: entry_name.clone(),
                        size: MAX_FILE_SIZE,
                    });
                    continue;
                }
                w
            } else {
                let mut limited = LimitedReader::new(&mut entry, MAX_FILE_SIZE);
                let w = std::io::copy(&mut limited, &mut outfile)
                    .with_context(|| format!("Failed to extract: {}", entry_name))?;

                if limited.is_limited() {
                    drop(outfile);
                    let _ = std::fs::remove_file(&outpath);
                    guard.add_hostile_reason(HostileArchiveReason::ExcessiveFileSize {
                        file: entry_name.clone(),
                        size: MAX_FILE_SIZE,
                    });
                    continue;
                }
                w
            };

            // Track total bytes
            if !guard.check_bytes(written, &entry_name) {
                anyhow::bail!("Exceeded maximum total extraction size");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::archive::guards::ExtractionGuard;
    use tempfile::tempdir;

    #[test]
    #[allow(clippy::expect_used)]
    fn test_extract_crx3_valid() {
        let dir = tempdir().expect("Failed to create temp dir");
        let guard = ExtractionGuard::new();

        // Build a ZIP payload
        let zip_data = {
            let mut buf = Vec::new();
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::FileOptions::<()>::default();
            zw.start_file("manifest.json", options).expect("start_file");
            std::io::Write::write_all(&mut zw, b"{\"manifest_version\": 3}")
                .expect("write manifest");
            zw.finish().expect("finish zip");
            buf
        };

        // CRX3: magic(4) + version=3(4) + header_size(4) + header(header_size) + ZIP
        let header_size: u32 = 48;
        let mut crx_data = Vec::new();
        crx_data.extend_from_slice(b"Cr24");
        crx_data.extend_from_slice(&3u32.to_le_bytes());
        crx_data.extend_from_slice(&header_size.to_le_bytes());
        crx_data.extend_from_slice(&vec![0u8; header_size as usize]);
        crx_data.extend_from_slice(&zip_data);

        let dest = dir.path().join("out");
        std::fs::create_dir_all(&dest).expect("Failed to create dest dir");

        let result = extract_crx_from_data(&crx_data, 12 + header_size as usize, &dest, &guard);
        assert!(result.is_ok(), "CRX3 extraction failed: {result:?}");
        assert!(dest.join("manifest.json").exists());
    }
}

/// Whether the APK's manifest is stored unencrypted. Android installs from that
/// manifest and never asks for a password, so a member that is encrypted beside
/// it is filler no device reads. Droppers add such filler, along with members
/// named beneath `classes.dex/`, to fail an extractor that stops at either.
pub(super) fn apk_manifest_is_plaintext(entries: &[ArchiveEntry]) -> bool {
    entries
        .iter()
        .any(|e| e.path == "AndroidManifest.xml" && !e.encrypted)
}

/// Recover members with false encryption flags only after bounded decompression
/// reproduces the complete declared size and, for a stored member, the CRC.
/// Ciphertext does not inflate to a declared size by accident, and Android does
/// not check an APK member's CRC, so a wrong CRC on a deflated member is one
/// more false header field. Real encryption still takes the password path; the
/// original forensic flag remains in archive metadata.
pub(super) fn read_verified_plaintext_member(
    data: &[u8],
    entry: &ArchiveEntry,
    limit: u64,
) -> Result<Vec<u8>> {
    if entry.size_bytes > limit {
        anyhow::bail!("plaintext member exceeds read cap");
    }
    let crc = entry
        .crc32
        .ok_or_else(|| anyhow::anyhow!("missing plaintext CRC"))?;
    let bytes = read_indexed_member(data, entry, limit)?;
    let deflated = entry.compression_method.as_deref() == Some("deflate") && !bytes.is_empty();
    if bytes.len() as u64 != entry.size_bytes || !(deflated || crc32fast::hash(&bytes) == crc) {
        anyhow::bail!("encrypted member is not verified plaintext");
    }
    Ok(bytes)
}

/// Keep truly encrypted APKs on the existing password path. Probe only a
/// bounded set of flagged files, without allowing one fake flag to suppress
/// every ordinary DEX member or force extraction through filesystem collisions.
pub(super) fn only_plaintext_encryption_flags(data: &[u8], entries: &[ArchiveEntry]) -> bool {
    let mut remaining = 32 * 1024 * 1024u64;
    let mut seen = 0usize;
    for entry in entries
        .iter()
        .filter(|e| e.encrypted && e.entry_type.as_deref() != Some("directory"))
    {
        seen += 1;
        if seen > 128
            || entry.size_bytes > remaining
            || (entry.compression_method.as_deref() != Some("other")
                && entry.size_bytes > entry.compressed_size.unwrap_or(0).saturating_mul(1000))
            || read_verified_plaintext_member(data, entry, remaining).is_err()
        {
            return false;
        }
        remaining -= entry.size_bytes;
    }
    seen > 0
}

#[cfg(test)]
mod plaintext_flag_tests {
    use super::*;

    fn entry(bytes: &[u8]) -> ArchiveEntry {
        ArchiveEntry {
            path: "classes.dex".into(),
            size_bytes: bytes.len() as u64,
            compressed_size: Some(bytes.len() as u64),
            data_offset: Some(0),
            compression_method: Some("stored".into()),
            encrypted: true,
            crc32: Some(crc32fast::hash(bytes)),
            ..Default::default()
        }
    }

    #[test]
    fn false_flags_require_complete_size_crc_and_budget() -> Result<()> {
        let bytes = b"plaintext member";
        let mut e = entry(bytes);
        assert_eq!(read_verified_plaintext_member(bytes, &e, 100)?, bytes);
        assert!(only_plaintext_encryption_flags(bytes, &[e.clone()]));
        assert!(read_verified_plaintext_member(bytes, &e, 3).is_err());
        e.crc32 = Some(1);
        assert!(!only_plaintext_encryption_flags(bytes, &[e.clone()]));
        e = entry(bytes);
        e.size_bytes += 1;
        assert!(read_verified_plaintext_member(bytes, &e, 100).is_err());
        // Android ignores an APK member's CRC, and only plaintext inflates to
        // the declared size.
        let mut deflated = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
        std::io::Write::write_all(&mut deflated, bytes)?;
        let deflated = deflated.finish()?;
        e = entry(bytes);
        e.compression_method = Some("deflate".into());
        e.compressed_size = Some(deflated.len() as u64);
        e.crc32 = Some(1);
        assert_eq!(read_verified_plaintext_member(&deflated, &e, 100)?, bytes);
        // An invented method is stored data, whatever its compressed size says,
        // and only its CRC tells it from ciphertext.
        e = entry(bytes);
        e.compression_method = Some("other".into());
        e.compressed_size = Some(0);
        assert_eq!(read_verified_plaintext_member(bytes, &e, 100)?, bytes);
        assert!(only_plaintext_encryption_flags(bytes, &[e.clone()]));
        e.crc32 = Some(1);
        assert!(read_verified_plaintext_member(bytes, &e, 100).is_err());
        e = entry(bytes);
        e.data_offset = Some(u64::MAX);
        assert!(read_verified_plaintext_member(bytes, &e, 100).is_err());
        assert!(!only_plaintext_encryption_flags(bytes, &[]));
        assert!(!only_plaintext_encryption_flags(
            bytes,
            &vec![entry(bytes); 129]
        ));
        e = entry(bytes);
        e.size_bytes = 33 * 1024 * 1024;
        assert!(!only_plaintext_encryption_flags(bytes, &[e]));
        Ok(())
    }
}
