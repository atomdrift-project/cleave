//! System package format handlers.
//!
//! This module handles OS-specific package formats:
//! - Debian packages (.deb)
//! - RPM packages (.rpm)
//! - macOS packages (.pkg)
//! - 7-Zip archives (.7z)
//! - RAR archives (.rar)
//! - Windows cabinet (.cab)
//! - Apple disk images (.dmg / UDIF)
//! - Standalone compression (.gz, .xz, .bz2)

use std::io::Seek;

use super::guards::{
    CancellableWriter, ExtractionGuard, HostileArchiveReason, LimitedReader, MAX_FILE_SIZE,
    MAX_TOTAL_SIZE, sanitize_entry_path, symlink_escapes,
};
use super::streams::{Codec, Streams};
use super::tar::extract_tar_entries_safe;
use crate::analyzers::{FileType, FileTypeExt};
use crate::types::ArchiveEntry;
use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read, Write};
use std::path::Path;

fn extract_7z_entry_safe<R: Read + ?Sized>(
    entry: &sevenz_rust::SevenZArchiveEntry,
    reader: &mut R,
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> std::result::Result<bool, sevenz_rust::Error> {
    use std::fs;

    // Check file count limit
    if !guard.check_file_count() {
        return Err(sevenz_rust::Error::other("Exceeded maximum file count"));
    }

    let name = entry.name();

    // Skip entries with empty names
    if name.is_empty() {
        return Ok(true);
    }

    // Sanitize path to prevent path traversal
    let Some(outpath) = sanitize_entry_path(name, dest_dir) else {
        guard.add_hostile_reason(HostileArchiveReason::PathTraversal(name.to_string()));
        return Ok(true); // Continue extraction
    };

    // Check if entry is a directory
    if entry.is_directory() {
        fs::create_dir_all(&outpath)
            .map_err(|e| sevenz_rust::Error::other(format!("mkdir failed: {}", e)))?;
        return Ok(true);
    }

    // Past the directory case above, so this is a file: rename it if a previous
    // member already claimed the name case-insensitively.
    let outpath = guard.claim_output_path(outpath);

    // Check size limits
    let uncompressed = entry.size();
    if uncompressed > MAX_FILE_SIZE {
        guard.add_hostile_reason(HostileArchiveReason::ExcessiveFileSize {
            file: name.to_string(),
            size: uncompressed,
        });
        return Ok(true); // Skip but continue
    }

    // Create parent directory
    if let Some(parent) = outpath.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| sevenz_rust::Error::other(format!("mkdir failed: {}", e)))?;
    }

    // Extract file with size limiting and cancellation checks every 64 KiB.
    // A single large entry can take minutes without these checks.
    let mut limited_reader = LimitedReader::new(reader, uncompressed);
    let mut output = File::create(&outpath)
        .map_err(|e| sevenz_rust::Error::other(format!("create file failed: {}", e)))?;

    let mut buf = [0u8; 65536];
    let mut written = 0u64;
    loop {
        if guard.is_cancelled() {
            return Err(sevenz_rust::Error::other("cancelled"));
        }
        let n = limited_reader
            .read(&mut buf)
            .map_err(|e| sevenz_rust::Error::other(format!("read failed: {e}")))?;
        if n == 0 {
            break;
        }
        output
            .write_all(&buf[..n])
            .map_err(|e| sevenz_rust::Error::other(format!("write failed: {e}")))?;
        written += n as u64;
    }

    // Track total bytes
    if !guard.check_bytes(written, name) {
        return Err(sevenz_rust::Error::other(
            "Exceeded maximum total extraction size",
        ));
    }

    Ok(true) // Continue
}

/// Extract a 7z archive from in-memory data.
///
/// Password retry re-creates the cursor over the same slice — no disk I/O.
pub(crate) fn extract_7z_from_data(
    data: &[u8],
    dest_dir: &Path,
    guard: &ExtractionGuard,
    zip_passwords: &[String],
) -> Result<()> {
    use sevenz_rust::{Password, SevenZReader};
    use std::io::Cursor;
    use tracing::{debug, info};

    let size = data.len() as u64;

    let result = (|| -> Result<()> {
        let mut sz = SevenZReader::new(Cursor::new(data), size, Password::empty())
            .context("Failed to create 7z reader")?;
        // Some valid empty archives contain a folder but no packed streams.
        // sevenz-rust indexes the absent first stream during traversal.
        if sz.archive().files.is_empty() {
            return Ok(());
        }
        sz.for_each_entries(|entry, reader| extract_7z_entry_safe(entry, reader, dest_dir, guard))
            .map_err(|e| anyhow::anyhow!(e))
            .context("Failed to extract 7z archive")
    })();

    let err = match result {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };

    // Check the full error chain (not just the outermost message) so we catch
    // PasswordRequired even when it's wrapped by a context like "Failed to create 7z reader".
    let is_password_error = err.chain().any(|e| {
        let s = e.to_string();
        s.contains("Password")
            || s.contains("encrypted")
            || s.contains("decryption")
            || s.contains("Invalid password")
    });

    if is_password_error {
        info!(
            "7z archive appears encrypted, trying {} passwords",
            zip_passwords.len()
        );
        for password in zip_passwords {
            debug!("Trying 7z password ({}B)", password.len());
            if !sevenz_password_opens(data, password) {
                continue;
            }
            SevenZReader::new(Cursor::new(data), size, Password::from(password.as_str()))
                .context("Failed to create 7z reader")?
                .for_each_entries(|entry, reader| {
                    extract_7z_entry_safe(entry, reader, dest_dir, guard)
                })
                .map_err(|e| anyhow::anyhow!(e))
                .context("Failed to extract 7z archive")?;
            info!("✓ Decrypted 7z with password");
            return Ok(());
        }
        anyhow::bail!(
            "Failed to decrypt 7z archive (tried {} passwords). Original error: {}",
            zip_passwords.len(),
            err
        );
    }

    Err(err).context("7z extraction failed")
}

/// Whether `password` decrypts the archive, judged by its first member with
/// contents: read in full, writing nothing, it must come to the size and CRC
/// the archive records for it.
///
/// A password is proven before it extracts anything. Extracting with each
/// candidate in turn failed on a wrong one only after the member's file had
/// been created, leaving an empty member per failed attempt whose count told
/// the submitter which built-in password had worked (ARTEX ATD-01-001). Nor is
/// a clean read proof: a wrong key can decode to an early end of stream with
/// no error, which extracted an empty member and stopped trying. One member
/// decides, because a folder's members share its key.
fn sevenz_password_opens(data: &[u8], password: &str) -> bool {
    use sevenz_rust::{Password, SevenZReader};

    let Ok(mut sz) = SevenZReader::new(
        Cursor::new(data),
        data.len() as u64,
        Password::from(password),
    ) else {
        return false;
    };
    let mut opens = true;
    let read = sz.for_each_entries(|entry, reader| {
        if entry.is_directory() || entry.size() == 0 {
            return Ok(true);
        }
        let expected = entry.size().min(MAX_FILE_SIZE);
        let mut limited = LimitedReader::new(reader, expected);
        let mut crc = crc32fast::Hasher::new();
        let mut buf = [0u8; 65536];
        let mut got = 0u64;
        loop {
            let n = limited
                .read(&mut buf)
                .map_err(|e| sevenz_rust::Error::other(format!("read failed: {e}")))?;
            if n == 0 {
                break;
            }
            crc.update(&buf[..n]);
            got += n as u64;
        }
        // A member past the size cap is read only as far as the cap, so its
        // CRC cannot be checked; its size still can.
        let whole = expected == entry.size();
        opens =
            got == expected && (!whole || !entry.has_crc || u64::from(crc.finalize()) == entry.crc);
        Ok(false)
    });
    read.is_ok() && opens
}

/// Read 7z directory metadata without extracting member contents.
///
/// Password-protected 7z archives often leave filenames, sizes, and timestamps
/// visible while encrypting the payload streams. Preserving those headers lets
/// archive-layout traits still fire when the payload password is unknown.
///
/// 7-Zip lists a private copy of `data`. The archive's path is only a label
/// for a member, and listing it would read whatever the working directory
/// holds under that name.
pub(crate) fn list_7z_entries(data: &[u8]) -> Result<Vec<ArchiveEntry>> {
    let bin = crate::analyzers::sfx_detector::sevenzip_cmd().context("7z is not installed")?;
    let copy = tempfile::Builder::new()
        .prefix("cleave-7z-")
        .suffix(".7z")
        .tempfile()
        .context("Failed to create temp file for 7z listing")?;
    fs::write(copy.path(), data).context("Failed to write 7z listing input")?;
    // Header-encrypted 7z archives make `7z l` prompt for a password on stdin,
    // which would block forever. Detach stdin and pass `-y`/empty `-p` so the
    // tool fails fast instead of waiting for interactive input.
    let mut command = std::process::Command::new(bin);
    command
        .args(["l", "-slt", "-y", "-p", "--"])
        .arg(copy.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    crate::subprocess::scrub_env(&mut command);
    let output =
        crate::subprocess::output_with_timeout(&mut command, crate::subprocess::LIST_TIMEOUT)
            .context("Failed to run 7z listing")?;
    let Some(output) = output else {
        anyhow::bail!(
            "7z listing killed after {}s",
            crate::subprocess::LIST_TIMEOUT.as_secs()
        );
    };
    if !output.status.success() {
        anyhow::bail!("7z listing failed with status {}", output.status);
    }

    // Windows builds of 7-Zip end lines with CRLF.
    let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
    Ok(parse_7z_technical_listing(&stdout))
}

/// Parse `7z l -slt` output: one `Key = value` block per member, after the
/// `----------` line that ends the archive's own block. Unlike the columnar
/// listing, a value is everything after `Key = `, so member names keep their
/// spacing and cannot shift into neighbouring columns.
fn parse_7z_technical_listing(stdout: &str) -> Vec<ArchiveEntry> {
    let Some((_, members)) = stdout.split_once("\n----------\n") else {
        return Vec::new();
    };
    members
        .split("\n\n")
        .filter_map(|block| {
            let field = |key: &str| {
                block.lines().find_map(|line| {
                    line.strip_prefix(key)
                        .and_then(|rest| rest.strip_prefix(" = "))
                })
            };
            let name = field("Path")?;
            let size_bytes = field("Size")?.parse::<u64>().ok()?;
            let is_dir = field("Attributes").is_some_and(|a| a.starts_with('D'));
            // Only the encrypted directory is readable: nothing identified the
            // member's bytes, so its type is unknown.
            Some(ArchiveEntry {
                path: name.replace('\\', "/"),
                file_type: FileType::Unknown.report_file_type(),
                sha256: String::new(),
                size_bytes,
                compressed_size: field("Packed Size").and_then(|v| v.parse().ok()),
                compression_method: Some("7z".to_string()),
                entry_type: Some(if is_dir { "directory" } else { "regular" }.to_string()),
                encrypted: true,
                ..ArchiveEntry::default()
            })
        })
        .collect()
}

/// Extract a VHD with the existing bounded 7-Zip subprocess path. The virtual
/// capacity bounds expansion before launching it; unreadable/parent-dependent
/// images retain an extraction note instead of silently appearing empty.
pub(crate) fn extract_vhd_from_data(
    data: &[u8],
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    let footer = data.last_chunk::<512>().context("Missing VHD footer")?;
    anyhow::ensure!(&footer[..8] == b"conectix", "Invalid VHD footer");
    let virtual_size = u64::from_be_bytes(footer[48..56].try_into()?);
    if virtual_size > MAX_TOTAL_SIZE {
        guard.add_hostile_reason(HostileArchiveReason::ExcessiveTotalSize(virtual_size));
        return Ok(());
    }
    let temp = tempfile::Builder::new()
        .prefix("cleave-vhd-")
        .suffix(".vhd")
        .tempfile()?;
    fs::write(temp.path(), data)?;
    if crate::analyzers::sfx_detector::sevenzip_cmd().is_none() {
        guard.note_tool_missing("7-Zip");
    }
    if crate::analyzers::sfx_detector::run_7z(
        temp.path(),
        dest_dir,
        guard.cancellation().as_deref(),
    ) != crate::analyzers::sfx_detector::ToolRun::Succeeded
    {
        guard.add_extraction_note("VHD extraction incomplete: 7-Zip unavailable, unsupported filesystem, or missing parent image".to_string());
    }
    Ok(())
}

/// Extract an Apple disk image (`.dmg` / UDIF) in two stages.
///
/// **Stage 1 — system `7z`/`7zz` on the image directly.** 7-Zip walks the UDIF
/// container, decompresses the blocks it knows (zlib/bzip2/LZFSE/ADC), unpacks
/// an **HFS+** filesystem to a real file tree, and recovers the embedded
/// universal Mach-O from **APFS** images (whose filesystem it can't read). This
/// handles the common case.
///
/// **Stage 2 — dmgwiz reconstruction, only if stage 1 lands no real files.** An
/// LZMA(ULMO) image is opaque to 7-Zip, which then dumps only partition
/// pseudo-files (`*.MBR`, GPT tables, an undecompressed `*.Apple_APFS` blob);
/// dmgwiz decompresses *every* UDIF codec, so we rebuild the raw disk image and
/// hand that back to 7-Zip.
///
/// Success is judged by what landed, not 7-Zip's exit code: it exits non-zero on
/// HFS+ images carrying symlinks/special files it can't recreate, even though it
/// extracted the tree fine.
///
/// Best-effort throughout: an image neither tool can crack still carries its
/// host-level `dmg.*` facts (filesystem, builder fingerprint, volume name,
/// `newfs_apfs` version, dates), which filefacts merges independently — so this
/// returns `Ok` rather than failing the analysis when nothing extracts. Full
/// APFS file trees remain the libfsapfs path.
pub(crate) fn extract_dmg_from_data(
    data: &[u8],
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    // The UDIF trailer declares the mounted volume size — the upper bound on
    // what extraction will write. Refuse images that would blow the total-size
    // budget before we shell out, since a subprocess extraction can't be
    // bounded entry-by-entry the way the in-process extractors are. Record the
    // reason and stop (not an error): the host-level metadata floor survives.
    if let Some(uncompressed) = filefacts::size_probe::udif_volume_size(data)
        && uncompressed > MAX_TOTAL_SIZE
    {
        guard.add_hostile_reason(HostileArchiveReason::ExcessiveTotalSize(uncompressed));
        return Ok(());
    }

    let new_image = || {
        tempfile::Builder::new()
            .prefix("cleave-dmg-")
            .suffix(".dmg")
            .tempfile()
            .context("Failed to create temp file for DMG extraction")
    };
    let cancelled = guard.cancellation();
    if crate::analyzers::sfx_detector::sevenzip_cmd().is_none() {
        guard.note_tool_missing("7-Zip");
    } else {
        // 7-Zip decompresses an image on one thread, which is most of its
        // time on one. Give it the image with its blocks already decoded,
        // across the pool, when `udif` can rewrite it; any doubt, or nothing
        // real extracted from the rewrite, and it reads the image as it came.
        let raw = new_image()?;
        let stored = super::udif::store_blocks_raw(
            data,
            &mut BufWriter::new(raw.as_file()),
            MAX_TOTAL_SIZE,
            crate::rayon_nest::inner_work_parallel(),
        );
        if stored.is_some() {
            crate::analyzers::sfx_detector::run_7z(raw.path(), dest_dir, cancelled.as_deref());
            if dir_has_real_content(dest_dir) {
                return Ok(());
            }
            clear_dir(dest_dir);
        }
    }

    // Stage 1: 7-Zip reads from a path, not a stream; materialize the image.
    let temp = new_image()?;
    fs::write(temp.path(), data).context("Failed to write DMG to temp file")?;
    crate::analyzers::sfx_detector::run_7z(temp.path(), dest_dir, cancelled.as_deref());
    if dir_has_real_content(dest_dir) {
        return Ok(()); // HFS+ file tree or APFS Mach-O carve
    }

    // Stage 1 produced only partition pseudo-files (or nothing) — typically an
    // ULMO/LZMA image 7-Zip can't decompress. Discard the partials, then rebuild
    // the raw disk image with dmgwiz (which handles every UDIF codec) and let
    // 7-Zip read that.
    clear_dir(dest_dir);
    let raw = tempfile::Builder::new()
        .suffix(".img")
        .tempfile()
        .context("Failed to create temp file for DMG reconstruction")?;
    // The rebuilt image is the mounted volume: no larger than the trailer
    // declares, and never past the total budget.
    let budget = filefacts::size_probe::udif_volume_size(data)
        .map_or(MAX_TOTAL_SIZE, |n| n.min(MAX_TOTAL_SIZE));
    match reconstruct_dmg_raw(data, raw.path(), budget) {
        Ok(Reconstruction::Done) => {
            crate::analyzers::sfx_detector::run_7z(raw.path(), dest_dir, cancelled.as_deref());
        }
        Ok(Reconstruction::OverBudget) => {
            guard.add_hostile_reason(HostileArchiveReason::ExcessiveTotalSize(budget));
        }
        Err(e) => tracing::debug!("DMG reconstruction failed: {e:#}"),
    }
    Ok(())
}

#[derive(Debug)]
enum Reconstruction {
    Done,
    /// The block tables expand past the budget; nothing usable was written.
    OverBudget,
}

/// A writer that stops at `remaining` bytes. dmgwiz writes whatever the
/// attacker's block table says: zero chunks of any length, sector-gap padding
/// one sector at a time, and decompressed chunks checked against their
/// declared size only after the write. dmgwiz folds a decoder's write error
/// into its own `Decompress` error, so the overrun is recorded here rather
/// than read back from the error.
struct CappedWriter<W> {
    inner: W,
    remaining: u64,
    exceeded: bool,
}

impl<W: Write> Write for CappedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            self.exceeded = true;
            return Err(std::io::Error::other(
                "DMG reconstruction exceeds its size budget",
            ));
        }
        let written = self.inner.write(buf)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Seek> Seek for CappedWriter<W> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Reconstruct the raw whole-disk image from a UDIF `.dmg` using dmgwiz, which
/// decompresses every UDIF block codec (including LZMA/ULMO, which 7-Zip can't).
///
/// dmgwiz parses attacker-controlled block tables with `.unwrap()`, so a crafted
/// DMG can panic it. Since this runs on hostile input, the panic is isolated
/// with `catch_unwind` (cleave builds with the default unwind strategy) and
/// turned into a recoverable error — the caller then keeps the metadata floor
/// rather than letting one bad image abort the analysis.
fn reconstruct_dmg_raw(data: &[u8], out_path: &Path, budget: u64) -> Result<Reconstruction> {
    let extract = std::panic::AssertUnwindSafe(|| -> Result<Reconstruction> {
        let mut wiz = dmgwiz::DmgWiz::from_reader(Cursor::new(data), dmgwiz::Verbosity::None)
            .map_err(|e| anyhow::anyhow!("dmgwiz could not parse DMG: {e}"))?;
        let mut out = CappedWriter {
            inner: BufWriter::new(File::create(out_path)?),
            remaining: budget,
            exceeded: false,
        };
        let result = wiz.extract_all(&mut out);
        if out.exceeded {
            return Ok(Reconstruction::OverBudget);
        }
        result.map_err(|e| anyhow::anyhow!("dmgwiz could not reconstruct image: {e}"))?;
        out.flush()?;
        Ok(Reconstruction::Done)
    });
    match std::panic::catch_unwind(extract) {
        Ok(result) => result,
        Err(_) => anyhow::bail!("dmgwiz panicked on malformed DMG"),
    }
}

/// Whether `dir` holds at least one real extracted file — i.e. something other
/// than the partition pseudo-files 7-Zip dumps when it can't read the
/// filesystem. Used to decide stage 1 succeeded without trusting 7-Zip's exit
/// code (which is non-zero for HFS+ images with unrecreatable symlinks).
fn dir_has_real_content(dir: &Path) -> bool {
    walkdir::WalkDir::new(dir)
        .min_depth(1)
        .into_iter()
        .filter_map(std::result::Result::ok)
        .any(|e| {
            e.file_type().is_file() && !is_partition_artifact(&e.file_name().to_string_lossy())
        })
}

/// 7-Zip's partition-layer entry names, emitted when it parses the GPT/MBR but
/// can't read the contained filesystem: `0.MBR`, `*.Primary GPT Table`,
/// `3.free`, an undecompressed `4.Apple_APFS`/`*.Apple_HFS` blob, etc.
fn is_partition_artifact(name: &str) -> bool {
    name.ends_with(".MBR")
        || name.ends_with(".free")
        || name.contains("GPT")
        || name.contains("Apple_APFS")
        || name.contains("Apple_HFS")
}

/// Remove every entry beneath `dir` — discards a failed extraction's partial
/// output before the reconstruction retry writes into the same directory.
fn clear_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let _ = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
    }
}

/// Extract a macOS PKG (XAR) archive from an in-memory reader.
///
/// `data_len` is the byte length of the underlying data (used for ToC-size
/// validation to prevent allocation bombs from malformed headers).
pub(crate) fn extract_pkg_from_reader<R: Read + Seek + std::fmt::Debug>(
    mut reader: R,
    data_len: u64,
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    // Validate XAR header before calling XarReader::new(), which allocates
    // based on the toc_length_compressed field.
    {
        let mut header = [0u8; 28];
        if reader.read_exact(&mut header).is_err() {
            anyhow::bail!("PKG file too small for XAR header");
        }
        if &header[0..4] != b"xar!" {
            anyhow::bail!("Not a valid XAR/PKG file (bad magic)");
        }
        let toc_compressed = u64::from_be_bytes(
            header[8..16]
                .try_into()
                .map_err(|e| anyhow::anyhow!("XAR header too short: {e}"))?,
        );
        if toc_compressed > data_len {
            anyhow::bail!(
                "XAR header claims compressed ToC is {} bytes but data is only {} bytes",
                toc_compressed,
                data_len
            );
        }
        reader.seek(std::io::SeekFrom::Start(0))?;
    }

    let mut xar =
        apple_xar::reader::XarReader::new(reader).context("Failed to read PKG (XAR) archive")?;

    // Get all files in the archive
    let files = xar.files().context("Failed to list XAR files")?;

    for (path, file_entry) in files {
        if !guard.check_file_count() {
            anyhow::bail!("Exceeded maximum file count");
        }

        // Sanitize path
        let Some(out_path) = sanitize_entry_path(&path, dest_dir) else {
            guard.add_hostile_reason(HostileArchiveReason::PathTraversal(path.clone()));
            continue;
        };

        // A directory record has no heap payload. Treating it as a file makes
        // `write_file_data_decoded_from_file` return FileNoData, and the `?`
        // used to abort the archive there — so every member after the first
        // directory (the install scripts) was never unpacked.
        use apple_xar::table_of_contents::FileType as XarFileType;
        if matches!(file_entry.file_type, XarFileType::Directory) {
            fs::create_dir_all(&out_path)?;
            continue;
        }
        if matches!(
            file_entry.file_type,
            XarFileType::Link | XarFileType::HardLink
        ) {
            // For XAR files, we conservatively flag all symlinks as potentially escaping
            // TODO: Extract link target from XAR metadata if apple_xar exposes it
            guard.add_hostile_reason(HostileArchiveReason::SymlinkEscape(path.clone()));
            // Skip symlinks regardless (we don't extract them)
            continue;
        }

        // XAR extraction only ever creates files.
        let out_path = guard.claim_output_path(out_path);

        // Check file size
        if let Some(size) = file_entry.size
            && size > MAX_FILE_SIZE
        {
            guard.add_hostile_reason(HostileArchiveReason::ExcessiveFileSize {
                file: path.clone(),
                size,
            });
            continue;
        }

        // Create parent directories
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Extract file; wrap the output so cancellation interrupts the C library
        // call on the next write boundary (typically every decompressed chunk).
        let mut output = File::create(&out_path)?;
        let written = if let Some(cancelled) = guard.cancellation() {
            let mut cw = CancellableWriter::new(&mut output, cancelled);
            xar.write_file_data_decoded_from_file(&file_entry, &mut cw)
                .context(format!("Failed to extract file: {}", path))? as u64
        } else {
            xar.write_file_data_decoded_from_file(&file_entry, &mut output)
                .context(format!("Failed to extract file: {}", path))? as u64
        };

        if !guard.check_bytes(written, &path) {
            anyhow::bail!("Exceeded maximum total extraction size");
        }
    }

    Ok(())
}

/// Extract a Debian package from an in-memory reader.
pub(crate) fn extract_deb_from_reader<R: Read>(
    reader: R,
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    let mut archive = ar::Archive::new(reader);

    while let Some(entry_result) = archive.next_entry() {
        let mut entry = entry_result.context("Failed to read AR entry")?;
        let name = String::from_utf8_lossy(entry.header().identifier()).to_string();

        // We're mainly interested in data.tar.* which contains the actual files
        if name.starts_with("data.tar") {
            let sub_dest = dest_dir.join("data");
            fs::create_dir_all(&sub_dest)?;

            if name.ends_with(".gz") {
                let decoder = Streams::new(Codec::Gzip, BufReader::new(&mut entry));
                extract_tar_entries_safe(decoder, &sub_dest, guard)?;
            } else if name.ends_with(".xz") {
                let decoder = Streams::new(Codec::Xz, BufReader::new(&mut entry));
                extract_tar_entries_safe(decoder, &sub_dest, guard)?;
            } else if name.ends_with(".zst") {
                let decoder = zstd::stream::read::Decoder::new(&mut entry)
                    .context("Failed to create zstd decoder")?;
                extract_tar_entries_safe(decoder, &sub_dest, guard)?;
            } else if name == "data.tar" {
                extract_tar_entries_safe(&mut entry, &sub_dest, guard)?;
            } else if name.ends_with(".bz2") {
                let decoder = Streams::new(Codec::Bzip2, BufReader::new(&mut entry));
                extract_tar_entries_safe(decoder, &sub_dest, guard)?;
            }
        } else if name.starts_with("control.tar") {
            // Also extract control files for analysis
            let sub_dest = dest_dir.join("control");
            fs::create_dir_all(&sub_dest)?;

            if name.ends_with(".gz") {
                let decoder = Streams::new(Codec::Gzip, BufReader::new(&mut entry));
                extract_tar_entries_safe(decoder, &sub_dest, guard)?;
            } else if name.ends_with(".xz") {
                let decoder = Streams::new(Codec::Xz, BufReader::new(&mut entry));
                extract_tar_entries_safe(decoder, &sub_dest, guard)?;
            } else if name.ends_with(".zst") {
                let decoder = zstd::stream::read::Decoder::new(&mut entry)
                    .context("Failed to create zstd decoder")?;
                extract_tar_entries_safe(decoder, &sub_dest, guard)?;
            } else if name == "control.tar" {
                extract_tar_entries_safe(&mut entry, &sub_dest, guard)?;
            }
        }
    }

    Ok(())
}

/// Extract an Alpine/Wolfi `.apk` package.
///
/// An apk v2 is **not** a single gzip-tar: it is several gzip streams
/// concatenated back to back — an optional signature segment, the control
/// segment (`.PKGINFO` and install scripts), and the data segment (the
/// installed files, including every ELF binary). A single-stream `GzDecoder`
/// decompresses only the first segment, and the `tar` crate stops at the first
/// archive's end-of-archive marker regardless, so the data segment — where the
/// binaries live — was silently dropped. We walk each concatenated gzip member
/// in turn, extracting every tar segment into `dest_dir`, so the data segment's
/// members are analyzed like any other archive member.
pub(crate) fn extract_apk_alpine_from_data(
    data: &[u8],
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    use std::io::{BufRead, Cursor};

    let mut input = BufReader::new(Cursor::new(data));
    loop {
        // A gzip member begins with the magic 0x1f 0x8b. Anything else (or an
        // empty buffer) marks the end of the concatenated segments, including
        // any trailing padding a packager may append after the data segment.
        let header = input.fill_buf().context("Failed to read apk segment")?;
        if header.len() < 2 || header[0] != 0x1f || header[1] != 0x8b {
            break;
        }

        // `bufread::GzDecoder` decodes exactly one gzip member and leaves the
        // underlying reader positioned at the next member's first byte (just
        // past this member's 8-byte trailer) — the property that lets us
        // advance segment by segment. The shared `guard` enforces the file-count
        // and total-byte caps across every segment, so a multi-segment apk can't
        // evade the zip-bomb limits.
        let mut decoder = flate2::bufread::GzDecoder::new(&mut input);
        extract_tar_entries_safe(&mut decoder, dest_dir, guard)?;

        // The tar walk stops at the segment's end-of-archive marker, which can
        // leave trailing zero-block padding and the gzip trailer unread. Drain
        // them so the BufReader advances to the next concatenated member.
        std::io::copy(&mut decoder, &mut std::io::sink()).context("Failed to drain apk segment")?;
    }

    Ok(())
}

/// Extract an RPM package from an in-memory reader.
pub(crate) fn extract_rpm_from_reader<R: Read>(
    reader: R,
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    let mut reader = BufReader::new(reader);

    // RPM magic: 0xedabeedb
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if magic != [0xed, 0xab, 0xee, 0xdb] {
        anyhow::bail!("Not a valid RPM file (invalid magic)");
    }

    // Read RPM lead (96 bytes total, we already read 4)
    let mut lead_rest = [0u8; 92];
    reader.read_exact(&mut lead_rest)?;

    // Skip signature header and get its size
    let sig_size = skip_rpm_header(&mut reader)?;

    // Align to 8-byte boundary after signature
    let pos = sig_size;
    let padding = (8 - (pos % 8)) % 8;
    if padding > 0 {
        let mut pad = vec![0u8; padding];
        reader.read_exact(&mut pad)?;
    }

    // Skip main header
    skip_rpm_header(&mut reader)?;

    // The rest is the CPIO archive, possibly compressed
    // Try to detect compression by reading first bytes
    let mut peek = [0u8; 6];
    reader.read_exact(&mut peek)?;

    // Create a chain reader with the peeked bytes
    let peek_cursor = std::io::Cursor::new(peek.to_vec());
    let chained = peek_cursor.chain(reader);

    // Detect compression and extract
    if peek[0..2] == [0x1f, 0x8b] {
        // gzip
        let decoder = Streams::new(Codec::Gzip, chained);
        extract_cpio(decoder, dest_dir, guard)?;
    } else if peek[0..3] == [0xfd, 0x37, 0x7a] {
        // xz
        let decoder = Streams::new(Codec::Xz, chained);
        extract_cpio(decoder, dest_dir, guard)?;
    } else if peek[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        // zstd
        let decoder =
            zstd::stream::read::Decoder::new(chained).context("Failed to create zstd decoder")?;
        extract_cpio(decoder, dest_dir, guard)?;
    } else if peek[0..3] == [0x42, 0x5a, 0x68] {
        // bzip2
        let decoder = Streams::new(Codec::Bzip2, chained);
        extract_cpio(decoder, dest_dir, guard)?;
    } else if peek[0..2] == [0x5d, 0x00] {
        // LZMA (legacy) - try xz decoder
        let decoder = xz2::read::XzDecoder::new(chained);
        extract_cpio(decoder, dest_dir, guard)?;
    } else {
        // Uncompressed CPIO
        extract_cpio(chained, dest_dir, guard)?;
    }

    Ok(())
}

/// Maximum RPM header size to prevent allocation bombs from crafted headers.
/// Real RPM headers are typically under 1MB; 16MB is generous.
const MAX_RPM_HEADER_SIZE: usize = 16 * 1024 * 1024;

fn skip_rpm_header<R: Read>(reader: &mut R) -> Result<usize> {
    // Header magic
    let mut magic = [0u8; 3];
    reader.read_exact(&mut magic)?;
    if magic != [0x8e, 0xad, 0xe8] {
        anyhow::bail!("Invalid RPM header magic");
    }

    let mut version = [0u8; 1];
    reader.read_exact(&mut version)?;

    // Reserved
    let mut reserved = [0u8; 4];
    reader.read_exact(&mut reserved)?;

    // Number of index entries (big-endian)
    let mut nindex = [0u8; 4];
    reader.read_exact(&mut nindex)?;
    let nindex = u32::from_be_bytes(nindex) as usize;

    // Size of data section (big-endian)
    let mut hsize = [0u8; 4];
    reader.read_exact(&mut hsize)?;
    let hsize = u32::from_be_bytes(hsize) as usize;

    // Bounds-check before allocating to prevent crafted headers from causing
    // multi-gigabyte allocations (nindex and hsize are attacker-controlled u32s).
    let index_size = nindex.saturating_mul(16);
    if index_size > MAX_RPM_HEADER_SIZE || hsize > MAX_RPM_HEADER_SIZE {
        anyhow::bail!(
            "RPM header too large (index: {} bytes, data: {} bytes)",
            index_size,
            hsize
        );
    }

    // Skip index entries (16 bytes each)
    let mut index_data = vec![0u8; index_size];
    reader.read_exact(&mut index_data)?;

    // Skip data section
    let mut data = vec![0u8; hsize];
    reader.read_exact(&mut data)?;

    // Return total header size (16 for header + index + data)
    Ok(16 + index_size + hsize)
}

/// `st_mode` file-type bits, as CPIO stores them (POSIX `S_IFMT` family).
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// Longest symlink target worth retaining for the escape check.
const MAX_SYMLINK_TARGET: u64 = 4096;

fn extract_cpio<R: Read>(reader: R, dest_dir: &Path, guard: &ExtractionGuard) -> Result<()> {
    extract_cpio_stream(reader, dest_dir, guard, false)
}

/// Extract the archives found after the first one in a Linux initramfs.
///
/// An initrd is several archives laid end to end: plain CPIO archives (CPU
/// microcode, firmware) and then, usually, the main archive as one compressed
/// stream. The kernel skips NUL padding between them. `data` starts right
/// after the first archive's trailer.
pub(crate) fn extract_cpio_segments(
    data: &[u8],
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    let mut pos = 0usize;
    loop {
        if guard.is_cancelled() {
            anyhow::bail!("cancelled");
        }
        let Some(rest) = data.get(pos..) else {
            return Ok(());
        };
        let Some(start) = rest.iter().position(|b| *b != 0) else {
            return Ok(());
        };
        let rest = &rest[start..];
        pos += start;
        if rest.starts_with(b"070701") || rest.starts_with(b"070702") {
            let mut cursor = Cursor::new(rest);
            extract_cpio(&mut cursor, dest_dir, guard)?;
            pos += usize::try_from(cursor.position())?;
            continue;
        }
        // A compressed stream is the last segment the kernel unpacks; any
        // archives concatenated inside it are handled by the stream reader.
        let decoded: Box<dyn Read + '_> = if rest.starts_with(&[0x1f, 0x8b]) {
            Box::new(flate2::read::MultiGzDecoder::new(rest))
        } else if rest.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            Box::new(
                zstd::stream::read::Decoder::new(rest).context("Failed to create zstd decoder")?,
            )
        } else if rest.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
            Box::new(xz2::read::XzDecoder::new_multi_decoder(rest))
        } else if rest.starts_with(b"BZh") {
            Box::new(bzip2::read::MultiBzDecoder::new(rest))
        } else if rest.starts_with(&[0x5d, 0x00, 0x00]) {
            let stream = xz2::stream::Stream::new_lzma_decoder(u64::MAX)
                .context("Failed to create lzma decoder")?;
            Box::new(xz2::read::XzDecoder::new_stream(rest, stream))
        } else {
            guard.add_extraction_note(format!(
                "Unrecognized data after CPIO archive at offset {pos} was not unpacked"
            ));
            return Ok(());
        };
        return extract_cpio_stream(decoded, dest_dir, guard, true);
    }
}

/// `after_trailer_continues`: a decompressed initramfs may itself hold
/// several archives, so keep reading after a trailer instead of stopping.
fn extract_cpio_stream<R: Read>(
    mut reader: R,
    dest_dir: &Path,
    guard: &ExtractionGuard,
    after_trailer_continues: bool,
) -> Result<()> {
    let mut after_trailer = false;
    loop {
        if guard.is_cancelled() {
            anyhow::bail!("cancelled");
        }
        if !guard.check_file_count() {
            anyhow::bail!("Exceeded maximum file count");
        }

        // The dependency allocates namesize bytes before reading the name.
        // Bound that allocation before handing the unchanged header to it.
        // This is a resource preflight, not a second CPIO metadata parser.
        let mut header = [0u8; 110];
        if after_trailer {
            // Skip the NUL padding between archives; the stream may end here.
            let mut byte = [0u8; 1];
            loop {
                if reader.read(&mut byte)? == 0 {
                    return Ok(());
                }
                if byte[0] != 0 {
                    break;
                }
            }
            header[0] = byte[0];
            if reader.read_exact(&mut header[1..6]).is_err() || &header[..5] != b"07070" {
                guard.add_extraction_note(
                    "Unrecognized data after a CPIO trailer was not unpacked".to_string(),
                );
                return Ok(());
            }
        } else {
            reader
                .read_exact(&mut header[..6])
                .context("Truncated CPIO magic")?;
        }
        match &header[..6] {
            b"070701" | b"070702" => {}
            b"07070X" => anyhow::bail!(
                "Unsupported RPM stripped CPIO payload: requires RPM file-index metadata"
            ),
            b"070707" => anyhow::bail!("Unsupported old-ASCII CPIO payload"),
            _ => anyhow::bail!("Invalid CPIO magic"),
        }
        reader
            .read_exact(&mut header[6..])
            .context("Truncated CPIO header")?;
        let name_size = u32::from_str_radix(std::str::from_utf8(&header[94..102])?, 16)
            .context("Invalid CPIO name size")?;
        anyhow::ensure!(
            (1..=1024 * 1024).contains(&name_size),
            "CPIO name size exceeds limit"
        );
        // Large names in many compressed entries also consume resources;
        // do not charge only retained file bodies against the stream budget.
        if !guard.check_bytes(110 + u64::from(name_size), "CPIO header/name") {
            anyhow::bail!("Exceeded maximum total extraction size");
        }
        let prefixed = Cursor::new(header).chain(&mut reader);
        let mut entry_reader = cpio::newc::Reader::new(prefixed).context("Invalid CPIO entry")?;

        let entry = entry_reader.entry();
        let name = entry.name().to_string();
        let mode = entry.mode() & S_IFMT;
        let file_size = u64::from(entry.file_size());
        if name == "TRAILER!!!" {
            anyhow::ensure!(file_size == 0, "CPIO trailer has file data");
            if !after_trailer_continues {
                break;
            }
            after_trailer = true;
            continue;
        }
        after_trailer = false;

        // Preserve the original name for the shared sanitizer. Stripping a
        // leading slash would conceal that the archive supplied an absolute path.
        let out_path = if matches!(name.as_str(), "" | "." | "./") {
            None
        } else {
            let path = sanitize_entry_path(&name, dest_dir);
            if path.is_none() {
                guard.add_hostile_reason(HostileArchiveReason::PathTraversal(name.clone()));
            }
            path.map(|path| {
                if mode == S_IFDIR {
                    path
                } else {
                    guard.claim_output_path(path)
                }
            })
        };
        if file_size > MAX_FILE_SIZE {
            guard.add_hostile_reason(HostileArchiveReason::ExcessiveFileSize {
                file: name.clone(),
                size: file_size,
            });
            anyhow::bail!("Exceeded maximum CPIO file size");
        }

        let mut file = None;
        if let Some(path) = out_path.as_ref() {
            if mode == S_IFDIR {
                fs::create_dir_all(path)?;
            } else if mode == S_IFREG {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                file = Some(File::create(path)?);
            }
        }
        // Every entry is drained under the same bounds; only the destination
        // differs. A retained symlink target goes to a buffer, a regular file
        // to disk, and everything else — devices, skipped names — to a sink.
        let mut target_buf = Vec::new();
        let mut discard = std::io::sink();
        let writer: &mut dyn Write = match file.as_mut() {
            Some(file) => file,
            None if mode == S_IFLNK && out_path.is_some() && file_size < MAX_SYMLINK_TARGET => {
                &mut target_buf
            }
            None => &mut discard,
        };
        copy_cpio_data(&mut entry_reader, writer, file_size, guard, &name)?;
        // Reading to EOF consumes only file data, NOT the alignment padding.
        // Finish every entry, including ignored names, links and directories.
        entry_reader
            .finish()
            .context("Truncated CPIO entry padding")?;
        if let Some(path) = out_path.as_ref()
            && let Ok(target) = std::str::from_utf8(&target_buf)
            && !target.is_empty()
            && symlink_escapes(path, target, dest_dir)
        {
            guard.add_hostile_reason(HostileArchiveReason::SymlinkEscape(format!(
                "{name} -> {target}"
            )));
        }
    }

    Ok(())
}

/// Drain each entry exactly, with the same bounds for retained and skipped data.
fn copy_cpio_data(
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    expected: u64,
    guard: &ExtractionGuard,
    name: &str,
) -> Result<()> {
    let mut buf = [0u8; 65536];
    let mut copied = 0u64;
    loop {
        if guard.is_cancelled() {
            anyhow::bail!("cancelled");
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if !guard.check_bytes(n as u64, name) {
            anyhow::bail!("Exceeded maximum total extraction size");
        }
        writer.write_all(&buf[..n])?;
        copied += n as u64;
    }
    anyhow::ensure!(copied == expected, "Truncated CPIO entry data: {name}");
    Ok(())
}

/// Extract a RAR archive (.rar) with bomb protection
pub(crate) fn extract_rar(
    archive_path: &Path,
    dest_dir: &Path,
    guard: &ExtractionGuard,
    passwords: &[String],
) -> Result<()> {
    let password = select_rar_password(archive_path, passwords, guard);
    let archive = match password {
        Some(password) => unrar::Archive::with_password(archive_path, password),
        None => unrar::Archive::new(archive_path),
    };
    let mut archive = archive
        .open_for_processing()
        .context("Failed to open RAR archive")?;

    loop {
        // Check file count limit
        if !guard.check_file_count() {
            anyhow::bail!("Exceeded maximum file count");
        }

        // Read the next header
        let header_result = archive.read_header();
        match header_result {
            Ok(Some(file_archive)) => {
                let header = file_archive.entry();
                let filename = header.filename.to_string_lossy().to_string();
                let is_file = header.is_file();
                let is_directory = header.is_directory();
                let unpacked_size = header.unpacked_size;

                if is_file {
                    // Check file size limit
                    if unpacked_size > MAX_FILE_SIZE {
                        guard.add_hostile_reason(HostileArchiveReason::ExcessiveFileSize {
                            file: filename.clone(),
                            size: unpacked_size,
                        });
                        archive = file_archive.skip().context("Failed to skip RAR entry")?;
                        continue;
                    }

                    // Note: RAR unrar crate doesn't expose packed_size, so we can't check
                    // compression ratio directly. We rely on unpacked_size limit above.

                    // Sanitize path
                    let Some(out_path) = sanitize_entry_path(&filename, dest_dir) else {
                        guard.add_hostile_reason(HostileArchiveReason::PathTraversal(
                            filename.clone(),
                        ));
                        archive = file_archive.skip().context("Failed to skip RAR entry")?;
                        continue;
                    };

                    // This is the non-directory branch, so disambiguate a
                    // case-insensitive collision with an earlier member.
                    let out_path = guard.claim_output_path(out_path);

                    // Create parent directories
                    if let Some(parent) = out_path.parent() {
                        fs::create_dir_all(parent)?;
                    }

                    // One encrypted member does not make the rest unreadable.
                    // Names, sizes and times still come from the filefacts header walk.
                    if header.is_encrypted() && password.is_none() {
                        guard.add_extraction_note(format!("{filename}: encrypted, skipped"));
                        archive = file_archive
                            .skip()
                            .context("Failed to skip encrypted RAR entry")?;
                        continue;
                    }

                    // Never `extract_to`: given a full destination name, UnRAR
                    // turns off its own path and link safety and resolves RAR5
                    // hardlink and file-copy targets against our working
                    // directory, so a hostile archive could copy or hardlink
                    // host files into the analysis tree.
                    //
                    // A member that fits the in-memory ceiling is decoded with
                    // `read` (UnRAR's test mode, which creates nothing). A
                    // larger one streams to disk instead of becoming a
                    // multi-GiB allocation: `extract_with_base` into a private
                    // staging directory keeps UnRAR's safety on and resolves
                    // every redirect inside that directory.
                    let written = if unpacked_size <= super::DEFAULT_MAX_MEMORY_FILE_SIZE {
                        let (data, next) =
                            file_archive.read().context("Failed to extract RAR entry")?;
                        archive = next;
                        let mut out = fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&out_path)?;
                        out.write_all(&data)?;
                        data.len() as u64
                    } else {
                        let staging = tempfile::Builder::new()
                            .prefix(".rar-stage-")
                            .tempdir_in(dest_dir)?;
                        archive = file_archive
                            .extract_with_base(staging.path())
                            .context("Failed to extract RAR entry")?;
                        adopt_staged_member(staging.path(), &out_path)?
                    };

                    // The header size can lie; account for the bytes decoded.
                    if !guard.check_bytes(written, &filename) {
                        anyhow::bail!("Exceeded maximum total extraction size");
                    }
                } else if is_directory {
                    let Some(dir_path) = sanitize_entry_path(&filename, dest_dir) else {
                        guard.add_hostile_reason(HostileArchiveReason::PathTraversal(
                            filename.clone(),
                        ));
                        archive = file_archive.skip().context("Failed to skip RAR entry")?;
                        continue;
                    };
                    fs::create_dir_all(&dir_path)?;
                    archive = file_archive
                        .skip()
                        .context("Failed to skip RAR directory")?;
                } else {
                    archive = file_archive.skip().context("Failed to skip RAR entry")?;
                }
            }
            Ok(None) => break, // No more entries
            Err(e) => return Err(e.into()),
        }
    }

    Ok(())
}

/// Find a working password without writing output or consuming the extraction
/// budget. Bound the number of KDF attempts and the size of the probe member;
/// prefer caller-provided candidates, which follow the built-in passwords.
fn select_rar_password<'a>(
    archive_path: &Path,
    passwords: &'a [String],
    guard: &ExtractionGuard,
) -> Option<&'a str> {
    // Leave room for all built-ins and the bounded archive-local hints.
    const MAX_ATTEMPTS: usize = 16;
    const MAX_PROBE_BYTES: u64 = 64 * 1024 * 1024;

    if passwords.is_empty() || guard.is_cancelled() {
        return None;
    }
    let (encrypted, headers_locked) = rar_encryption_state(archive_path, guard);
    if !encrypted {
        return None;
    }
    for password in passwords.iter().rev().take(MAX_ATTEMPTS) {
        if guard.is_cancelled() {
            return None;
        }
        let Ok(mut archive) =
            unrar::Archive::with_password(archive_path, password).open_for_processing()
        else {
            continue;
        };
        loop {
            let Ok(Some(entry)) = archive.read_header() else {
                break;
            };
            // Encrypted RAR headers have their own integrity check. Once a
            // candidate opens one, do not decompress a potentially huge file
            // just to verify the same password a second time.
            if headers_locked {
                return Some(password.as_str());
            }
            let header = entry.entry();
            if header.is_file() && header.is_encrypted() {
                // Empty members cannot reliably verify a password, and large
                // ones should not be decompressed speculatively. A later
                // encrypted member may still provide a bounded verification.
                if header.unpacked_size == 0 || header.unpacked_size > MAX_PROBE_BYTES {
                    match entry.skip() {
                        Ok(next) => archive = next,
                        Err(_) => break,
                    }
                    continue;
                }
                if entry.test().is_ok() {
                    return Some(password.as_str());
                }
                break;
            }
            match entry.skip() {
                Ok(next) => archive = next,
                Err(_) => break,
            }
        }
    }
    None
}

/// Return (possibly encrypted, headers locked). An unreadable first header
/// may itself be encrypted; successful candidate parsing verifies it later.
fn rar_encryption_state(archive_path: &Path, guard: &ExtractionGuard) -> (bool, bool) {
    let Ok(mut archive) = unrar::Archive::new(archive_path).open_for_processing() else {
        return (true, true);
    };
    let mut seen_header = false;
    loop {
        if guard.is_cancelled() {
            return (false, false);
        }
        match archive.read_header() {
            Ok(Some(entry)) => {
                seen_header = true;
                if entry.entry().is_encrypted() {
                    return (true, false);
                }
                match entry.skip() {
                    Ok(next) => archive = next,
                    Err(_) => return (true, false),
                }
            }
            Ok(None) => return (false, false),
            Err(_) => return (true, !seen_header),
        }
    }
}

/// Move the one regular file UnRAR staged under `staging` to `out_path`,
/// returning its size. Symlinks are never followed or adopted, and anything
/// other than exactly one regular file is refused; the staging directory
/// (with whatever links UnRAR created inside it) is dropped by the caller.
fn adopt_staged_member(staging: &Path, out_path: &Path) -> Result<u64> {
    let mut files = walkdir::WalkDir::new(staging)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file());
    let (Some(staged), None) = (files.next(), files.next()) else {
        anyhow::bail!("RAR member did not stage as exactly one regular file");
    };
    let size = staged.metadata()?.len();
    // `out_path` was claimed unique by the guard; refuse rather than replace
    // anything that appeared there since.
    if out_path.symlink_metadata().is_ok() {
        anyhow::bail!("RAR member output path already exists");
    }
    fs::rename(staged.path(), out_path)?;
    Ok(size)
}

/// Extract a Windows CAB archive from an in-memory reader.
pub(crate) fn extract_cab_from_reader<R: Read + Seek>(
    reader: R,
    dest_dir: &Path,
    guard: &ExtractionGuard,
) -> Result<()> {
    let mut cabinet = cab::Cabinet::new(reader).context("Failed to parse CAB archive")?;

    // Collect file names first (cab crate requires sequential access per folder).
    // Cap at 200k entries to prevent OOM from malformed CAB headers.
    let file_names: Vec<String> = cabinet
        .folder_entries()
        .flat_map(|folder| folder.file_entries().map(|f| f.name().to_string()))
        .take(200_000)
        .collect();

    for name in &file_names {
        if !guard.check_file_count() {
            anyhow::bail!("Exceeded maximum file count");
        }

        let Some(out_path) = sanitize_entry_path(name, dest_dir) else {
            guard.add_hostile_reason(HostileArchiveReason::PathTraversal(name.clone()));
            continue;
        };
        // CAB entries are always files.
        let out_path = guard.claim_output_path(out_path);

        let mut reader = match cabinet.read_file(name) {
            Ok(reader) => reader,
            Err(error) => {
                guard.add_extraction_note(format!("CAB entry {name} could not be opened: {error}"));
                continue;
            }
        };

        // Read into a size-limited buffer; check cancellation every 64 KiB.
        // A corrupt CFDATA checksum may be reported only after earlier blocks
        // have already yielded useful bytes. Keep that prefix for child
        // analysis and report the damaged tail instead of discarding the file.
        let mut buf = Vec::new();
        let mut read_error: Option<std::io::Error> = None;
        let limited_hit;
        {
            let mut limited = LimitedReader::new(&mut reader, MAX_FILE_SIZE);
            let mut chunk = [0u8; 65536];
            loop {
                if guard.is_cancelled() {
                    anyhow::bail!("cancelled");
                }
                match limited.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(error) => {
                        read_error = Some(error);
                        break;
                    }
                }
            }
            limited_hit = limited.is_limited();
        }
        if limited_hit {
            guard.add_hostile_reason(HostileArchiveReason::ExcessiveFileSize {
                file: name.clone(),
                size: MAX_FILE_SIZE,
            });
            continue;
        }
        if let Some(error) = read_error {
            guard.add_extraction_note(format!("CAB entry {name} is partial: {error}"));
            if buf.is_empty() {
                continue;
            }
        }

        if !guard.check_bytes(buf.len() as u64, name) {
            anyhow::bail!("Exceeded maximum total extraction size");
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut out_file =
            File::create(&out_path).with_context(|| format!("Failed to create {out_path:?}"))?;
        out_file.write_all(&buf)?;
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod cab_partial_member_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
