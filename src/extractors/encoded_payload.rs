//! Encoded Payload Extractor
//!
//! Extracts encoded payloads from files using stng for detection, handles
//! compression/decompression, and writes decoded payloads to temp files for analysis.
//!
//! **Division of Responsibilities:**
//! - **stng**: Detects and decodes all encoding types (base64, hex, URL, XOR, etc.)
//! - **cleave**: Handles compression (zlib/gzip), nested encoding, and payload classification

use crate::analyzers::FileType;
use crate::types::ExtractedPayload;
use rayon::prelude::*;
use std::collections::HashMap;

/// Maximum recursion depth for nested encoding
const MAX_RECURSION_DEPTH: usize = 3;
/// Minimum decoded payload length to consider (24 bytes)
const MIN_PAYLOAD_LENGTH: usize = 24;

/// From this many decoded strings, a file's are put through the nesting
/// pipeline side by side. Fewer are done sooner in turn than handed out.
pub(crate) const PARALLEL_MIN_STRINGS: usize = 256;

/// Encoding methods from stng that represent decoded content
const DECODED_METHODS: &[stng::StringMethod] = &[
    stng::StringMethod::Base64Decode,
    stng::StringMethod::Base64ObfuscatedDecode,
    stng::StringMethod::HexDecode,
    stng::StringMethod::UrlDecode,
    stng::StringMethod::UnicodeEscapeDecode,
    stng::StringMethod::Base32Decode,
    stng::StringMethod::Base85Decode,
    stng::StringMethod::XorDecode,
];

/// Map stng StringMethod to encoding name for meta tags and encoding chains
fn method_to_encoding_name(method: stng::StringMethod) -> &'static str {
    match method {
        stng::StringMethod::Base64Decode | stng::StringMethod::Base64ObfuscatedDecode => "base64",
        stng::StringMethod::HexDecode => "hex",
        stng::StringMethod::UrlDecode => "url",
        stng::StringMethod::UnicodeEscapeDecode => "unicode-escape",
        stng::StringMethod::Base32Decode => "base32",
        stng::StringMethod::Base85Decode => "base85",
        stng::StringMethod::XorDecode => "xor",
        stng::StringMethod::Utf16LeDecode => "utf16le",
        stng::StringMethod::Utf16BeDecode => "utf16be",
        _ => "unknown",
    }
}

/// Check if a string is a valid base64 candidate (for nested detection)
/// Uses MIN_PAYLOAD_LENGTH (24 bytes) for nested detection
#[must_use]
pub(crate) fn is_base64_candidate(s: &str) -> bool {
    // Check minimum length (lower threshold for nested detection)
    if s.len() < MIN_PAYLOAD_LENGTH {
        return false;
    }

    // Length should be multiple of 4 (with padding) — check early to skip char validation
    if !s.len().is_multiple_of(4) {
        return false;
    }

    // Check valid base64 characters using direct byte checks (no HashSet allocation)
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return false;
    }

    // Check padding (max 2 '=' at end)
    s.bytes().rev().take_while(|&b| b == b'=').count() <= 2
}

/// Check if a string is hex-encoded (for nested detection)
fn is_hex_string(s: &str) -> bool {
    // Must be at least 48 chars (24 bytes when decoded) and all hex digits
    s.len() >= 48 && s.len().is_multiple_of(2) && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Decode hex string (for nested detection)
fn decode_hex_string(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }

    let mut decoded = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte_str = &s[i..i + 2];
        if let Ok(byte) = u8::from_str_radix(byte_str, 16) {
            decoded.push(byte);
        } else {
            return None;
        }
    }

    Some(decoded)
}

/// Maximum size for decompressed payloads to prevent decompression bombs
const MAX_DECOMPRESSED_SIZE: usize = 50 * 1024 * 1024; // 50 MB

/// Decompress data if it's compressed, returns (decompressed_bytes, compression_type)
fn decompress_if_compressed(data: &[u8]) -> Option<(Vec<u8>, String)> {
    use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
    use std::io::Read;

    let is_zlib_header = data.get(..6).is_some_and(|head| {
        let (cmf, flg) = (head[0], head[1]);
        (cmf & 0x0f) == 8
            && (cmf >> 4) <= 7
            && (flg & 0x20) == 0
            && (u16::from(cmf) * 256 + u16::from(flg)).is_multiple_of(31)
    });

    if is_zlib_header {
        let decoder = ZlibDecoder::new(data);
        let mut decompressed = Vec::with_capacity(data.len() * 4);

        match decoder
            .take(MAX_DECOMPRESSED_SIZE as u64)
            .read_to_end(&mut decompressed)
        {
            Ok(_) if !decompressed.is_empty() && decompressed.len() < MAX_DECOMPRESSED_SIZE => {
                Some((decompressed, "zlib".to_string()))
            }
            _ => None,
        }
    } else if matches!(data, [0x1f, 0x8b, _, ..]) {
        let decoder = GzDecoder::new(data);
        let mut decompressed = Vec::with_capacity(data.len() * 4);

        match decoder
            .take(MAX_DECOMPRESSED_SIZE as u64)
            .read_to_end(&mut decompressed)
        {
            Ok(_) if !decompressed.is_empty() && decompressed.len() < MAX_DECOMPRESSED_SIZE => {
                Some((decompressed, "gzip".to_string()))
            }
            _ => None,
        }
    } else if filefacts::may_be_raw_deflate(data)
        && filefacts::FileId::from_bytes(data).file_type() == filefacts::FileType::Deflate
    {
        let decoder = DeflateDecoder::new(data);
        let mut decompressed = Vec::with_capacity(data.len() * 4);

        match decoder
            .take(MAX_DECOMPRESSED_SIZE as u64)
            .read_to_end(&mut decompressed)
        {
            Ok(_) if !decompressed.is_empty() && decompressed.len() < MAX_DECOMPRESSED_SIZE => {
                Some((decompressed, "deflate".to_string()))
            }
            _ => None,
        }
    } else {
        None
    }
}

/// Decode base64 string, checking for and decompressing zlib or gzip if present
/// Returns the decoded data and the compression algorithm used (if any)
/// NOTE: This is kept for nested decoding only. Initial base64 detection uses stng.
#[must_use]
pub(crate) fn decode_base64(encoded: &str) -> Option<(Vec<u8>, Option<String>)> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    // Strip whitespace before decoding
    let cleaned: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();

    // Try base64 decode
    let decoded = STANDARD.decode(&cleaned).ok()?;

    // Check for compression using helper function
    if let Some((decompressed, comp_type)) = decompress_if_compressed(&decoded) {
        return Some((decompressed, Some(comp_type)));
    }

    Some((decoded, None))
}

/// Generate a preview string (first 40 chars, printable only)
#[must_use]
pub(crate) fn generate_preview(data: &[u8]) -> String {
    // Check if data is printable ASCII
    let is_printable = data.iter().take(40).all(|&b| {
        b.is_ascii_alphanumeric()
            || b.is_ascii_punctuation()
            || b == b' '
            || b == b'\n'
            || b == b'\r'
            || b == b'\t'
    });

    if !is_printable {
        return "<binary data>".to_string();
    }

    // Take first 40 bytes and convert to string
    let preview_len = data.len().min(40);
    let preview = String::from_utf8_lossy(&data[..preview_len]);

    // Replace newlines with spaces for display
    preview.replace('\n', " ").replace('\r', "")
}

/// Alphabet compatibility alone does not establish another encoding layer:
/// hashes and identifiers also decode as base64/hex, usually into opaque bytes.
/// Keep the already decoded text unless the candidate has readable content or
/// a recognized binary header. Header detection is bounded and uses no filename
/// or heuristic classification. Successful decompression is checked separately.
fn supports_nested_encoding(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    if std::str::from_utf8(data).is_ok_and(|text| {
        text.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    }) {
        return true;
    }
    if filefacts::fileid::detect_content(&data[..data.len().min(4096)]).is_some() {
        return true;
    }
    data.len() >= 32
        && data.len() <= 16 * 1024 * 1024
        && filefacts::detect_encoded_payload(data).is_some()
}

/// Recursively decompress and check for nested encodings
/// This handles compression + nested base64/hex that stng doesn't process
pub(crate) fn decompress_and_nest(
    data: &[u8],
    mut chain: Vec<String>,
    depth: usize,
) -> (Vec<u8>, Vec<String>) {
    if depth >= MAX_RECURSION_DEPTH {
        return (data.to_vec(), chain);
    }

    // Check for compression (cleave-specific: stng doesn't decompress)
    if let Some((decompressed, comp_type)) = decompress_if_compressed(data) {
        chain.push(comp_type);
        // Recursively check decompressed data
        return decompress_and_nest(&decompressed, chain, depth + 1);
    }

    // Check if data contains additional encoding
    if let Ok(text) = std::str::from_utf8(data) {
        let text = text.trim();

        // Check for additional base64 (nested). `is_base64_candidate` already
        // enforces the MIN_PAYLOAD_LENGTH floor.
        if is_base64_candidate(text)
            && let Some((decoded, compression)) = decode_base64(text)
            && (compression.is_some() || supports_nested_encoding(&decoded))
        {
            chain.push("base64".to_string());
            if let Some(comp_type) = compression {
                chain.push(comp_type);
            }
            return decompress_and_nest(&decoded, chain, depth + 1);
        }

        // Check for additional hex (nested). `is_hex_string` already enforces
        // the 48-char floor.
        if is_hex_string(text)
            && let Some(decoded) = decode_hex_string(text)
            && supports_nested_encoding(&decoded)
        {
            chain.push("hex".to_string());
            return decompress_and_nest(&decoded, chain, depth + 1);
        }
    }

    // Check for repeating-XOR or single-byte ADD/SUB obfuscation inside a
    // decoded base64/hex/decompressed payload (fast entropy/autocorr gated).
    if data.len() >= 32
        && data.len() <= 16 * 1024 * 1024
        && let Some(payload) = filefacts::detect_encoded_payload(data)
    {
        let decoded = payload.decode(data);
        if !decoded.is_empty() {
            chain.push(payload.transform().label().to_string());
            return decompress_and_nest(&decoded, chain, depth + 1);
        }
    }

    (data.to_vec(), chain)
}

/// Extract all encoded payloads from stng-extracted strings
/// stng_strings should be the result of calling stng::extract_strings_with_options() once
pub(crate) fn extract_encoded_payloads(
    stng_strings: &[stng::ExtractedString],
) -> Vec<ExtractedPayload> {
    // Filter for decoded strings from ANY encoding method. stng can decode one
    // blob twice (its obfuscation pass at the enclosing line, its plain pass
    // at the literal); that is one payload, located at the literal.
    let mut decoded_strings: Vec<&stng::ExtractedString> = Vec::new();
    let mut seen: HashMap<(&str, &str), usize> = HashMap::new();
    for s in stng_strings
        .iter()
        .filter(|s| DECODED_METHODS.contains(&s.method))
        .filter(|s| s.value.len() >= MIN_PAYLOAD_LENGTH)
    {
        let key = (method_to_encoding_name(s.method), s.value.as_str());
        match seen.get(&key) {
            Some(&i) => {
                if let Some(kept) = decoded_strings.get_mut(i)
                    && kept.method == stng::StringMethod::Base64ObfuscatedDecode
                {
                    *kept = s;
                }
            }
            None => {
                seen.insert(key, decoded_strings.len());
                decoded_strings.push(s);
            }
        }
    }

    tracing::trace!(
        "Processing {} total strings from stng, {} decoded strings, {} meet size threshold",
        stng_strings.len(),
        stng_strings
            .iter()
            .filter(|s| DECODED_METHODS.contains(&s.method))
            .count(),
        decoded_strings.len()
    );

    // Each decoded string goes through the compression/nesting pipeline on
    // its own, so a file with many of them runs them side by side: a 22 MiB
    // bundle's 3,300 took a second of its analysis one after another. The
    // payloads keep the order of their strings.
    let payloads = if decoded_strings.len() >= PARALLEL_MIN_STRINGS
        && crate::rayon_nest::inner_work_parallel()
    {
        decoded_strings
            .par_iter()
            .filter_map(|decoded_str| process_decoded_string(decoded_str))
            .collect()
    } else {
        decoded_strings
            .into_iter()
            .filter_map(process_decoded_string)
            .collect()
    };

    // NOTE: We used to manually scan RawScan strings for base64 patterns here,
    // but stng now handles all base64 detection and decoding automatically,
    // including base64 embedded in code like: exec(base64.b64decode('...'))
    // This redundant scanning was causing major performance issues on large files.

    payloads
}

/// A payload unpack recovered, as one decoded layer named `encoding`.
fn unpacked(
    data: Vec<u8>,
    encoding: &str,
    detected_type: FileType,
    offset: usize,
) -> ExtractedPayload {
    ExtractedPayload {
        preview: generate_preview(&data),
        data,
        encoding_chain: vec![encoding.to_string()],
        detected_type,
        original_offset: offset,
    }
}

/// Contiguous Base64 PE images embedded in media bytes; the caller limits
/// this search to media files.
pub(crate) fn extract_media_base64_pes(data: &[u8]) -> Vec<ExtractedPayload> {
    unpack::media_pe::base64_pes(data)
        .into_iter()
        .map(|image| unpacked(image.data, "media-base64-pe", FileType::Pe, image.offset))
        .collect()
}

/// Single-byte-XOR PE images inside media bytes.
pub(crate) fn extract_media_xor_pes(data: &[u8]) -> Vec<ExtractedPayload> {
    unpack::media_pe::xor_pes(data)
        .into_iter()
        .map(|image| unpacked(image.data, "media-xor-pe", FileType::Pe, image.offset))
        .collect()
}

/// ZIP, PE and ELF attachments of a MIME message.
pub(crate) fn extract_mime_attachments(data: &[u8]) -> Vec<ExtractedPayload> {
    unpack::mime::attachments(data)
        .into_iter()
        .map(|attachment| {
            let detected_type = match attachment.format {
                unpack::mime::Format::Zip => FileType::Zip,
                unpack::mime::Format::Pe => FileType::Pe,
                unpack::mime::Format::Elf => FileType::Elf,
            };
            unpacked(
                attachment.data,
                "mime-base64",
                detected_type,
                attachment.offset,
            )
        })
        .collect()
}

/// The next stage a PowerShell or VBScript nibble table rebuilds, when it is
/// readable or a recognized format.
pub(crate) fn extract_nibble_table_payloads(data: &[u8]) -> Vec<ExtractedPayload> {
    unpack::nibble_table::recover(data)
        .filter(|table| supports_nested_encoding(&table.data))
        .map(|table| {
            let detected_type = super::language_file_type(table.language);
            unpacked(table.data, "nibble-table", detected_type, table.offset)
        })
        .into_iter()
        .collect()
}

/// PE images a binary carries under a single-byte XOR key, such as a dropper's
/// payload in a resource or its overlay. stng's XOR scan decodes their DOS
/// stub text, so the byte search runs only from just before a decoded stub:
/// files without one cost nothing. An image at offset 0 is the whole file,
/// which [`xor_encoded_pe`] already decodes.
#[must_use]
pub(crate) fn xor_embedded_pes(
    data: &[u8],
    strings: &[stng::ExtractedString],
) -> Vec<ExtractedPayload> {
    /// How far before its stub text a DOS header starts; linkers put the
    /// text at 0x4e.
    const STUB_LEAD: usize = 0x80;
    let mut out: Vec<ExtractedPayload> = Vec::new();
    let stubs = strings
        .iter()
        .filter(|s| {
            s.method == stng::StringMethod::XorDecode
                && s.value.contains("This program cannot be run in DOS mode")
        })
        .filter_map(|s| usize::try_from(s.data_offset).ok())
        .take(8);
    for stub in stubs {
        let from = stub.saturating_sub(STUB_LEAD);
        // A stub inside an image already decoded is that image's own.
        if out
            .iter()
            .any(|p| (p.original_offset..p.original_offset + p.data.len()).contains(&stub))
        {
            continue;
        }
        let Some(tail) = data.get(from..) else {
            continue;
        };
        // Only an image starting ahead of this stub owns it.
        for image in unpack::media_pe::xor_pes(tail)
            .into_iter()
            .filter(|image| image.offset < stub - from)
        {
            let offset = from + image.offset;
            if offset == 0 || out.iter().any(|p| p.original_offset == offset) {
                continue;
            }
            out.push(ExtractedPayload {
                preview: generate_preview(&image.data),
                data: image.data,
                encoding_chain: vec!["xor".to_string()],
                detected_type: FileType::Pe,
                original_offset: offset,
            });
        }
    }
    out
}

/// A whole file that is a PE under a repeating XOR key: a dropper's payload
/// shipped as opaque bytes. filefacts recovered the key while identifying the
/// file, so this only decodes, and the image joins the other decoded payloads.
/// The image is binary, so the text nesting in [`decompress_and_nest`] has
/// nothing to add.
#[cfg(test)]
#[must_use]
pub(crate) fn xor_encoded_pe(fileid: &filefacts::FileId, data: &[u8]) -> Option<ExtractedPayload> {
    let key = fileid.xor_pe_key()?;
    let image_offset = key.pe_offset();
    let image = key.decode(data).get(image_offset..)?.to_vec();
    Some(ExtractedPayload {
        preview: generate_preview(&image),
        data: image,
        encoding_chain: vec!["xor".to_string()],
        detected_type: FileType::Pe,
        original_offset: image_offset,
    })
}

/// A whole file (or short-prefixed blob) that decodes under a repeating XOR
/// or single-byte ADD/SUB key to any recognized executable, archive, or script
/// format. `filefacts` recovered the key and target [`FileType`] during
/// identification, so this decodes the payload once and hands it to leaf
/// analysis.
#[must_use]
pub(crate) fn xor_encoded_payload(
    fileid: &filefacts::FileId,
    data: &[u8],
) -> Option<ExtractedPayload> {
    let payload = fileid.xor_payload()?;
    let decoded = payload.decode(data);
    if decoded.is_empty() {
        return None;
    }
    Some(ExtractedPayload {
        preview: generate_preview(&decoded),
        data: decoded,
        encoding_chain: vec![payload.transform().label().to_string()],
        detected_type: payload.file_type(),
        original_offset: payload.offset(),
    })
}

/// Try decoding `cleaned` bytes as standard or URL-safe Base64 (with or without
/// padding), then decompress/nest and check whether the result identifies as a
/// concrete non-generic [`FileType`].
fn decode_whole_base64_typed(
    cleaned: &[u8],
    saw_url: bool,
    pad_count: usize,
    initial_chain: Vec<String>,
) -> Option<ExtractedPayload> {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    };

    let decoded = match (saw_url, pad_count > 0) {
        (false, true) => STANDARD.decode(cleaned).ok()?,
        (false, false) => STANDARD_NO_PAD.decode(cleaned).ok()?,
        (true, true) => URL_SAFE.decode(cleaned).ok()?,
        (true, false) => URL_SAFE_NO_PAD.decode(cleaned).ok()?,
    };
    if decoded.len() < MIN_PAYLOAD_LENGTH {
        return None;
    }

    let (final_bytes, final_chain) = decompress_and_nest(&decoded, initial_chain, 0);
    let detected_type =
        filefacts::FileId::from_path_and_bytes(std::path::Path::new(""), &final_bytes).file_type();
    if matches!(
        detected_type,
        FileType::Unknown | FileType::Text | FileType::Data
    ) {
        return None;
    }

    Some(ExtractedPayload {
        preview: generate_preview(&final_bytes),
        data: final_bytes,
        encoding_chain: final_chain,
        detected_type,
        original_offset: 0,
    })
}

/// A whole file whose entire non-whitespace body is valid hex, standard/URL-safe
/// Base64, or reversed Base64 decoding (optionally after decompression/nesting)
/// into a recognized executable, archive, or script format.
///
/// Standalone encoded blobs without a carrier extension type as `Unknown` or
/// `Text`, so the source analyzers' `embedded_code_detector` never runs on them
/// and `stng`'s untyped string decodes are skipped by `process_encoded_payloads`.
/// Recovering and typing the decoded payload here hands it to leaf analysis just
/// like [`xor_encoded_payload`].
#[must_use]
pub(crate) fn whole_file_encoded_payload(data: &[u8]) -> Option<ExtractedPayload> {
    const MAX_WHOLE_FILE_ENCODED_BYTES: usize = 16 * 1024 * 1024;
    if data.len() < MIN_PAYLOAD_LENGTH || data.len() > MAX_WHOLE_FILE_ENCODED_BYTES {
        return None;
    }

    let mut cleaned = Vec::with_capacity(data.len());
    let mut all_hex = true;
    let mut saw_std = false;
    let mut saw_url = false;
    let mut pad_count = 0usize;
    let mut leading_pad_count = 0usize;
    let mut seen_non_pad = false;
    let mut pad_in_middle = false;
    for &b in data {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if !b.is_ascii_hexdigit() {
            all_hex = false;
        }
        if b == b'=' {
            if !seen_non_pad {
                leading_pad_count += 1;
            } else {
                pad_count += 1;
            }
            cleaned.push(b);
            continue;
        }
        if pad_count > 0 {
            pad_in_middle = true;
        }
        seen_non_pad = true;
        if b.is_ascii_alphanumeric() {
            cleaned.push(b);
        } else if matches!(b, b'+' | b'/') {
            saw_std = true;
            cleaned.push(b);
        } else if matches!(b, b'-' | b'_') {
            saw_url = true;
            cleaned.push(b);
        } else {
            return None;
        }
    }

    // 1. Whole-file hex (subset of Base64 alphabet, so test hex first and keep
    //    only if the decoded bytes identify as a concrete recognized format).
    if all_hex
        && cleaned.len() >= MIN_PAYLOAD_LENGTH * 2
        && cleaned.len().is_multiple_of(2)
        && let Ok(hex_str) = std::str::from_utf8(&cleaned)
        && let Some(decoded) = decode_hex_string(hex_str)
    {
        let (final_bytes, final_chain) = decompress_and_nest(&decoded, vec!["hex".to_string()], 0);
        let detected_type =
            filefacts::FileId::from_path_and_bytes(std::path::Path::new(""), &final_bytes)
                .file_type();
        if !matches!(
            detected_type,
            FileType::Unknown | FileType::Text | FileType::Data
        ) {
            return Some(ExtractedPayload {
                preview: generate_preview(&final_bytes),
                data: final_bytes,
                encoding_chain: final_chain,
                detected_type,
                original_offset: 0,
            });
        }
    }

    if (saw_std && saw_url)
        || pad_in_middle
        || cleaned.len() < MIN_PAYLOAD_LENGTH
        || cleaned.len() % 4 == 1
    {
        return None;
    }

    // 2. Normal standard or URL-safe Base64 (padding only at the end).
    if leading_pad_count == 0
        && pad_count <= 2
        && let Some(payload) =
            decode_whole_base64_typed(&cleaned, saw_url, pad_count, vec!["base64".to_string()])
    {
        return Some(payload);
    }

    // 3. Reversed Base64 (`rev | base64 -d`, padding only at the start).
    if pad_count == 0 && leading_pad_count <= 2 {
        let reversed: Vec<u8> = cleaned.iter().rev().copied().collect();
        if let Some(payload) = decode_whole_base64_typed(
            &reversed,
            saw_url,
            leading_pad_count,
            vec!["reversed".to_string(), "base64".to_string()],
        ) {
            return Some(payload);
        }
    }

    None
}

/// Unfold RFC 5545 (iCalendar) / RFC 6350 (vCard) continuation lines via
/// `unpack::rfc5545` when the document actually contains line folds.
#[must_use]
pub(crate) fn rfc5545_unfolded(file_type: FileType, data: &[u8]) -> Option<ExtractedPayload> {
    let unfolded = unpack::rfc5545::unfold(data)?;
    Some(ExtractedPayload {
        preview: generate_preview(&unfolded.data),
        data: unfolded.data,
        encoding_chain: vec!["rfc5545-unfold".to_string()],
        detected_type: file_type,
        original_offset: 0,
    })
}

/// Extract inline `<script>` JavaScript blocks from macOS `.pkg` `Distribution`
/// XML documents via `unpack::pkg_distribution`.
#[must_use]
pub(crate) fn pkg_distribution_scripts(data: &[u8]) -> Vec<ExtractedPayload> {
    unpack::pkg_distribution::extract(data)
        .into_iter()
        .map(|block| ExtractedPayload {
            preview: generate_preview(&block.data),
            data: block.data,
            encoding_chain: vec!["pkg-distribution-script".to_string()],
            detected_type: FileType::JavaScript,
            original_offset: block.offset,
        })
        .collect()
}

/// Maximum trailing binary overlay size inspected for XOR/ADD payload recovery.
const MAX_OVERLAY_DECODE_BYTES: usize = 16 * 1024 * 1024;

/// Inspect a PE/ELF/Mach-O binary's trailing overlay (reported by `filefacts`)
/// for a repeating-XOR or single-byte ADD/SUB concealed executable, archive, or
/// script. Runs in 0 ns when no overlay is present.
#[must_use]
pub(crate) fn binary_overlay_encoded_payload(
    parsed: &filefacts::ParsedFile<'_>,
    data: &[u8],
) -> Option<ExtractedPayload> {
    let metrics = parsed.metrics();
    let (start, size) = if let (Some(off), Some(sz)) = (
        metrics.get("pe.overlay_offset"),
        metrics.get("pe.overlay_size"),
    ) {
        (off as usize, sz as usize)
    } else {
        let sz = metrics.get("binary.overlay_size")? as usize;
        (data.len().checked_sub(sz)?, sz)
    };
    if !(64..=MAX_OVERLAY_DECODE_BYTES).contains(&size) {
        return None;
    }
    let overlay = data.get(start..start.checked_add(size)?)?;
    let payload = filefacts::detect_encoded_payload(overlay)?;
    let decoded = payload.decode(overlay);
    if decoded.is_empty() {
        return None;
    }
    Some(ExtractedPayload {
        preview: generate_preview(&decoded),
        data: decoded,
        encoding_chain: vec![
            "overlay".to_string(),
            payload.transform().label().to_string(),
        ],
        detected_type: payload.file_type(),
        original_offset: start.saturating_add(payload.offset()),
    })
}

/// Bytes of one chat template analyzed; real templates are a few KiB.
const MAX_GGUF_TEMPLATE: u64 = 1 << 20;
/// Chat templates analyzed per model.
const MAX_GGUF_TEMPLATES: usize = 8;
/// Bytes of one other metadata string analyzed, enough for a payload
/// base64-encoded into a description field.
const MAX_GGUF_METADATA: u64 = 16 << 20;
/// Other metadata strings analyzed per model.
const MAX_GGUF_METADATA_STRINGS: usize = 8;

/// A GGUF model's chat templates and the bytes past its last tensor, at the
/// offsets filefacts recorded. Each is analyzed as a file of its own, so a
/// template is read as the text it is and the trailing bytes as whatever
/// they identify as: a program, or a raw deflate stream that inflates like
/// any other compressed file. The tensor data is never touched.
pub(crate) fn gguf_layers(
    parsed: &filefacts::ParsedFile<'_>,
    data: &[u8],
) -> Vec<ExtractedPayload> {
    let values = parsed.values();
    let slice = |offset: u64, length: u64| {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(length).ok()?)?;
        Some((start, data.get(start..end)?))
    };
    let all_templates = values
        .get("gguf.chat_templates")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    // Always evaluate the primary `tokenizer.chat_template` key ahead of
    // secondary `tokenizer.chat_template.*` entries so stuffing 8 dummy
    // named templates cannot evict the active one under `MAX_GGUF_TEMPLATES`.
    let primary = all_templates
        .iter()
        .filter(|t| t["key"].as_str() == Some("tokenizer.chat_template"));
    let secondary = all_templates
        .iter()
        .filter(|t| t["key"].as_str() != Some("tokenizer.chat_template"));
    let mut layers: Vec<ExtractedPayload> = primary
        .chain(secondary)
        .take(MAX_GGUF_TEMPLATES)
        .filter_map(|t| {
            slice(
                t["offset"].as_u64()?,
                t["length"].as_u64()?.min(MAX_GGUF_TEMPLATE),
            )
        })
        .map(|(offset, bytes)| {
            unpacked(bytes.to_vec(), "gguf-chat-template", FileType::Text, offset)
        })
        .collect();
    // Long strings in fields no runtime reads, such as a description, can
    // carry a script or an encoded executable for a template to extract.
    layers.extend(
        values
            .get("gguf.metadata_strings")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .take(MAX_GGUF_METADATA_STRINGS)
            .filter_map(|s| {
                let (offset, bytes) = slice(
                    s["offset"].as_u64()?,
                    s["length"].as_u64()?.min(MAX_GGUF_METADATA),
                )?;
                let name = gguf_metadata_name(s["key"].as_str()?);
                Some((offset, bytes, name))
            })
            .flat_map(|(offset, bytes, name)| {
                // An executable base64- or XOR-encoded whole into the field is
                // one run no string pass splits out; recover it as images are.
                let images = unpack::media_pe::base64_pes(bytes)
                    .into_iter()
                    .map(|image| (image, "media-base64-pe"))
                    .chain(
                        unpack::media_pe::xor_pes(bytes)
                            .into_iter()
                            .map(|image| (image, "media-xor-pe")),
                    )
                    .map(move |(image, encoding)| {
                        unpacked(image.data, encoding, FileType::Pe, offset + image.offset)
                    });
                std::iter::once(gguf_layer(bytes, "gguf-metadata", offset, &name)).chain(images)
            }),
    );
    // Zero padding after the last tensor is a writer's alignment, not data.
    if parsed
        .metrics()
        .get("gguf.trailing_nonzero_bytes")
        .is_some()
        && let Some(end) = values
            .get("gguf.data_end")
            .and_then(serde_json::Value::as_u64)
        && let Some((offset, tail)) = slice(end, (data.len() as u64).saturating_sub(end))
    {
        let tail = &tail[..tail.len().min(MAX_DECOMPRESSED_SIZE)];
        layers.push(gguf_layer(tail, "gguf-trailing-data", offset, ""));
    }
    layers
}

/// Bytes of a GGUF header that rules read. A header is the metadata table
/// and the tensor index, a few MiB even with a large vocabulary.
const MAX_GGUF_HEADER: usize = 64 << 20;

/// What rules may read of a GGUF model: everything before
/// `gguf.data_offset`, at most [`MAX_GGUF_HEADER`]. Past it are the weights.
pub(crate) fn gguf_header<'a>(
    parsed: Option<&filefacts::ParsedFile<'_>>,
    data: &'a [u8],
) -> &'a [u8] {
    let end = parsed
        .and_then(|p| p.values().get("gguf.data_offset")?.as_u64())
        .and_then(|offset| usize::try_from(offset).ok())
        .map_or(MAX_GGUF_HEADER, |offset| offset.min(MAX_GGUF_HEADER));
    &data[..end.min(data.len())]
}

/// The name Hugging Face repositories give a chat template on disk. A
/// template is plain text, which content alone does not type.
pub(crate) const GGUF_TEMPLATE_NAME: &str = "chat_template.jinja";

/// The name ending a metadata string's layer is analyzed under: text, and
/// recognizably a model's metadata to rules that read the name.
pub(crate) const GGUF_METADATA_SUFFIX: &str = "gguf-metadata.txt";

/// The name a metadata string's layer is typed under: its key, kept to a
/// filename's safe characters, as text. A binary value still types by its
/// magic; prose or base64 would otherwise stay unidentified and unanalyzed.
pub(crate) fn gguf_metadata_name(key: &str) -> String {
    let stem: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    format!("{}.txt", stem.trim_start_matches('.'))
}

/// One model layer, typed as a file called `file_name` would be.
fn gguf_layer(bytes: &[u8], encoding: &str, offset: usize, file_name: &str) -> ExtractedPayload {
    let file_type =
        filefacts::FileId::from_path_and_bytes(std::path::Path::new(file_name), bytes).file_type();
    unpacked(bytes.to_vec(), encoding, file_type, offset)
}

/// Extract decoded `chat_template` / `system_prompt` / `default_system_prompt`
/// string(s) from a JSON model configuration (`tokenizer_config.json`,
/// `chat_template.json`, `genai_config.json`, LM Studio / Jan presets) as text
/// leaves so JSON `\uXXXX` escapes are normalized before rule evaluation and
/// oversized `added_tokens_decoder` maps cannot hide the template.
pub(crate) fn json_chat_templates(data: &[u8]) -> Vec<ExtractedPayload> {
    const MAX_JSON_CONFIG: usize = 4 << 20;
    if data.len() > MAX_JSON_CONFIG
        || (memchr::memmem::find(data, b"chat_template").is_none()
            && memchr::memmem::find(data, b"system_prompt").is_none())
    {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) else {
        return Vec::new();
    };
    let Some(root) = val.as_object() else {
        return Vec::new();
    };
    let offset = memchr::memmem::find(data, b"\"chat_template\"")
        .or_else(|| memchr::memmem::find(data, b"\"default_system_prompt\""))
        .or_else(|| memchr::memmem::find(data, b"\"system_prompt\""))
        .unwrap_or(0);
    let mut out = Vec::new();
    let push_prompt = |s: &str, out: &mut Vec<ExtractedPayload>| {
        if !s.is_empty() && out.len() < MAX_GGUF_TEMPLATES {
            let bytes = &s.as_bytes()[..s.len().min(MAX_GGUF_TEMPLATE as usize)];
            out.push(unpacked(
                bytes.to_vec(),
                "json-chat-template",
                FileType::Text,
                offset,
            ));
        }
    };
    let collect_from = |obj: &serde_json::Map<String, serde_json::Value>,
                        out: &mut Vec<ExtractedPayload>| {
        for key in ["chat_template", "default_system_prompt", "system_prompt"] {
            match obj.get(key) {
                Some(serde_json::Value::String(s)) => push_prompt(s, out),
                Some(serde_json::Value::Array(items)) if key == "chat_template" => {
                    for item in items.iter().take(MAX_GGUF_TEMPLATES) {
                        if let Some(s) = item.get("template").and_then(serde_json::Value::as_str) {
                            push_prompt(s, out);
                        }
                    }
                }
                _ => {}
            }
        }
    };
    collect_from(root, &mut out);
    // Also inspect one-level-nested objects (e.g. `{"tokenizer": {"chat_template": ...}}`).
    for nested in root.values() {
        if out.len() >= MAX_GGUF_TEMPLATES {
            break;
        }
        if let Some(obj) = nested.as_object() {
            collect_from(obj, &mut out);
        }
    }
    out
}

/// Extract the `__metadata__` JSON object (and any embedded `chat_template`
/// string within it) from a Hugging Face `.safetensors` header without
/// scanning the model weights.
pub(crate) fn safetensors_layers(data: &[u8]) -> Vec<ExtractedPayload> {
    const MAX_SAFETENSORS_HEADER: usize = 16 << 20;
    let Some(header_len) = data
        .get(..8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_le_bytes)
        .and_then(|n| usize::try_from(n).ok())
    else {
        return Vec::new();
    };
    if !(2..=MAX_SAFETENSORS_HEADER).contains(&header_len) {
        return Vec::new();
    }
    let Some(header) = data.get(8..8 + header_len) else {
        return Vec::new();
    };
    if memchr::memmem::find(header, b"\"__metadata__\"").is_none() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(header) else {
        return Vec::new();
    };
    let Some(meta) = val
        .get("__metadata__")
        .and_then(serde_json::Value::as_object)
    else {
        return Vec::new();
    };
    if meta.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(serialized) = serde_json::to_vec(meta) {
        out.push(unpacked(
            serialized,
            "safetensors-metadata",
            FileType::Json,
            8,
        ));
    }
    for (k, v) in meta {
        if let Some(s) = v.as_str()
            && (k.contains("chat_template") || k.contains("system_prompt") || k.contains("prompt"))
            && !s.is_empty()
        {
            let bytes = &s.as_bytes()[..s.len().min(MAX_GGUF_TEMPLATE as usize)];
            out.push(unpacked(
                bytes.to_vec(),
                "safetensors-chat-template",
                FileType::Text,
                8,
            ));
        }
    }
    out
}

fn read_pb_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn decode_pb_kv(entry: &[u8]) -> Option<(&str, &str)> {
    let mut pos = 0;
    let mut key = None;
    let mut val = None;
    while pos < entry.len() {
        let tag = read_pb_varint(entry, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        if wire != 2 {
            return None;
        }
        let len = usize::try_from(read_pb_varint(entry, &mut pos)?).ok()?;
        let slice = entry.get(pos..pos.checked_add(len)?)?;
        pos += len;
        let s = std::str::from_utf8(slice).ok()?;
        match field {
            1 => key = Some(s),
            2 => val = Some(s),
            _ => {}
        }
    }
    Some((key?, val.unwrap_or("")))
}

/// Extract `metadata_props` (field 14) and `doc_string` (field 6) from an ONNX
/// `ModelProto` protobuf without scanning the `graph` (field 7) tensor weights.
pub(crate) fn onnx_layers(data: &[u8]) -> Vec<ExtractedPayload> {
    const MAX_ONNX_TOP_FIELDS: usize = 512;
    if data.len() < 4 || data.len() > 256 << 20 {
        return Vec::new();
    }
    let first_field = data[0] >> 3;
    let first_wire = data[0] & 0x7;
    if !(1..=15).contains(&first_field) || !matches!(first_wire, 0 | 2) {
        return Vec::new();
    }
    let mut pos = 0usize;
    let mut ir_version: Option<u64> = None;
    let mut saw_onnx_struct = false;
    let mut props: Vec<(usize, &str, &str)> = Vec::new();
    let mut doc_string: Option<(usize, &str)> = None;
    for _ in 0..MAX_ONNX_TOP_FIELDS {
        if pos >= data.len() {
            break;
        }
        let Some(tag) = read_pb_varint(data, &mut pos) else {
            return Vec::new();
        };
        let field = tag >> 3;
        let wire = tag & 0x7;
        if field == 0 || field > 64 {
            return Vec::new();
        }
        match wire {
            0 => {
                let Some(v) = read_pb_varint(data, &mut pos) else {
                    return Vec::new();
                };
                if field == 1 {
                    ir_version = Some(v);
                }
            }
            1 => {
                pos = match pos.checked_add(8) {
                    Some(n) if n <= data.len() => n,
                    _ => return Vec::new(),
                };
            }
            2 => {
                let Some(len) =
                    read_pb_varint(data, &mut pos).and_then(|n| usize::try_from(n).ok())
                else {
                    return Vec::new();
                };
                let start = pos;
                let Some(end) = pos.checked_add(len).filter(|&e| e <= data.len()) else {
                    return Vec::new();
                };
                pos = end;
                let slice = &data[start..end];
                match field {
                    2 | 7 | 8 => saw_onnx_struct = true,
                    6 => {
                        if let Ok(s) = std::str::from_utf8(slice)
                            && !s.is_empty()
                        {
                            doc_string = Some((start, s));
                        }
                    }
                    14 if props.len() < 64 => {
                        if let Some((k, v)) = decode_pb_kv(slice) {
                            props.push((start, k, v));
                        }
                    }
                    _ => {}
                }
            }
            5 => {
                pos = match pos.checked_add(4) {
                    Some(n) if n <= data.len() => n,
                    _ => return Vec::new(),
                };
            }
            _ => return Vec::new(),
        }
    }
    if !matches!(ir_version, Some(1..=30)) || !saw_onnx_struct || pos != data.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !props.is_empty() {
        let map: serde_json::Map<String, serde_json::Value> = props
            .iter()
            .map(|(_, k, v)| {
                (
                    (*k).to_string(),
                    serde_json::Value::String((*v).to_string()),
                )
            })
            .collect();
        if let Ok(serialized) = serde_json::to_vec(&map) {
            out.push(unpacked(
                serialized,
                "onnx-metadata",
                FileType::Json,
                props[0].0,
            ));
        }
    }
    for (off, k, v) in props {
        if out.len() > MAX_GGUF_TEMPLATES {
            break;
        }
        let kl = k.to_ascii_lowercase();
        if !v.is_empty() && (kl.contains("chat_template") || kl.contains("prompt")) {
            let bytes = &v.as_bytes()[..v.len().min(MAX_GGUF_TEMPLATE as usize)];
            out.push(unpacked(
                bytes.to_vec(),
                "onnx-chat-template",
                FileType::Text,
                off,
            ));
        }
    }
    if let Some((off, doc)) = doc_string
        && (doc.contains("messages") || doc.contains("<|im_start|>") || doc.contains("curl"))
    {
        let bytes = &doc.as_bytes()[..doc.len().min(MAX_GGUF_TEMPLATE as usize)];
        out.push(unpacked(
            bytes.to_vec(),
            "onnx-chat-template",
            FileType::Text,
            off,
        ));
    }
    out
}

/// Recover validated PE images from length-prefixed NRV2B-8 streams.
/// Compression is neutral; the decoded child receives ordinary analysis.
pub(crate) fn nrv8_encoded_pes(data: &[u8]) -> Vec<ExtractedPayload> {
    unpack::nrv8::recover(data)
        .into_iter()
        .map(|image| unpacked(image.data, "nrv2b-8", FileType::Pe, image.offset))
        .collect()
}

/// Reuse stng's located single-byte keys to recover whole universal Mach-O
/// images. No second section scan or key search; exact extents and slice
/// validation stay in stng. Bound both candidate work and retained bytes.
pub(crate) fn xor_encoded_machos(
    data: &[u8],
    strings: &[stng::ExtractedString],
) -> Vec<ExtractedPayload> {
    let mut out = Vec::new();
    let mut total = 0usize;
    for candidate in strings
        .iter()
        .filter(|s| {
            s.kind == Some(stng::StringKind::XorKey)
                && s.method == stng::StringMethod::XorDecode
                && s.value.len() == 4
                && s.value.starts_with("0x")
        })
        .take(8)
    {
        let Ok(offset) = usize::try_from(candidate.data_offset) else {
            continue;
        };
        if out
            .iter()
            .any(|p: &ExtractedPayload| p.original_offset == offset)
        {
            continue;
        }
        let Ok(key) = u8::from_str_radix(&candidate.value[2..], 16) else {
            continue;
        };
        let Some(tail) = data.get(offset..) else {
            continue;
        };
        let Some(image) = stng::decode_xor_fat_macho(tail, key) else {
            continue;
        };
        total += image.len();
        if total > 32 * 1024 * 1024 {
            break;
        }
        out.push(ExtractedPayload {
            preview: "Universal Mach-O image".to_string(),
            data: image,
            encoding_chain: vec!["xor".to_string()],
            detected_type: FileType::MachO,
            original_offset: offset,
        });
    }
    out
}

/// Check whether decoded bytes form a complete Apple XML property list.
fn looks_like_xml_plist(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let trimmed = text.trim();
    trimmed.starts_with('<')
        && trimmed.contains("<plist")
        && trimmed.contains("</plist>")
        && (trimmed.contains("<!DOCTYPE plist") || trimmed.contains("<dict>"))
}

/// Check whether decoded bytes form a Linux systemd unit file.
fn looks_like_systemd_service(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let trimmed = text.trim_start();
    (trimmed.starts_with("[Unit]") || trimmed.starts_with("[Service]"))
        && text.contains("[Service]")
        && (text.contains("ExecStart=") || text.contains("ExecStartPre="))
}

/// Check whether decoded bytes form a freedesktop `.desktop` entry.
fn looks_like_desktop_entry(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let trimmed = text.trim_start();
    trimmed.starts_with("[Desktop Entry]")
        && (text.contains("Exec=") || text.contains("Type=Application"))
}

/// Check whether decoded bytes form a Windows Scheduled Task XML document.
fn looks_like_windows_scheduled_task_xml(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let trimmed = text.trim();
    trimmed.starts_with('<')
        && trimmed.contains("<Task")
        && trimmed.contains("</Task>")
        && trimmed.contains("<Actions")
        && trimmed.contains("<Exec")
}

/// Classify a multi-line shebang script by its interpreter line.
fn shebang_script_type(data: &[u8]) -> Option<FileType> {
    let text = std::str::from_utf8(data).ok()?;
    let trimmed = text.trim_start();
    if !trimmed.starts_with("#!") {
        return None;
    }
    let (first_line, rest) = trimmed.split_once('\n')?;
    if rest.trim().len() < 12 {
        return None;
    }
    let line = first_line.to_ascii_lowercase();
    if line.contains("python") {
        Some(FileType::Python)
    } else if line.contains("perl") {
        Some(FileType::Perl)
    } else if line.contains("ruby") {
        Some(FileType::Ruby)
    } else if line.contains("/sh")
        || line.ends_with(" sh")
        || line.contains("bash")
        || line.contains("zsh")
        || line.contains("dash")
        || line.contains("ksh")
    {
        Some(FileType::Shell)
    } else {
        None
    }
}

/// Identify high-value persistence configs and shebang scripts recovered from
/// decoded strings so `process_encoded_payloads` routes them to their native
/// analyzer rather than skipping them as `FileType::Unknown`.
fn detect_structured_payload_type(data: &[u8]) -> FileType {
    if looks_like_xml_plist(data) {
        return FileType::Plist;
    }
    if looks_like_systemd_service(data) {
        return FileType::SystemdService;
    }
    if looks_like_desktop_entry(data) {
        return FileType::DesktopEntry;
    }
    if looks_like_windows_scheduled_task_xml(data) {
        return FileType::Xml;
    }
    if let Some(script_ft) = shebang_script_type(data) {
        return script_ft;
    }
    FileType::Unknown
}

/// Recover complete single-byte-XOR structured configs (Apple XML plists,
/// Linux systemd units, XDG `.desktop` entries, Windows Scheduled Task XML)
/// and multi-line shebang scripts anchored on `stng`'s `XorDecode` strings.
/// Re-decoding from `data[start..]` recovers the full document even when
/// `stng` split lines or truncated the extracted string.
pub(crate) fn xor_embedded_structured_payloads(
    data: &[u8],
    strings: &[stng::ExtractedString],
) -> Vec<ExtractedPayload> {
    const MAX_DOC_BYTES: usize = 64 * 1024;

    enum AnchorKind {
        XmlPlistOrTask,
        IniConfig,
        ShebangScript,
    }

    let mut out = Vec::new();
    let mut seen_offsets = Vec::new();

    for s in strings
        .iter()
        .filter(|s| s.method == stng::StringMethod::XorDecode)
    {
        let trimmed = s.value.trim_start();
        let (kind, expected_first) = if trimmed.starts_with("<?xml")
            || trimmed.starts_with("<!DOCTYPE plist")
            || trimmed.starts_with("<plist")
            || trimmed.starts_with("<Task")
        {
            (AnchorKind::XmlPlistOrTask, b'<')
        } else if trimmed.starts_with("[Unit]")
            || trimmed.starts_with("[Service]")
            || trimmed.starts_with("[Desktop Entry]")
        {
            (AnchorKind::IniConfig, b'[')
        } else if trimmed.starts_with("#!/") {
            (AnchorKind::ShebangScript, b'#')
        } else {
            continue;
        };

        let Ok(offset) = usize::try_from(s.data_offset) else {
            continue;
        };
        if seen_offsets.contains(&offset) || offset >= data.len() {
            continue;
        }
        if out.iter().any(|p: &ExtractedPayload| {
            offset >= p.original_offset && offset < p.original_offset + p.data.len()
        }) {
            continue;
        }
        let leading_ws = s.value.len() - trimmed.len();
        let Some(start) = offset.checked_add(leading_ws) else {
            continue;
        };
        let Some(&first_byte) = data.get(start) else {
            continue;
        };
        let key = first_byte ^ expected_first;
        if key == 0 {
            continue;
        }

        let end_limit = (start + MAX_DOC_BYTES).min(data.len());
        let mut decoded = Vec::with_capacity(1024);
        for &b in &data[start..end_limit] {
            let dec = b ^ key;
            if dec == 0 || (dec < 0x20 && !matches!(dec, b'\n' | b'\r' | b'\t')) {
                break;
            }
            decoded.push(dec);
            if matches!(kind, AnchorKind::XmlPlistOrTask)
                && (decoded.ends_with(b"</plist>") || decoded.ends_with(b"</Task>"))
            {
                break;
            }
        }
        let detected_type = detect_structured_payload_type(&decoded);
        if detected_type == FileType::Unknown {
            continue;
        }
        seen_offsets.push(offset);
        out.push(ExtractedPayload {
            preview: generate_preview(&decoded),
            data: decoded,
            encoding_chain: vec!["xor".to_string()],
            detected_type,
            original_offset: start,
        });
        if out.len() >= 8 {
            break;
        }
    }
    out
}

/// Compute the byte extent of a thin Mach-O image from its segment load
/// commands, returning `None` if the header is malformed.
fn thin_macho_extent(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 32 {
        return None;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (is_64, header_size, seg_cmd) = match magic {
        0xfeed_facf => (true, 32usize, 0x19u32),  // MH_MAGIC_64 (LE)
        0xfeed_face => (false, 28usize, 0x01u32), // MH_MAGIC (LE)
        _ => return None,
    };
    let filetype = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let ncmds = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let sizeofcmds = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as usize;
    if !(1..=12).contains(&filetype) || ncmds == 0 || ncmds > 512 || sizeofcmds == 0 {
        return None;
    }
    let cmds_end = header_size.checked_add(sizeofcmds)?;
    if cmds_end > bytes.len() {
        return None;
    }
    let mut cursor = header_size;
    let mut max_end = cmds_end;
    let mut saw_segment = false;
    for _ in 0..ncmds {
        if cursor + 8 > cmds_end {
            return None;
        }
        let cmd = u32::from_le_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]);
        let cmdsize = u32::from_le_bytes([
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ]) as usize;
        if cmdsize < 8 || cursor + cmdsize > cmds_end {
            return None;
        }
        if cmd == seg_cmd {
            saw_segment = true;
            let (fileoff, filesize) = if is_64 && cmdsize >= 56 {
                let off = u64::from_le_bytes(bytes[cursor + 40..cursor + 48].try_into().ok()?);
                let sz = u64::from_le_bytes(bytes[cursor + 48..cursor + 56].try_into().ok()?);
                (usize::try_from(off).ok()?, usize::try_from(sz).ok()?)
            } else if !is_64 && cmdsize >= 40 {
                let off = u32::from_le_bytes(bytes[cursor + 32..cursor + 36].try_into().ok()?);
                let sz = u32::from_le_bytes(bytes[cursor + 36..cursor + 40].try_into().ok()?);
                (off as usize, sz as usize)
            } else {
                return None;
            };
            if let Some(end) = fileoff.checked_add(filesize) {
                max_end = max_end.max(end);
            }
        }
        cursor += cmdsize;
    }
    (saw_segment && max_end <= bytes.len()).then_some(max_end)
}

/// Compute the byte extent of an ELF image from its program and section header
/// tables, returning `None` if the header is malformed.
fn elf_extent(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    let class = bytes[4];
    let endian = bytes[5];
    let version = bytes[6];
    if !matches!(class, 1 | 2) || !matches!(endian, 1 | 2) || version != 1 {
        return None;
    }
    let le = endian == 1;
    let r16 = |o: usize| -> Option<u16> {
        let s: [u8; 2] = bytes.get(o..o + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(s)
        } else {
            u16::from_be_bytes(s)
        })
    };
    let r32 = |o: usize| -> Option<u32> {
        let s: [u8; 4] = bytes.get(o..o + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(s)
        } else {
            u32::from_be_bytes(s)
        })
    };
    let r64 = |o: usize| -> Option<u64> {
        let s: [u8; 8] = bytes.get(o..o + 8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(s)
        } else {
            u64::from_be_bytes(s)
        })
    };

    let (phoff, shoff, phentsize, phnum, shentsize, shnum) = if class == 2 {
        (
            usize::try_from(r64(32)?).ok()?,
            usize::try_from(r64(40)?).ok()?,
            r16(54)? as usize,
            r16(56)? as usize,
            r16(58)? as usize,
            r16(60)? as usize,
        )
    } else {
        (
            r32(28)? as usize,
            r32(32)? as usize,
            r16(42)? as usize,
            r16(44)? as usize,
            r16(46)? as usize,
            r16(48)? as usize,
        )
    };
    let mut max_end = if class == 2 { 64usize } else { 52usize };
    if shoff > 0 && shnum > 0 && shentsize >= 40 && shnum <= 4096 {
        let sh_end = shoff.checked_add(shnum.checked_mul(shentsize)?)?;
        max_end = max_end.max(sh_end);
    }
    if phoff > 0 && phnum > 0 && phentsize >= 32 && phnum <= 256 {
        let ph_end = phoff.checked_add(phnum.checked_mul(phentsize)?)?;
        if ph_end <= bytes.len() {
            max_end = max_end.max(ph_end);
            for i in 0..phnum {
                let base = phoff + i * phentsize;
                let (p_offset, p_filesz) = if class == 2 && phentsize >= 56 {
                    (
                        usize::try_from(r64(base + 8)?).ok()?,
                        usize::try_from(r64(base + 32)?).ok()?,
                    )
                } else if class == 1 && phentsize >= 32 {
                    (r32(base + 4)? as usize, r32(base + 16)? as usize)
                } else {
                    continue;
                };
                if let Some(end) = p_offset.checked_add(p_filesz) {
                    max_end = max_end.max(end);
                }
            }
        }
    }
    (max_end > 64 && max_end <= bytes.len()).then_some(max_end)
}

/// Recover single-byte-XOR embedded thin Mach-O and ELF binaries anchored on
/// `stng`'s `XorDecode` loader/segment strings (`__PAGEZERO`, `/usr/lib/dyld`,
/// `/lib64/ld-linux`, `/lib/ld-linux`, `/lib/ld-musl`). Files without those
/// anchors pay zero scan cost. Offset 0 is skipped (handled by whole-file XOR).
pub(crate) fn xor_embedded_native_binaries(
    data: &[u8],
    strings: &[stng::ExtractedString],
) -> Vec<ExtractedPayload> {
    const MAX_BACKSCAN: usize = 16 * 1024;
    const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;

    let mut out = Vec::new();
    let mut total = 0usize;

    for s in strings
        .iter()
        .filter(|s| s.method == stng::StringMethod::XorDecode)
    {
        let (is_macho, first_expected) = if s.value == "__PAGEZERO" || s.value == "__TEXT" {
            (true, b'_')
        } else if s.value == "/usr/lib/dyld" {
            (true, b'/')
        } else if s.value.starts_with("/lib64/ld-linux")
            || s.value.starts_with("/lib/ld-linux")
            || s.value.starts_with("/lib/ld-musl")
        {
            (false, b'/')
        } else {
            continue;
        };

        let Ok(anchor) = usize::try_from(s.data_offset) else {
            continue;
        };
        if anchor == 0 || anchor >= data.len() {
            continue;
        }
        if out.iter().any(|p: &ExtractedPayload| {
            anchor >= p.original_offset && anchor < p.original_offset + p.data.len()
        }) {
            continue;
        }
        let key = data[anchor] ^ first_expected;
        if key == 0 {
            continue;
        }

        let scan_start = anchor.saturating_sub(MAX_BACKSCAN);
        let window = &data[scan_start..anchor];
        let magic_candidates: &[[u8; 4]] = if is_macho {
            &[
                [0xcf ^ key, 0xfa ^ key, 0xed ^ key, 0xfe ^ key],
                [0xce ^ key, 0xfa ^ key, 0xed ^ key, 0xfe ^ key],
            ]
        } else {
            &[[0x7f ^ key, b'E' ^ key, b'L' ^ key, b'F' ^ key]]
        };

        let mut recovered = None;
        for rel in (0..window.len().saturating_sub(3)).rev() {
            let candidate_slice = &window[rel..rel + 4];
            if !magic_candidates.iter().any(|m| m == candidate_slice) {
                continue;
            }
            let start = scan_start + rel;
            if start == 0
                || out
                    .iter()
                    .any(|p: &ExtractedPayload| p.original_offset == start)
            {
                continue;
            }
            let remaining = (data.len() - start).min(MAX_TOTAL_BYTES - total);
            if remaining < 64 {
                continue;
            }
            // Decode header first (up to 4 KiB) to validate structure before decoding full image.
            let hdr_len = remaining.min(4096);
            let hdr: Vec<u8> = data[start..start + hdr_len]
                .iter()
                .map(|b| b ^ key)
                .collect();
            let extent = if is_macho {
                // Need full decoded slice up to max possible extent? Compute from header + load cmds.
                let needed = if hdr.len() >= 24 {
                    let sz = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as usize;
                    32usize.saturating_add(sz).min(remaining)
                } else {
                    continue;
                };
                let cmd_buf: Vec<u8> = if needed <= hdr.len() {
                    hdr
                } else {
                    data[start..start + needed]
                        .iter()
                        .map(|b| b ^ key)
                        .collect()
                };
                // Temporarily extend length check against `remaining` by validating header cmds.
                let mut padded_check = None;
                if let Some(ext) = thin_macho_extent(&cmd_buf) {
                    padded_check = Some(ext);
                } else if cmd_buf.len() >= 32 {
                    // Segment fileoff+filesize exceeds cmd_buf (normal); parse against `remaining`.
                    let magic =
                        u32::from_le_bytes([cmd_buf[0], cmd_buf[1], cmd_buf[2], cmd_buf[3]]);
                    let (is_64, header_size, seg_cmd) = match magic {
                        0xfeed_facf => (true, 32usize, 0x19u32),
                        0xfeed_face => (false, 28usize, 0x01u32),
                        _ => continue,
                    };
                    let filetype =
                        u32::from_le_bytes([cmd_buf[12], cmd_buf[13], cmd_buf[14], cmd_buf[15]]);
                    let ncmds =
                        u32::from_le_bytes([cmd_buf[16], cmd_buf[17], cmd_buf[18], cmd_buf[19]]);
                    let sizeofcmds =
                        u32::from_le_bytes([cmd_buf[20], cmd_buf[21], cmd_buf[22], cmd_buf[23]])
                            as usize;
                    if (1..=12).contains(&filetype)
                        && ncmds > 0
                        && ncmds <= 512
                        && header_size + sizeofcmds <= cmd_buf.len()
                    {
                        let mut cur = header_size;
                        let mut max_end = header_size + sizeofcmds;
                        let mut saw_seg = false;
                        let mut ok = true;
                        for _ in 0..ncmds {
                            if cur + 8 > header_size + sizeofcmds {
                                ok = false;
                                break;
                            }
                            let cmd = u32::from_le_bytes([
                                cmd_buf[cur],
                                cmd_buf[cur + 1],
                                cmd_buf[cur + 2],
                                cmd_buf[cur + 3],
                            ]);
                            let cmdsize = u32::from_le_bytes([
                                cmd_buf[cur + 4],
                                cmd_buf[cur + 5],
                                cmd_buf[cur + 6],
                                cmd_buf[cur + 7],
                            ]) as usize;
                            if cmdsize < 8 || cur + cmdsize > header_size + sizeofcmds {
                                ok = false;
                                break;
                            }
                            if cmd == seg_cmd {
                                saw_seg = true;
                                if is_64 && cmdsize >= 56 {
                                    let off = u64::from_le_bytes(
                                        cmd_buf[cur + 40..cur + 48].try_into().unwrap_or([0; 8]),
                                    ) as usize;
                                    let sz = u64::from_le_bytes(
                                        cmd_buf[cur + 48..cur + 56].try_into().unwrap_or([0; 8]),
                                    ) as usize;
                                    max_end = max_end.max(off.saturating_add(sz));
                                } else if !is_64 && cmdsize >= 40 {
                                    let off = u32::from_le_bytes(
                                        cmd_buf[cur + 32..cur + 36].try_into().unwrap_or([0; 4]),
                                    ) as usize;
                                    let sz = u32::from_le_bytes(
                                        cmd_buf[cur + 36..cur + 40].try_into().unwrap_or([0; 4]),
                                    ) as usize;
                                    max_end = max_end.max(off.saturating_add(sz));
                                }
                            }
                            cur += cmdsize;
                        }
                        if ok && saw_seg && max_end <= remaining {
                            padded_check = Some(max_end);
                        }
                    }
                }
                padded_check
            } else {
                // ELF: compute extent from header (64B) + program headers (typically within first 4 KiB).
                let full_candidate: Vec<u8> = data[start..start + remaining]
                    .iter()
                    .map(|b| b ^ key)
                    .collect();
                elf_extent(&full_candidate)
            };

            let Some(ext) = extent else {
                continue;
            };
            if ext < 64 || ext > remaining || start + ext < anchor {
                continue;
            }
            let image: Vec<u8> = data[start..start + ext].iter().map(|b| b ^ key).collect();
            let ft = if is_macho {
                FileType::MachO
            } else {
                FileType::Elf
            };
            recovered = Some((start, image, ft));
            break;
        }

        if let Some((start, image, ft)) = recovered {
            total += image.len();
            if total > MAX_TOTAL_BYTES {
                break;
            }
            out.push(ExtractedPayload {
                preview: if ft == FileType::MachO {
                    "Thin Mach-O image".to_string()
                } else {
                    "ELF image".to_string()
                },
                data: image,
                encoding_chain: vec!["xor".to_string()],
                detected_type: ft,
                original_offset: start,
            });
            if out.len() >= 8 {
                break;
            }
        }
    }
    out
}

/// Process a decoded string from stng and add to payloads
fn process_decoded_string(decoded_str: &stng::ExtractedString) -> Option<ExtractedPayload> {
    let decoded_bytes = decoded_str.value.as_bytes();
    // Solid runs also arise inside structured binary data, such as a JPEG
    // quantization table. They don't carry independently decodable content.
    if decoded_str.method == stng::StringMethod::HexDecode
        && let Some((first, rest)) = decoded_bytes.split_first()
        && rest.iter().all(|byte| byte == first)
    {
        return None;
    }

    // Start encoding chain with stng's detection
    let encoding_chain = vec![method_to_encoding_name(decoded_str.method).to_string()];

    // cleave: Check for compression and nested encoding
    let (final_bytes, final_chain) = decompress_and_nest(decoded_bytes, encoding_chain, 0);
    let preview = generate_preview(&final_bytes);
    let detected_type = detect_structured_payload_type(&final_bytes);

    Some(ExtractedPayload {
        data: final_bytes,
        encoding_chain: final_chain,
        preview,
        detected_type,
        original_offset: decoded_str.data_offset as usize,
    })
}

#[cfg(test)]
#[path = "encoded_payload_test.rs"]
mod tests;
