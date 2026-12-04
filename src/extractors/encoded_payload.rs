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
use std::collections::HashMap;

/// Maximum recursion depth for nested encoding
const MAX_RECURSION_DEPTH: usize = 3;
/// Minimum decoded payload length to consider (24 bytes)
const MIN_PAYLOAD_LENGTH: usize = 24;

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
    use flate2::read::{GzDecoder, ZlibDecoder};
    use std::io::Read;

    if matches!(data, [0x78, 0x9c | 0x01 | 0xda, _, ..]) {
        let decoder = ZlibDecoder::new(data);
        let mut decompressed = Vec::with_capacity(data.len() * 4);

        match decoder
            .take(MAX_DECOMPRESSED_SIZE as u64)
            .read_to_end(&mut decompressed)
        {
            Ok(_) if decompressed.len() < MAX_DECOMPRESSED_SIZE => {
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
            Ok(_) if decompressed.len() < MAX_DECOMPRESSED_SIZE => {
                Some((decompressed, "gzip".to_string()))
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
    filefacts::fileid::detect_content(&data[..data.len().min(4096)]).is_some()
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

    (data.to_vec(), chain)
}

/// Extract all encoded payloads from stng-extracted strings
/// stng_strings should be the result of calling stng::extract_strings_with_options() once
pub(crate) fn extract_encoded_payloads(
    stng_strings: &[stng::ExtractedString],
) -> Vec<ExtractedPayload> {
    let mut payloads = Vec::new();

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

    // Process each decoded string through compression/nesting pipeline
    for decoded_str in decoded_strings {
        process_decoded_string(decoded_str, &mut payloads);
    }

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
    let mut layers: Vec<ExtractedPayload> = values
        .get("gguf.chat_templates")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_GGUF_TEMPLATES)
        .filter_map(|t| {
            slice(
                t["offset"].as_u64()?,
                t["length"].as_u64()?.min(MAX_GGUF_TEMPLATE),
            )
        })
        .map(|(offset, bytes)| gguf_layer(bytes, "gguf-chat-template", offset, GGUF_TEMPLATE_NAME))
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

/// Process a decoded string from stng and add to payloads
fn process_decoded_string(
    decoded_str: &stng::ExtractedString,
    payloads: &mut Vec<ExtractedPayload>,
) {
    let decoded_bytes = decoded_str.value.as_bytes();

    // Start encoding chain with stng's detection
    let encoding_chain = vec![method_to_encoding_name(decoded_str.method).to_string()];

    // cleave: Check for compression and nested encoding
    let (final_bytes, final_chain) = decompress_and_nest(decoded_bytes, encoding_chain, 0);
    let preview = generate_preview(&final_bytes);

    payloads.push(ExtractedPayload {
        data: final_bytes,
        encoding_chain: final_chain,
        preview,
        detected_type: FileType::Unknown, // Will be determined during recursive analysis
        original_offset: decoded_str.data_offset as usize,
    });
}

#[cfg(test)]
#[path = "encoded_payload_test.rs"]
mod tests;
