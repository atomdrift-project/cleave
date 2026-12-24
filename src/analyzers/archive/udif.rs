//! Rewrites an Apple disk image (UDIF, `.dmg`) with its blocks stored raw.
//!
//! 7-Zip reads a disk image on one thread, and nearly all of that time is
//! decompression: 8 s for a 300 MiB LZMA image whose blocks, decoded here
//! across the pool, take under one. The rewrite changes how the blocks are
//! stored and nothing else — their entries in the block tables and the
//! offsets in the trailer — so 7-Zip reads the same partitions through the
//! same handler and extracts the same tree, by copying.
//!
//! Anything this module is not sure of leaves the image to 7-Zip as it is:
//! an unusual layout, a codec it does not decode (ADC, LZFSE), a block that
//! does not inflate to exactly its declared size, or block-table XML it
//! cannot rewrite in place.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rayon::prelude::*;
use std::io::{Read, Write};
use std::ops::Range;

/// The `koly` trailer that ends an image.
const TRAILER_LEN: usize = 512;
/// A `mish` block table's header, before its 40-byte chunk entries.
const TABLE_HEADER_LEN: usize = 204;
const CHUNK_LEN: usize = 40;
const SECTOR_LEN: u64 = 512;

const CHUNK_ZERO: u32 = 0x0000_0000;
const CHUNK_RAW: u32 = 0x0000_0001;
const CHUNK_IGNORE: u32 = 0x0000_0002;
const CHUNK_COMMENT: u32 = 0x7fff_fffe;
const CHUNK_ZLIB: u32 = 0x8000_0005;
const CHUNK_BZIP2: u32 = 0x8000_0006;
const CHUNK_LZMA: u32 = 0x8000_0008;
const CHUNK_END: u32 = 0xffff_ffff;

/// The largest block decoded. Images are written in blocks of about 1 MiB; a
/// far larger one is not worth holding in memory.
const MAX_BLOCK_LEN: u64 = 64 * 1024 * 1024;
/// Decoded bytes held at once: blocks are decoded this many bytes at a time
/// and written out in order.
const BATCH_LEN: u64 = 64 * 1024 * 1024;

/// A block that carries data, and where its table entry is.
struct Block {
    table: usize,
    /// Offset of the chunk entry in its table.
    entry: usize,
    kind: u32,
    packed: Range<usize>,
    len: u64,
}

/// A decoded `mish` block table and where its base64 text sits in the XML.
struct Table {
    bytes: Vec<u8>,
    /// Offsets in the XML of the text's characters, whitespace left out.
    text: Vec<usize>,
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn be64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
}

/// Write `image` to `out` with every block stored raw, decoding at most
/// `budget` bytes. `None` when the image is left to 7-Zip as it is, whatever
/// was written by then: the caller discards `out`.
pub(crate) fn store_blocks_raw(
    image: &[u8],
    out: &mut impl Write,
    budget: u64,
    parallel: bool,
) -> Option<()> {
    let trailer_at = image.len().checked_sub(TRAILER_LEN)?;
    let trailer = &image[trailer_at..];
    // One segment, version 4, with the data fork at the start of the file
    // and no resource fork: the layout every current tool writes.
    if !trailer.starts_with(b"koly")
        || be32(trailer, 0x04)? != 4
        || be32(trailer, 0x08)? != TRAILER_LEN as u32
        || be64(trailer, 0x18)? != 0
        || be64(trailer, 0x28)? != 0
        || be64(trailer, 0x30)? != 0
        || be32(trailer, 0x3c)? > 1
    {
        return None;
    }
    let fork_len = usize::try_from(be64(trailer, 0x20)?).ok()?;
    let xml_at = usize::try_from(be64(trailer, 0xd8)?).ok()?;
    let xml_len = usize::try_from(be64(trailer, 0xe0)?).ok()?;
    let signature_at = usize::try_from(be64(trailer, 0x128)?).ok()?;
    if xml_at < fork_len
        || xml_at.checked_add(xml_len)? > trailer_at
        || (signature_at != 0 && !(fork_len..=trailer_at).contains(&signature_at))
    {
        return None;
    }

    let mut tables = block_tables(&image[xml_at..xml_at + xml_len])?;
    let blocks = data_blocks(&tables, fork_len)?;
    if blocks.iter().map(|block| block.len).sum::<u64>() > budget {
        return None;
    }

    // The new data fork: every block's bytes, in table order.
    let mut written = 0u64;
    let mut rest = blocks.as_slice();
    while !rest.is_empty() {
        let mut batch_len = 0u64;
        let count = rest
            .iter()
            .take_while(|block| {
                let fits = batch_len < BATCH_LEN;
                batch_len += block.len;
                fits
            })
            .count();
        let (batch, later) = rest.split_at(count);
        rest = later;
        let decode = |block: &Block| decode(block.kind, &image[block.packed.clone()], block.len);
        let decoded: Option<Vec<Vec<u8>>> = if parallel {
            batch.par_iter().map(decode).collect()
        } else {
            batch.iter().map(decode).collect()
        };
        for (block, bytes) in batch.iter().zip(decoded?) {
            let entry = &mut tables[block.table].bytes[block.entry..block.entry + CHUNK_LEN];
            entry[..4].copy_from_slice(&CHUNK_RAW.to_be_bytes());
            put64(entry, 24, written);
            put64(entry, 32, block.len);
            out.write_all(&bytes).ok()?;
            written += block.len;
        }
    }

    // Everything between the data fork and the trailer moves with the fork's
    // end. The tables go back into the XML where they were: same length, so
    // the same characters.
    let mut tail = image[fork_len..trailer_at].to_vec();
    for table in &mut tables {
        // Block offsets now count from the start of the fork.
        put64(&mut table.bytes, 0x18, 0);
        let text = STANDARD.encode(&table.bytes);
        if text.len() != table.text.len() {
            return None;
        }
        for (&at, byte) in table.text.iter().zip(text.bytes()) {
            tail[xml_at - fork_len + at] = byte;
        }
    }
    let mut trailer = trailer.to_vec();
    let moved = |at: usize| written + (at - fork_len) as u64;
    put64(&mut trailer, 0x20, written);
    // The data fork's checksum was of the compressed fork.
    trailer[0x50..0xd8].fill(0);
    put64(&mut trailer, 0xd8, moved(xml_at));
    if signature_at != 0 {
        put64(&mut trailer, 0x128, moved(signature_at));
    }
    out.write_all(&tail).ok()?;
    out.write_all(&trailer).ok()?;
    out.flush().ok()
}

/// Every block table in the image's XML. `None` unless each `<data>` element
/// is plain base64 that can be rewritten in place and at least one holds a
/// table: a reader that found a table this did not would read its blocks at
/// their old offsets.
fn block_tables(xml: &[u8]) -> Option<Vec<Table>> {
    use memchr::memmem::find;
    // Text a reader may see differently: comments and CDATA sections.
    if find(xml, b"<!--").is_some() || find(xml, b"<![").is_some() {
        return None;
    }
    let mut tables = Vec::new();
    let mut at = 0;
    while let Some(open) = find(&xml[at..], b"<data") {
        let body = at + open + b"<data>".len();
        if xml.get(at + open..body)? != b"<data>" {
            return None;
        }
        let close = body + find(&xml[body..], b"</data>")?;
        let text: Vec<usize> = (body..close)
            .filter(|&i| !xml[i].is_ascii_whitespace())
            .collect();
        let encoded: Vec<u8> = text.iter().map(|&i| xml[i]).collect();
        let bytes = STANDARD.decode(&encoded).ok()?;
        if bytes.starts_with(b"mish") {
            let chunks = usize::try_from(be32(&bytes, 0xc8)?).ok()?;
            if bytes.len() != TABLE_HEADER_LEN + chunks.checked_mul(CHUNK_LEN)? {
                return None;
            }
            tables.push(Table { bytes, text });
        }
        at = close + b"</data>".len();
    }
    (!tables.is_empty()).then_some(tables)
}

/// The blocks that carry data, in table order. `None` for a codec this
/// module does not decode or a block that lies outside the data fork.
fn data_blocks(tables: &[Table], fork_len: usize) -> Option<Vec<Block>> {
    let mut blocks = Vec::new();
    for (table, Table { bytes, .. }) in tables.iter().enumerate() {
        let data_at = be64(bytes, 0x18)?;
        for entry in (TABLE_HEADER_LEN..bytes.len()).step_by(CHUNK_LEN) {
            let kind = be32(bytes, entry)?;
            match kind {
                CHUNK_END => break,
                CHUNK_ZERO | CHUNK_IGNORE | CHUNK_COMMENT => continue,
                CHUNK_RAW | CHUNK_ZLIB | CHUNK_BZIP2 | CHUNK_LZMA => {}
                _ => return None,
            }
            let len = be64(bytes, entry + 16)?.checked_mul(SECTOR_LEN)?;
            let start = usize::try_from(data_at.checked_add(be64(bytes, entry + 24)?)?).ok()?;
            let end = start.checked_add(usize::try_from(be64(bytes, entry + 32)?).ok()?)?;
            if len > MAX_BLOCK_LEN || end > fork_len {
                return None;
            }
            blocks.push(Block {
                table,
                entry,
                kind,
                packed: start..end,
                len,
            });
        }
    }
    Some(blocks)
}

/// A block's bytes, when it decodes to exactly the length its table gives.
fn decode(kind: u32, packed: &[u8], len: u64) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(usize::try_from(len).ok()?);
    // One byte past the length shows a block that inflates beyond it.
    let limit = len + 1;
    match kind {
        CHUNK_RAW => out.extend_from_slice(packed),
        CHUNK_ZLIB => {
            flate2::read::ZlibDecoder::new(packed)
                .take(limit)
                .read_to_end(&mut out)
                .ok()?;
        }
        CHUNK_BZIP2 => {
            bzip2::read::BzDecoder::new(packed)
                .take(limit)
                .read_to_end(&mut out)
                .ok()?;
        }
        CHUNK_LZMA => {
            xz2::read::XzDecoder::new(packed)
                .take(limit)
                .read_to_end(&mut out)
                .ok()?;
        }
        _ => return None,
    }
    (out.len() as u64 == len).then_some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A one-table image: a zlib block, a zero block, a raw block.
    fn image(sectors: [&[u8]; 2]) -> (Vec<u8>, Vec<u8>) {
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        zlib.write_all(sectors[0]).unwrap();
        let zlib = zlib.finish().unwrap();
        let mut fork = zlib.clone();
        fork.extend_from_slice(sectors[1]);

        let chunk = |kind: u32, sector: u64, count: u64, at: u64, len: u64| {
            let mut entry = Vec::new();
            entry.extend_from_slice(&kind.to_be_bytes());
            entry.extend_from_slice(&0u32.to_be_bytes());
            for value in [sector, count, at, len] {
                entry.extend_from_slice(&value.to_be_bytes());
            }
            entry
        };
        let count = |bytes: &[u8]| bytes.len() as u64 / SECTOR_LEN;
        let mut table = vec![0u8; TABLE_HEADER_LEN];
        table[..4].copy_from_slice(b"mish");
        table[0xc8..0xcc].copy_from_slice(&4u32.to_be_bytes());
        table.extend(chunk(
            CHUNK_ZLIB,
            0,
            count(sectors[0]),
            0,
            zlib.len() as u64,
        ));
        table.extend(chunk(CHUNK_ZERO, count(sectors[0]), 3, 0, 0));
        table.extend(chunk(
            CHUNK_RAW,
            count(sectors[0]) + 3,
            count(sectors[1]),
            zlib.len() as u64,
            sectors[1].len() as u64,
        ));
        table.extend(chunk(
            CHUNK_END,
            count(sectors[0]) + 3 + count(sectors[1]),
            0,
            0,
            0,
        ));

        // Wrapped as plists wrap it, to check the text goes back in place.
        let encoded = STANDARD.encode(&table);
        let wrapped: Vec<&str> = encoded
            .as_bytes()
            .chunks(52)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        let xml = format!(
            "<?xml version=\"1.0\"?>\n<!DOCTYPE plist>\n<plist><dict><key>resource-fork</key>\
             <dict><key>blkx</key><array><dict><key>Data</key><data>\n\t{}\n\t</data>\
             </dict></array></dict></dict></plist>\n",
            wrapped.join("\n\t")
        );
        let mut trailer = vec![0u8; TRAILER_LEN];
        trailer[..4].copy_from_slice(b"koly");
        trailer[0x04..0x08].copy_from_slice(&4u32.to_be_bytes());
        trailer[0x08..0x0c].copy_from_slice(&512u32.to_be_bytes());
        put64(&mut trailer, 0x20, fork.len() as u64);
        put64(&mut trailer, 0xd8, fork.len() as u64);
        put64(&mut trailer, 0xe0, xml.len() as u64);

        let mut image = fork;
        image.extend_from_slice(xml.as_bytes());
        image.extend_from_slice(&trailer);
        let mut plain = sectors[0].to_vec();
        plain.extend_from_slice(sectors[1]);
        (image, plain)
    }

    #[test]
    fn blocks_are_stored_raw_and_found_where_the_tables_say() {
        let (first, second) = (vec![7u8; 4096], vec![9u8; 1024]);
        let (image, plain) = image([&first, &second]);
        for parallel in [false, true] {
            let mut out = Vec::new();
            store_blocks_raw(&image, &mut out, u64::MAX, parallel).expect("rewritten");

            let trailer = &out[out.len() - TRAILER_LEN..];
            let fork_len = be64(trailer, 0x20).unwrap() as usize;
            assert_eq!(&out[..fork_len], plain.as_slice());
            let xml_at = be64(trailer, 0xd8).unwrap() as usize;
            let xml_len = be64(trailer, 0xe0).unwrap() as usize;
            assert_eq!(xml_at, fork_len);
            let tables = block_tables(&out[xml_at..xml_at + xml_len]).expect("tables");
            let blocks = data_blocks(&tables, fork_len).expect("blocks");
            let stored: Vec<_> = blocks
                .iter()
                .map(|block| (block.kind, block.packed.clone()))
                .collect();
            assert_eq!(
                stored,
                [(CHUNK_RAW, 0..4096), (CHUNK_RAW, 4096..5120)],
                "parallel {parallel}"
            );
            // The zero block between them is as it was.
            let zero = TABLE_HEADER_LEN + CHUNK_LEN;
            assert_eq!(be32(&tables[0].bytes, zero), Some(CHUNK_ZERO));
            assert_eq!(be64(&tables[0].bytes, zero + 16), Some(3));
        }
    }

    #[test]
    fn an_image_it_is_unsure_of_is_left_alone() {
        let (first, second) = (vec![7u8; 4096], vec![9u8; 1024]);
        let (image, _) = image([&first, &second]);
        let rewrite =
            |image: &[u8], budget| store_blocks_raw(image, &mut Vec::new(), budget, false);
        assert!(rewrite(&image, u64::MAX).is_some());
        // Over the budget.
        assert!(rewrite(&image, 5119).is_none());
        // A block that inflates to other than its declared length.
        let short = patch_first_chunk(&image, 16, &9u64.to_be_bytes());
        assert!(rewrite(&short, u64::MAX).is_none());
        // A codec left to 7-Zip (LZFSE).
        let lzfse = patch_first_chunk(&image, 0, &0x8000_0007u32.to_be_bytes());
        assert!(rewrite(&lzfse, u64::MAX).is_none());
        // Not an image.
        assert!(rewrite(&image[..image.len() - 1], u64::MAX).is_none());
    }

    /// `image` with `value` written at `at` in its first chunk entry.
    fn patch_first_chunk(image: &[u8], at: usize, value: &[u8]) -> Vec<u8> {
        let trailer = &image[image.len() - TRAILER_LEN..];
        let xml_at = be64(trailer, 0xd8).unwrap() as usize;
        let xml_len = be64(trailer, 0xe0).unwrap() as usize;
        let mut table = block_tables(&image[xml_at..xml_at + xml_len])
            .unwrap()
            .remove(0);
        let entry = TABLE_HEADER_LEN + at;
        table.bytes[entry..entry + value.len()].copy_from_slice(value);
        let mut image = image.to_vec();
        for (&text_at, byte) in table.text.iter().zip(STANDARD.encode(&table.bytes).bytes()) {
            image[xml_at + text_at] = byte;
        }
        image
    }
}
