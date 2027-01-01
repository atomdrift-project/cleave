//! Reads every compressed stream in a file, not just the first.
//!
//! gzip, bzip2 and xz files may hold several streams back to back: pbzip2
//! writes one per block, and `cat a.gz b.gz` is a valid file. `tar` and the
//! package managers unpack them all, so a reader that stops at the end of the
//! first leaves the rest unseen: split a tarball in two and everything past
//! the cut installs without being scanned.
//!
//! The codec crates' own multi-stream readers fail on whatever follows the
//! last stream. Padding, signatures and plain junk there are common and, to
//! gzip and bzip2, no error, so here anything that does not open another
//! stream is the end.

use std::io::{self, BufRead, Read};

/// A compression format whose files may hold several streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Codec {
    Gzip,
    Bzip2,
    Xz,
}

impl Codec {
    /// The bytes every stream opens with.
    const fn magic(self) -> &'static [u8] {
        match self {
            Self::Gzip => &[0x1f, 0x8b, 8],
            Self::Bzip2 => b"BZh",
            Self::Xz => b"\xfd7zXZ\0",
        }
    }

    fn open<R: BufRead>(self, input: R) -> Decoder<R> {
        match self {
            Self::Gzip => Decoder::Gzip(Box::new(flate2::bufread::GzDecoder::new(input))),
            Self::Bzip2 => Decoder::Bzip2(bzip2::bufread::BzDecoder::new(input)),
            Self::Xz => Decoder::Xz(xz2::bufread::XzDecoder::new(input)),
        }
    }
}

/// What follows the block-size digit in a bzip2 stream of nothing.
const EMPTY_BZIP2: &[u8] = b"\x17\x72\x45\x38\x50\x90\0\0\0\0";

/// A decoder of one stream, leaving its input at the byte after it.
enum Decoder<R> {
    Gzip(Box<flate2::bufread::GzDecoder<R>>),
    Bzip2(bzip2::bufread::BzDecoder<R>),
    Xz(xz2::bufread::XzDecoder<R>),
}

impl<R: BufRead> Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Gzip(decoder) => decoder.read(buf),
            Self::Bzip2(decoder) => decoder.read(buf),
            Self::Xz(decoder) => decoder.read(buf),
        }
    }

    fn into_inner(self) -> R {
        match self {
            Self::Gzip(decoder) => decoder.into_inner(),
            Self::Bzip2(decoder) => decoder.into_inner(),
            Self::Xz(decoder) => decoder.into_inner(),
        }
    }
}

enum State<R> {
    In(Decoder<R>),
    /// Past a stream's end, or before the first.
    Between(R),
    Done,
}

/// The decoded bytes of every stream in `R`, one after the other.
pub(crate) struct Streams<R> {
    codec: Codec,
    state: State<R>,
}

impl<R: BufRead> Streams<R> {
    /// The streams of `input`, which must open with one: if it does not, the
    /// first read fails.
    pub(crate) fn new(codec: Codec, input: R) -> Self {
        Self {
            codec,
            state: State::In(codec.open(input)),
        }
    }

    /// The streams in `input`, the rest of a file whose first stream has
    /// already been read. There may be none.
    pub(crate) fn after(codec: Codec, input: R) -> Self {
        Self {
            codec,
            state: State::Between(input),
        }
    }
}

impl<R: BufRead> Read for Streams<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match std::mem::replace(&mut self.state, State::Done) {
                State::In(mut decoder) => {
                    let read = decoder.read(buf);
                    if matches!(read, Ok(0)) {
                        self.state = State::Between(decoder.into_inner());
                        continue;
                    }
                    self.state = State::In(decoder);
                    return read;
                }
                State::Between(mut input) => {
                    if opens_stream(self.codec, &mut input)? {
                        self.state = State::In(self.codec.open(input));
                    }
                }
                State::Done => return Ok(0),
            }
        }
    }
}

/// Skip zero padding, which xz allows between streams and Python's `gzip`
/// passes over, and say whether another stream follows.
///
/// Empty bzip2 streams are skipped here too. A bzip2 decoder clears up to
/// 3.6 MB before it reads a block, so 20 MB of 14-byte streams took over 40 s.
fn opens_stream(codec: Codec, input: &mut impl BufRead) -> io::Result<bool> {
    loop {
        let held = input.fill_buf()?;
        let zeros = held.iter().take_while(|&&b| b == 0).count();
        let Some(rest) = held.get(zeros..).filter(|rest| !rest.is_empty()) else {
            if held.is_empty() {
                return Ok(false);
            }
            input.consume(zeros);
            continue;
        };
        if codec == Codec::Bzip2
            && let [b'B', b'Z', b'h', b'1'..=b'9', stream @ ..] = rest
            && stream.starts_with(EMPTY_BZIP2)
        {
            input.consume(zeros + 4 + EMPTY_BZIP2.len());
            continue;
        }
        // A buffer may end inside the magic; what it holds of it must match,
        // and the decoder judges the rest.
        let magic = codec.magic();
        let n = rest.len().min(magic.len());
        let opens = rest.get(..n) == magic.get(..n);
        input.consume(zeros);
        return Ok(opens);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::{BufReader, Write};

    const CODECS: [Codec; 3] = [Codec::Gzip, Codec::Bzip2, Codec::Xz];

    fn compress(codec: Codec, data: &[u8]) -> Vec<u8> {
        match codec {
            Codec::Gzip => {
                let mut e = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            Codec::Bzip2 => {
                let mut e = bzip2::write::BzEncoder::new(Vec::new(), Default::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            Codec::Xz => {
                let mut e = xz2::write::XzEncoder::new(Vec::new(), 1);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
        }
    }

    fn read(codec: Codec, file: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        Streams::new(codec, file).read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn every_stream_is_read() {
        for codec in CODECS {
            let (one, two) = (compress(codec, b"first "), compress(codec, b"second"));
            let empty = compress(codec, b"");
            if codec == Codec::Bzip2 {
                assert_eq!(&empty[4..], EMPTY_BZIP2);
            }
            assert_eq!(read(codec, &one).unwrap(), b"first ");
            for padding in [&b""[..], &[0; 4], &[0; 5000], &empty, &empty.repeat(900)] {
                let file = [&one, padding, &two].concat();
                assert_eq!(read(codec, &file).unwrap(), b"first second", "{codec:?}");
                // However little the input hands over at a time.
                let mut out = Vec::new();
                Streams::new(codec, BufReader::with_capacity(1, &file[..]))
                    .read_to_end(&mut out)
                    .unwrap();
                assert_eq!(out, b"first second", "{codec:?} a byte at a time");
            }
        }
    }

    #[test]
    fn what_follows_the_last_stream_is_no_error() {
        for codec in CODECS {
            let one = compress(codec, b"first");
            for tail in [&b"junk"[..], &[0; 700], b"\0\0junk", b"BZ", b"\x1f"] {
                // "BZ" and 0x1f are the front of a magic: a cut stream.
                if codec.magic().starts_with(tail) {
                    continue;
                }
                let file = [&one, tail].concat();
                assert_eq!(read(codec, &file).unwrap(), b"first", "{codec:?} {tail:?}");
            }
        }
    }

    #[test]
    fn a_damaged_stream_is_an_error_wherever_it_is() {
        for codec in CODECS {
            let (one, two) = (compress(codec, b"first"), compress(codec, &[7; 9000]));
            assert!(read(codec, b"not compressed").is_err());
            assert!(read(codec, &one[..one.len() - 9]).is_err());
            let file = [&one, &two[..two.len() - 9]].concat();
            assert!(read(codec, &file).is_err(), "{codec:?}");
            // What came before the damage has been handed over.
            let mut front = [0; 5];
            Streams::new(codec, &file[..])
                .read_exact(&mut front)
                .unwrap();
            assert_eq!(&front, b"first");
        }
    }

    #[test]
    fn nothing_need_follow_a_stream_read_elsewhere() {
        for codec in CODECS {
            for (rest, want) in [(vec![], &b""[..]), (compress(codec, b"more"), b"more")] {
                let mut out = Vec::new();
                Streams::after(codec, &rest[..])
                    .read_to_end(&mut out)
                    .unwrap();
                assert_eq!(out, want);
            }
        }
    }
}
