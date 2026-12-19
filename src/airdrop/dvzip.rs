//! AirDrop DVZip (§6.6): independently stored or zlib-compressed archive chunks.

use std::io::{self, Read};

use flate2::{Decompress, FlushDecompress, Status};

const STORED: u32 = 1 << 31;
// iOS photo uploads can use 128 KiB blocks as well as the 64 KiB in DVZ-2.
const BLOCK: usize = 128 * 1024;

pub(super) struct Decoder<R: Read> {
    input: R,
    encoded: Vec<u8>,
    decoded: Vec<u8>,
    next: usize,
}

impl<R: Read> Decoder<R> {
    pub(super) fn new(input: R) -> Self {
        Self { input, encoded: Vec::new(), decoded: Vec::new(), next: 0 }
    }

    /// The sender may wait for our reply before ending the HTTP body. After
    /// the cpio trailer only check padding in the block we have already read.
    pub(super) fn finish(self) -> io::Result<R> {
        if self.decoded[self.next..].iter().any(|&b| b != 0) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "extra data after the DVZip archive"));
        }
        Ok(self.input)
    }

    fn chunk(&mut self) -> io::Result<()> {
        self.decoded.clear();
        self.next = 0;
        let mut header = [0; 4];
        if self.input.read(&mut header[..1])? == 0 {
            return Ok(());
        }
        self.input.read_exact(&mut header[1..])?;
        let tag = u32::from_be_bytes(header);
        let len = (tag & !STORED) as usize;
        let stored = tag & STORED != 0;
        // Leave room for zlib overhead on an incompressible block.
        let limit = if stored { BLOCK } else { BLOCK + 1024 };
        if len == 0 || len > limit {
            log::debug!("AirDrop rejected DVZip chunk: stored={stored}, length={len}, limit={limit}");
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DVZip chunk length"));
        }
        if len > 64 * 1024 {
            log::debug!("AirDrop large DVZip chunk: stored={stored}, length={len}");
        }
        if stored {
            self.decoded.resize(len, 0);
            return self.input.read_exact(&mut self.decoded);
        }
        self.encoded.resize(len, 0);
        self.input.read_exact(&mut self.encoded)?;
        // The extra byte lets the inflater consume the checksum of a full block.
        self.decoded.resize(BLOCK + 1, 0);
        let mut stream = Decompress::new(true);
        let status = stream.decompress(&self.encoded, &mut self.decoded, FlushDecompress::Finish)?;
        let size = stream.total_out() as usize;
        if status != Status::StreamEnd || stream.total_in() != len as u64 || !(1..=BLOCK).contains(&size) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DVZip zlib stream"));
        }
        self.decoded.truncate(size);
        Ok(())
    }
}

impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        if self.next == self.decoded.len() { self.chunk()?; }
        let n = (&self.decoded[self.next..]).read(buf)?;
        self.next += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn compressed(data: &[u8]) -> Vec<u8> {
        let mut out = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        out.write_all(data).unwrap();
        let bytes = out.finish().unwrap();
        [(bytes.len() as u32).to_be_bytes().as_slice(), &bytes].concat()
    }

    #[test]
    fn accepts_ios_photo_blocks_across_different_chunk_sizes() -> io::Result<()> {
        let photo = vec![42; 128 * 1024];
        let mut wire = (STORED | photo.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(&photo);
        wire.extend(compressed(&photo));
        wire.extend(compressed(&photo[..64 * 1024]));
        wire.extend(compressed(b"end"));
        let mut output = Vec::new();
        Decoder::new(&wire[..]).read_to_end(&mut output)?;
        assert_eq!(output, [&photo[..], &photo, &photo[..64 * 1024], b"end"].concat());
        Ok(())
    }

    #[test]
    fn mixed_blocks_and_short_reads() -> io::Result<()> {
        let full = vec![1; BLOCK];
        let wire = [compressed(&full), b"\x80\0\0\x03abc".to_vec(), compressed(b"xyz")].concat();
        let mut reader = Decoder::new(&wire[..]);
        assert_eq!(reader.read(&mut [])?, 0);
        let mut output = Vec::new();
        reader.read_to_end(&mut output)?;
        assert_eq!(&output[..BLOCK], &full);
        assert_eq!(&output[BLOCK..], b"abcxyz");
        Ok(())
    }

    #[test]
    fn finishing_checks_only_the_current_block() -> io::Result<()> {
        let mut reader = Decoder::new(&b"\x80\0\0\x03a\0\0next"[..]);
        reader.read_exact(&mut [0])?;
        assert_eq!(reader.finish()?, b"next");
        let wire = compressed(b"a\0b");
        let mut reader = Decoder::new(&wire[..]);
        reader.read_exact(&mut [0])?;
        assert!(reader.finish().is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_lengths_and_incomplete_or_extra_zlib_data() {
        let mut corrupt = compressed(b"ok");
        *corrupt.last_mut().unwrap() ^= 1;
        let mut truncated = compressed(b"ok");
        truncated.pop();
        truncated[3] -= 1;
        let mut extra = compressed(b"ok");
        extra.push(0);
        extra[3] += 1;
        let oversized = (STORED | (BLOCK + 1) as u32).to_be_bytes();
        for wire in [vec![0, 0], vec![0; 4], STORED.to_be_bytes().to_vec(), oversized.to_vec(), u32::MAX.to_be_bytes().to_vec(),
                     b"\x80\0\0\x03ab".to_vec(), compressed(&[]), compressed(&vec![0; BLOCK + 1]), corrupt, truncated, extra] {
            assert!(Decoder::new(&wire[..]).read_to_end(&mut Vec::new()).is_err());
        }
    }
}
