//! Portable ASCII CPIO for AirDrop. The archive never chooses where to write.

use std::fs::File;
use std::io::{self, Read, Seek, Write};

use anyhow::{Result, ensure};

pub(super) const MAX_FILE: u64 = 512 * 1024 * 1024;
pub(super) const MAX_SIDECAR: u64 = 1024 * 1024;
const MAX_PADDING: usize = 64 * 1024;
pub(super) const TRAILER: &str = "TRAILER!!!";

/// A line break or a change of text direction could disguise an extension in the offer.
pub(super) fn display_control(c: char) -> bool {
    c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
}

/// The name in the offer must be usable as a single Windows file name, unchanged.
pub(super) fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.ends_with(['.', ' ']) || name.encode_utf16().count() > 255
        || name.chars().any(|c| display_control(c) || "<>:\"/\\|?*".contains(c))
    {
        return false;
    }
    let base = name.split('.').next().unwrap_or_default().trim_end_matches(' ').to_ascii_uppercase();
    let port = base.strip_prefix("COM").or_else(|| base.strip_prefix("LPT"));
    !matches!(base.as_str(), "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$" | "CLOCK$")
        && !port.is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n))
}

// Some senders stage a photo inside one directory. Its name is only used for
// matching the archive. It never becomes part of the Windows destination.
pub(super) fn archive_path(path: &str) -> Result<(Option<&str>, &str)> {
    let (folder, name) = path.split_once('/').map_or((None, path), |(f, n)| (Some(f), n));
    ensure!(folder.is_none_or(valid_name) && valid_name(name), "invalid AirDrop archive path");
    Ok((folder, name))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format { Odc, Newc }

#[derive(Default)]
pub(super) struct HeaderReader {
    format: Option<Format>,
    data_padding: usize,
}

fn padding_for(bytes: u64) -> usize { ((4 - bytes % 4) % 4) as usize }

fn read_alignment(input: &mut impl Read, count: usize) -> Result<()> {
    let mut padding = [0; 3];
    input.read_exact(&mut padding[..count])?;
    ensure!(padding.iter().all(|&byte| byte == 0), "invalid newc alignment padding");
    Ok(())
}

impl HeaderReader {
    /// Call after consuming exactly the preceding entry's declared data.
    pub(super) fn read(&mut self, input: &mut impl Read, max_name: usize) -> Result<(String, u64, u32, u32)> {
        read_alignment(input, self.data_padding)?;
        let mut magic = [0; 6];
        input.read_exact(&mut magic)?;
        let format = match &magic {
            b"070707" => Format::Odc,
            b"070701" => Format::Newc,
            _ => anyhow::bail!("unsupported cpio archive format"),
        };
        ensure!(self.format.is_none_or(|previous| previous == format), "mixed cpio archive formats");
        self.format = Some(format);
        let (len, size, mode, nlink) = match format {
            Format::Odc => {
                let mut header = [0; 70];
                input.read_exact(&mut header)?;
                ensure!(header.iter().all(|b| matches!(b, b'0'..=b'7')), "invalid odc header");
                let h = std::str::from_utf8(&header)?;
                (usize::from_str_radix(&h[53..59], 8)?, u64::from_str_radix(&h[59..], 8)?,
                    u32::from_str_radix(&h[12..18], 8)?, u32::from_str_radix(&h[30..36], 8)?)
            }
            Format::Newc => {
                let mut header = [0; 104];
                input.read_exact(&mut header)?;
                ensure!(header.iter().all(u8::is_ascii_hexdigit), "invalid newc header");
                let h = std::str::from_utf8(&header)?;
                let field = |index: usize| u32::from_str_radix(&h[index * 8..][..8], 16);
                (field(11)? as usize, u64::from(field(6)?), field(1)?, field(4)?)
            }
        };
        ensure!((2..=max_name).contains(&len) && size <= MAX_FILE, "invalid cpio name or file size");
        let mut path = vec![0; len];
        input.read_exact(&mut path)?;
        ensure!(path.pop() == Some(0), "unterminated cpio name");
        if format == Format::Newc {
            // newc aligns both the pathname record and the file body to four bytes.
            read_alignment(input, padding_for(110 + len as u64))?;
            self.data_padding = padding_for(size);
        }
        Ok((String::from_utf8(path)?, size, mode, nlink))
    }
}

fn read_header(reader: &mut HeaderReader, input: &mut impl Read, folder: Option<&str>) -> Result<(String, u64)> {
    // Two UTF-8 components plus "./", a separator, AppleDouble prefix and NUL.
    let (path, size, mode, nlink) = reader.read(input, 2 * 255 * 3 + 6)?;
    match path.as_str() {
        p if p == "." || folder.is_some_and(|f| p.strip_prefix("./") == Some(f)) => {
            ensure!((0o040000..=0o047777).contains(&mode) && size == 0, "invalid cpio directory");
        }
        TRAILER => ensure!(mode == 0 && size == 0, "invalid cpio trailer"),
        _ => ensure!((0o100000..=0o107777).contains(&mode) && nlink == 1, "expected a regular file without links"),
    }
    Ok((path, size))
}

pub(super) fn unpack_entries(mut input: impl Read, archive_name: &str, expected_size: Option<u64>, mut output: impl Write) -> Result<()> {
    let (folder, name) = archive_path(archive_name)?;
    let mut reader = HeaderReader::default();
    let (mut path, mut size) = read_header(&mut reader, &mut input, folder)?;
    // Earlier AirDrop senders omit the root directory (UP-2a).
    if path == "." {
        (path, size) = read_header(&mut reader, &mut input, folder)?;
    }
    if folder.is_some_and(|f| path.strip_prefix("./") == Some(f)) {
        (path, size) = read_header(&mut reader, &mut input, None)?;
    }
    let mut got_file = false;
    let mut got_sidecar = false;
    while path != TRAILER {
        let (parent, item) = archive_path(path.strip_prefix("./").unwrap_or(&path))?;
        ensure!(parent == folder, "unexpected cpio directory");
        if item == name {
            ensure!(!got_file && expected_size.is_none_or(|n| n == size), "the file differs from the offer");
            ensure!(io::copy(&mut input.by_ref().take(size), &mut output)? == size, "incomplete cpio file");
            got_file = true;
        } else {
            // AppleDouble metadata can precede or follow its file (UP-7a). Never save it.
            ensure!(!got_sidecar && item.strip_prefix("._") == Some(name) && size <= MAX_SIDECAR, "unexpected cpio entry");
            ensure!(io::copy(&mut input.by_ref().take(size), &mut io::sink())? == size, "incomplete cpio metadata");
            got_sidecar = true;
        }
        (path, size) = read_header(&mut reader, &mut input, None)?;
    }
    ensure!(got_file, "missing offered file");
    Ok(())
}

pub(super) fn unpack(mut input: impl Read, archive_name: &str, expected_size: Option<u64>, output: impl Write) -> Result<()> {
    unpack_entries(&mut input, archive_name, expected_size, output)?;
    // Read to EOF so the gzip reader checks its checksum. Only final block padding can follow the trailer.
    check_padding(input)
}

pub(super) fn check_padding(input: impl Read) -> Result<()> {
    let mut padding = Vec::new();
    input.take(MAX_PADDING as u64 + 1).read_to_end(&mut padding)?;
    ensure!(padding.len() <= MAX_PADDING && padding.iter().all(|&b| b == 0), "extra data after the cpio archive");
    Ok(())
}

fn write_header(out: &mut impl Write, path: &str, mtime: u64, size: u64) -> io::Result<()> {
    let (ino, mode) = match path {
        "." => (2, 0o040755),
        TRAILER => (0, 0),
        _ => (1, 0o100644),
    };
    write_entry(out, path, ino, mode, mtime, size)
}

pub(super) fn write_entry(out: &mut impl Write, path: &str, ino: u32, mode: u32, mtime: u64, size: u64) -> io::Result<()> {
    write!(out, "070707000000{ino:06o}{mode:06o}000000000000000001000000{mtime:011o}{:06o}{size:011o}{path}\0", path.len() + 1)
}

pub(super) fn pack(mut output: impl Write, name: &str, file: &mut File) -> Result<()> {
    ensure!(valid_name(name), "invalid file name");
    let meta = file.metadata()?;
    let size = meta.len();
    ensure!(meta.is_file() && size <= MAX_FILE, "expected a regular file of at most 512 MiB");
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs().min(0o77777777777));
    file.rewind()?;
    write_header(&mut output, ".", 0, 0)?;
    write_header(&mut output, &format!("./{name}"), mtime, size)?;
    ensure!(io::copy(&mut file.take(size), &mut output)? == size && file.read(&mut [0])? == 0, "file changed size during transfer");
    write_header(&mut output, TRAILER, 0, 0)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEWC_FILE: &[u8] = include_bytes!("fixtures/libarchive-newc-file.cpio");

    #[test]
    fn reads_a_newc_archive_from_libarchive() -> Result<()> {
        let mut file = Vec::new();
        unpack(NEWC_FILE, "sample.txt", Some(5), &mut file)?;
        assert_eq!(file, b"apple");
        Ok(())
    }

    #[test]
    fn newc_checks_padding_and_retains_the_regular_file_rules() {
        // The fixture has a 13-byte pathname field, then five bytes of file data.
        let mut changed = NEWC_FILE.to_vec();
        assert_eq!(&changed[124..129], b"apple");
        changed[123] = 1;
        let mut output = Vec::new();
        assert!(unpack(changed.as_slice(), "sample.txt", Some(5), &mut output).is_err());
        assert!(output.is_empty());
        changed.copy_from_slice(NEWC_FILE);
        changed[129] = 1;
        assert!(unpack(changed.as_slice(), "sample.txt", Some(5), &mut output).is_err());
        changed.copy_from_slice(NEWC_FILE);
        changed[132..138].copy_from_slice(b"070707");
        assert!(unpack(changed.as_slice(), "sample.txt", Some(5), io::sink()).is_err());
        changed.copy_from_slice(NEWC_FILE);
        changed[45] = b'2';
        assert!(unpack(changed.as_slice(), "sample.txt", Some(5), io::sink()).is_err());
        assert!(unpack(NEWC_FILE, "another.txt", Some(5), io::sink()).is_err());
    }

    const ROOT: &[u8] = b"0707070000000000020407550000000000000000010000000000000000000000200000000000.\0";
    const FILE: &[u8] = b"0707070000010003771006000005010000240000010000001451234567000000600000000003a.txt\0abc";
    const META: &[u8] = b"0707070000000000031006440000000000000000010000000000000000000001200000000004./._a.txt\0meta";
    const END: &[u8] = b"0707070000000000000000000000000000000000010000000000000000000001300000000000TRAILER!!!\0";

    #[test]
    fn plain_name_and_odd_size_with_only_final_padding() {
        let mut bytes = Vec::new();
        unpack([FILE, END, &[0; 17]].concat().as_slice(), "a.txt", None, &mut bytes).unwrap();
        assert_eq!(bytes, b"abc");
    }

    #[test]
    fn staging_directory_is_optional_and_must_match_the_offer() {
        let mut dir = Vec::new();
        write_header(&mut dir, "./stage", 0, 0).unwrap();
        dir[18..24].copy_from_slice(b"040755");
        let mut entry = Vec::new();
        write_header(&mut entry, "./stage/a.txt", 0, 3).unwrap();
        for prefix in [dir.as_slice(), &[][..]] {
            let archive = [ROOT, prefix, &entry, b"abc", END].concat();
            let mut bytes = Vec::new();
            unpack(&archive[..], "stage/a.txt", Some(3), &mut bytes).unwrap();
            assert_eq!(bytes, b"abc");
            for wrong in ["a.txt", "other/a.txt", "stage/b.txt"] {
                assert!(unpack(&archive[..], wrong, None, io::sink()).is_err());
            }
        }
    }

    #[test]
    fn only_the_offered_file_is_written_in_either_appledouble_order() {
        for archive in [[ROOT, META, FILE, END].concat(), [ROOT, FILE, META, END].concat()] {
            let mut bytes = Vec::new();
            unpack(&archive[..], "a.txt", Some(3), &mut bytes).unwrap();
            assert_eq!(bytes, b"abc");
        }
    }

    #[test]
    fn invalid_roots_sidecars_and_size_mismatches_are_rejected() {
        let archive = [ROOT, META, FILE, END].concat();
        let mut bytes = Vec::new();
        assert!(unpack(&archive[..], "a.txt", Some(0), &mut bytes).is_err() && bytes.is_empty());
        for (at, bad) in [(18, "100644"), (75, "1"), (ROOT.len() + 18, "120777"), (ROOT.len() + 80, "b")] {
            let mut altered = archive.clone();
            altered[at..at + bad.len()].copy_from_slice(bad.as_bytes());
            assert!(unpack(&altered[..], "a.txt", None, io::sink()).is_err(), "{at} {bad}");
        }
        for bad in [[ROOT, ROOT, FILE, END].concat(), [FILE, ROOT, END].concat(), [META, END].concat(),
                    [META, FILE, META, END].concat(), [FILE, &META[..META.len() - 1]].concat()] {
            assert!(unpack(&bad[..], "a.txt", None, io::sink()).is_err());
        }
    }

    #[test]
    fn oversized_metadata_is_rejected_before_reading_its_contents() {
        let mut meta = META.to_vec();
        meta[65..76].copy_from_slice(format!("{:011o}", MAX_SIDECAR + 1).as_bytes());
        let mut input = &meta[..];
        assert!(unpack(&mut input, "a.txt", None, io::sink()).is_err());
        assert_eq!(input, b"meta");
    }

    #[test]
    fn packed_name_length_counts_utf8_bytes_and_the_terminator() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"\0x\xff").unwrap();
        let mut archive = Vec::new();
        pack(&mut archive, "é.txt", &mut file).unwrap();
        let entry = archive.strip_prefix(ROOT).unwrap();
        assert_eq!(&entry[18..24], b"100644");
        assert_eq!(&entry[59..76], b"00001100000000003");
        assert_eq!(&entry[76..85], "./é.txt\0".as_bytes());
        assert!(archive.ends_with(END));
        let mut bytes = Vec::new();
        unpack(&archive[..], "é.txt", Some(3), &mut bytes).unwrap();
        assert_eq!(bytes, b"\0x\xff");
    }

    #[test]
    fn only_the_offered_regular_file_is_accepted() {
        let archive = [FILE, END].concat();
        assert!(unpack(&archive[..], "b.txt", None, io::sink()).is_err());
        for (at, bad) in [(0, "070701"), (18, "120777"), (18, "040755"), (36, "000002"), (59, "000008"),
                          (59, "777777"), (65, "04000000001"), (76, "../xt"), (81, "x")] {
            let mut altered = archive.clone();
            altered[at..at + bad.len()].copy_from_slice(bad.as_bytes());
            let mut bytes = Vec::new();
            assert!(unpack(&altered[..], "a.txt", None, &mut bytes).is_err() && bytes.is_empty(), "{at} {bad}");
        }
        for bad in [FILE.to_vec(), [FILE, FILE, END].concat(), [FILE, END, FILE].concat(), [FILE, END, &vec![0; MAX_PADDING + 1]].concat()] {
            assert!(unpack(&bad[..], "a.txt", None, io::sink()).is_err());
        }
    }

    #[test]
    fn names_cannot_select_a_path_a_stream_or_a_device() {
        for bad in ["", ".", "..", "./x", "x/y", "x\\y", "x:y", "x?", "x\0", "x.", "x ", "NUL", "con .txt",
                    "aux", "Prn", "COM1.doc", "lpt¹", "conin$", "CONOUT$.txt", "x\u{202e}fdp.exe", &"x".repeat(256)] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(valid_name("COM10.txt"));
    }
}
