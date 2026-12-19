//! The HTTP/1.1 framing we need for POSTs and their replies (RFC 9112, sections 6 and 7).

use std::io::{self, BufRead, Read, Write};

const MAX_LINE: u64 = 8 << 10;
const MAX_HEAD: u64 = 32 << 10;

pub(super) struct Head {
    pub(super) line: String,
    pub(super) length: Option<u64>,
    pub(super) chunked: bool,
    pub(super) expect_continue: bool,
    pub(super) transfer_id: Option<String>,
    pub(super) content_type: Option<String>,
    pub(super) close: bool,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_line<'a>(input: &mut impl BufRead, buf: &'a mut String) -> io::Result<&'a str> {
    buf.clear();
    input.take(MAX_LINE).read_line(buf)?;
    let line = buf.strip_suffix("\r\n").ok_or_else(|| invalid("HTTP line too long or incomplete"))?;
    if line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
        return Err(invalid("control character in HTTP line"));
    }
    Ok(line)
}

fn field(line: &str) -> io::Result<(&str, &str)> {
    let (name, value) = line.split_once(':').ok_or_else(|| invalid("missing HTTP field name"))?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)) {
        return Err(invalid("invalid HTTP field name"));
    }
    Ok((name, value.trim_matches([' ', '\t'])))
}

pub(super) fn read_head(input: &mut impl BufRead) -> anyhow::Result<Head> {
    let mut input = input.take(MAX_HEAD);
    let mut buf = String::new();
    let line = read_line(&mut input, &mut buf)?.to_owned();
    let mut parts = line.splitn(3, ' ');
    let no_body = match (parts.next(), parts.next(), parts.next()) {
        (Some("POST"), Some(path), Some("HTTP/1.1")) if path.starts_with('/') && path.bytes().all(|b| b.is_ascii_graphic()) => false,
        (Some("HTTP/1.1"), Some(code), _) if code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) => {
            code.starts_with('1') || matches!(code, "204" | "304")
        }
        _ => anyhow::bail!("invalid HTTP request or status line"),
    };
    let mut head = Head { line, length: None, chunked: false, expect_continue: false, transfer_id: None, content_type: None, close: false };
    loop {
        let line = read_line(&mut input, &mut buf)?;
        if line.is_empty() { break; }
        let (name, value) = field(line)?;
        if name.eq_ignore_ascii_case("Content-Length") {
            anyhow::ensure!(head.length.is_none() && value.bytes().all(|b| b.is_ascii_digit()), "invalid HTTP length");
            head.length = Some(value.parse()?);
        } else if name.eq_ignore_ascii_case("Transfer-Encoding") {
            anyhow::ensure!(!head.chunked && value.eq_ignore_ascii_case("chunked"), "unsupported HTTP transfer encoding");
            head.chunked = true;
        } else if name.eq_ignore_ascii_case("Expect") {
            anyhow::ensure!(value.eq_ignore_ascii_case("100-continue"), "unsupported HTTP expectation");
            head.expect_continue = true;
        } else if name.eq_ignore_ascii_case("TransferID") {
            anyhow::ensure!(head.transfer_id.is_none() && !value.is_empty(), "invalid transfer ID");
            head.transfer_id = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("Content-Type") {
            anyhow::ensure!(head.content_type.is_none(), "ambiguous HTTP content type");
            head.content_type = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("Connection") {
            head.close |= value.split(',').any(|v| v.trim().eq_ignore_ascii_case("close"));
        }
    }
    anyhow::ensure!(!head.chunked || head.length.is_none(), "ambiguous HTTP body length");
    if no_body {
        head.length = None;
        head.chunked = false;
    }
    Ok(head)
}

enum Framing { Fixed, FirstChunk, NextChunk }

pub(super) struct Body<R> {
    input: R,
    framing: Framing,
    pub(super) left: u64,
    budget: u64,
    line: String,
}

/// Read to EOF before parsing another request on the same connection.
pub(super) fn read_body<'a, R: BufRead>(input: &'a mut R, head: &Head, limit: u64) -> anyhow::Result<Body<&'a mut R>> {
    let left = head.length.unwrap_or(0);
    anyhow::ensure!(left <= limit, "HTTP body too large");
    let framing = if head.chunked { Framing::FirstChunk } else { Framing::Fixed };
    Ok(Body { input, framing, left, budget: limit, line: String::new() })
}

impl<R: BufRead> Read for Body<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        if self.left == 0 {
            match self.framing {
                Framing::Fixed => return Ok(0),
                Framing::FirstChunk => self.framing = Framing::NextChunk,
                Framing::NextChunk => {
                    let mut end = [0; 2];
                    self.input.read_exact(&mut end)?;
                    if end != *b"\r\n" { return Err(invalid("missing HTTP chunk terminator")); }
                }
            }
            let line = read_line(&mut self.input, &mut self.line)?;
            let size = line.split_once(';').map_or(line, |(n, _)| n.trim_end_matches([' ', '\t']));
            if !size.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(invalid("invalid HTTP chunk size")); }
            let n = u64::from_str_radix(size, 16).map_err(|_| invalid("invalid HTTP chunk size"))?;
            self.budget = self.budget.checked_sub(n).ok_or_else(|| invalid("HTTP body too large"))?;
            if n == 0 {
                let mut trailers = self.input.by_ref().take(MAX_HEAD);
                loop {
                    let line = read_line(&mut trailers, &mut self.line)?;
                    if line.is_empty() { break; }
                    field(line)?;
                }
                self.framing = Framing::Fixed;
                return Ok(0);
            }
            self.left = n;
        }
        let n = self.input.by_ref().take(self.left).read(buf)?;
        if n == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
        self.left -= n as u64;
        Ok(n)
    }
}

struct ChunkWriter<'a>(&'a mut dyn Write);

impl Write for ChunkWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        write!(self.0, "{:x}\r\n", buf.len())?;
        self.0.write_all(buf)?;
        self.0.write_all(b"\r\n")?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> { self.0.flush() }
}

pub(super) fn write_chunked(output: &mut impl Write, send: impl FnOnce(&mut dyn Write) -> anyhow::Result<()>) -> anyhow::Result<()> {
    send(&mut ChunkWriter(output))?;
    output.write_all(b"0\r\n\r\n")?;
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(input: &mut impl BufRead, limit: u64) -> anyhow::Result<Vec<u8>> {
        let head = read_head(input)?;
        let mut bytes = Vec::new();
        read_body(input, &head, limit)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    fn each_body_stops_before_the_next_message() -> anyhow::Result<()> {
        let mut input = io::BufReader::with_capacity(3, &b"POST /Upload HTTP/1.1\r\nExpect: 100-continue\r\ntRansfer-Encoding: Chunked\r\n\r\n\
            1;ext=1\r\na\r\n2\r\nbc\r\n0\r\nX-End: 1\r\n\r\n\
            HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\noknext"[..]);
        let head = read_head(&mut input)?;
        assert_eq!(head.line, "POST /Upload HTTP/1.1");
        assert!(head.expect_continue);
        assert_eq!(io::read_to_string(read_body(&mut input, &head, 3)?)?, "abc");
        assert!(message(&mut input, 0)?.is_empty());
        assert_eq!(message(&mut input, 2)?, b"ok");
        assert_eq!(io::read_to_string(input)?, "next");
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_oversized_headers() {
        for fields in [
            "TransferID: a\r\ntransferid: b", "Content-Type: a\r\nContent-Type: b", "TransferID: ",
            "Content-Length: +1", "Content-Length : 0", "Content-Length: 0\r\nContent-Length: 1",
            "Transfer-Encoding: chunked\r\nContent-Length: 1", "Transfer-Encoding: gzip", "X: 1\nY: 2",
            &"X: 1\r\n".repeat(6000), &format!("X: {}", "a".repeat(8192)),
        ] {
            let request = format!("POST /Ask HTTP/1.1\r\n{fields}\r\n\r\n");
            assert!(read_head(&mut request.as_bytes()).is_err());
        }
    }

    #[test]
    fn an_early_ack_requires_every_declared_byte() -> anyhow::Result<()> {
        for data in [&b"POST /Upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc"[..],
                     &b"POST /Upload HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"[..]] {
            let mut input = data;
            let head = read_head(&mut input)?;
            let mut body = read_body(&mut input, &head, 3)?;
            body.read_exact(&mut [0; 2])?;
            assert_eq!(body.left, 1);
            body.read_exact(&mut [0; 1])?;
            assert_eq!(body.left, 0);
        }
        Ok(())
    }

    #[test]
    fn rejects_truncated_and_oversized_bodies() {
        for body in ["1\r\na\r\n1\r\nb\r\n0\r\n\r\n", "1\r\na", "1\r\na!!0\r\n\r\n", "0\r\n", "+0\r\n\r\n", "10000000000000000\r\n"] {
            let request = format!("POST /Upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
            assert!(message(&mut request.as_bytes(), 1).is_err(), "{body:?}");
        }
        let bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na";
        assert!(message(&mut &bytes[..], 2).is_err());
        let mut input = &bytes[..];
        assert!(message(&mut input, 1).is_err());
        assert_eq!(input, b"a");
    }

    #[test]
    fn only_a_successful_send_writes_the_last_chunk() -> anyhow::Result<()> {
        let mut output = Vec::new();
        write_chunked(&mut output, |out| {
            out.write_all(b"ab")?;
            assert_eq!(out.write(b"")?, 0);
            Ok(())
        })?;
        assert_eq!(output, b"2\r\nab\r\n0\r\n\r\n");
        output.clear();
        assert!(write_chunked(&mut output, |out| {
            out.write_all(b"ab")?;
            anyhow::bail!("cancelled")
        }).is_err());
        assert_eq!(output, b"2\r\nab\r\n");
        Ok(())
    }
}
