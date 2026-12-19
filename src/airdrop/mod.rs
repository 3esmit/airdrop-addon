//! One explicitly requested transfer over an existing Apple Wireless Direct Link.
//! No background listener, contacts, or persistent identity. An unverified device
//! name is only a hint for the user. Pin the receiver across discovery and the
//! transfer. Only the TLS connection carrying an accepted offer may upload.

mod cpio;
mod dvzip;
mod http;
mod messages;

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, SocketAddrV6, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use mdns_sd::{DaemonEvent, IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

use crate::tls::AnyCert;

const SERVICE: &str = "_airdrop._tcp.local.";
// Discover, pipelined requests and DVZip. URL sharing is not supported.
const FLAGS: u32 = 0x80 | 0x04 | 0x02;
const CONTROL_LIMIT: u64 = 1024 * 1024;
const WAIT: Duration = Duration::from_secs(60);

struct Discovery(ServiceDaemon);

impl Discovery {
    fn on(adapter: &str, link: SocketAddrV6) -> Result<Self> {
        ensure!(link.ip().is_unicast_link_local() && link.scope_id() != 0, "AirDrop needs a scoped link-local address");
        let this = Self(ServiceDaemon::new()?);
        this.0.disable_interface(IfKind::All)?;
        let events = this.0.monitor()?;
        // A link-local IP alone can match several adapters on Windows.
        this.0.enable_interface(adapter)?;
        this.0.disable_interface(IfKind::IPv4)?;
        // Enabling an interface just queues a command. A failed multicast
        // join would otherwise look like a minute with no phones nearby.
        let until = Instant::now() + Duration::from_secs(2);
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            let Ok(event) = events.recv_timeout(left) else { break };
            if matches!(event, DaemonEvent::IpAdd(IpAddr::V6(ip)) if ip == *link.ip()) {
                return Ok(this);
            }
        }
        bail!("AirDrop could not start multicast discovery on {adapter}")
    }

    fn find(&self, link: SocketAddrV6) -> Result<Vec<SocketAddrV6>> {
        let events = self.0.browse(SERVICE)?;
        let mut until = Instant::now() + Duration::from_secs(15);
        let mut found = Vec::new();
        while Instant::now() < until && let Ok(event) = events.recv_timeout(until.saturating_duration_since(Instant::now())) {
            if let ServiceEvent::ServiceResolved(info) = event && info.get_port() != 0 {
                for addr in info.get_addresses() {
                    if let IpAddr::V6(ip) = addr && ip.is_unicast_link_local() && ip != link.ip() {
                        let peer = SocketAddrV6::new(*ip, info.get_port(), 0, link.scope_id());
                        if !found.contains(&peer) {
                            // Bound the number of simultaneous anonymous discovery requests.
                            ensure!(found.len() < 8, "Too many AirDrop receivers nearby");
                            found.push(peer);
                            until = until.min(Instant::now() + Duration::from_secs(2));
                        }
                    }
                }
            }
        }
        ensure!(!found.is_empty(), "No AirDrop receiver found");
        Ok(found)
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}

fn credentials() -> Result<(String, CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
    let key = rcgen::generate_simple_self_signed(vec!["rustyfiles.local".to_owned()])?;
    let cert = key.cert.der().clone();
    let id = crate::tls::fingerprint(&cert)[..12].to_string();
    Ok((id, cert, key.signing_key.serialize_der().into()))
}

fn control(input: &mut impl BufRead, head: &http::Head) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    http::read_body(input, head, CONTROL_LIMIT)?.read_to_end(&mut data)?;
    Ok(data)
}

fn allow_body(out: &mut impl Write, head: &http::Head) -> Result<()> {
    if head.expect_continue {
        out.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        out.flush()?;
    }
    Ok(())
}

fn response(input: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut head = http::read_head(input)?;
    if head.line.starts_with("HTTP/1.1 100 ") {
        head = http::read_head(input)?;
    }
    ensure!(head.line.split_whitespace().take(2).eq(["HTTP/1.1", "200"]), "AirDrop request declined");
    control(input, &head)
}

fn socket(stream: &TcpStream) -> Result<()> {
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    Ok(())
}

// Per-read timeouts alone would let a slow request keep the receiver open indefinitely.
struct Incoming(TcpStream, Option<Instant>);

impl Read for Incoming {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(end) = self.1 {
            let left = end.checked_duration_since(Instant::now()).ok_or(std::io::ErrorKind::TimedOut)?;
            self.0.set_read_timeout(Some(left.min(Duration::from_secs(5))))?;
        }
        self.0.read(buf)
    }
}

impl Write for Incoming {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> { self.0.write(buf) }
    fn flush(&mut self) -> std::io::Result<()> { self.0.flush() }
}

/// The callback runs on the calling worker, before even the file name leaves the PC.
pub fn send(adapter: &str, link: SocketAddrV6, path: &Path, confirm: impl FnOnce(&[String]) -> Option<usize>) -> Result<bool> {
    send_to(link, || Discovery::on(adapter, link)?.find(link), path, confirm)
}

async fn connect_from(link: SocketAddrV6, peer: SocketAddrV6) -> Result<TcpStream> {
    ensure!(link.scope_id() == peer.scope_id(), "AirDrop peer is on a different interface");
    // Windows can assign another link-local address to the tunnel. AWDL peers
    // can only reply to the one derived from the radio's MAC address.
    let tcp = tokio::net::TcpSocket::new_v6()?;
    tcp.bind(SocketAddr::V6(link))?;
    let stream = tokio::time::timeout(Duration::from_secs(5), tcp.connect(SocketAddr::V6(peer))).await??;
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn send_to(
    link: SocketAddrV6, find: impl FnOnce() -> Result<Vec<SocketAddrV6>>, path: &Path,
    confirm: impl FnOnce(&[String]) -> Option<usize>,
) -> Result<bool> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    let name = path.file_name().and_then(|s| s.to_str()).filter(|n| cpio::valid_name(n)).context("Invalid file name")?;
    // Open the selection once, before discovery. FILE_SHARE_READ prevents replacement
    // during the prompts. FILE_FLAG_OPEN_REPARSE_POINT keeps the last component literal.
    let mut file = File::options().read(true).share_mode(1).custom_flags(0x0020_0000).open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file() && meta.file_attributes() & 0x400 == 0 && meta.len() <= cpio::MAX_FILE, "AirDrop supports one regular file up to 512 MiB");
    let peers = find()?;
    let (id, cert, key) = credentials()?;
    let connect = |peer: SocketAddrV6, discovery: bool| -> Result<_> {
        let builder = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous().with_custom_certificate_verifier(Arc::new(AnyCert::new()));
        let config = if discovery { builder.with_no_client_auth() } else {
            builder.with_client_auth_cert(vec![cert.clone()], key.clone_key().into())?
        };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build()?;
        let tcp = runtime.block_on(connect_from(link, peer))?;
        socket(&tcp)?;
        if discovery { tcp.set_write_timeout(Some(Duration::from_secs(5)))?; }
        let mut tcp = Incoming(tcp, discovery.then(|| Instant::now() + Duration::from_secs(5)));
        let mut tls = ClientConnection::new(Arc::new(config), (*peer.ip()).into())?;
        tls.complete_io(&mut tcp)?;
        let fingerprint = crate::tls::fingerprint(tls.peer_certificates().and_then(|chain| chain.first()).context("No device certificate")?);
        Ok((BufReader::new(StreamOwned::new(tls, tcp)), fingerprint))
    };
    let identify = |peer| -> Result<_> {
        let (mut discovery, fingerprint) = connect(peer, true)?;
        let body = messages::discover()?;
        write!(discovery.get_mut(), "POST /Discover HTTP/1.1\r\nUser-Agent: AirDrop/1.0\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n", body.len())?;
        discovery.get_mut().write_all(&body)?;
        discovery.get_mut().flush()?;
        Ok((messages::receiver(&response(&mut discovery)?)?, (peer, fingerprint)))
    };
    // A stale advertisement or a phone in Contacts Only must not hide a
    // responsive receiver. Keep the name, endpoint and certificate together.
    let replies = std::thread::scope(|scope| -> Result<Vec<_>> {
        let workers = peers.into_iter().map(|peer| {
            std::thread::Builder::new().spawn_scoped(scope, move || identify(peer))
        }).collect::<std::io::Result<Vec<_>>>()?;
        workers.into_iter().map(|w| w.join().map_err(|_| anyhow::anyhow!("AirDrop discovery stopped"))).collect()
    })?;
    let (names, devices): (Vec<_>, Vec<_>) = replies.into_iter().flatten().unzip();
    ensure!(!devices.is_empty(), "No AirDrop receiver answered. Check AirDrop visibility on the phone.");
    let Some(index) = confirm(&names) else { return Ok(false) };
    let (peer, pinned) = devices.get(index).context("Invalid AirDrop recipient")?;
    let name_key = names[index].trim().to_lowercase();
    ensure!(names.iter().filter(|n| n.trim().to_lowercase() == name_key).count() == 1,
        "Two AirDrop receivers have the same name. Leave only the intended one visible.");
    let (mut transfer, fingerprint) = connect(*peer, false)?;
    ensure!(&fingerprint == pinned, "AirDrop device changed");
    let (transfer_id, body) = messages::ask(&id, name, meta.len())?;
    write!(transfer.get_mut(), "POST /Ask HTTP/1.1\r\nUser-Agent: AirDrop/1.0\r\nConnection: keep-alive\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")?;
    http::write_chunked(transfer.get_mut(), |out| Ok(out.write_all(&body)?))?;
    response(&mut transfer)?;
    write!(transfer.get_mut(), "POST /Upload HTTP/1.1\r\nUser-Agent: AirDrop/1.0\r\nTransferID: {transfer_id}\r\nTotalBytes: {}\r\nConnection: keep-alive\r\nContent-Type: application/x-cpio\r\nTransfer-Encoding: chunked\r\n\r\n", meta.len())?;
    http::write_chunked(transfer.get_mut(), |out| {
        let mut gzip = flate2::write::GzEncoder::new(out, flate2::Compression::fast());
        cpio::pack(&mut gzip, name, &mut file)?;
        gzip.finish()?;
        Ok(())
    })?;
    response(&mut transfer)?;
    Ok(true)
}

// The radio bridge opens exactly one inbound TCP port on its own interface.
// Preserve the IPv6 scope even if a second adapter uses the same address.
fn receiver_address(mut link: SocketAddrV6) -> SocketAddrV6 {
    link.set_port(8770);
    link
}

/// Listen for one offer. The caller confirms a sender and file name, then marks
/// the completed temporary file as downloaded before it gets its final name.
pub fn receive(
    adapter: &str, link: SocketAddrV6, folder: &Path, confirm: impl FnOnce(&str, &str) -> bool,
    mark: impl FnOnce(&Path) -> Result<()>,
) -> Result<Option<PathBuf>> {
    let discovery = Discovery::on(adapter, link)?;
    let listener = TcpListener::bind(receiver_address(link)).context("AirDrop could not listen on TCP port 8770")?;
    let (id, config) = server()?;
    let flags = FLAGS.to_string();
    let service = ServiceInfo::new(SERVICE, &id, &format!("{id}.local."), IpAddr::V6(*link.ip()),
        listener.local_addr()?.port(), &[("flags", flags.as_str())][..])?;
    // Peers are only on our channel during some availability windows. Each
    // registration sends an announcement and repeats it a second later.
    let mut next = Instant::now();
    let result = listen(listener, config, folder, || {
        if Instant::now() >= next {
            discovery.0.register(service.clone())?;
            next = Instant::now() + Duration::from_secs(2);
        }
        Ok(())
    }, confirm, mark);
    let _ = discovery.0.unregister(service.get_fullname());
    result
}

fn server() -> Result<(String, Arc<ServerConfig>)> {
    let (id, cert, key) = credentials()?;
    let config = ServerConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    Ok((id, Arc::new(config)))
}

fn reply(out: &mut impl Write, status: &str, body: &[u8]) -> Result<()> {
    respond(out, status, body, false)
}

fn respond(out: &mut impl Write, status: &str, body: &[u8], keep_alive: bool) -> Result<()> {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    write!(out, "HTTP/1.1 {status}\r\nConnection: {connection}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n", body.len())?;
    out.write_all(body)?;
    out.flush()?;
    Ok(())
}

type RequestStream = BufReader<StreamOwned<ServerConnection, Incoming>>;

fn accept(
    listener: &TcpListener, config: &Arc<ServerConfig>, deadline: Instant,
    idle: &mut Option<RequestStream>, mut announce: impl FnMut() -> Result<()>,
) -> Result<RequestStream> {
    while Instant::now() < deadline {
        announce()?;
        // A sender can reuse discovery for Ask or leave it idle while opening a
        // new connection. Keep at most one idle session and never wait on it.
        if let Some(mut input) = idle.take() {
            match input.fill_buf() {
                Ok(data) if !data.is_empty() => {
                    input.get_ref().sock.0.set_nonblocking(false)?;
                    return Ok(input);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => *idle = Some(input),
                _ => {}
            }
        }
        match listener.accept() {
            Ok((tcp, _)) => {
                log::info!("AirDrop connection opened");
                tcp.set_nonblocking(false)?;
                socket(&tcp)?;
                let tls = ServerConnection::new(config.clone())?;
                return Ok(BufReader::new(StreamOwned::new(tls, Incoming(tcp, Some(deadline)))));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.into()),
        }
    }
    bail!("AirDrop timed out")
}

fn listen(
    listener: TcpListener, config: Arc<ServerConfig>, folder: &Path, mut announce: impl FnMut() -> Result<()>,
    confirm: impl FnOnce(&str, &str) -> bool, mark: impl FnOnce(&Path) -> Result<()>,
) -> Result<Option<PathBuf>> {
    let deadline = Instant::now() + WAIT;
    listener.set_nonblocking(true)?;
    let mut idle = None;
    loop {
        let mut input = accept(&listener, &config, deadline, &mut idle, &mut announce)?;
        // Some clients close the discovery connection without making a request.
        let Ok(head) = http::read_head(&mut input) else {
            log::info!("AirDrop connection ended before a complete HTTP request");
            continue;
        };
        if head.line == "POST /Discover HTTP/1.1" {
            allow_body(input.get_mut(), &head)?;
            let _ = control(&mut input, &head)?;
            log::info!("AirDrop discovery request");
            respond(input.get_mut(), "200 OK", &messages::reply()?, !head.close)?;
            if !head.close {
                input.get_ref().sock.0.set_nonblocking(true)?;
                idle = Some(input);
            }
            continue;
        }
        if head.line != "POST /Ask HTTP/1.1" {
            log::info!("AirDrop unexpected request before offer");
            let status = if head.line == "POST /Upload HTTP/1.1" { "403 Forbidden" } else { "400 Bad Request" };
            reply(input.get_mut(), status, &[])?;
            continue;
        }
        log::info!("AirDrop offer headers received");
        allow_body(input.get_mut(), &head)?;
        let body = control(&mut input, &head)?;
        let Ok(offer) = messages::offer(&body) else {
            // A plist error can include private values. Only log the structure.
            log::info!("AirDrop offer rejected");
            if log::log_enabled!(log::Level::Debug) && body.starts_with(b"bplist00")
                && let Ok(plist::Value::Dictionary(fields)) = plist::from_bytes(&body) {
                let files = fields.get("Files").and_then(|v| v.as_array());
                let file = files.and_then(|v| v.first()).and_then(|v| v.as_dictionary());
                log::debug!("AirDrop files={:?} sender={} id={} type={} name={} size={} path={} directory={}",
                    files.map(Vec::len), fields.contains_key("SenderComputerName"), fields.contains_key("TransferID"),
                    fields.contains_key("TransferType"), file.is_some_and(|f| f.contains_key("FileName")),
                    file.is_some_and(|f| f.contains_key("FileSize")), file.is_some_and(|f| f.contains_key("FileBomPath")),
                    file.is_some_and(|f| f.contains_key("FileIsDirectory")));
            }
            reply(input.get_mut(), "400 Bad Request", &[])?;
            continue;
        };
        ensure!(Instant::now() < deadline, "AirDrop timed out");
        drop(idle);
        drop(listener);
        log::info!("AirDrop file offered");
        if !confirm(&offer.device, &offer.name) {
            reply(input.get_mut(), "403 Forbidden", &[])?;
            return Ok(None);
        }
        // Keep the same reader: the sender may already have pipelined the upload.
        // Approval never carries over to another connection, even from the same IP.
        let socket = &mut input.get_mut().sock;
        socket.1 = None;
        socket.0.set_read_timeout(Some(WAIT))?;
        respond(input.get_mut(), "200 OK", &messages::reply()?, true)?;
        let head = http::read_head(&mut input)?;
        if head.line != "POST /Upload HTTP/1.1" || head.transfer_id != offer.transfer_id {
            reply(input.get_mut(), "403 Forbidden", &[])?;
            bail!("Upload does not match the approved AirDrop offer");
        }
        let mime = head.content_type.as_deref().unwrap_or_default();
        let dvzip = mime.eq_ignore_ascii_case("application/x-dvzip");
        if !dvzip && !mime.eq_ignore_ascii_case("application/x-cpio") {
            reply(input.get_mut(), "406 Not Acceptable", &[])?;
            bail!("Unsupported AirDrop archive format");
        }
        log::info!("AirDrop upload accepted, DVZip={dvzip}");
        allow_body(input.get_mut(), &head)?;
        let mut tmp = tempfile::NamedTempFile::new_in(folder)?;
        let body = http::read_body(&mut input, &head, cpio::MAX_FILE + CONTROL_LIMIT)?;
        // A phone can wait for our 200 before sending the final HTTP chunk.
        // Stop after the verified archive and never reuse this connection.
        let left = if dvzip {
            let mut decoder = dvzip::Decoder::new(body);
            cpio::unpack_entries(&mut decoder, &offer.archive_name, offer.size, &mut tmp)?;
            decoder.finish()?.left
        } else {
            let mut gzip = flate2::bufread::GzDecoder::new(BufReader::new(body));
            cpio::unpack(&mut gzip, &offer.archive_name, offer.size, &mut tmp)?;
            let remainder = gzip.into_inner();
            ensure!(remainder.buffer().is_empty(), "Extra data after AirDrop archive");
            remainder.get_ref().left
        };
        ensure!(left == 0, "AirDrop upload length does not match the archive");
        tmp.flush()?;
        mark(tmp.path())?;
        // A file sent back from the phone often has the original name. Reserve
        // each candidate atomically, including if another writer wins the race.
        let mut path = folder.join(&offer.name);
        let mut sequence = 1;
        loop {
            match tmp.persist_noclobber(&path) {
                Ok(_) => break,
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists && sequence < 1000 => {
                    tmp = e.file;
                    sequence += 1;
                    path = folder.join(numbered(&offer.name, sequence));
                }
                Err(e) => return Err(e.error.into()),
            }
        }
        if let Err(e) = reply(input.get_mut(), "200 OK", &[]) {
            log::warn!("AirDrop file saved, sender acknowledgement failed: {e}");
        }
        log::info!("AirDrop file saved");
        return Ok(Some(path));
    }
}

fn numbered(name: &str, n: u32) -> String {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    format!("{stem} ({n}){ext}")
}

#[cfg(test)]
mod tests;
