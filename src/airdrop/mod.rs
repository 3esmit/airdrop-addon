//! User-initiated transfers over an existing Apple Wireless Direct Link. An unverified device
//! name is only a hint for the user. Pin the receiver across discovery and the
//! transfer. Only the TLS connection carrying an accepted offer may upload.

mod batch;
mod cpio;
mod dvzip;
mod http;
mod messages;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, SocketAddrV6, TcpListener, TcpStream};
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

pub(crate) struct Identity {
    pub(crate) cert: CertificateDer<'static>,
    pub(crate) key: PrivatePkcs8KeyDer<'static>,
}

impl Identity {
    pub(crate) fn from_parts(cert: CertificateDer<'static>, key: PrivatePkcs8KeyDer<'static>) -> Self {
        Self { cert, key }
    }

    pub(crate) fn fingerprint(&self) -> String { crate::tls::fingerprint(&self.cert) }

    pub(crate) fn generate() -> Result<Self> {
        let (_, cert, key) = credentials()?;
        Ok(Self::from_parts(cert, key))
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
pub(crate) fn send(adapter: &str, link: SocketAddrV6, files: &[PathBuf], identity: &Identity, confirm: impl FnOnce(&[String]) -> Option<usize>) -> Result<bool> {
    send_with(link, || Discovery::on(adapter, link)?.find(link), files, identity, confirm)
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

#[cfg(test)]
fn send_to(
    link: SocketAddrV6, find: impl FnOnce() -> Result<Vec<SocketAddrV6>>, path: &Path,
    confirm: impl FnOnce(&[String]) -> Option<usize>,
) -> Result<bool> {
    send_with(link, find, &[path.to_owned()], &Identity::generate()?, confirm)
}

fn send_with(
    link: SocketAddrV6, find: impl FnOnce() -> Result<Vec<SocketAddrV6>>, files: &[PathBuf], identity: &Identity,
    confirm: impl FnOnce(&[String]) -> Option<usize>,
) -> Result<bool> {
    let selection = batch::Selection::open(files)?;
    let peers = find()?;
    let id = identity.fingerprint();
    let connect = |peer: SocketAddrV6, discovery: bool| -> Result<_> {
        let builder = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous().with_custom_certificate_verifier(Arc::new(AnyCert::new()));
        let config = if discovery { builder.with_no_client_auth() } else {
            builder.with_client_auth_cert(vec![identity.cert.clone()], identity.key.clone_key().into())?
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
    let (transfer_id, body) = messages::ask_items(&id[..12], &selection.items)?;
    write!(transfer.get_mut(), "POST /Ask HTTP/1.1\r\nUser-Agent: AirDrop/1.0\r\nConnection: keep-alive\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")?;
    http::write_chunked(transfer.get_mut(), |out| Ok(out.write_all(&body)?))?;
    response(&mut transfer)?;
    write!(transfer.get_mut(), "POST /Upload HTTP/1.1\r\nUser-Agent: AirDrop/1.0\r\nTransferID: {transfer_id}\r\nTotalBytes: {}\r\nConnection: keep-alive\r\nContent-Type: application/x-cpio\r\nTransfer-Encoding: chunked\r\n\r\n", selection.size)?;
    http::write_chunked(transfer.get_mut(), |out| {
        let mut gzip = flate2::write::GzEncoder::new(out, flate2::Compression::fast());
        selection.write(&mut gzip)?;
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

/// Listen for offers and mark each accepted download before publishing it.
pub(crate) struct Receiver<'a> {
    pub(crate) identity: &'a Identity,
    pub(crate) window: &'a crate::receive_policy::Window,
    pub(crate) authenticate_senders: bool,
    pub(crate) repeat: bool,
    pub(crate) keep_open: &'a dyn Fn() -> bool,
}

pub(crate) fn receive(
    adapter: &str, link: SocketAddrV6, folder: &Path, session: Receiver<'_>,
    mut confirm: impl FnMut(&str, &str, Option<&str>) -> bool,
    mark: impl Fn(&Path) -> Result<()>, mut saved: impl FnMut(PathBuf) -> Result<()>,
) -> Result<()> {
    let active = || session.window.active(Instant::now(), crate::receive_policy::windows_unlocked() && (session.keep_open)());
    if !active() { return Ok(()); }
    let discovery = Discovery::on(adapter, link)?;
    let listener = TcpListener::bind(receiver_address(link)).context("AirDrop could not listen on TCP port 8770")?;
    let (id, config) = server_for(session.identity, session.authenticate_senders)?;
    let flags = FLAGS.to_string();
    let service = ServiceInfo::new(SERVICE, &id, &format!("{id}.local."), IpAddr::V6(*link.ip()),
        listener.local_addr()?.port(), &[("flags", flags.as_str())][..])?;
    // Peers are only on our channel during some availability windows. Each
    // registration sends an announcement and repeats it a second later.
    let mut next = Instant::now();
    let mut announce = || {
        if Instant::now() >= next {
            discovery.0.register(service.clone())?;
            next = Instant::now() + Duration::from_secs(2);
        }
        Ok(())
    };
    let result = (|| {
        while active() {
            let result = listen_until(&listener, config.clone(), folder, session.window.end(),
                session.repeat, &active, &mut announce, &mut confirm, &mark);
            match result {
                Ok(Some(path)) => saved(path)?,
                Ok(None) => {}
                Err(error) if !error.is::<DestinationError>() && !active() => break,
                Err(err) => return Err(err),
            }
            if !session.repeat { break; }
        }
        Ok(())
    })();
    let _ = discovery.0.unregister(service.get_fullname());
    result
}

#[cfg(test)]
fn server() -> Result<(String, Arc<ServerConfig>)> {
    server_for(&Identity::generate()?, false)
}

fn server_for(identity: &Identity, authenticate_senders: bool) -> Result<(String, Arc<ServerConfig>)> {
    let builder = ServerConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    // This proves possession of a key. Trust comes from an exact locally enrolled fingerprint.
    let builder = if authenticate_senders {
        builder.with_client_cert_verifier(Arc::new(AnyCert::optional_client()))
    } else {
        builder.with_no_client_auth()
    };
    let config = builder.with_single_cert(vec![identity.cert.clone()], identity.key.clone_key().into())?;
    Ok((identity.fingerprint()[..12].to_owned(), Arc::new(config)))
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

#[derive(Debug)]
struct DestinationError;

impl std::fmt::Display for DestinationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Could not save the AirDrop download")
    }
}

struct DestinationWriter<'a> {
    file: &'a mut dyn Write,
    failed: bool,
}

impl Write for DestinationWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes).inspect_err(|_| self.failed = true)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush().inspect_err(|_| self.failed = true)
    }
}

fn copy_payload(input: &mut impl Read, file: &mut impl Write, size: u64) -> Result<u64> {
    // io::copy reports both socket and disk errors. A disk error needs to
    // reach the caller even when a repeating receiver tolerates peer errors.
    let mut output = DestinationWriter { file, failed: false };
    let result = io::copy(&mut input.take(size), &mut output);
    if output.failed { result.context(DestinationError) } else { Ok(result?) }
}

fn acknowledge_upload(input: &mut RequestStream) {
    let stream = input.get_mut();
    let result = (|| -> Result<()> {
        reply(stream, "200 OK", &[])?;
        stream.conn.send_close_notify();
        stream.flush()?;
        stream.sock.0.shutdown(Shutdown::Write)?;

        // Windows can reset the connection if we close with the final HTTP
        // chunk unread. Some iPhones only send it after receiving this reply.
        // The archive is already saved, so discard trailing bytes with a bound.
        stream.sock.1 = Some(Instant::now() + Duration::from_secs(1));
        let _ = std::io::copy(&mut (&mut stream.sock).take(64 * 1024), &mut std::io::sink());
        Ok(())
    })();
    if let Err(error) = result {
        log::warn!("AirDrop saved, sender acknowledgement failed: {error}");
    }
}

fn accept(
    listener: &TcpListener, config: &Arc<ServerConfig>, deadline: Option<Instant>,
    idle: &mut Option<RequestStream>, mut announce: impl FnMut() -> Result<()>,
) -> Result<RequestStream> {
    while deadline.is_none_or(|end| Instant::now() < end) {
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
                // Even a receiver without a session deadline bounds the pre-offer request.
                let end = Instant::now() + WAIT;
                let end = deadline.map_or(end, |session_end| session_end.min(end));
                return Ok(BufReader::new(StreamOwned::new(tls, Incoming(tcp, Some(end)))));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.into()),
        }
    }
    bail!("AirDrop timed out")
}

#[cfg(test)]
fn listen(
    listener: TcpListener, config: Arc<ServerConfig>, folder: &Path, announce: impl FnMut() -> Result<()>,
    mut confirm: impl FnMut(&str, &str) -> bool, mark: impl Fn(&Path) -> Result<()>,
) -> Result<Option<PathBuf>> {
    listen_until(&listener, config, folder, Some(Instant::now() + WAIT), false, || true, announce,
        |device, file, _| confirm(device, file), mark)
}

fn listen_until(
    listener: &TcpListener, config: Arc<ServerConfig>, folder: &Path, deadline: Option<Instant>,
    repeat: bool, active: impl Fn() -> bool, mut announce: impl FnMut() -> Result<()>,
    mut confirm: impl FnMut(&str, &str, Option<&str>) -> bool, mark: impl Fn(&Path) -> Result<()>,
) -> Result<Option<PathBuf>> {
    listener.set_nonblocking(true)?;
    let mut idle = None;
    loop {
        let input = accept(listener, &config, deadline, &mut idle, || {
            ensure!(active(), "AirDrop receive session ended");
            announce()
        })?;
        match handle_connection(input, &mut idle, folder, deadline, &active, &mut confirm, &mark) {
            Ok(PeerOutcome::Continue) => {}
            Ok(PeerOutcome::Declined) => return Ok(None),
            Ok(PeerOutcome::Saved(path)) => return Ok(Some(path)),
            Err(error) if repeat && !error.is::<DestinationError>() => {
                // Cleanup is scoped to the connection. Other peers can still
                // offer files during the original receive window.
                log::info!("AirDrop peer disconnected or sent an invalid transfer");
            }
            Err(error) => return Err(error),
        }
    }
}

enum PeerOutcome { Continue, Declined, Saved(PathBuf) }

fn handle_connection(
    mut input: RequestStream, idle: &mut Option<RequestStream>, folder: &Path, deadline: Option<Instant>,
    active: &impl Fn() -> bool, confirm: &mut impl FnMut(&str, &str, Option<&str>) -> bool,
    mark: &impl Fn(&Path) -> Result<()>,
) -> Result<PeerOutcome> {
    // Some clients close the discovery connection without making a request.
    let Ok(head) = http::read_head(&mut input) else {
        log::info!("AirDrop connection ended before a complete HTTP request");
        return Ok(PeerOutcome::Continue);
    };
    if head.line == "POST /Discover HTTP/1.1" {
        allow_body(input.get_mut(), &head)?;
        let _ = control(&mut input, &head)?;
        log::info!("AirDrop discovery request");
        respond(input.get_mut(), "200 OK", &messages::reply()?, !head.close)?;
        if !head.close {
            input.get_ref().sock.0.set_nonblocking(true)?;
            *idle = Some(input);
        }
        return Ok(PeerOutcome::Continue);
    }
    if head.line != "POST /Ask HTTP/1.1" {
        log::info!("AirDrop unexpected request before offer");
        let status = if head.line == "POST /Upload HTTP/1.1" { "403 Forbidden" } else { "400 Bad Request" };
        reply(input.get_mut(), status, &[])?;
        return Ok(PeerOutcome::Continue);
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
        return Ok(PeerOutcome::Continue);
    };
    ensure!(deadline.is_none_or(|end| Instant::now() < end), "AirDrop timed out");
    drop(idle.take());
    log::info!("AirDrop file offered");
    let fingerprint = input.get_ref().conn.peer_certificates()
        .and_then(|chain| chain.first()).map(crate::tls::fingerprint);
    if !active() || !confirm(&offer.device, &offer.name, fingerprint.as_deref()) || !active() {
        reply(input.get_mut(), "403 Forbidden", &[])?;
        return Ok(PeerOutcome::Declined);
    }
    // Keep the same reader: the sender may already have pipelined the upload.
    // Approval never carries over to another connection, even from the same IP.
    let socket = &mut input.get_mut().sock;
    // Finish an already accepted transfer after visibility expires, with a separate deadline.
    socket.1 = Some(Instant::now() + Duration::from_secs(600));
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
    if let Some(items) = &offer.batch {
        let stage = tempfile::tempdir_in(folder).context(DestinationError)?;
        let body = http::read_body(&mut input, &head, batch::ARCHIVE_LIMIT)?;
        let left = if dvzip {
            let mut decoder = dvzip::Decoder::new(body);
            batch::extract(&mut decoder, items, &stage, mark)?;
            decoder.finish()?.left
        } else {
            let mut gzip = flate2::bufread::GzDecoder::new(BufReader::new(body));
            batch::extract(&mut gzip, items, &stage, mark)?;
            cpio::check_padding(&mut gzip)?;
            let remainder = gzip.into_inner();
            ensure!(remainder.buffer().is_empty(), "Extra data after AirDrop archive");
            remainder.get_ref().left
        };
        ensure!(left == 0, "AirDrop upload length does not match the archive");
        let path = batch::publish(&stage, folder).context(DestinationError)?;
        acknowledge_upload(&mut input);
        return Ok(PeerOutcome::Saved(path));
    }
    let mut tmp = tempfile::NamedTempFile::new_in(folder).context(DestinationError)?;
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
    tmp.flush().context(DestinationError)?;
    mark(tmp.path()).context(DestinationError)?;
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
            Err(e) => return Err(e.error).context(DestinationError),
        }
    }
    acknowledge_upload(&mut input);
    log::info!("AirDrop file saved");
    Ok(PeerOutcome::Saved(path))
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
