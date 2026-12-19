use super::*;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn grouped_files_arrive_and_offer_carries_the_authenticated_sender_identity() -> Result<()> {
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let file = source.path().join("note.txt");
    let directory = source.path().join("férias");
    std::fs::create_dir(&directory)?;
    std::fs::write(&file, b"note")?;
    std::fs::write(directory.join("photo.txt"), b"photo")?;
    let listener = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(address) = listener.local_addr()? else { unreachable!() };
    let sender = Identity::generate()?;
    let expected = sender.fingerprint();
    let (_, config) = server_for(&Identity::generate()?, true)?;
    std::thread::scope(|scope| -> Result<()> {
        let receive = scope.spawn(|| listen_until(&listener, config, destination.path(),
            Some(Instant::now() + Duration::from_secs(10)), false, || true, || Ok(()),
            |_, _, fingerprint| fingerprint == Some(expected.as_str()), |_| Ok(())));
        assert!(send_with(
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
            || Ok(vec![address]), &[file, directory], &sender,
            |names| (names == ["RustyFiles"]).then_some(0),
        )?);
        let saved = receive.join().unwrap()?.context("group was not received")?;
        assert_eq!(std::fs::read(saved.join("note.txt"))?, b"note");
        assert_eq!(std::fs::read(saved.join("férias/photo.txt"))?, b"photo");
        Ok(())
    })
}

#[test]
fn an_untimed_listener_can_receive_twice_from_the_same_enrolled_identity() -> Result<()> {
    use crate::receive_policy::{Decision, Policy, decide};

    let source = tempfile::tempdir()?;
    let target = tempfile::tempdir()?;
    let path = source.path().join("trusted.txt");
    std::fs::write(&path, b"trusted offer")?;
    let listener = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(address) = listener.local_addr()? else { unreachable!() };
    let link = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
    let trusted = Identity::generate()?;
    let stranger = Identity::generate()?;
    let expected = trusted.fingerprint();
    let (_, config) = server_for(&Identity::generate()?, true)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    std::thread::scope(|scope| -> Result<()> {
        let receive = scope.spawn(|| -> Result<_> {
            let mut saved = Vec::new();
            for expected_decision in [Decision::Accept, Decision::Ask, Decision::Accept] {
                let path = listen_until(&listener, config.clone(), target.path(), None, true, || Instant::now() < deadline,
                    || Ok(()), |_, _, fingerprint| {
                        let decision = decide(Policy::Trusted, true, fingerprint == Some(expected.as_str()));
                        assert_eq!(decision, expected_decision);
                        decision == Decision::Accept
                    }, |_| Ok(()))?;
                saved.extend(path);
            }
            Ok(saved)
        });
        for (identity, enrolled) in [(&trusted, true), (&stranger, false), (&trusted, true)] {
            let result = send_with(link, || Ok(vec![address]), std::slice::from_ref(&path), identity, |_| Some(0));
            if enrolled { assert!(result?); } else { assert!(result.is_err()); }
        }
        let saved = receive.join().unwrap()?;
        assert_eq!(saved.len(), 2);
        assert_ne!(saved[0], saved[1]);
        assert_eq!(std::fs::read_dir(target.path())?.count(), 2);
        for path in saved { assert_eq!(std::fs::read(path)?, b"trusted offer"); }
        Ok(())
    })
}

#[test]
fn a_profile_can_send_while_an_incoming_offer_waits_for_approval() -> Result<()> {
    let local = tempfile::tempdir()?;
    let remote = tempfile::tempdir()?;
    let outgoing = local.path().join("outgoing.txt");
    let incoming = remote.path().join("incoming.txt");
    std::fs::write(&outgoing, b"outgoing")?;
    std::fs::write(&incoming, b"incoming")?;
    let local_listener = TcpListener::bind("[::1]:0")?;
    let remote_listener = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(local_address) = local_listener.local_addr()? else { unreachable!() };
    let SocketAddr::V6(remote_address) = remote_listener.local_addr()? else { unreachable!() };
    let link = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
    let local_server = server()?.1;
    let remote_server = server()?.1;
    let (offered, offer) = std::sync::mpsc::channel();
    let (sent, send_complete) = std::sync::mpsc::channel();
    let deadline = Instant::now() + Duration::from_secs(10);

    std::thread::scope(|scope| -> Result<()> {
        let local_dir = local.path();
        let remote_dir = remote.path();
        let local_receive = scope.spawn(move || {
            let _receiving = crate::reserve_action(local_dir, &crate::Action::Receive(local_dir.to_owned()))?;
            listen_until(&local_listener, local_server, local_dir, Some(deadline), true, || true, || Ok(()),
                |_, name, _| offered.send(()).is_ok() && name == "incoming.txt"
                    && send_complete.recv_timeout(Duration::from_secs(5)).is_ok(),
                |_| Ok(()))
        });
        let remote_receive = scope.spawn(move || {
            listen_until(&remote_listener, remote_server, remote_dir, Some(deadline), false, || true, || Ok(()),
                |_, name, _| name == "outgoing.txt", |_| Ok(()))
        });
        let remote_send = scope.spawn(|| send_to(link, || Ok(vec![local_address]), &incoming, |_| Some(0)));
        offer.recv_timeout(Duration::from_secs(5))?;
        let _sending = crate::reserve_action(local_dir, &crate::Action::Send(outgoing.clone()))?;
        assert!(send_to(link, || Ok(vec![remote_address]), &outgoing, |_| Some(0))?);
        sent.send(())?;
        assert!(remote_send.join().unwrap()?);
        let saved_locally = local_receive.join().unwrap()?.context("incoming transfer was not saved")?;
        let saved_remotely = remote_receive.join().unwrap()?.context("outgoing transfer was not saved")?;
        assert_eq!(std::fs::read(saved_locally)?, b"incoming");
        assert_eq!(std::fs::read(saved_remotely)?, b"outgoing");
        Ok(())
    })
}

#[test]
fn repeating_prompted_receiver_asks_again_after_a_decline() -> Result<()> {
    use crate::receive_policy::{Decision, Policy, decide};

    let source = tempfile::tempdir()?;
    let target = tempfile::tempdir()?;
    let listener = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(address) = listener.local_addr()? else { unreachable!() };
    let link = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
    let sender = Identity::generate()?;
    let (_, server) = server()?;
    let offers = [("one.txt", true), ("two.txt", false), ("three.txt", true)];
    let deadline = Instant::now() + Duration::from_secs(10);
    std::thread::scope(|scope| -> Result<()> {
        let receive = scope.spawn(|| -> Result<()> {
            for (expected, approve) in offers {
                let saved = listen_until(&listener, server.clone(), target.path(), None, true,
                    || Instant::now() < deadline, || Ok(()), |_, filename, _| {
                        assert_eq!(filename, expected);
                        assert_eq!(decide(Policy::Ask, true, true), Decision::Ask);
                        approve
                    }, |_| Ok(()))?;
                assert_eq!(saved.is_some(), approve);
                if let Some(path) = saved {
                    assert_eq!(std::fs::read(path)?, expected.as_bytes());
                }
            }
            Ok(())
        });
        for (name, approve) in offers {
            let file = source.path().join(name);
            std::fs::write(&file, name)?;
            let result = send_with(link, || Ok(vec![address]), &[file], &sender, |_| Some(0));
            if approve { assert!(result?); } else { assert!(result.is_err()); }
        }
        receive.join().unwrap()?;
        assert_eq!(std::fs::read_dir(target.path())?.count(), 2);
        assert!(!target.path().join("two.txt").exists());
        Ok(())
    })
}

#[test]
fn interrupted_upload_does_not_end_a_repeating_receiver() -> Result<()> {
    let source = tempfile::tempdir()?;
    let target = tempfile::tempdir()?;
    let file = source.path().join("complete.txt");
    std::fs::write(&file, b"complete transfer")?;
    let listener = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(address) = listener.local_addr()? else { unreachable!() };
    let sender = Identity::generate()?;
    let fingerprint = sender.fingerprint();
    let (_, server) = server_for(&Identity::generate()?, true)?;
    let client = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous().with_custom_certificate_verifier(Arc::new(AnyCert::new()))
        .with_client_auth_cert(vec![sender.cert.clone()], sender.key.clone_key().into())?;
    std::thread::scope(|scope| -> Result<()> {
        let receive = scope.spawn(|| listen_until(&listener, server, target.path(),
            Some(Instant::now() + Duration::from_secs(10)), true, || true, || Ok(()),
            |_, _, presented| presented == Some(fingerprint.as_str()), |_| Ok(())));
        let tcp = TcpStream::connect(address)?;
        tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
        let tls = ClientConnection::new(Arc::new(client), (*address.ip()).into())?;
        let mut wire = BufReader::new(StreamOwned::new(tls, tcp));
        let (id, offer) = messages::ask(&fingerprint[..12], "interrupted.txt", 5)?;
        write!(wire.get_mut(), "POST /Ask HTTP/1.1\r\nContent-Length: {}\r\n\r\n", offer.len())?;
        wire.get_mut().write_all(&offer)?;
        wire.get_mut().flush()?;
        response(&mut wire)?;
        write!(wire.get_mut(), "POST /Upload HTTP/1.1\r\nContent-Type: application/x-dvzip\r\nTransferID: {id}\r\nContent-Length: 20\r\n\r\n")?;
        wire.get_mut().write_all(&0x8000_0010u32.to_be_bytes())?;
        wire.get_mut().conn.send_close_notify();
        wire.get_mut().flush()?;
        drop(wire);

        let link = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
        let sent = send_with(link, || Ok(vec![address]), &[file], &sender, |_| Some(0));
        let saved = receive.join().unwrap()?.context("the second file was not received")?;
        assert!(sent?);
        assert_eq!(std::fs::read(saved)?, b"complete transfer");
        assert_eq!(std::fs::read_dir(target.path())?.count(), 1);
        Ok(())
    })
}

#[test]
fn an_offer_cannot_start_upload_after_a_receive_session_is_stopped() -> Result<()> {
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let file = source.path().join("sample.txt");
    std::fs::write(&file, b"sample")?;
    let listener = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(address) = listener.local_addr()? else { unreachable!() };
    let (_, config) = server()?;
    let active = AtomicBool::new(true);
    std::thread::scope(|scope| -> Result<()> {
        let receive = scope.spawn(|| listen_until(&listener, config, destination.path(),
            Some(Instant::now() + Duration::from_secs(10)), false, || active.load(Ordering::Acquire), || Ok(()),
            |_, _, presented| {
                assert!(presented.is_none());
                active.store(false, Ordering::Release);
                true
            }, |_| Ok(())));
        let sent = send_to(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
            || Ok(vec![address]), &file, |_| Some(0));
        assert!(sent.is_err());
        assert!(receive.join().unwrap()?.is_none());
        assert_eq!(std::fs::read_dir(destination.path())?.count(), 0);
        Ok(())
    })
}

// Exercise both HTTPS endpoints over IPv6 loopback. No multicast, adapter or phone is involved.
fn pair(accept: bool, collision: bool, fail_mark: bool, repeat: bool) -> Result<()> {
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let name = "café.txt";
    let path = source.path().join(name);
    let received = destination.path().join(name);
    let mut bytes = vec![0; 128 * 1024 + 1];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    std::fs::write(&path, &bytes)?;
    if collision {
        std::fs::write(&received, b"original")?;
        std::fs::write(destination.path().join("café (2).txt"), b"copy")?;
    }
    let listener = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(addr) = listener.local_addr()? else { unreachable!() };
    let (_, config) = server()?;
    let mut asked = false;
    let marked = AtomicBool::new(false);
    let (sent, saved) = std::thread::scope(|scope| {
        let handle = scope.spawn(|| listen_until(&listener, config, destination.path(),
            Some(Instant::now() + Duration::from_secs(10)), repeat, || true, || Ok(()), |peer, file, _| {
            assert_eq!((peer, file), ("RustyFiles", name));
            asked = true;
            accept
        }, |tmp| {
            assert_eq!(std::fs::read(tmp)?, bytes);
            marked.store(true, Ordering::Relaxed);
            ensure!(!fail_mark, "Cannot mark the download");
            Ok(())
        }));
        let sent = send_to("[::1]:0".parse().unwrap(), || Ok(vec![addr]), &path, |peers| {
            assert!(std::fs::rename(&path, path.with_extension("old")).is_err());
            (peers == ["RustyFiles"]).then_some(0)
        });
        (sent, handle.join().unwrap())
    });
    assert!(asked);
    assert_eq!(marked.load(Ordering::Relaxed), accept);
    if fail_mark {
        assert!(sent.is_err() && saved.unwrap_err().is::<DestinationError>() && !received.exists());
    } else if collision {
        assert!(sent?);
        let target = destination.path().join("café (3).txt");
        assert_eq!(saved?.as_ref(), Some(&target));
        assert_eq!(std::fs::read(&target)?, bytes);
        assert_eq!(std::fs::read(destination.path().join("café (2).txt"))?, b"copy");
        assert_eq!(std::fs::read(&received)?, b"original");
    } else if accept {
        assert!(sent?);
        assert_eq!(saved?.as_ref(), Some(&received));
        assert_eq!(std::fs::read(&received)?, bytes);
    } else {
        assert!(sent.is_err() && saved?.is_none());
        assert!(!received.exists());
    }
    assert_eq!(std::fs::read_dir(destination.path())?.count(), usize::from(accept && !fail_mark) + 2 * usize::from(collision));
    Ok(())
}

#[test]
fn approved_file_arrives_intact() -> Result<()> { pair(true, false, false, false) }

#[test]
fn decline_prevents_upload() -> Result<()> { pair(false, false, false, false) }

#[test]
fn never_replace_an_existing_file() -> Result<()> { pair(true, true, false, false) }

#[test]
fn unmarked_files_are_discarded() -> Result<()> {
    pair(true, false, true, false)?;
    pair(true, false, true, true)
}

#[test]
fn receiver_uses_the_bridge_port_only_on_the_selected_link() {
    for index in [7, 12] {
        let ip = "fe80::89:1aff:fe02:4567".parse().unwrap();
        let link = SocketAddrV6::new(ip, 0, 0, index);
        assert_eq!(receiver_address(link), SocketAddrV6::new(ip, 8770, 0, index));
    }
}

#[test]
fn discovery_requires_a_scoped_link() {
    for address in ["[::1]:0", "[fe80::1234]:0", "[2001:db8::1]:0"] {
        assert!(Discovery::on("awdl0", address.parse().unwrap()).is_err());
    }
}

#[test]
fn discovery_reports_a_missing_adapter_before_browsing() {
    let link = "[fe80::89:1aff:fe02:4567%7]:0".parse().unwrap();
    assert!(Discovery::on("awdl-rustyfiles-missing-test-interface", link).is_err());
}

#[tokio::test]
async fn outgoing_connections_stay_on_the_selected_link() -> Result<()> {
    let listener = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(peer) = listener.local_addr()? else { unreachable!() };
    let local: SocketAddrV6 = "[::1]:0".parse()?;
    let mut other = peer;
    other.set_scope_id(7);
    assert!(connect_from(local, other).await.unwrap_err().to_string().contains("different interface"));
    // An occupied source endpoint must fail instead of falling back to the OS default.
    let occupied = TcpListener::bind("[::1]:0")?;
    let SocketAddr::V6(source) = occupied.local_addr()? else { unreachable!() };
    assert!(connect_from(source, peer).await.is_err());
    let connection = connect_from(local, peer).await?;
    assert_eq!(connection.local_addr()?.ip(), *local.ip());
    assert_eq!(connection.peer_addr()?, SocketAddr::V6(peer));
    Ok(())
}

// A minimal independent wire fixture. A sender may pipeline the request and wait
// for the reply after the archive, before sending the final zero-length HTTP chunk.
#[test]
fn upload_needs_the_approved_id_but_not_the_last_http_chunk() -> Result<()> {
    const ID: &str = "56C9AA4E-66DE-4836-8150-E42D2CBA40C9";
    let file = b"0707070000010003771006000005010000240000010000001451234567000000600000000003a.txt\0abc";
    let trailer = b"0707070000000000000000000000000000000000010000000000000000000001300000000000TRAILER!!!\0";
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(file)?;
    gzip.write_all(trailer)?;
    let archive = gzip.finish()?;
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    zlib.write_all(file)?;
    let compressed = zlib.finish()?;
    let mut dvzip = (compressed.len() as u32).to_be_bytes().to_vec();
    dvzip.extend_from_slice(&compressed);
    dvzip.extend_from_slice(&(0x8000_0000 | trailer.len() as u32).to_be_bytes());
    dvzip.extend_from_slice(trailer);
    let newc = include_bytes!("fixtures/libarchive-newc-file.cpio");
    let mut newc_dvzip = (0x8000_0000 | newc.len() as u32).to_be_bytes().to_vec();
    newc_dvzip.extend_from_slice(newc);
    for (id, mime, archive, filename, contents) in [
        (ID, "application/x-cpio", &archive, "a.txt", &b"abc"[..]),
        (ID, "application/x-dvzip", &dvzip, "a.txt", &b"abc"[..]),
        (ID, "application/x-dvzip", &newc_dvzip, "sample.txt", &b"apple"[..]),
        ("89F95D26-FD3F-47D4-873B-CA883EB4748E", "application/x-cpio", &archive, "a.txt", &b"abc"[..]),
    ] {
        let mut body = Vec::new();
        plist::to_writer_binary(&mut body, &serde_json::json!({
            "SenderComputerName": "Phone", "TransferID": {"id": ID}, "TransferType": {"files": {}},
            "Files": [{"FileName":filename, "FileSize":contents.len(), "FileIsDirectory":false, "FileBomPath":format!("./{filename}")}]
        }))?;
        let folder = tempfile::tempdir()?;
        let listener = TcpListener::bind("[::1]:0")?;
        let addr = listener.local_addr()?;
        let (_, config) = server()?;
        let path = folder.path().to_owned();
        let receiver = std::thread::spawn(move || listen(listener, config, &path, || Ok(()), |peer, name| {
            (peer, name) == ("Phone", filename)
        }, |_| Ok(())));
        let client = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous().with_custom_certificate_verifier(Arc::new(AnyCert::new())).with_no_client_auth();
        let client = Arc::new(client);
        let connect = || -> Result<_> {
            let tcp = TcpStream::connect(addr)?;
            tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
            Ok(BufReader::new(StreamOwned::new(ClientConnection::new(client.clone(), addr.ip().into())?, tcp)))
        };
        let mut discovery = connect()?;
        discovery.get_mut().write_all(b"POST /Discover HTTP/1.1\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n")?;
        discovery.get_mut().flush()?;
        assert_eq!(messages::receiver(&response(&mut discovery)?)?, "RustyFiles");
        // One client leaves discovery idle. The other reuses it for the transfer.
        let mut wire = if id == ID { connect()? } else { discovery };
        let out = wire.get_mut();
        write!(out, "POST /Ask HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n", body.len())?;
        out.flush()?;
        assert!(http::read_head(&mut wire)?.line.contains("100 Continue"));
        let out = wire.get_mut();
        out.write_all(&body)?;
        write!(out, "POST /Upload HTTP/1.1\r\nContent-Type: {mime}\r\nTransferID: {id}\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n")?;
        out.flush()?;
        let ask = http::read_head(&mut wire)?;
        assert!(!ask.close && ask.line.contains("200 OK"));
        control(&mut wire, &ask)?;
        let head = http::read_head(&mut wire)?;
        if id == ID {
            assert!(head.line.contains("100 Continue"));
            write!(wire.get_mut(), "{:x}\r\n", archive.len())?;
            wire.get_mut().write_all(archive)?;
            wire.get_mut().write_all(b"\r\n")?;
            wire.get_mut().flush()?;
            let ack = http::read_head(&mut wire)?;
            assert!(ack.close && ack.line.contains("200 OK"));
            if mime == "application/x-dvzip" {
                wire.get_mut().write_all(b"0\r\n\r\n")?;
            }
            wire.get_mut().conn.send_close_notify();
            wire.get_mut().flush()?;
            wire.get_mut().sock.shutdown(Shutdown::Write)?;
            assert!(wire.fill_buf()?.is_empty());
            assert_eq!(std::fs::read(receiver.join().unwrap()?.unwrap())?, contents);
        } else {
            assert!(head.line.contains("403 Forbidden"));
            assert!(receiver.join().unwrap().is_err());
            assert_eq!(folder.path().read_dir()?.count(), 0);
        }
    }
    Ok(())
}

#[test]
fn only_the_selected_phone_gets_an_offer() -> Result<()> {
    for ambiguous in [false, true] {
        let source = tempfile::NamedTempFile::new()?.into_temp_path();
        let mut endpoints = Vec::new();
        let mut phones = Vec::new();
        for _ in 0..3 {
            let listener = TcpListener::bind("[::1]:0")?;
            listener.set_nonblocking(true)?;
            let SocketAddr::V6(addr) = listener.local_addr()? else { unreachable!() };
            endpoints.push(addr);
            phones.push((listener, server()?.1));
        }
        let sender = std::thread::spawn(move || send_to("[::1]:0".parse().unwrap(), || Ok(endpoints), &source, |names| {
            assert_eq!(names, ["Phone A", if ambiguous { "phone a" } else { "Phone B" }]);
            Some(1)
        }));
        let next = |index: usize| {
            let (listener, config) = &phones[index];
            accept(listener, config, Some(Instant::now() + Duration::from_secs(5)), &mut None, || Ok(()))
        };
        // One receiver declines anonymous discovery. Answer in reverse order
        // to make sure the picker still identifies the right certificate.
        for ix in (0..3).rev() {
            let mut wire = next(ix)?;
            let head = http::read_head(&mut wire)?;
            assert_eq!(head.line, "POST /Discover HTTP/1.1");
            assert_eq!(control(&mut wire, &head)?, messages::discover()?);
            if ix == 1 {
                reply(wire.get_mut(), "403 Forbidden", &[])?;
            } else {
                let name = if ix == 0 { "Phone A" } else if ambiguous { "phone a" } else { "Phone B" };
                let mut data = Vec::new();
                plist::to_writer_binary(&mut data, &serde_json::json!({"ReceiverComputerName": name}))?;
                reply(wire.get_mut(), "200 OK", &data)?;
            }
        }
        if ambiguous {
            assert!(sender.join().unwrap().unwrap_err().to_string().contains("same name"));
        } else {
            let mut wire = next(2)?;
            let head = http::read_head(&mut wire)?;
            assert_eq!(head.line, "POST /Ask HTTP/1.1");
            assert!(messages::offer(&control(&mut wire, &head)?).is_ok());
            reply(wire.get_mut(), "403 Forbidden", &[])?;
            assert!(sender.join().unwrap().unwrap_err().to_string().contains("declined"));
        }
        for (listener, _) in phones {
            assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        }
    }
    Ok(())
}

#[test]
fn decline_or_a_changed_receiver_stops_before_the_name_is_sent() -> Result<()> {
    for approve in [false, true] {
        let source = tempfile::NamedTempFile::new()?.into_temp_path();
        let listener = TcpListener::bind("[::1]:0")?;
        listener.set_nonblocking(true)?;
        let SocketAddr::V6(addr) = listener.local_addr()? else { unreachable!() };
        let sender = std::thread::spawn(move || send_to("[::1]:0".parse().unwrap(), || Ok(vec![addr]), &source, |_| approve.then_some(0)));
        let next = || -> Result<_> {
            accept(&listener, &server()?.1, Some(Instant::now() + Duration::from_secs(5)), &mut None, || Ok(()))
        };
        let mut discovery = next()?;
        let head = http::read_head(&mut discovery)?;
        assert_eq!(head.line, "POST /Discover HTTP/1.1");
        assert_eq!(control(&mut discovery, &head)?, messages::discover()?);
        reply(discovery.get_mut(), "200 OK", &messages::reply()?)?;
        drop(discovery);
        if approve {
            // Same address, different TLS identity. No Ask can be sent on the second connection.
            let mut other = next()?;
            assert!(!matches!(other.read(&mut [0]), Ok(1)));
            assert!(sender.join().unwrap().unwrap_err().to_string().contains("device changed"));
        } else {
            drop(listener);
            assert!(!sender.join().unwrap()?);
        }
    }
    Ok(())
}
