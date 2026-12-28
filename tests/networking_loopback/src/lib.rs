//! Networking integration tests over real loopback QUIC sockets.
//!
//! Clients pin the server certificate (SHA-256 fingerprint) and a mismatched
//! pin is rejected during the TLS handshake.

#![allow(clippy::type_complexity)]

#[cfg(test)]
mod tests {
    use input::testing::RecordingSink;
    use input::{InputDispatcher, InputError};
    use networking::{
        accept_message, recv_datagram, request, send_datagram, write_frame_to_stream, CertPin,
        QuicClient, QuicServer, RelayClient, RelayHub, RelayPacket,
    };
    use protocol::{Message, Permissions};
    use quinn::Connection;
    use security::{SecurityError, SessionGrant};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    const FAR_FUTURE_MS: u64 = 10_000_000_000_000;

    fn unix_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    /// Minimal receiving endpoint mirroring the agent: every input action is
    /// gated through `InputDispatcher` + `SessionGrant::require`.
    async fn serve_control(conn: Connection) {
        let mut grant: Option<SessionGrant> = None;
        let mut dispatcher = InputDispatcher::with_sink(RecordingSink::default());
        loop {
            let (mut send, _recv, epoch, msg) = match accept_message(&conn).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let now = unix_ms();
            let (reply, close) = match msg {
                Message::Hello { device_id, .. } => (
                    Message::HelloAck {
                        accepted: !device_id.is_empty(),
                    },
                    false,
                ),
                Message::SessionGrant(payload) => match SessionGrant::new(payload) {
                    Ok(g) => {
                        let reply = Message::PermissionUpdate {
                            permissions: g.permissions(),
                            expires_at_ms: g.expires_at_ms(),
                        };
                        grant = Some(g);
                        (reply, false)
                    }
                    Err(_) => (Message::Goodbye { reason: 2 }, true),
                },
                Message::Heartbeat { seq } => (Message::Heartbeat { seq }, false),
                Message::Goodbye { reason } => (Message::Goodbye { reason }, true),
                other => match grant.as_ref() {
                    None => (Message::Goodbye { reason: 1 }, true),
                    Some(g) => match dispatcher.handle_protocol_input(g, now, epoch, &other) {
                        Ok(()) => (Message::Heartbeat { seq: 0 }, false),
                        Err(InputError::Security(SecurityError::PermissionDenied(_))) => {
                            (Message::Goodbye { reason: 3 }, true)
                        }
                        Err(InputError::Security(SecurityError::EpochMismatch { .. })) => {
                            (Message::Goodbye { reason: 5 }, true)
                        }
                        Err(_) => (Message::Goodbye { reason: 7 }, true),
                    },
                },
            };
            let write_result = if close {
                networking::write_frame_and_wait(&mut send, epoch, &reply).await
            } else {
                write_frame_to_stream(&mut send, epoch, &reply).await
            };
            if write_result.is_err() {
                break;
            }
            if close {
                break;
            }
        }
        dispatcher.on_disconnect();
    }

    async fn spawn_control_server() -> (Arc<QuicServer>, SocketAddr, tokio::task::JoinHandle<()>) {
        let server = Arc::new(QuicServer::bind(loopback()).expect("bind server"));
        let addr = server.local_addr().expect("local addr");
        let srv = server.clone();
        let task = tokio::spawn(async move {
            while let Some(conn) = srv.accept().await {
                tokio::spawn(async move {
                    serve_control(conn).await;
                });
            }
        });
        (server, addr, task)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_control_roundtrip_and_capability_enforcement() {
        let (_server, addr, task) = spawn_control_server().await;
        let client = QuicClient::bind_pinned(_server.pin()).expect("client bind");
        let conn = timeout(Duration::from_secs(10), client.connect(addr, "localhost"))
            .await
            .expect("connect timeout")
            .expect("connect");

        // 1) Hello handshake.
        let (_, ack) = timeout(
            Duration::from_secs(10),
            request(
                &conn,
                1,
                &Message::Hello {
                    device_id: "viewer-client-a".into(),
                    versions: vec![1],
                },
            ),
        )
        .await
        .expect("hello timeout")
        .expect("hello");
        assert_eq!(ack, Message::HelloAck { accepted: true });

        // 2) View-only grant: screen view allowed, keyboard denied by the
        //    receiving endpoint even though the frame is well-formed.
        let view_only = SessionGrant::issue(
            [0xA1; 16],
            7,
            Permissions::view_only(),
            1_000,
            FAR_FUTURE_MS,
        )
        .unwrap();
        let (_, upd) = timeout(
            Duration::from_secs(10),
            request(&conn, 7, &view_only.to_message()),
        )
        .await
        .expect("grant timeout")
        .expect("grant");
        assert_eq!(
            upd,
            Message::PermissionUpdate {
                permissions: Permissions::view_only(),
                expires_at_ms: FAR_FUTURE_MS
            }
        );

        let (_, hb) = timeout(
            Duration::from_secs(10),
            request(&conn, 7, &Message::Heartbeat { seq: 42 }),
        )
        .await
        .expect("heartbeat timeout")
        .expect("heartbeat");
        assert_eq!(hb, Message::Heartbeat { seq: 42 });

        let (_, denied) = timeout(
            Duration::from_secs(10),
            request(
                &conn,
                7,
                &Message::KeyEvent {
                    seq: 1,
                    scan_code: 30,
                    key_down: true,
                },
            ),
        )
        .await
        .expect("key timeout")
        .expect("key reply");
        assert_eq!(denied, Message::Goodbye { reason: 3 });

        // 3) Full grant on a second connection: input accepted, wrong epoch denied.
        let conn2 = timeout(Duration::from_secs(10), client.connect(addr, "localhost"))
            .await
            .expect("connect2 timeout")
            .expect("connect2");
        let (_, ack2) = timeout(
            Duration::from_secs(10),
            request(
                &conn2,
                9,
                &Message::Hello {
                    device_id: "viewer-client-b".into(),
                    versions: vec![1],
                },
            ),
        )
        .await
        .expect("hello2 timeout")
        .expect("hello2");
        assert_eq!(ack2, Message::HelloAck { accepted: true });

        let full_perms = Permissions::from_bits(
            Permissions::SCREEN_VIEW | Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT,
        );
        let full = SessionGrant::issue([0xB2; 16], 9, full_perms, 1_000, FAR_FUTURE_MS).unwrap();
        let (_, upd2) = timeout(
            Duration::from_secs(10),
            request(&conn2, 9, &full.to_message()),
        )
        .await
        .expect("grant2 timeout")
        .expect("grant2");
        assert_eq!(
            upd2,
            Message::PermissionUpdate {
                permissions: full_perms,
                expires_at_ms: FAR_FUTURE_MS
            }
        );

        let (_, key_ack) = timeout(
            Duration::from_secs(10),
            request(
                &conn2,
                9,
                &Message::KeyEvent {
                    seq: 1,
                    scan_code: 30,
                    key_down: true,
                },
            ),
        )
        .await
        .expect("key2 timeout")
        .expect("key2");
        assert_eq!(key_ack, Message::Heartbeat { seq: 0 });

        let (_, mouse_ack) = timeout(
            Duration::from_secs(10),
            request(
                &conn2,
                9,
                &Message::MouseMove {
                    seq: 2,
                    x: -100,
                    y: 250,
                },
            ),
        )
        .await
        .expect("mouse timeout")
        .expect("mouse");
        assert_eq!(mouse_ack, Message::Heartbeat { seq: 0 });

        // Wrong session epoch on the frame -> rejected before input dispatch.
        let (_, epoch_denied) = timeout(
            Duration::from_secs(10),
            request(
                &conn2,
                8,
                &Message::KeyEvent {
                    seq: 3,
                    scan_code: 31,
                    key_down: false,
                },
            ),
        )
        .await
        .expect("epoch timeout")
        .expect("epoch reply");
        assert_eq!(epoch_denied, Message::Goodbye { reason: 5 });

        task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_datagram_echo_roundtrip() {
        let server = QuicServer::bind(loopback()).expect("bind server");
        let addr = server.local_addr().expect("local addr");
        let pin = server.pin();
        let echo = tokio::spawn(async move {
            let Some(conn) = server.accept().await else {
                return;
            };
            while let Ok(dgram) = recv_datagram(&conn).await {
                let mut v = dgram.to_vec();
                v.reverse(); // echo reversed so we prove ordering
                if send_datagram(&conn, &v).is_err() {
                    break;
                }
            }
        });

        let client = QuicClient::bind_pinned(pin).expect("client bind");
        let conn = timeout(Duration::from_secs(10), client.connect(addr, "localhost"))
            .await
            .expect("connect timeout")
            .expect("connect");

        let payload = b"deskomega-video-datagram-lossy-channel";
        send_datagram(&conn, payload).expect("send datagram");
        let echoed = timeout(Duration::from_secs(10), recv_datagram(&conn))
            .await
            .expect("datagram timeout")
            .expect("recv datagram");
        let mut expected = payload.to_vec();
        expected.reverse();
        assert_eq!(&echoed[..], &expected[..]);
        echo.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_forwards_opaque_payloads_between_peers_only() {
        let server = Arc::new(QuicServer::bind(loopback()).expect("bind relay"));
        let addr = server.local_addr().expect("local addr");
        let relay_pin = server.pin();
        let hub = Arc::new(RelayHub::new());
        let srv = server.clone();
        let accept_task = {
            let hub = hub.clone();
            tokio::spawn(async move {
                while let Some(conn) = srv.accept().await {
                    let hub = hub.clone();
                    tokio::spawn(async move {
                        hub.serve_connection(conn).await;
                    });
                }
            })
        };

        let tag = [0x5A; 16];
        let peer_a = RelayClient::connect(addr, "localhost", relay_pin.clone(), tag)
            .await
            .expect("peer a connect");
        let peer_b = RelayClient::connect(addr, "localhost", relay_pin.clone(), tag)
            .await
            .expect("peer b connect");
        assert_eq!(peer_a.session_tag(), tag);

        // Registration probes are sent during connect; give the relay a moment
        // to process both before the first payload is broadcast.
        let mut registered = false;
        for _ in 0..50 {
            if hub.route_count(&tag).await == 2 {
                registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(registered, "both relay peers should register under the tag");

        let secret_a = b"opaque-from-a-\x00\x01\x02-not-parsed-by-relay".to_vec();
        peer_a.send_opaque(&secret_a).await.expect("a send");
        let got: RelayPacket = timeout(Duration::from_secs(10), peer_b.recv_opaque())
            .await
            .expect("relay recv timeout")
            .expect("relay recv");
        assert_eq!(got.session_tag, tag);
        // Payload is forwarded verbatim (including non-UTF8 / NUL bytes).
        assert_eq!(got.payload, secret_a);

        let secret_b = b"opaque-from-b".to_vec();
        peer_b.send_opaque(&secret_b).await.expect("b send");
        let got_b = timeout(Duration::from_secs(10), peer_a.recv_opaque())
            .await
            .expect("relay recv timeout")
            .expect("relay recv");
        assert_eq!(got_b.session_tag, tag);
        assert_eq!(got_b.payload, secret_b);

        // A third session tag must not receive packets from this tag.
        let tag2 = [0x77; 16];
        let other = RelayClient::connect(addr, "localhost", relay_pin, tag2)
            .await
            .expect("other connect");
        peer_a
            .send_opaque(b"for-tag-5a-only")
            .await
            .expect("a send2");
        let _ = timeout(Duration::from_secs(10), peer_b.recv_opaque())
            .await
            .expect("b recv2 timeout")
            .expect("b recv2");
        // `other` has nothing routed; a short recv must time out rather than leak.
        let leaked = timeout(Duration::from_millis(400), other.recv_opaque()).await;
        assert!(leaked.is_err(), "packet for tag 5A leaked to tag 77");

        assert!(RelayPacket::decode(&[0xFF; 8]).is_err());
        accept_task.abort();
    }

    async fn connect_with_pin(pin: CertPin, addr: SocketAddr) -> Result<quinn::Connection, String> {
        let client = QuicClient::bind_pinned(pin).expect("client bind");
        match timeout(Duration::from_secs(5), client.connect(addr, "localhost")).await {
            Ok(Ok(c)) => Ok(c),
            Ok(Err(e)) => Err(format!("{e}")),
            Err(_) => Err("TIMEOUT".into()),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_client_rejects_wrong_certificate_pin() {
        let server = Arc::new(QuicServer::bind(loopback()).expect("bind server"));
        let addr = server.local_addr().expect("local addr");
        let srv = server.clone();
        let accept_task = tokio::spawn(async move {
            while let Some(conn) = srv.accept().await {
                tokio::spawn(async move {
                    // Hold the connection briefly so TLS completes, then drop.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    drop(conn);
                });
            }
        });

        // 1) DER pin of a different (valid) certificate is rejected.
        let other = QuicServer::bind(loopback()).expect("bind other");
        assert_ne!(other.certificate_sha256(), server.certificate_sha256());
        let r2 = connect_with_pin(CertPin::Der(other.certificate_der().to_vec()), addr).await;
        assert!(r2.is_err(), "client accepted mismatched DER pin: {r2:?}");
        eprintln!("[test] wrong DER pin rejected: {}", r2.unwrap_err());

        // 2) SHA-256 pin of a different certificate is rejected.
        let mut wrong_fp = server.certificate_sha256();
        wrong_fp[0] ^= 0xFF;
        let r1 = connect_with_pin(CertPin::Sha256(wrong_fp), addr).await;
        assert!(
            r1.is_err(),
            "client accepted mismatched SHA-256 fingerprint pin: {r1:?}"
        );
        eprintln!("[test] wrong sha256 pin rejected: {}", r1.unwrap_err());

        // 3) Correct pin succeeds.
        let r3 = connect_with_pin(server.pin(), addr).await;
        assert!(r3.is_ok(), "correct pin rejected: {r3:?}");
        eprintln!("[test] correct pin accepted");

        // 4) 6-character Connection ID pin: wrong code rejected, right code accepted.
        let mut wrong_code = protocol::connection_code(&server.certificate_sha256());
        let first = wrong_code.remove(0);
        let replacement = if first == 'A' { 'B' } else { 'A' };
        wrong_code.insert(0, replacement);
        let r4 = connect_with_pin(CertPin::ConnectionCode(wrong_code), addr).await;
        assert!(
            r4.is_err(),
            "client accepted mismatched Connection ID: {r4:?}"
        );
        eprintln!("[test] wrong connection code rejected: {}", r4.unwrap_err());

        let r5 = connect_with_pin(
            CertPin::ConnectionCode(protocol::connection_code(&server.certificate_sha256())),
            addr,
        )
        .await;
        assert!(r5.is_ok(), "correct Connection ID rejected: {r5:?}");
        eprintln!("[test] correct connection code accepted");
        accept_task.abort();
    }
}
