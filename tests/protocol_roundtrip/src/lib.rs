//! Protocol integration tests: full message round-trips, explicit version
//! checks, per-channel caps, hostile length prefixes, malformed payloads, and
//! `SessionGrant` enforcement over the wire.

#[cfg(test)]
mod tests {
    use protocol::messages::{MAX_AUTH_RESPONSE_LEN, MAX_DEVICE_ID_LEN, MAX_VERSIONS};
    use protocol::{
        decode_frame, encode_frame, AudioHeader, FrameHeader, Message, Permissions, ProtocolError,
        SessionGrantPayload, VideoHeader, HEADER_LEN, MAX_AUDIO_PAYLOAD, MAX_CONTROL_PAYLOAD,
        MAX_INPUT_PAYLOAD, MAX_VIDEO_PAYLOAD, PROTOCOL_VERSION,
    };
    use security::{
        verify_with_public_key, Capability, DeviceIdentity, SecurityError, SessionGrant,
    };

    const EPOCH: u64 = 0x0102_0304_0506_0708;

    fn all_messages() -> Vec<Message> {
        vec![
            Message::Hello {
                device_id: "device-abc".into(),
                versions: vec![1, 2, 3],
            },
            Message::HelloAck { accepted: true },
            Message::AuthChallenge { nonce: [0x5A; 32] },
            Message::AuthResponse {
                response: vec![1, 2, 3, 4],
                signature: vec![0xEE; 64],
            },
            Message::SessionGrant(SessionGrantPayload {
                session_id: [0x33; 16],
                session_epoch: 42,
                permissions: Permissions::from_bits(
                    Permissions::SCREEN_VIEW | Permissions::MOUSE_INPUT,
                ),
                issued_at_ms: 1000,
                expires_at_ms: 2000,
            }),
            Message::PermissionUpdate {
                permissions: Permissions::view_only(),
                expires_at_ms: 5000,
            },
            Message::Heartbeat { seq: 99 },
            Message::Goodbye { reason: 7 },
            Message::PasswordChallenge {
                version: 1,
                m_cost_kib: 19_456,
                t_cost: 2,
                p_cost: 1,
                salt: [0x7C; 16],
            },
            Message::PasswordResponse {
                proof: vec![0xAB; 32],
            },
            Message::KeyEvent {
                seq: 1,
                scan_code: 30,
                key_down: true,
            },
            Message::MouseMove {
                seq: 2,
                x: -5,
                y: 1234,
            },
            Message::MouseButton {
                seq: 3,
                button: 1,
                down: false,
            },
            Message::MouseWheel {
                seq: 4,
                delta_x: -1,
                delta_y: 120,
            },
            Message::InputReset { seq: 5 },
            Message::VideoDatagram(VideoHeader {
                frame_id: 10,
                ref_frame_id: 9,
                fragment_idx: 2,
                fragment_count: 7,
                is_keyframe: true,
                timestamp_us: 123_456_789,
            }),
            Message::AudioDatagram(AudioHeader {
                seq: 6,
                timestamp_us: 654_321,
                opus_len: 240,
            }),
            Message::ClipboardText {
                text: "clip".into(),
            },
            Message::FileOffer {
                transfer_id: 7,
                name: "report.bin".into(),
                total_len: 70_000,
                chunk_size: 16_384,
                chunk_count: 5,
                checksum: 0xDEAD_BEEF_CAFE_F00D,
            },
            Message::FileChunk {
                transfer_id: 7,
                index: 2,
                data: vec![0x11; 64],
            },
            Message::FileComplete { transfer_id: 7 },
            Message::FileResult {
                transfer_id: 7,
                ok: true,
                detail: "stored".into(),
            },
            Message::TcpTunnelOpen {
                tunnel_id: 9,
                host: "127.0.0.1".into(),
                port: 8080,
            },
            Message::TcpTunnelData {
                tunnel_id: 9,
                data: vec![0x22; 128],
            },
            Message::TcpTunnelClose { tunnel_id: 9 },
            Message::ChatText {
                text: "hello".into(),
            },
            Message::PrintJob {
                job_id: 3,
                name: "invoice.pdf".into(),
                checksum: 0x0123_4567_89AB_CDEF,
                data: vec![0x33; 256],
            },
            Message::PrintJobResult {
                job_id: 3,
                ok: true,
                detail: "spooled".into(),
            },
        ]
    }

    fn raw_header(version: u16, epoch: u64, msg_type: u16, payload_len: u32) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER_LEN);
        v.extend_from_slice(&version.to_le_bytes());
        v.extend_from_slice(&epoch.to_le_bytes());
        v.extend_from_slice(&msg_type.to_le_bytes());
        v.extend_from_slice(&payload_len.to_le_bytes());
        v
    }

    #[test]
    fn roundtrip_every_message_with_header_metadata() {
        for msg in all_messages() {
            let bytes = encode_frame(EPOCH, &msg).expect("encode");
            let header = FrameHeader::decode(&bytes).expect("header");
            assert_eq!(header.version, PROTOCOL_VERSION);
            assert_eq!(header.session_epoch, EPOCH);
            assert_eq!(header.msg_type, msg.type_code());
            assert_eq!(header.total_len().unwrap(), bytes.len());

            let frame = decode_frame(&bytes).expect("decode");
            assert_eq!(frame.session_epoch, EPOCH);
            assert_eq!(frame.message, msg);
        }
    }

    #[test]
    fn version_mismatch_rejected() {
        let mut bytes = encode_frame(1, &Message::Heartbeat { seq: 1 }).unwrap();
        bytes[0..2].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::UnsupportedVersion(3))
        );
        // Zero version is also rejected.
        bytes[0..2].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::UnsupportedVersion(0))
        );
    }

    #[test]
    fn unknown_message_type_rejected() {
        let bytes = raw_header(PROTOCOL_VERSION, 1, 0xBEEF, 0);
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::InvalidMessageType(0xBEEF))
        );
    }

    #[test]
    fn hostile_declared_lengths_rejected_per_channel_before_allocation() {
        // Input channel cap: 512 bytes.
        let bytes = raw_header(
            PROTOCOL_VERSION,
            1,
            protocol::msg_type::KEY_EVENT,
            (MAX_INPUT_PAYLOAD + 1) as u32,
        );
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::PayloadTooLarge {
                len: MAX_INPUT_PAYLOAD + 1,
                max: MAX_INPUT_PAYLOAD
            })
        );

        // Video channel cap: 1 MiB.
        let bytes = raw_header(
            PROTOCOL_VERSION,
            1,
            protocol::msg_type::VIDEO_DATAGRAM,
            (MAX_VIDEO_PAYLOAD + 1) as u32,
        );
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::PayloadTooLarge {
                len: MAX_VIDEO_PAYLOAD + 1,
                max: MAX_VIDEO_PAYLOAD
            })
        );

        // Audio channel cap: 16 KiB.
        let bytes = raw_header(
            PROTOCOL_VERSION,
            1,
            protocol::msg_type::AUDIO_DATAGRAM,
            (MAX_AUDIO_PAYLOAD + 1) as u32,
        );
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::PayloadTooLarge {
                len: MAX_AUDIO_PAYLOAD + 1,
                max: MAX_AUDIO_PAYLOAD
            })
        );

        // Control channel cap: 64 KiB, even with u32::MAX declared.
        let bytes = raw_header(PROTOCOL_VERSION, 1, protocol::msg_type::HEARTBEAT, u32::MAX);
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::PayloadTooLarge {
                len: u32::MAX as usize,
                max: MAX_CONTROL_PAYLOAD
            })
        );
    }

    #[test]
    fn truncated_frames_and_payloads_rejected() {
        let bytes = encode_frame(1, &Message::MouseMove { seq: 1, x: 1, y: 2 }).unwrap();
        assert_eq!(
            decode_frame(&bytes[..bytes.len() - 1]),
            Err(ProtocolError::UnexpectedEof)
        );
        assert_eq!(decode_frame(&bytes[..4]), Err(ProtocolError::UnexpectedEof));

        // Declared payload 4 bytes on input channel but body missing.
        let bytes = raw_header(PROTOCOL_VERSION, 1, protocol::msg_type::KEY_EVENT, 4);
        assert_eq!(decode_frame(&bytes), Err(ProtocolError::UnexpectedEof));

        // Wrong-length payload for a fixed-size message (Heartbeat wants 8).
        let mut short = raw_header(PROTOCOL_VERSION, 1, protocol::msg_type::HEARTBEAT, 4);
        short.extend_from_slice(&[0u8; 4]);
        assert_eq!(decode_frame(&short), Err(ProtocolError::UnexpectedEof));

        // Trailing byte inside payload.
        let mut long = raw_header(PROTOCOL_VERSION, 1, protocol::msg_type::HEARTBEAT, 9);
        long.extend_from_slice(&[0u8; 9]);
        assert_eq!(decode_frame(&long), Err(ProtocolError::TrailingBytes));

        // Trailing byte after a valid frame.
        let mut extra = encode_frame(1, &Message::Heartbeat { seq: 1 }).unwrap();
        extra.push(0);
        assert_eq!(decode_frame(&extra), Err(ProtocolError::TrailingBytes));
    }

    #[test]
    fn malformed_payload_fields_rejected() {
        // KeyEvent payload = seq(8) + scan(2) + bool byte; bool must be 0 or 1.
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.extend_from_slice(&30u16.to_le_bytes());
        payload.push(2);
        let mut frame = raw_header(
            PROTOCOL_VERSION,
            1,
            protocol::msg_type::KEY_EVENT,
            payload.len() as u32,
        );
        frame.extend_from_slice(&payload);
        assert_eq!(decode_frame(&frame), Err(ProtocolError::InvalidBool(2)));

        // Hello with invalid UTF-8 device id (string blobs use a u32 length).
        let mut payload = Vec::new();
        payload.extend_from_slice(&2u32.to_le_bytes());
        payload.extend_from_slice(&[0xFF, 0xFE]);
        payload.extend_from_slice(&0u16.to_le_bytes()); // zero versions
        let mut frame = raw_header(
            PROTOCOL_VERSION,
            1,
            protocol::msg_type::HELLO,
            payload.len() as u32,
        );
        frame.extend_from_slice(&payload);
        assert_eq!(decode_frame(&frame), Err(ProtocolError::InvalidUtf8));
    }

    #[test]
    fn field_caps_enforced_on_encode() {
        // Oversized auth response blob.
        let msg = Message::AuthResponse {
            response: vec![0u8; MAX_AUTH_RESPONSE_LEN + 1],
            signature: Vec::new(),
        };
        assert!(matches!(
            encode_frame(1, &msg),
            Err(ProtocolError::PayloadTooLarge { .. })
        ));

        // Oversized device id.
        let msg = Message::Hello {
            device_id: "x".repeat(MAX_DEVICE_ID_LEN + 1),
            versions: vec![1],
        };
        assert!(matches!(
            encode_frame(1, &msg),
            Err(ProtocolError::PayloadTooLarge { .. })
        ));

        // Too many protocol versions.
        let msg = Message::Hello {
            device_id: "dev".into(),
            versions: vec![1; MAX_VERSIONS + 1],
        };
        assert!(matches!(
            encode_frame(1, &msg),
            Err(ProtocolError::PayloadTooLarge { .. })
        ));

        // Exactly at limits is accepted.
        let ok = Message::Hello {
            device_id: "x".repeat(MAX_DEVICE_ID_LEN),
            versions: vec![1; MAX_VERSIONS],
        };
        assert!(encode_frame(1, &ok).is_ok());

        // Oversized unattended password proof (cap 64 bytes).
        let msg = Message::PasswordResponse {
            proof: vec![0u8; protocol::messages::MAX_PASSWORD_PROOF_LEN + 1],
        };
        assert!(matches!(
            encode_frame(1, &msg),
            Err(ProtocolError::PayloadTooLarge { .. })
        ));
        // Exact proof cap is accepted and both new messages are control-plane.
        assert!(encode_frame(
            1,
            &Message::PasswordResponse {
                proof: vec![0u8; 64]
            }
        )
        .is_ok());
        assert_eq!(
            protocol::channel_of(protocol::msg_type::PASSWORD_CHALLENGE),
            protocol::Channel::Control
        );
        assert_eq!(
            protocol::channel_of(protocol::msg_type::PASSWORD_RESPONSE),
            protocol::Channel::Control
        );
        assert_eq!(
            protocol::max_payload_for(protocol::msg_type::PASSWORD_RESPONSE),
            Some(MAX_CONTROL_PAYLOAD)
        );
    }

    const SID: [u8; 16] = [0xAB; 16];

    #[test]
    fn session_grant_roundtrips_over_wire_and_enforces_capabilities() {
        let grant = SessionGrant::issue(
            SID,
            9,
            Permissions::from_bits(Permissions::SCREEN_VIEW | Permissions::CLIPBOARD),
            1_000,
            5_000,
        )
        .unwrap();
        let bytes = encode_frame(9, &grant.to_message()).unwrap();
        let frame = decode_frame(&bytes).unwrap();
        let decoded = SessionGrant::from_message(&frame.message).unwrap();
        assert_eq!(decoded, grant);
        assert_eq!(decoded.session_epoch(), 9);

        // Valid window, matching epoch, granted capability.
        assert!(decoded.require(2_000, 9, Capability::ScreenView).is_ok());
        assert!(decoded.require(2_000, 9, Capability::Clipboard).is_ok());

        // Missing capability -> PermissionDenied.
        assert_eq!(
            decoded.require(2_000, 9, Capability::MouseInput),
            Err(SecurityError::PermissionDenied(Capability::MouseInput))
        );
        assert_eq!(
            decoded.require(2_000, 9, Capability::KeyboardInput),
            Err(SecurityError::PermissionDenied(Capability::KeyboardInput))
        );

        // Wrong epoch -> EpochMismatch.
        assert_eq!(
            decoded.require(2_000, 10, Capability::ScreenView),
            Err(SecurityError::EpochMismatch {
                expected: 9,
                actual: 10
            })
        );

        // Boundaries: [issued, expires).
        assert!(decoded.require(1_000, 9, Capability::ScreenView).is_ok());
        assert_eq!(
            decoded.require(999, 9, Capability::ScreenView),
            Err(SecurityError::GrantNotYetValid {
                now_ms: 999,
                issued_at_ms: 1_000
            })
        );
        assert_eq!(
            decoded.require(5_000, 9, Capability::ScreenView),
            Err(SecurityError::GrantExpired {
                now_ms: 5_000,
                expires_at_ms: 5_000
            })
        );
        assert!(decoded.require(4_999, 9, Capability::ScreenView).is_ok());

        // Multi-capability authorize fails if any is missing.
        assert!(decoded
            .authorize(2_000, 9, &[Capability::ScreenView, Capability::Clipboard])
            .is_ok());
        assert!(decoded
            .authorize(2_000, 9, &[Capability::ScreenView, Capability::Admin])
            .is_err());
    }

    #[test]
    fn malformed_grants_rejected_on_decode_into_session_grant() {
        // expires <= issued
        let bad = SessionGrantPayload {
            session_id: SID,
            session_epoch: 1,
            permissions: Permissions::all(),
            issued_at_ms: 100,
            expires_at_ms: 100,
        };
        let bytes = encode_frame(1, &Message::SessionGrant(bad)).unwrap();
        let frame = decode_frame(&bytes).unwrap();
        assert!(matches!(
            SessionGrant::from_message(&frame.message),
            Err(SecurityError::InvalidGrant(_))
        ));

        // zero permissions
        let bad = SessionGrantPayload {
            session_id: SID,
            session_epoch: 1,
            permissions: Permissions::from_bits(0),
            issued_at_ms: 100,
            expires_at_ms: 200,
        };
        let bytes = encode_frame(1, &Message::SessionGrant(bad)).unwrap();
        let frame = decode_frame(&bytes).unwrap();
        assert!(matches!(
            SessionGrant::from_message(&frame.message),
            Err(SecurityError::InvalidGrant(_))
        ));

        // zero session id
        let bad = SessionGrantPayload {
            session_id: [0u8; 16],
            session_epoch: 1,
            permissions: Permissions::all(),
            issued_at_ms: 100,
            expires_at_ms: 200,
        };
        let bytes = encode_frame(1, &Message::SessionGrant(bad)).unwrap();
        let frame = decode_frame(&bytes).unwrap();
        assert!(matches!(
            SessionGrant::from_message(&frame.message),
            Err(SecurityError::InvalidGrant(_))
        ));

        // Non-grant message cannot be read as grant.
        assert!(SessionGrant::from_message(&Message::Heartbeat { seq: 1 }).is_err());
    }

    #[test]
    fn device_identity_signs_and_verifies() {
        let seed = [0x42u8; 32];
        let id = DeviceIdentity::from_seed(seed);
        let other = DeviceIdentity::generate();
        let msg = b"deskomega-auth-challenge-response";
        let sig = id.sign(msg);
        assert!(id.verify(msg, &sig).is_ok());
        assert!(verify_with_public_key(&id.public_key(), msg, &sig).is_ok());
        assert!(verify_with_public_key(&other.public_key(), msg, &sig).is_err());
        assert!(verify_with_public_key(&id.public_key(), b"tampered", &sig).is_err());
        assert_eq!(DeviceIdentity::from_seed(seed).device_id(), id.device_id());
        assert_ne!(other.device_id(), id.device_id());
    }
}
