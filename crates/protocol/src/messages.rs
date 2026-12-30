//! Typed protocol messages with explicit message-type codes and bounded
//! per-field caps.

use crate::codec::{Reader, Writer};
use crate::error::ProtocolError;

/// Message type codes (u16 on the wire).
pub mod msg_type {
    // Control plane
    pub const HELLO: u16 = 1;
    pub const HELLO_ACK: u16 = 2;
    pub const AUTH_CHALLENGE: u16 = 3;
    pub const AUTH_RESPONSE: u16 = 4;
    pub const SESSION_GRANT: u16 = 5;
    pub const PERMISSION_UPDATE: u16 = 6;
    pub const HEARTBEAT: u16 = 7;
    pub const GOODBYE: u16 = 8;
    pub const PASSWORD_CHALLENGE: u16 = 9;
    pub const PASSWORD_RESPONSE: u16 = 15;
    // Input plane
    pub const KEY_EVENT: u16 = 10;
    pub const MOUSE_MOVE: u16 = 11;
    pub const MOUSE_BUTTON: u16 = 12;
    pub const MOUSE_WHEEL: u16 = 13;
    pub const INPUT_RESET: u16 = 14;
    // Media datagram planes
    pub const VIDEO_DATAGRAM: u16 = 20;
    pub const AUDIO_DATAGRAM: u16 = 30;
    // Media / feature control messages (reliable stream)
    pub const VIDEO_CONFIG: u16 = 21;
    pub const REQUEST_KEYFRAME: u16 = 22;
    /// Viewer -> agent: activate/deactivate loopback audio capture and mic playout.
    pub const MEDIA_STATE: u16 = 31;
    pub const CLIPBOARD_TEXT: u16 = 40;
    pub const FILE_OFFER: u16 = 50;
    pub const FILE_CHUNK: u16 = 51;
    pub const FILE_COMPLETE: u16 = 52;
    pub const FILE_RESULT: u16 = 53;
    pub const TCP_TUNNEL_OPEN: u16 = 60;
    pub const TCP_TUNNEL_DATA: u16 = 61;
    pub const TCP_TUNNEL_CLOSE: u16 = 62;
    pub const CHAT_TEXT: u16 = 70;
    // Virtual printer redirection (reliable stream, agent -> viewer)
    pub const PRINT_JOB: u16 = 80;
    pub const PRINT_JOB_RESULT: u16 = 81;
}

/// Logical channel a message type belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Control,
    Input,
    Video,
    Audio,
    Clipboard,
    File,
    Tunnel,
    Chat,
    Unknown,
}

// ---- Field caps (enforced on encode and decode) ----
pub const MAX_DEVICE_ID_LEN: usize = 255;
pub const MAX_VERSIONS: usize = 16;
pub const MAX_AUTH_RESPONSE_LEN: usize = 1024;
pub const MAX_AUTH_SIGNATURE_LEN: usize = 1024;
pub const MAX_PASSWORD_PROOF_LEN: usize = 64;
pub const PASSWORD_SALT_LEN: usize = 16;
pub const MAX_VIDEO_PAYLOAD: usize = 1024 * 1024;
pub const MAX_AUDIO_PAYLOAD: usize = 16 * 1024;
pub const MAX_CONTROL_PAYLOAD: usize = 64 * 1024;
pub const MAX_INPUT_PAYLOAD: usize = 512;
pub const MAX_CLIPBOARD_PAYLOAD: usize = 64 * 1024 + 4;
pub const MAX_FILE_CHUNK_PAYLOAD: usize = 32 * 1024 + 1024;
pub const MAX_TUNNEL_PAYLOAD: usize = 16 * 1024;
pub const MAX_CHAT_PAYLOAD: usize = 8 * 1024;
/// Maximum encoded payload of one virtual printer redirection job.
pub const MAX_PRINT_PAYLOAD: usize = 256 * 1024;
/// Maximum raw document bytes in a `PrintJob` message (leaves room for the
/// job id, bounded document name and checksum inside `MAX_PRINT_PAYLOAD`).
pub const MAX_PRINT_JOB_BYTES: usize = MAX_PRINT_PAYLOAD - 512;
/// Maximum size of a single video/audio QUIC DATAGRAM frame on the wire.
pub const MAX_MEDIA_DATAGRAM: usize = 64 * 1024;
/// Maximum reassembled encoded video frame (matches `MAX_VIDEO_PAYLOAD`).
pub const MAX_VIDEO_FRAME_BYTES: usize = MAX_VIDEO_PAYLOAD;

/// Capability bitfield shared with the security crate.
///
/// `Permissions` is a plain `u16` bitfield; capability checks are performed by
/// the receiving endpoint on every action. Bit 8 (`CHAT`) is independent from
/// clipboard/file/audio/tunnel capabilities: no feature capability is implied
/// by another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Permissions(pub u16);

impl Permissions {
    pub const SCREEN_VIEW: u16 = 1 << 0;
    pub const KEYBOARD_INPUT: u16 = 1 << 1;
    pub const MOUSE_INPUT: u16 = 1 << 2;
    pub const AUDIO: u16 = 1 << 3;
    pub const CLIPBOARD: u16 = 1 << 4;
    pub const FILE_TRANSFER: u16 = 1 << 5;
    pub const TCP_TUNNEL: u16 = 1 << 6;
    pub const ADMIN: u16 = 1 << 7;
    /// Independent chat capability (never implied by clipboard/view/etc.).
    pub const CHAT: u16 = 1 << 8;
    /// Microphone capture (viewer mic -> agent playback).
    pub const MIC: u16 = 1 << 9;
    /// Mask of all defined capability bits.
    pub const KNOWN_BITS: u16 = Self::CHAT
        | Self::ADMIN
        | Self::TCP_TUNNEL
        | Self::FILE_TRANSFER
        | Self::CLIPBOARD
        | Self::AUDIO
        | Self::MIC
        | Self::MOUSE_INPUT
        | Self::KEYBOARD_INPUT
        | Self::SCREEN_VIEW;

    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, capability: u16) -> bool {
        (self.0 & capability) == capability
    }

    pub const fn with(self, capability: u16) -> Self {
        Self(self.0 | capability)
    }

    pub const fn all() -> Self {
        Self(Self::KNOWN_BITS)
    }

    pub const fn view_only() -> Self {
        Self(Self::SCREEN_VIEW)
    }
}

/// Wire representation of a session grant, carried in a `SessionGrant` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrantPayload {
    pub session_id: [u8; 16],
    pub session_epoch: u64,
    pub permissions: Permissions,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Video datagram header (QUIC DATAGRAM channel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoHeader {
    pub frame_id: u32,
    pub ref_frame_id: u32,
    pub fragment_idx: u16,
    pub fragment_count: u16,
    pub is_keyframe: bool,
    pub timestamp_us: u64,
}

/// Audio stream kinds carried inside an Opus audio datagram.
/// `0` = system/loopback audio, `1` = microphone capture.
pub const AUDIO_STREAM_SYSTEM: u8 = 0;
pub const AUDIO_STREAM_MIC: u8 = 1;

/// Audio datagram header (QUIC DATAGRAM channel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioHeader {
    pub stream: u8,
    pub seq: u32,
    pub timestamp_us: u64,
    pub opus_len: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    // ---- Control ----
    Hello {
        device_id: String,
        versions: Vec<u16>,
    },
    HelloAck {
        accepted: bool,
    },
    AuthChallenge {
        nonce: [u8; 32],
    },
    AuthResponse {
        response: Vec<u8>,
        signature: Vec<u8>,
    },
    SessionGrant(SessionGrantPayload),
    PermissionUpdate {
        permissions: Permissions,
        expires_at_ms: u64,
    },
    Heartbeat {
        seq: u64,
    },
    Goodbye {
        reason: u16,
    },
    /// Unattended-access Argon2id challenge sent by the agent when the client
    /// is not a paired device and an unattended profile is configured.
    PasswordChallenge {
        version: u8,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        salt: [u8; PASSWORD_SALT_LEN],
    },
    /// Client answer to `PasswordChallenge`: HMAC-SHA256(Argon2id(password),
    /// transcript) where the transcript binds both handshake nonces, the
    /// client public key, version and KDF parameters. Never the password.
    PasswordResponse {
        proof: Vec<u8>,
    },
    // ---- Input ----
    KeyEvent {
        seq: u64,
        scan_code: u16,
        key_down: bool,
    },
    MouseMove {
        seq: u64,
        x: i32,
        y: i32,
    },
    MouseButton {
        seq: u64,
        button: u8,
        down: bool,
    },
    MouseWheel {
        seq: u64,
        delta_x: i16,
        delta_y: i16,
    },
    InputReset {
        seq: u64,
    },
    // ---- Media ----
    VideoDatagram(VideoHeader),
    AudioDatagram(AudioHeader),
    /// Reliable stream setup: which codec/dimensions the agent's video
    /// datagrams carry (sent once after authorization, before frames).
    VideoConfig {
        codec: u8,
        width: u16,
        height: u16,
        fps: u16,
    },
    /// Viewer asks the agent to emit a keyframe next (e.g. after loss).
    RequestKeyframe {
        reason: u16,
    },
    /// Viewer -> agent activation state for the four audio planes, split by
    /// role: `user_*` is the remote host's audio/mic captured for the viewer,
    /// `admin_*` is the viewer's audio/mic sent to the host. All default to
    /// `false`; turning a plane off stops capture/playback immediately and
    /// the sender must transmit no datagrams for it.
    MediaState {
        user_audio: bool,
        user_mic: bool,
        admin_audio: bool,
        admin_mic: bool,
    },
    // ---- Feature planes (reliable streams, each grant-gated) ----
    ClipboardText {
        text: String,
    },
    FileOffer {
        transfer_id: u32,
        name: String,
        total_len: u64,
        chunk_size: u32,
        chunk_count: u32,
        checksum: u64,
    },
    FileChunk {
        transfer_id: u32,
        index: u32,
        data: Vec<u8>,
    },
    FileComplete {
        transfer_id: u32,
    },
    FileResult {
        transfer_id: u32,
        ok: bool,
        detail: String,
    },
    TcpTunnelOpen {
        tunnel_id: u32,
        host: String,
        port: u16,
    },
    TcpTunnelData {
        tunnel_id: u32,
        data: Vec<u8>,
    },
    TcpTunnelClose {
        tunnel_id: u32,
    },
    ChatText {
        text: String,
    },
    PrintJob {
        job_id: u32,
        name: String,
        checksum: u64,
        data: Vec<u8>,
    },
    PrintJobResult {
        job_id: u32,
        ok: bool,
        detail: String,
    },
}

impl Message {
    pub fn type_code(&self) -> u16 {
        use msg_type::*;
        match self {
            Message::Hello { .. } => HELLO,
            Message::HelloAck { .. } => HELLO_ACK,
            Message::AuthChallenge { .. } => AUTH_CHALLENGE,
            Message::AuthResponse { .. } => AUTH_RESPONSE,
            Message::SessionGrant(_) => SESSION_GRANT,
            Message::PermissionUpdate { .. } => PERMISSION_UPDATE,
            Message::Heartbeat { .. } => HEARTBEAT,
            Message::Goodbye { .. } => GOODBYE,
            Message::PasswordChallenge { .. } => PASSWORD_CHALLENGE,
            Message::PasswordResponse { .. } => PASSWORD_RESPONSE,
            Message::KeyEvent { .. } => KEY_EVENT,
            Message::MouseMove { .. } => MOUSE_MOVE,
            Message::MouseButton { .. } => MOUSE_BUTTON,
            Message::MouseWheel { .. } => MOUSE_WHEEL,
            Message::InputReset { .. } => INPUT_RESET,
            Message::VideoDatagram(_) => VIDEO_DATAGRAM,
            Message::AudioDatagram(_) => AUDIO_DATAGRAM,
            Message::VideoConfig { .. } => VIDEO_CONFIG,
            Message::RequestKeyframe { .. } => REQUEST_KEYFRAME,
            Message::MediaState { .. } => MEDIA_STATE,
            Message::ClipboardText { .. } => CLIPBOARD_TEXT,
            Message::FileOffer { .. } => FILE_OFFER,
            Message::FileChunk { .. } => FILE_CHUNK,
            Message::FileComplete { .. } => FILE_COMPLETE,
            Message::FileResult { .. } => FILE_RESULT,
            Message::TcpTunnelOpen { .. } => TCP_TUNNEL_OPEN,
            Message::TcpTunnelData { .. } => TCP_TUNNEL_DATA,
            Message::TcpTunnelClose { .. } => TCP_TUNNEL_CLOSE,
            Message::ChatText { .. } => CHAT_TEXT,
            Message::PrintJob { .. } => PRINT_JOB,
            Message::PrintJobResult { .. } => PRINT_JOB_RESULT,
        }
    }

    pub fn encode_payload(&self, w: &mut Writer) -> Result<(), ProtocolError> {
        match self {
            Message::Hello {
                device_id,
                versions,
            } => {
                if device_id.len() > MAX_DEVICE_ID_LEN {
                    return Err(ProtocolError::PayloadTooLarge {
                        len: device_id.len(),
                        max: MAX_DEVICE_ID_LEN,
                    });
                }
                if versions.len() > MAX_VERSIONS {
                    return Err(ProtocolError::PayloadTooLarge {
                        len: versions.len(),
                        max: MAX_VERSIONS,
                    });
                }
                w.bytes_capped(device_id.as_bytes(), MAX_DEVICE_ID_LEN)?;
                w.u16(versions.len() as u16);
                for v in versions {
                    w.u16(*v);
                }
            }
            Message::HelloAck { accepted } => w.bool(*accepted),
            Message::AuthChallenge { nonce } => w.raw(nonce),
            Message::AuthResponse {
                response,
                signature,
            } => {
                w.bytes_capped(response, MAX_AUTH_RESPONSE_LEN)?;
                w.bytes_capped(signature, MAX_AUTH_SIGNATURE_LEN)?;
            }
            Message::SessionGrant(g) => {
                w.raw(&g.session_id);
                w.u64(g.session_epoch);
                w.u16(g.permissions.bits());
                w.u64(g.issued_at_ms);
                w.u64(g.expires_at_ms);
            }
            Message::PermissionUpdate {
                permissions,
                expires_at_ms,
            } => {
                w.u16(permissions.bits());
                w.u64(*expires_at_ms);
            }
            Message::Heartbeat { seq } => w.u64(*seq),
            Message::Goodbye { reason } => w.u16(*reason),
            Message::PasswordChallenge {
                version,
                m_cost_kib,
                t_cost,
                p_cost,
                salt,
            } => {
                w.u8(*version);
                w.u32(*m_cost_kib);
                w.u32(*t_cost);
                w.u32(*p_cost);
                w.raw(salt);
            }
            Message::PasswordResponse { proof } => {
                w.bytes_capped(proof, MAX_PASSWORD_PROOF_LEN)?;
            }
            Message::KeyEvent {
                seq,
                scan_code,
                key_down,
            } => {
                w.u64(*seq);
                w.u16(*scan_code);
                w.bool(*key_down);
            }
            Message::MouseMove { seq, x, y } => {
                w.u64(*seq);
                w.i32(*x);
                w.i32(*y);
            }
            Message::MouseButton { seq, button, down } => {
                w.u64(*seq);
                w.u8(*button);
                w.bool(*down);
            }
            Message::MouseWheel {
                seq,
                delta_x,
                delta_y,
            } => {
                w.u64(*seq);
                w.i16(*delta_x);
                w.i16(*delta_y);
            }
            Message::InputReset { seq } => w.u64(*seq),
            Message::VideoDatagram(h) => {
                w.u32(h.frame_id);
                w.u32(h.ref_frame_id);
                w.u16(h.fragment_idx);
                w.u16(h.fragment_count);
                w.bool(h.is_keyframe);
                w.u64(h.timestamp_us);
            }
            Message::AudioDatagram(h) => {
                w.u8(h.stream);
                w.u32(h.seq);
                w.u64(h.timestamp_us);
                w.u16(h.opus_len);
            }
            Message::VideoConfig {
                codec,
                width,
                height,
                fps,
            } => {
                w.u8(*codec);
                w.u16(*width);
                w.u16(*height);
                w.u16(*fps);
            }
            Message::RequestKeyframe { reason } => w.u16(*reason),
            Message::MediaState {
                user_audio,
                user_mic,
                admin_audio,
                admin_mic,
            } => {
                w.bool(*user_audio);
                w.bool(*user_mic);
                w.bool(*admin_audio);
                w.bool(*admin_mic);
            }
            Message::ClipboardText { text } => {
                w.bytes_capped(text.as_bytes(), MAX_CLIPBOARD_PAYLOAD)?;
            }
            Message::FileOffer {
                transfer_id,
                name,
                total_len,
                chunk_size,
                chunk_count,
                checksum,
            } => {
                w.u32(*transfer_id);
                w.bytes_capped(name.as_bytes(), 255)?;
                w.u64(*total_len);
                w.u32(*chunk_size);
                w.u32(*chunk_count);
                w.u64(*checksum);
            }
            Message::FileChunk {
                transfer_id,
                index,
                data,
            } => {
                w.u32(*transfer_id);
                w.u32(*index);
                w.bytes_capped(data, MAX_FILE_CHUNK_PAYLOAD)?;
            }
            Message::FileComplete { transfer_id } => w.u32(*transfer_id),
            Message::FileResult {
                transfer_id,
                ok,
                detail,
            } => {
                w.u32(*transfer_id);
                w.bool(*ok);
                w.bytes_capped(detail.as_bytes(), 1024)?;
            }
            Message::TcpTunnelOpen {
                tunnel_id,
                host,
                port,
            } => {
                w.u32(*tunnel_id);
                w.bytes_capped(host.as_bytes(), 255)?;
                w.u16(*port);
            }
            Message::TcpTunnelData { tunnel_id, data } => {
                w.u32(*tunnel_id);
                w.bytes_capped(data, MAX_TUNNEL_PAYLOAD)?;
            }
            Message::TcpTunnelClose { tunnel_id } => w.u32(*tunnel_id),
            Message::ChatText { text } => {
                w.bytes_capped(text.as_bytes(), MAX_CHAT_PAYLOAD)?;
            }
            Message::PrintJob {
                job_id,
                name,
                checksum,
                data,
            } => {
                w.u32(*job_id);
                w.bytes_capped(name.as_bytes(), MAX_DEVICE_ID_LEN)?;
                w.u64(*checksum);
                w.bytes_capped(data, MAX_PRINT_JOB_BYTES)?;
            }
            Message::PrintJobResult { job_id, ok, detail } => {
                w.u32(*job_id);
                w.bool(*ok);
                w.bytes_capped(detail.as_bytes(), 1024)?;
            }
        }
        Ok(())
    }

    pub fn decode_payload(code: u16, r: &mut Reader<'_>) -> Result<Message, ProtocolError> {
        use msg_type::*;
        let msg = match code {
            HELLO => {
                let device_id = r.string_capped(MAX_DEVICE_ID_LEN)?;
                let count = r.u16()? as usize;
                if count > MAX_VERSIONS {
                    return Err(ProtocolError::PayloadTooLarge {
                        len: count,
                        max: MAX_VERSIONS,
                    });
                }
                let mut versions = Vec::with_capacity(count);
                for _ in 0..count {
                    versions.push(r.u16()?);
                }
                Message::Hello {
                    device_id,
                    versions,
                }
            }
            HELLO_ACK => Message::HelloAck {
                accepted: r.bool()?,
            },
            AUTH_CHALLENGE => {
                let b = r.raw(32)?;
                let mut nonce = [0u8; 32];
                nonce.copy_from_slice(b);
                Message::AuthChallenge { nonce }
            }
            AUTH_RESPONSE => {
                let response = r.bytes_capped(MAX_AUTH_RESPONSE_LEN)?.to_vec();
                let signature = r.bytes_capped(MAX_AUTH_SIGNATURE_LEN)?.to_vec();
                Message::AuthResponse {
                    response,
                    signature,
                }
            }
            SESSION_GRANT => {
                let sid = r.raw(16)?;
                let mut session_id = [0u8; 16];
                session_id.copy_from_slice(sid);
                let session_epoch = r.u64()?;
                let permissions = Permissions::from_bits(r.u16()?);
                let issued_at_ms = r.u64()?;
                let expires_at_ms = r.u64()?;
                Message::SessionGrant(SessionGrantPayload {
                    session_id,
                    session_epoch,
                    permissions,
                    issued_at_ms,
                    expires_at_ms,
                })
            }
            PERMISSION_UPDATE => {
                let permissions = Permissions::from_bits(r.u16()?);
                let expires_at_ms = r.u64()?;
                Message::PermissionUpdate {
                    permissions,
                    expires_at_ms,
                }
            }
            HEARTBEAT => Message::Heartbeat { seq: r.u64()? },
            GOODBYE => Message::Goodbye { reason: r.u16()? },
            PASSWORD_CHALLENGE => {
                let version = r.u8()?;
                let m_cost_kib = r.u32()?;
                let t_cost = r.u32()?;
                let p_cost = r.u32()?;
                let salt_bytes = r.raw(PASSWORD_SALT_LEN)?;
                let mut salt = [0u8; PASSWORD_SALT_LEN];
                salt.copy_from_slice(salt_bytes);
                Message::PasswordChallenge {
                    version,
                    m_cost_kib,
                    t_cost,
                    p_cost,
                    salt,
                }
            }
            PASSWORD_RESPONSE => {
                let proof = r.bytes_capped(MAX_PASSWORD_PROOF_LEN)?.to_vec();
                Message::PasswordResponse { proof }
            }
            KEY_EVENT => {
                let seq = r.u64()?;
                let scan_code = r.u16()?;
                let key_down = r.bool()?;
                Message::KeyEvent {
                    seq,
                    scan_code,
                    key_down,
                }
            }
            MOUSE_MOVE => {
                let seq = r.u64()?;
                let x = r.i32()?;
                let y = r.i32()?;
                Message::MouseMove { seq, x, y }
            }
            MOUSE_BUTTON => {
                let seq = r.u64()?;
                let button = r.u8()?;
                let down = r.bool()?;
                Message::MouseButton { seq, button, down }
            }
            MOUSE_WHEEL => {
                let seq = r.u64()?;
                let delta_x = r.i16()?;
                let delta_y = r.i16()?;
                Message::MouseWheel {
                    seq,
                    delta_x,
                    delta_y,
                }
            }
            INPUT_RESET => Message::InputReset { seq: r.u64()? },
            VIDEO_DATAGRAM => {
                let frame_id = r.u32()?;
                let ref_frame_id = r.u32()?;
                let fragment_idx = r.u16()?;
                let fragment_count = r.u16()?;
                let is_keyframe = r.bool()?;
                let timestamp_us = r.u64()?;
                Message::VideoDatagram(VideoHeader {
                    frame_id,
                    ref_frame_id,
                    fragment_idx,
                    fragment_count,
                    is_keyframe,
                    timestamp_us,
                })
            }
            AUDIO_DATAGRAM => {
                let stream = r.u8()?;
                let seq = r.u32()?;
                let timestamp_us = r.u64()?;
                let opus_len = r.u16()?;
                Message::AudioDatagram(AudioHeader {
                    stream,
                    seq,
                    timestamp_us,
                    opus_len,
                })
            }
            VIDEO_CONFIG => Message::VideoConfig {
                codec: r.u8()?,
                width: r.u16()?,
                height: r.u16()?,
                fps: r.u16()?,
            },
            REQUEST_KEYFRAME => Message::RequestKeyframe { reason: r.u16()? },
            MEDIA_STATE => Message::MediaState {
                user_audio: r.bool()?,
                user_mic: r.bool()?,
                admin_audio: r.bool()?,
                admin_mic: r.bool()?,
            },
            CLIPBOARD_TEXT => Message::ClipboardText {
                text: r.string_capped(MAX_CLIPBOARD_PAYLOAD)?,
            },
            FILE_OFFER => {
                let transfer_id = r.u32()?;
                let name = r.string_capped(255)?;
                let total_len = r.u64()?;
                let chunk_size = r.u32()?;
                let chunk_count = r.u32()?;
                let checksum = r.u64()?;
                Message::FileOffer {
                    transfer_id,
                    name,
                    total_len,
                    chunk_size,
                    chunk_count,
                    checksum,
                }
            }
            FILE_CHUNK => {
                let transfer_id = r.u32()?;
                let index = r.u32()?;
                let data = r.bytes_capped(MAX_FILE_CHUNK_PAYLOAD)?.to_vec();
                Message::FileChunk {
                    transfer_id,
                    index,
                    data,
                }
            }
            FILE_COMPLETE => Message::FileComplete {
                transfer_id: r.u32()?,
            },
            FILE_RESULT => {
                let transfer_id = r.u32()?;
                let ok = r.bool()?;
                let detail = r.string_capped(1024)?;
                Message::FileResult {
                    transfer_id,
                    ok,
                    detail,
                }
            }
            TCP_TUNNEL_OPEN => Message::TcpTunnelOpen {
                tunnel_id: r.u32()?,
                host: r.string_capped(255)?,
                port: r.u16()?,
            },
            TCP_TUNNEL_DATA => {
                let tunnel_id = r.u32()?;
                let data = r.bytes_capped(MAX_TUNNEL_PAYLOAD)?.to_vec();
                Message::TcpTunnelData { tunnel_id, data }
            }
            TCP_TUNNEL_CLOSE => Message::TcpTunnelClose {
                tunnel_id: r.u32()?,
            },
            CHAT_TEXT => Message::ChatText {
                text: r.string_capped(MAX_CHAT_PAYLOAD)?,
            },
            PRINT_JOB => {
                let job_id = r.u32()?;
                let name = r.string_capped(MAX_DEVICE_ID_LEN)?;
                let checksum = r.u64()?;
                let data = r.bytes_capped(MAX_PRINT_JOB_BYTES)?.to_vec();
                Message::PrintJob {
                    job_id,
                    name,
                    checksum,
                    data,
                }
            }
            PRINT_JOB_RESULT => {
                let job_id = r.u32()?;
                let ok = r.bool()?;
                let detail = r.string_capped(1024)?;
                Message::PrintJobResult { job_id, ok, detail }
            }
            other => return Err(ProtocolError::InvalidMessageType(other)),
        };
        Ok(msg)
    }
}

/// Channel classification for a message-type code.
pub fn channel_of(code: u16) -> Channel {
    use msg_type::*;
    match code {
        HELLO | HELLO_ACK | AUTH_CHALLENGE | AUTH_RESPONSE | SESSION_GRANT | PERMISSION_UPDATE
        | HEARTBEAT | GOODBYE | PASSWORD_CHALLENGE | PASSWORD_RESPONSE | VIDEO_CONFIG
        | REQUEST_KEYFRAME | MEDIA_STATE => Channel::Control,
        KEY_EVENT | MOUSE_MOVE | MOUSE_BUTTON | MOUSE_WHEEL | INPUT_RESET => Channel::Input,
        VIDEO_DATAGRAM => Channel::Video,
        AUDIO_DATAGRAM => Channel::Audio,
        CLIPBOARD_TEXT => Channel::Clipboard,
        FILE_OFFER | FILE_CHUNK | FILE_COMPLETE | FILE_RESULT | PRINT_JOB => Channel::File,
        PRINT_JOB_RESULT => Channel::Control,
        TCP_TUNNEL_OPEN | TCP_TUNNEL_DATA | TCP_TUNNEL_CLOSE => Channel::Tunnel,
        CHAT_TEXT => Channel::Chat,
        _ => Channel::Unknown,
    }
}

/// Maximum payload size for a message-type code, or `None` if unknown.
pub fn max_payload_for(code: u16) -> Option<usize> {
    use msg_type::*;
    match code {
        HELLO | HELLO_ACK | AUTH_CHALLENGE | AUTH_RESPONSE | SESSION_GRANT | PERMISSION_UPDATE
        | HEARTBEAT | GOODBYE | PASSWORD_CHALLENGE | PASSWORD_RESPONSE | VIDEO_CONFIG
        | REQUEST_KEYFRAME | MEDIA_STATE => Some(MAX_CONTROL_PAYLOAD),
        KEY_EVENT | MOUSE_MOVE | MOUSE_BUTTON | MOUSE_WHEEL | INPUT_RESET => {
            Some(MAX_INPUT_PAYLOAD)
        }
        VIDEO_DATAGRAM => Some(MAX_VIDEO_PAYLOAD),
        AUDIO_DATAGRAM => Some(MAX_AUDIO_PAYLOAD),
        CLIPBOARD_TEXT => Some(MAX_CLIPBOARD_PAYLOAD),
        FILE_OFFER | FILE_CHUNK | FILE_COMPLETE | FILE_RESULT => Some(MAX_FILE_CHUNK_PAYLOAD),
        PRINT_JOB => Some(MAX_PRINT_PAYLOAD),
        PRINT_JOB_RESULT => Some(MAX_CONTROL_PAYLOAD),
        TCP_TUNNEL_OPEN | TCP_TUNNEL_DATA | TCP_TUNNEL_CLOSE => Some(MAX_TUNNEL_PAYLOAD),
        CHAT_TEXT => Some(MAX_CHAT_PAYLOAD),
        _ => None,
    }
}
