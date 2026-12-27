//! DeskOmega agent (receiving endpoint).
//!
//! * `agent --probe` prints hardware/runtime probe results and exits.
//! * `agent [--listen 127.0.0.1:4433] [--allow-input] [--no-control-pipe]`
//!   listens for QUIC connections and serves:
//!     - mutual Ed25519 handshake: `Hello`/`HelloAck` -> `AuthChallenge` ->
//!       client `AuthResponse` (proof) -> agent `AuthResponse` (server proof)
//!     - agent-issued short-lived `SessionGrant` bound to the authenticated
//!       client and the connection's random session epoch
//!     - live video: DXGI capture -> MFT encoder -> fragmented QUIC DATAGRAMs
//!       (`VideoConfig` is sent reliably first; keyframes re-emitted on
//!       `RequestKeyframe`)
//!     - input messages (`KeyEvent`, `MouseMove`, `MouseButton`, `MouseWheel`,
//!       `InputReset`) -> **every action** goes through `SessionGrant::require`
//!       inside `InputDispatcher` before the sink is invoked.
//!     - the ACL'd control pipe can `revoke` input for every active session:
//!       held keys are released immediately, clients receive
//!       `PermissionUpdate{permissions: 0}`, further input is rejected, and
//!       screen viewing continues.
//!   By default the input sink is a dry-run logger. Pass `--allow-input` to use
//!   the real Win32 `SendInput` sink (still fully grant-gated); add
//!   `--dry-run-input` to grant input permission while keeping the dry-run
//!   sink for safe testing.
//! * An ACL'd session-scoped control pipe (`\\.\pipe\deskomega-<session>-control`,
//!   DACL: SYSTEM + Administrators + current user only) answers `ping` -> `pong`,
//!   `status` -> `agent: ok ...`, `revoke` -> revoke input on all sessions, and
//!   `release` -> release held keys on all sessions without closing them.
//!   Sessions poll a shared revocation generation via `tokio::sync::Notify`
//!   and a `ReleaseKeys` pulse; input is dropped as soon as revocation lands.

use capture::{enumerate_monitors, probe_dxgi, CaptureError, DxgiCapture, FrameCapture};
use encoder::{Codec, MftEncoder, RawFrame, VideoEncoder};
use input::{InputDispatcher, InputError, InputSink, Win32InputSink};
use ipc::service::{
    self, AgentRegistration, Heartbeat, Registered, ServiceRequest, HeartbeatAck,
    CAP_CONTROL_PIPE, CAP_LIVE_INPUT, CAP_VIDEO,
};
use ipc::wire::WireStatus;
use networking::{CertPin, QuicServer};
use protocol::{Message, Permissions, PROTOCOL_VERSION};
use quinn::Connection;
use security::{
    create_server_proof, device_id_matches, random_nonce, verify_client_proof, DeviceIdentity,
    SecurityError, SessionGrant,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Shared control state for live sessions: an input-revocation generation
/// (bumped by the control pipe's `revoke`) and an async wake-up source so
/// blocked sessions notice immediately.
struct ControlSignals {
    revoked_generation: AtomicU64,
    notify: tokio::sync::Notify,
    release_generation: AtomicU64,
    release_notify: tokio::sync::Notify,
}

impl ControlSignals {
    fn new() -> Self {
        Self {
            revoked_generation: AtomicU64::new(0),
            notify: tokio::sync::Notify::new(),
            release_generation: AtomicU64::new(0),
            release_notify: tokio::sync::Notify::new(),
        }
    }

    fn generation(&self) -> u64 {
        self.revoked_generation.load(Ordering::SeqCst)
    }

    /// Revoke input for every session issued under an older generation.
    fn revoke(&self) -> u64 {
        let next = self.revoked_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.notify.notify_waiters();
        next
    }

    fn is_revoked_since(&self, seen: u64) -> bool {
        self.generation() != seen
    }

    /// Resolves as soon as the generation differs from `seen`.
    async fn changed_since(&self, seen: u64) {
        loop {
            if self.is_revoked_since(seen) {
                return;
            }
            let notified = self.notify.notified();
            if self.is_revoked_since(seen) {
                return;
            }
            notified.await;
        }
    }

    /// Ask sessions to release every held key without revoking input.
    fn release_keys(&self) -> u64 {
        let next = self.release_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.release_notify.notify_waiters();
        next
    }

    fn release_generation(&self) -> u64 {
        self.release_generation.load(Ordering::SeqCst)
    }

    /// Resolves as soon as the release generation differs from `seen`.
    async fn released_since(&self, seen: u64) {
        loop {
            if self.release_generation() != seen {
                return;
            }
            let notified = self.release_notify.notified();
            if self.release_generation() != seen {
                return;
            }
            notified.await;
        }
    }
}

const GOODBYE_NO_GRANT: u16 = 1;
const GOODBYE_BAD_GRANT: u16 = 2;
const GOODBYE_PERMISSION: u16 = 3;
const GOODBYE_GRANT_INVALID: u16 = 4;
const GOODBYE_EPOCH: u16 = 5;
const GOODBYE_STALE_SEQ: u16 = 6;
const GOODBYE_UNSUPPORTED: u16 = 7;
const GOODBYE_AUTH_FAILED: u16 = 8;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_GRANT_TTL_MS: u64 = 30 * 60 * 1000;
const MAX_GRANT_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Input sink that logs by default or forwards to real Win32 `SendInput` when
/// the operator explicitly opted in with `--allow-input`.
enum AgentSink {
    DryRun,
    Live(Win32InputSink),
}

impl AgentSink {
    fn new(live: bool) -> Self {
        if live {
            AgentSink::Live(Win32InputSink)
        } else {
            AgentSink::DryRun
        }
    }
}

impl InputSink for AgentSink {
    fn key_scan(&mut self, scan_code: u16, key_down: bool) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!(
                    "[agent] authorized key input scan=0x{scan_code:02X} down={key_down} (dry-run)"
                );
                Ok(())
            }
            AgentSink::Live(sink) => {
                let result = sink.key_scan(scan_code, key_down);
                if result.is_ok() {
                    eprintln!(
                        "[agent] live key input scan=0x{scan_code:02X} down={key_down} (SendInput accepted)"
                    );
                }
                result
            }
        }
    }

    fn mouse_move_absolute(&mut self, x: i32, y: i32) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse move x={x} y={y} (dry-run)");
                Ok(())
            }
            AgentSink::Live(sink) => {
                let result = sink.mouse_move_absolute(x, y);
                if result.is_ok() {
                    eprintln!("[agent] live mouse move x={x} y={y} (SendInput accepted)");
                }
                result
            }
        }
    }

    fn mouse_button(&mut self, button: u8, down: bool) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse button={button} down={down} (dry-run)");
                Ok(())
            }
            AgentSink::Live(sink) => {
                let result = sink.mouse_button(button, down);
                if result.is_ok() {
                    eprintln!("[agent] live mouse button={button} down={down} (SendInput accepted)");
                }
                result
            }
        }
    }

    fn mouse_wheel(&mut self, delta_y: i16) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse wheel delta_y={delta_y} (dry-run)");
                Ok(())
            }
            AgentSink::Live(sink) => {
                let result = sink.mouse_wheel(delta_y);
                if result.is_ok() {
                    eprintln!("[agent] live mouse wheel delta_y={delta_y} (SendInput accepted)");
                }
                result
            }
        }
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Per-endpoint policy shared by all accepted connections.
struct Policy {
    identity: DeviceIdentity,
    permissions: Permissions,
    codec: Option<Codec>,
    fps: u32,
    bitrate_bps: u32,
    no_video: bool,
    allow_live_input: bool,
    grant_ttl_ms: u64,
    signals: Arc<ControlSignals>,
}

fn goodbye_reason(err: &InputError) -> u16 {
    match err {
        InputError::Security(SecurityError::PermissionDenied(_)) => GOODBYE_PERMISSION,
        InputError::Security(
            SecurityError::GrantExpired { .. }
            | SecurityError::GrantNotYetValid { .. }
            | SecurityError::InvalidGrant(_)
            | SecurityError::Crypto(_),
        ) => GOODBYE_GRANT_INVALID,
        InputError::Security(SecurityError::EpochMismatch { .. })
        | InputError::EpochMismatch { .. } => GOODBYE_EPOCH,
        InputError::StaleSequence { .. } => GOODBYE_STALE_SEQ,
        InputError::UnsupportedMessage(_) => GOODBYE_UNSUPPORTED,
        InputError::SendFailed(_) | InputError::Sink(_) => GOODBYE_UNSUPPORTED,
    }
}

async fn accept_with_timeout(conn: &Connection) -> Result<(quinn::SendStream, u64, Message), String> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, networking::accept_message(conn))
        .await
        .map_err(|_| "timed out waiting for client message".to_string())?
        .map(|(send, _recv, epoch, msg)| (send, epoch, msg))
        .map_err(|e| format!("receive failed: {e}"))
}

async fn send_goodbye(send: &mut quinn::SendStream, reason: u16) {
    let _ = networking::write_frame_and_wait(send, 0, &Message::Goodbye { reason }).await;
}

/// Mutual Ed25519 handshake plus agent-issued `SessionGrant`.
async fn handshake(conn: &Connection, policy: &Policy) -> Result<(SessionGrant, String), String> {
    // 1) Hello -> HelloAck
    let (mut send, _epoch, msg) = accept_with_timeout(conn).await?;
    let (device_id, versions) = match msg {
        Message::Hello {
            device_id,
            versions,
        } => (device_id, versions),
        _ => {
            send_goodbye(&mut send, GOODBYE_UNSUPPORTED).await;
            return Err("expected Hello as first message".into());
        }
    };
    let accepted = !device_id.is_empty() && versions.contains(&PROTOCOL_VERSION);
    eprintln!(
        "[agent] Hello from device_id={device_id} versions={versions:?} (local protocol v{PROTOCOL_VERSION}) accepted={accepted}"
    );
    networking::write_frame_to_stream(&mut send, 0, &Message::HelloAck { accepted })
        .await
        .map_err(|e| format!("HelloAck write: {e}"))?;
    if !accepted {
        return Err("Hello rejected (empty device_id or unsupported protocol version)".into());
    }

    // 2) AuthChallenge (agent nonce)
    let server_nonce = random_nonce();
    networking::send_message(
        conn,
        0,
        &Message::AuthChallenge {
            nonce: server_nonce,
        },
    )
    .await
    .map_err(|e| format!("AuthChallenge write: {e}"))?;

    // 3) Client proof -> verify + bind device_id to key
    let (mut send, _epoch, msg) = accept_with_timeout(conn).await?;
    let (response, signature) = match msg {
        Message::AuthResponse {
            response,
            signature,
        } => (response, signature),
        _ => {
            send_goodbye(&mut send, GOODBYE_UNSUPPORTED).await;
            return Err("expected AuthResponse".into());
        }
    };
    let (client_pk, client_nonce) = match verify_client_proof(&server_nonce, &response, &signature)
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[agent] auth failed: {e}");
            send_goodbye(&mut send, GOODBYE_AUTH_FAILED).await;
            return Err(format!("client authentication failed: {e}"));
        }
    };
    if !device_id_matches(&device_id, &client_pk) {
        eprintln!("[agent] auth failed: device_id does not match presented public key");
        send_goodbye(&mut send, GOODBYE_AUTH_FAILED).await;
        return Err("device_id does not match authenticated public key".into());
    }

    // 4) Server proof of possession
    let (srv_resp, srv_sig) =
        create_server_proof(&policy.identity, &server_nonce, &client_nonce, &client_pk);
    networking::write_frame_to_stream(
        &mut send,
        0,
        &Message::AuthResponse {
            response: srv_resp,
            signature: srv_sig,
        },
    )
    .await
    .map_err(|e| format!("server AuthResponse write: {e}"))?;

    // 5) Agent-issued short-lived grant bound to a fresh random epoch.
    let epoch = loop {
        let mut b = [0u8; 8];
        b.copy_from_slice(&random_nonce()[..8]);
        let v = u64::from_le_bytes(b);
        if v != 0 {
            break v;
        }
    };
    let mut session_id = [0u8; 16];
    session_id.copy_from_slice(&random_nonce()[..16]);
    if session_id == [0u8; 16] {
        session_id[0] = 1;
    }
    let now = unix_ms();
    let grant = SessionGrant::issue(
        session_id,
        epoch,
        policy.permissions,
        now,
        now + policy.grant_ttl_ms,
    )
    .map_err(|e| format!("grant issue failed: {e}"))?;
    networking::send_message(conn, epoch, &grant.to_message())
        .await
        .map_err(|e| format!("SessionGrant write: {e}"))?;
    eprintln!(
        "[agent] authenticated device_id={} session_epoch={} permissions=0x{:02X} ttl={}s",
        device_id,
        epoch,
        grant.permissions().bits(),
        policy.grant_ttl_ms / 1000
    );
    Ok((grant, device_id))
}

fn resolve_codec(requested: Option<Codec>) -> Codec {
    if let Some(c) = requested {
        return c;
    }
    let probes = decoder::probe_decoders();
    let hevc_decodable = probes
        .iter()
        .any(|p| p.codec == Codec::Hevc && !p.decoders.is_empty());
    if hevc_decodable {
        Codec::Hevc
    } else {
        Codec::H264
    }
}

/// Blocking capture -> encode -> QUIC DATAGRAM worker for one connection.
fn run_video_worker(
    conn: Connection,
    rt: tokio::runtime::Handle,
    epoch: u64,
    policy: Arc<Policy>,
    force_keyframe: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) {
    let codec = resolve_codec(policy.codec);
    let mut capture = match DxgiCapture::new() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[agent] video worker: DXGI capture unavailable: {e}");
            return;
        }
    };
    let mut encoder = match MftEncoder::new(codec) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[agent] video worker: no {} encoder available: {e}", codec.as_str());
            return;
        }
    };
    encoder.set_fps(policy.fps);
    if policy.bitrate_bps > 0 {
        encoder.set_bitrate(policy.bitrate_bps);
    }
    eprintln!(
        "[agent] video worker ready: codec={} encoder='{}' hardware={} fps={} bitrate={}",
        codec.as_str(),
        encoder.mft_name(),
        encoder.is_hardware(),
        policy.fps,
        policy.bitrate_bps
    );

    let mut frame_id: u32 = 0;
    let mut prev_id: u32 = 0;
    let mut first = true;
    let mut sent_frames: u64 = 0;
    let mut send_errors: u64 = 0;

    while !stop.load(Ordering::Relaxed) && conn.close_reason().is_none() {
        let captured = match capture.acquire_frame(100) {
            Ok(f) => f,
            Err(CaptureError::Timeout) => continue,
            Err(e) => {
                eprintln!("[agent] video worker capture error: {e}");
                break;
            }
        };
        let raw = RawFrame::bgra8(
            captured.width,
            captured.height,
            captured.timestamp_us,
            captured.pixels,
        );
        let force = force_keyframe.swap(false, Ordering::Relaxed);
        let encoded = match encoder.encode(&raw, force) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("[agent] video worker encode error: {e}");
                break;
            }
        };
        if first {
            let (w, h) = match (u16::try_from(encoded.width), u16::try_from(encoded.height)) {
                (Ok(w), Ok(h)) => (w, h),
                _ => {
                    eprintln!("[agent] encoded dimensions exceed protocol u16");
                    break;
                }
            };
            let cfg = Message::VideoConfig {
                codec: codec.wire_id(),
                width: w,
                height: h,
                fps: policy.fps.min(u16::MAX as u32) as u16,
            };
            match rt.block_on(networking::send_message(&conn, epoch, &cfg)) {
                Ok(()) => {
                    eprintln!(
                        "[agent] sent VideoConfig codec={} {}x{} @{}fps",
                        codec.as_str(),
                        w,
                        h,
                        policy.fps
                    );
                    first = false;
                }
                Err(e) => {
                    eprintln!("[agent] failed to send VideoConfig: {e}");
                    break;
                }
            }
        }
        frame_id = frame_id.wrapping_add(1);
        if frame_id == 0 {
            frame_id = 1;
        }
        let ref_id = if encoded.is_keyframe { 0 } else { prev_id };
        match networking::send_video_frame(
            &conn,
            epoch,
            frame_id,
            ref_id,
            encoded.is_keyframe,
            encoded.timestamp_us,
            &encoded.data,
        ) {
            Ok(fragments) => {
                prev_id = frame_id;
                sent_frames += 1;
                if sent_frames <= 3 || sent_frames % 60 == 0 {
                    eprintln!(
                        "[agent] video frame {} codec={} key={} bytes={} fragments={} encoded={}x{} captured={}x{}",
                        frame_id,
                        codec.as_str(),
                        encoded.is_keyframe,
                        encoded.data.len(),
                        fragments,
                        encoded.width,
                        encoded.height,
                        captured.width,
                        captured.height
                    );
                }
            }
            Err(e) => {
                send_errors += 1;
                if conn.close_reason().is_some() {
                    break;
                }
                eprintln!("[agent] video send error (frame {frame_id} dropped): {e}");
                // Next captured frame will be a keyframe so the viewer recovers.
                force_keyframe.store(true, Ordering::Relaxed);
            }
        }
    }
    eprintln!(
        "[agent] video worker stopped: sent_frames={sent_frames} send_errors={send_errors}"
    );
}

async fn handle_connection(conn: Connection, policy: Arc<Policy>) {
    let remote = conn.remote_address();
    eprintln!("[agent] QUIC connection from {remote}");
    let mut dispatcher = InputDispatcher::with_sink(AgentSink::new(policy.allow_live_input));
    let stop_video = Arc::new(AtomicBool::new(false));
    let force_keyframe = Arc::new(AtomicBool::new(false));
    // Record the revocation generation *before* issuing the grant so a revoke
    // that races with the handshake still applies to this session.
    let issued_generation = policy.signals.generation();

    let (grant, client_device_id) = match handshake(&conn, &policy).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[agent] handshake with {remote} failed: {e}");
            conn.close(quinn::VarInt::from_u32(1), b"auth-failed");
            dispatcher.on_disconnect();
            return;
        }
    };
    let epoch = grant.session_epoch();
    let mut video_handle = None;
    if !policy.no_video && grant.has_permission(security::Capability::ScreenView) {
        let conn2 = conn.clone();
        let policy2 = policy.clone();
        let force = force_keyframe.clone();
        let stop = stop_video.clone();
        let rt = tokio::runtime::Handle::current();
        video_handle = Some(std::thread::spawn(move || {
            run_video_worker(conn2, rt, epoch, policy2, force, stop)
        }));
    } else if policy.no_video {
        eprintln!("[agent] video disabled by --no-video");
    }

    let mut input_revoked = false;
    let mut seen_revocation = issued_generation;
    let mut seen_release = policy.signals.release_generation();
    loop {
        enum ControlEvent {
            Message(Result<(quinn::SendStream, quinn::RecvStream, u64, Message), networking::NetworkingError>),
            Revoked,
            ReleaseKeys,
        }
        let event = tokio::select! {
            r = networking::accept_message(&conn) => ControlEvent::Message(r),
            _ = policy.signals.changed_since(seen_revocation), if !input_revoked => ControlEvent::Revoked,
            _ = policy.signals.released_since(seen_release) => ControlEvent::ReleaseKeys,
        };
        let (mut send, _recv, frame_epoch, msg) = match event {
            ControlEvent::Revoked => {
                seen_revocation = policy.signals.generation();
                input_revoked = true;
                let held = dispatcher.held_keys();
                dispatcher.release_held_keys();
                let now = unix_ms();
                eprintln!(
                    "[agent] input permission REVOKED for session (epoch={epoch}); released {} held key(s) {:?}, video continues",
                    held.len(),
                    held
                );
                if let Err(e) = networking::send_message(
                    &conn,
                    epoch,
                    &Message::PermissionUpdate {
                        permissions: Permissions::from_bits(0),
                        expires_at_ms: now,
                    },
                )
                .await
                {
                    eprintln!("[agent] failed to notify client of input revocation: {e}");
                }
                continue;
            }
            ControlEvent::ReleaseKeys => {
                seen_release = policy.signals.release_generation();
                let held = dispatcher.held_keys();
                dispatcher.release_held_keys();
                eprintln!(
                    "[agent] control request: released {} held key(s) {:?}",
                    held.len(),
                    held
                );
                continue;
            }
            ControlEvent::Message(Ok(v)) => v,
            ControlEvent::Message(Err(e)) => {
                eprintln!("[agent] connection stream ended: {e}");
                break;
            }
        };
        let now = unix_ms();
        let reply: Message;
        let close: bool;
        match msg {
            Message::Heartbeat { seq } => {
                if !grant.is_valid(now) {
                    reply = Message::Goodbye {
                        reason: GOODBYE_GRANT_INVALID,
                    };
                    close = true;
                } else if frame_epoch != epoch {
                    reply = Message::Goodbye {
                        reason: GOODBYE_EPOCH,
                    };
                    close = true;
                } else {
                    reply = Message::Heartbeat { seq };
                    close = false;
                }
            }
            Message::Goodbye { reason } => {
                eprintln!("[agent] peer Goodbye reason={reason}");
                reply = Message::Goodbye { reason: 0 };
                close = true;
            }
            Message::RequestKeyframe { reason } => {
                match grant.require(now, frame_epoch, security::Capability::ScreenView) {
                    Ok(()) => {
                        force_keyframe.store(true, Ordering::Relaxed);
                        eprintln!(
                            "[agent] keyframe requested by {} reason={reason}",
                            client_device_id
                        );
                        reply = Message::Heartbeat { seq: 0 };
                        close = false;
                    }
                    Err(e) => {
                        eprintln!("[agent] RequestKeyframe denied: {e}");
                        reply = Message::Goodbye {
                            reason: match e {
                                SecurityError::PermissionDenied(_) => GOODBYE_PERMISSION,
                                SecurityError::EpochMismatch { .. } => GOODBYE_EPOCH,
                                _ => GOODBYE_GRANT_INVALID,
                            },
                        };
                        close = true;
                    }
                }
            }
            Message::SessionGrant(_) => {
                // Grants are issued only by the authenticated receiving endpoint.
                eprintln!("[agent] rejected client-sent SessionGrant (agent issues grants)");
                reply = Message::Goodbye {
                    reason: GOODBYE_BAD_GRANT,
                };
                close = true;
            }
            // Once input permission has been revoked for this session, every
            // further input action is rejected before reaching the dispatcher.
            // (`InputReset` still falls through so it can release held keys.)
            other @ (Message::KeyEvent { .. }
            | Message::MouseMove { .. }
            | Message::MouseButton { .. }
            | Message::MouseWheel { .. })
                if input_revoked =>
            {
                eprintln!(
                    "[agent] input rejected (type {}): input permission revoked for this session",
                    other.type_code()
                );
                reply = Message::Goodbye {
                    reason: GOODBYE_PERMISSION,
                };
                close = true;
            }
            other => match dispatcher.handle_protocol_input(&grant, now, frame_epoch, &other) {
                Ok(()) => {
                    reply = Message::Heartbeat { seq: 0 };
                    close = false;
                }
                Err(e) => {
                    eprintln!("[agent] input rejected (type {}): {e}", other.type_code());
                    reply = Message::Goodbye {
                        reason: goodbye_reason(&e),
                    };
                    close = true;
                }
            },
        }
        let write_result = if close {
            networking::write_frame_and_wait(&mut send, frame_epoch, &reply).await
        } else {
            networking::write_frame_to_stream(&mut send, frame_epoch, &reply).await
        };
        if let Err(e) = write_result {
            eprintln!("[agent] failed to write reply: {e}");
            break;
        }
        if close {
            break;
        }
    }

    // Stop the video worker promptly, then release any held keys.
    stop_video.store(true, Ordering::Relaxed);
    if let Some(handle) = video_handle {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = handle.join();
        })
        .await;
    }
    dispatcher.on_disconnect();
    conn.close(quinn::VarInt::from_u32(0), b"session-end");
    eprintln!(
        "[agent] connection from {remote} closed (client={client_device_id})"
    );
}

fn print_probe() {
    let build = overlay_win32::current_os_build();
    let wda = overlay_win32::check_wda_supported();
    println!(
        "[agent] probe OS build={build:?} WDA_EXCLUDEFROMCAPTURE_supported={wda} (min build {})",
        overlay_win32::OS_BUILD_WDA_EXCLUDEFROMCAPTURE
    );

    let monitors = enumerate_monitors();
    let mon_summary: Vec<String> = monitors
        .iter()
        .map(|m| {
            format!(
                "{} {}x{} @({},{}) primary={}",
                m.device_name,
                m.rect.width(),
                m.rect.height(),
                m.rect.left,
                m.rect.top,
                m.primary
            )
        })
        .collect();
    println!(
        "[agent] probe monitors count={} [{}]",
        monitors.len(),
        mon_summary.join("; ")
    );

    let dxgi = probe_dxgi();
    println!(
        "[agent] probe DXGI factory_available={} adapters={:?} outputs={:?} desktop_duplication_supported={} note={:?}",
        dxgi.dxgi_factory_available,
        dxgi.adapters,
        dxgi.outputs,
        dxgi.desktop_duplication_supported,
        dxgi.note
    );

    let mft = encoder::probe_mft_runtime();
    println!("[agent] probe MediaFoundation MFStartup_ok={mft}");
    for probe in encoder::probe_mft_codecs() {
        println!(
            "[agent] probe MFT encoders codec={} hardware={:?} software={:?}",
            probe.codec.as_str(),
            probe.hardware_mfts,
            probe.software_mfts
        );
    }
    for probe in decoder::probe_decoders() {
        println!(
            "[agent] probe MFT decoders codec={} decoders={:?}",
            probe.codec.as_str(),
            probe.decoders
        );
    }

    match DxgiCapture::new() {
        Ok(mut cap) => {
            println!(
                "[agent] probe DxgiCapture constructed: {} monitor(s)",
                cap.monitors().len()
            );
            match cap.acquire_frame(250) {
                Ok(frame) => println!(
                    "[agent] probe live capture frame {}x{} stride={} pixels={} gpu_backed={}",
                    frame.width,
                    frame.height,
                    frame.stride,
                    frame.pixels.len(),
                    frame.gpu_backed
                ),
                Err(e) => println!("[agent] probe live capture unavailable: {e}"),
            }
        }
        Err(e) => println!("[agent] probe DxgiCapture unavailable: {e}"),
    }

    match encoder::MftEncoder::select_best() {
        Ok(enc) => {
            println!(
                "[agent] probe MftEncoder selected codec={} name='{}' hardware={} async={} force_keyframe={}",
                enc.codec().as_str(),
                enc.mft_name(),
                enc.is_hardware(),
                enc.is_async(),
                enc.force_keyframe_supported()
            );
        }
        Err(e) => println!("[agent] probe MftEncoder unavailable: {e}"),
    }
}

fn spawn_control_pipe(
    signals: Arc<ControlSignals>,
) -> Result<std::thread::JoinHandle<()>, String> {
    let name = ipc::session_pipe_name("control").map_err(|e| e.to_string())?;
    let server = ipc::PipeServer::bind(&name).map_err(|e| e.to_string())?;
    eprintln!("[agent] ACL'd control pipe listening: {name}");
    eprintln!("[agent] control pipe requested SDDL: {}", server.sddl());
    Ok(std::thread::spawn(move || loop {
        let mut conn = match server.accept() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[agent] control pipe accept error: {e}");
                break;
            }
        };
        loop {
            let req = match conn.read_message() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[agent] control pipe connection ended: {e}");
                    break;
                }
            };
            let text = String::from_utf8_lossy(&req);
            let response: Vec<u8> = match text.trim() {
                "ping" => b"pong".to_vec(),
                "status" => format!(
                    "agent: ok revoked_generation={} release_generation={}",
                    signals.generation(),
                    signals.release_generation()
                )
                .into_bytes(),
                "revoke" => {
                    let generation = signals.revoke();
                    eprintln!(
                        "[agent] control pipe: input revoked for all sessions (generation={generation})"
                    );
                    format!("revoked generation={generation}").into_bytes()
                }
                "release" => {
                    let generation = signals.release_keys();
                    eprintln!(
                        "[agent] control pipe: release-held-keys requested (generation={generation})"
                    );
                    format!("released generation={generation}").into_bytes()
                }
                other => format!("unknown command: {other}").into_bytes(),
            };
            if let Err(e) = conn.write_message(&response) {
                eprintln!("[agent] control pipe write error: {e}");
                break;
            }
        }
    }))
}

const SERVICE_CONNECT_TIMEOUT_MS: u32 = 400;

/// Metadata the agent registers with the Session 0 system service. Only typed,
/// non-secret fields are sent; no media, credentials or input payloads.
#[derive(Debug, Clone, Copy)]
struct ServiceRegistrationInfo {
    session_id: u32,
    pid: u32,
    listen_port: u16,
    capabilities: u32,
    grant_policy: u8,
}

fn agent_capabilities(video: bool, live_input: bool, control_pipe: bool) -> u32 {
    let mut caps = 0u32;
    if video {
        caps |= CAP_VIDEO;
    }
    if live_input {
        caps |= CAP_LIVE_INPUT;
    }
    if control_pipe {
        caps |= CAP_CONTROL_PIPE;
    }
    caps
}

enum ServiceCallError {
    Unreachable(String),
    Rejected(WireStatus, String),
    Protocol(String),
}

impl std::fmt::Display for ServiceCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceCallError::Unreachable(s) => write!(f, "service unreachable: {s}"),
            ServiceCallError::Rejected(status, detail) => {
                write!(f, "service rejected request: {} ({detail})", status.as_str())
            }
            ServiceCallError::Protocol(s) => write!(f, "service protocol error: {s}"),
        }
    }
}

/// Blocking client for the system service's narrow typed pipe. Runs on a
/// dedicated std thread so the tokio QUIC runtime is never blocked by pipe IO.
struct ServiceCallContext {
    pipe_name: String,
    own_pid: u32,
    own_session: u32,
    own_user_sid: String,
    next_request_id: u32,
}

impl ServiceCallContext {
    fn new(pipe_name: String) -> Self {
        Self {
            pipe_name,
            own_pid: std::process::id(),
            own_session: ipc::current_session_id(),
            own_user_sid: ipc::current_user_sid_string().unwrap_or_default(),
            next_request_id: 1,
        }
    }

    fn call(
        &mut self,
        req: &ServiceRequest,
    ) -> Result<ipc::wire::WireResponse, ServiceCallError> {
        let mut conn = ipc::PipeConnection::connect(&self.pipe_name, SERVICE_CONNECT_TIMEOUT_MS)
            .map_err(|e| ServiceCallError::Unreachable(e.to_string()))?;
        // Verify the server end of the pipe is a legitimate service: either
        // SYSTEM in Session 0 (deployed service) or another process of the
        // same user/session (foreground dev mode).
        let server = conn
            .peer_identity()
            .map_err(|e| ServiceCallError::Protocol(format!("peer identity: {e}")))?;
        let system_service = server.session_id == 0 && server.user_sid.eq_ignore_ascii_case("S-1-5-18");
        let foreground_service = server.pid != self.own_pid
            && server.session_id == self.own_session
            && !self.own_user_sid.is_empty()
            && server.user_sid.eq_ignore_ascii_case(&self.own_user_sid);
        if !system_service && !foreground_service {
            return Err(ServiceCallError::Protocol(format!(
                "unexpected service peer pid={} session={} sid={}",
                server.pid, server.session_id, server.user_sid
            )));
        }
        let payload = req
            .to_payload()
            .map_err(|e| ServiceCallError::Protocol(e.to_string()))?;
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        ipc::wire::send_request(&mut conn, req.op(), request_id, &payload)
            .map_err(|e| ServiceCallError::Unreachable(e.to_string()))?;
        let resp = ipc::wire::recv_response(&mut conn)
            .map_err(|e| ServiceCallError::Unreachable(e.to_string()))?;
        if resp.status != WireStatus::Ok {
            let detail: String = String::from_utf8_lossy(&resp.payload)
                .chars()
                .take(120)
                .collect();
            return Err(ServiceCallError::Rejected(resp.status, detail));
        }
        Ok(resp)
    }
}

/// Background registration + heartbeat thread. The agent remains fully
/// functional standalone when no system service is running; it retries and
/// registers as soon as the service pipe becomes available.
fn spawn_service_registration_thread(
    info: ServiceRegistrationInfo,
    pipe_name: String,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("agent-service-registration".into())
        .spawn(move || {
            let mut ctx = ServiceCallContext::new(pipe_name);
            let mut registered: Option<(u64, u32)> = None; // (registration_id, heartbeat_ms)
            let mut last_logged: Option<String> = None;
            let mut heartbeats = 0u64;
            loop {
                if let Some((registration_id, heartbeat_interval_ms)) = registered {
                    std::thread::sleep(Duration::from_millis(
                        heartbeat_interval_ms.max(1_000) as u64,
                    ));
                    let hb = ServiceRequest::Heartbeat(Heartbeat {
                        registration_id,
                        session_id: info.session_id,
                        pid: info.pid,
                    });
                    match ctx.call(&hb) {
                        Ok(resp) => match HeartbeatAck::from_payload(&resp.payload) {
                            Ok(ack) => {
                                heartbeats += 1;
                                if heartbeats == 1 {
                                    eprintln!(
                                        "[agent] system_service heartbeat ok registration_id={registration_id} expires_in_ms={}",
                                        ack.expires_in_ms
                                    );
                                }
                                last_logged = None;
                            }
                            Err(e) => {
                                eprintln!(
                                    "[agent] system_service returned malformed heartbeat ack: {e}; re-registering"
                                );
                                registered = None;
                            }
                        },
                        Err(e) => {
                            eprintln!(
                                "[agent] system_service heartbeat failed: {e}; re-registering"
                            );
                            registered = None;
                        }
                    }
                    continue;
                }

                let req = ServiceRequest::RegisterAgent(AgentRegistration {
                    session_id: info.session_id,
                    pid: info.pid,
                    agent_version: env!("CARGO_PKG_VERSION").into(),
                    protocol_version: service::EXPECTED_PROTOCOL_VERSION,
                    capabilities: info.capabilities,
                    grant_policy: info.grant_policy,
                    listen_port: info.listen_port,
                });
                match ctx.call(&req) {
                    Ok(resp) => match Registered::from_payload(&resp.payload) {
                        Ok(reg) => {
                            eprintln!(
                                "[agent] registered with system_service pipe={} registration_id={} ttl_ms={} heartbeat_interval_ms={} session_id={} pid={} listen_port={} grant_policy=0x{:02X}",
                                ctx.pipe_name,
                                reg.registration_id,
                                reg.ttl_ms,
                                reg.heartbeat_interval_ms,
                                info.session_id,
                                info.pid,
                                info.listen_port,
                                info.grant_policy
                            );
                            registered = Some((reg.registration_id, reg.heartbeat_interval_ms));
                            last_logged = None;
                        }
                        Err(e) => {
                            let msg = format!("malformed registration reply: {e}");
                            if last_logged.as_deref() != Some(msg.as_str()) {
                                eprintln!(
                                    "[agent] system_service {msg} (retrying every 3s)"
                                );
                                last_logged = Some(msg);
                            }
                            std::thread::sleep(Duration::from_millis(3_000));
                        }
                    },
                    Err(e) => {
                        let msg = e.to_string();
                        if last_logged.as_deref() != Some(msg.as_str()) {
                            eprintln!(
                                "[agent] system_service registration unavailable: {msg} (standalone mode; retrying every 3s)"
                            );
                            last_logged = Some(msg);
                        }
                        std::thread::sleep(Duration::from_millis(3_000));
                    }
                }
            }
        })
        .expect("spawn agent service registration thread")
}

struct Config {
    probe_only: bool,
    listen: SocketAddr,
    allow_input: bool,
    dry_run_input: bool,
    control_pipe: bool,
    codec: Option<Codec>,
    fps: u32,
    bitrate_bps: u32,
    no_video: bool,
    cert_out: Option<PathBuf>,
    allow_audio: bool,
    allow_clipboard: bool,
    allow_file_transfer: bool,
    allow_tunnel: bool,
    grant_ttl_ms: u64,
    register_with_service: bool,
}

impl Config {
    fn permissions(&self) -> Permissions {
        let mut p = Permissions::SCREEN_VIEW;
        if self.allow_input {
            p |= Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT;
        }
        if self.allow_audio {
            p |= Permissions::AUDIO;
        }
        if self.allow_clipboard {
            p |= Permissions::CLIPBOARD;
        }
        if self.allow_file_transfer {
            p |= Permissions::FILE_TRANSFER;
        }
        if self.allow_tunnel {
            p |= Permissions::TCP_TUNNEL;
        }
        Permissions::from_bits(p)
    }
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config {
        probe_only: false,
        listen: "127.0.0.1:4433".parse().unwrap(),
        allow_input: false,
        dry_run_input: false,
        control_pipe: true,
        codec: None,
        fps: 30,
        bitrate_bps: 4_000_000,
        no_video: false,
        cert_out: None,
        allow_audio: false,
        allow_clipboard: false,
        allow_file_transfer: false,
        allow_tunnel: false,
        grant_ttl_ms: DEFAULT_GRANT_TTL_MS,
        register_with_service: true,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--probe" => cfg.probe_only = true,
            "--allow-input" => cfg.allow_input = true,
            "--dry-run-input" => cfg.dry_run_input = true,
            "--allow-audio" => cfg.allow_audio = true,
            "--allow-clipboard" => cfg.allow_clipboard = true,
            "--allow-file-transfer" => cfg.allow_file_transfer = true,
            "--allow-tunnel" => cfg.allow_tunnel = true,
            "--no-control-pipe" => cfg.control_pipe = false,
            "--no-service" => cfg.register_with_service = false,
            "--no-video" => cfg.no_video = true,
            "--listen" => {
                i += 1;
                let value = args.get(i).ok_or("--listen requires an address")?;
                cfg.listen = value
                    .parse()
                    .map_err(|e| format!("invalid --listen address '{value}': {e}"))?;
            }
            "--codec" => {
                i += 1;
                let value = args.get(i).ok_or("--codec requires auto|h264|hevc")?;
                cfg.codec = match value.to_ascii_lowercase().as_str() {
                    "auto" => None,
                    "h264" | "h.264" => Some(Codec::H264),
                    "hevc" | "h265" | "h.265" => Some(Codec::Hevc),
                    other => return Err(format!("unsupported --codec '{other}' (use auto|h264|hevc)")),
                };
            }
            "--fps" => {
                i += 1;
                let value = args.get(i).ok_or("--fps requires a value")?;
                let fps: u32 = value.parse().map_err(|e| format!("invalid --fps '{value}': {e}"))?;
                if !(1..=120).contains(&fps) {
                    return Err("--fps must be in 1..=120".into());
                }
                cfg.fps = fps;
            }
            "--bitrate" => {
                i += 1;
                let value = args.get(i).ok_or("--bitrate requires bits-per-second")?;
                let bps: u32 = value
                    .parse()
                    .map_err(|e| format!("invalid --bitrate '{value}': {e}"))?;
                if !(100_000..=100_000_000).contains(&bps) {
                    return Err("--bitrate must be in 100000..=100000000".into());
                }
                cfg.bitrate_bps = bps;
            }
            "--cert-out" => {
                i += 1;
                let value = args.get(i).ok_or("--cert-out requires a file path")?;
                cfg.cert_out = Some(PathBuf::from(value));
            }
            "--grant-ttl-sec" => {
                i += 1;
                let value = args.get(i).ok_or("--grant-ttl-sec requires seconds")?;
                let secs: u64 = value
                    .parse()
                    .map_err(|e| format!("invalid --grant-ttl-sec '{value}': {e}"))?;
                let ms = secs.saturating_mul(1000);
                if ms == 0 || ms > MAX_GRANT_TTL_MS {
                    return Err(format!(
                        "--grant-ttl-sec must be in 1..={}",
                        MAX_GRANT_TTL_MS / 1000
                    ));
                }
                cfg.grant_ttl_ms = ms;
            }
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("agent {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }
    Ok(cfg)
}

fn print_help() {
    println!("DeskOmega agent");
    println!("USAGE:");
    println!("  agent [--listen <ip:port>] [--allow-input] [--dry-run-input] [--no-control-pipe]");
    println!("        [--no-service]");
    println!("        [--codec auto|h264|hevc] [--fps <1-120>] [--bitrate <bps>]");
    println!("        [--no-video] [--cert-out <pinned-cert.der>] [--grant-ttl-sec <s>]");
    println!("        [--allow-audio] [--allow-clipboard] [--allow-file-transfer] [--allow-tunnel]");
    println!("  agent --probe      Print hardware/runtime probes and exit");
    println!("  agent --help       Show this help");
    println!("  agent --version    Show version");
    println!();
    println!("Defaults: --listen 127.0.0.1:4433, input sink is a dry-run logger, grant is");
    println!("screen_view only for 30 minutes. Pass --allow-input to grant keyboard/mouse");
    println!("and route authorized input to Win32 SendInput; add --dry-run-input to keep the");
    println!("dry-run logger while still granting input permission (for safe testing).");
    println!("Control pipe commands: ping, status, release (release held keys), revoke (drop");
    println!("input for all active sessions immediately; video keeps streaming).");
    println!("By default the agent registers with the system_service pipe");
    println!("\\\\.\\pipe\\deskomega-svc-service and heartbeats; pass --no-service to run");
    println!("standalone without service registration.");
}

#[tokio::main]
async fn main() {
    let _ = telemetry::init_tracing("info");
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agent: {e}\n");
            print_help();
            std::process::exit(2);
        }
    };

    if cfg.probe_only {
        print_probe();
        return;
    }

    // Print probes at startup for diagnostics.
    print_probe();

    let server = match QuicServer::bind(cfg.listen) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("agent: failed to bind QUIC listener on {}: {e}", cfg.listen);
            std::process::exit(1);
        }
    };
    let local = server.local_addr().unwrap_or(cfg.listen);
    eprintln!(
        "[agent] QUIC listening on {local} (TLS cert sha256 fingerprint={})",
        server.fingerprint_hex()
    );
    if let Some(path) = &cfg.cert_out {
        match std::fs::write(path, server.certificate_der()) {
            Ok(()) => eprintln!(
                "[agent] wrote pinned TLS certificate DER to {} ({} bytes)",
                path.display(),
                server.certificate_der().len()
            ),
            Err(e) => {
                eprintln!("agent: failed to write --cert-out {}: {e}", path.display());
                std::process::exit(1);
            }
        }
    }
    let pin = CertPin::Sha256(server.certificate_sha256());
    let _ = pin;

    let identity = DeviceIdentity::generate();
    eprintln!(
        "[agent] device identity: device_id={} public_key={}",
        identity.device_id(),
        security::hex_encode(&identity.public_key())
    );

    let signals = Arc::new(ControlSignals::new());
    let live_sink = cfg.allow_input && !cfg.dry_run_input;
    let policy = Arc::new(Policy {
        identity,
        permissions: cfg.permissions(),
        codec: cfg.codec,
        fps: cfg.fps,
        bitrate_bps: cfg.bitrate_bps,
        no_video: cfg.no_video,
        allow_live_input: live_sink,
        grant_ttl_ms: cfg.grant_ttl_ms,
        signals: signals.clone(),
    });
    eprintln!(
        "[agent] grant policy: permissions=0x{:02X} codec={} fps={} video={} ttl={}s",
        policy.permissions.bits(),
        policy
            .codec
            .map(|c| c.as_str().to_string())
            .unwrap_or_else(|| format!("auto(decoder-aware -> {})", resolve_codec(None).as_str())),
        policy.fps,
        !policy.no_video,
        policy.grant_ttl_ms / 1000
    );
    eprintln!(
        "[agent] input sink: {}",
        if live_sink {
            "LIVE Win32 SendInput (grant-gated)"
        } else if cfg.allow_input {
            "dry-run logger (input granted, --dry-run-input)"
        } else {
            "dry-run logger (pass --allow-input for live SendInput)"
        }
    );

    let _service_thread = if cfg.register_with_service {
        match ipc::service_pipe_name("service") {
            Ok(pipe_name) => Some(spawn_service_registration_thread(
                ServiceRegistrationInfo {
                    session_id: ipc::current_session_id(),
                    pid: std::process::id(),
                    listen_port: local.port(),
                    capabilities: agent_capabilities(!policy.no_video, live_sink, cfg.control_pipe),
                    grant_policy: policy.permissions.bits(),
                },
                pipe_name,
            )),
            Err(e) => {
                eprintln!("[agent] cannot resolve system_service pipe name: {e}");
                None
            }
        }
    } else {
        eprintln!("[agent] system_service registration disabled (--no-service)");
        None
    };

    let _pipe_guard = if cfg.control_pipe {
        match spawn_control_pipe(signals.clone()) {
            Ok(handle) => Some(handle),
            Err(e) => {
                eprintln!("[agent] warning: control pipe unavailable: {e}");
                None
            }
        }
    } else {
        None
    };

    loop {
        let Some(conn) = server.accept().await else {
            eprintln!("[agent] QUIC endpoint closed");
            break;
        };
        let policy = policy.clone();
        tokio::spawn(async move {
            handle_connection(conn, policy).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn revocation_wakes_blocked_sessions_and_is_generation_scoped() {
        let signals = Arc::new(ControlSignals::new());
        assert_eq!(signals.generation(), 0);
        assert!(!signals.is_revoked_since(0));

        // A session that saw generation 0 blocks until `revoke`.
        let waiter = {
            let s = signals.clone();
            tokio::spawn(async move {
                s.changed_since(0).await;
                s.generation()
            })
        };
        tokio::task::yield_now().await;
        assert_eq!(signals.revoke(), 1);
        assert_eq!(waiter.await.unwrap(), 1);

        // A session issued after the revoke (generation 1) is unaffected by
        // it and would only wake for the next revoke.
        assert!(!signals.is_revoked_since(1));
        assert!(
            tokio::time::timeout(Duration::from_millis(60), signals.changed_since(1))
                .await
                .is_err()
        );

        // Second revoke advances the generation for the newer session.
        assert_eq!(signals.revoke(), 2);
        tokio::time::timeout(Duration::from_millis(200), signals.changed_since(1))
            .await
            .expect("second revoke must wake generation-1 sessions");
    }

    #[tokio::test]
    async fn release_pulse_wakes_only_waiters_of_the_previous_generation() {
        let signals = Arc::new(ControlSignals::new());
        assert_eq!(signals.release_generation(), 0);
        assert_eq!(signals.release_keys(), 1);
        tokio::time::timeout(Duration::from_millis(200), signals.released_since(0))
            .await
            .expect("release pulse must resolve for old generation");
        assert!(
            tokio::time::timeout(Duration::from_millis(60), signals.released_since(1))
                .await
                .is_err()
        );
        // Release pulses never affect input revocation state.
        assert_eq!(signals.generation(), 0);
    }
}
