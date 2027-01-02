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
//!       held keys are released immediately, clients receive a `PermissionUpdate`
//!       with input bits removed, further input is rejected, and screen viewing
//!       continues.
//!     - live permission toggles (`allow input|clipboard|files on|off`) narrow
//!       or restore capabilities within the immutable issued grant without
//!       closing the session; the client receives `PermissionUpdate` with the
//!       effective subset and disabled features are rejected non-fatally.
//!     - `--live-mask <hex>` sets the initial live mask intersected with each
//!       issued grant (used by the GUI so unchecked features start disabled but
//!       can be enabled live later within the same grant ceiling).
//!
//!   By default the input sink is a dry-run logger. Pass `--allow-input` to use
//!   the real Win32 `SendInput` sink (still fully grant-gated); add
//!   `--dry-run-input` to grant input permission while keeping the dry-run
//!   sink for safe testing.
//! * An ACL'd session-scoped control pipe (`\\.\pipe\deskomega-<session>-control`,
//!   DACL: SYSTEM + Administrators + current user only) answers `ping` -> `pong`,
//!   `status` -> `agent: ok ... active_sessions=<n> mask=0x<hex>`, `revoke` ->
//!   revoke input on all sessions, `release` -> release held keys on all
//!   sessions without closing them, and `allow <input|clipboard|files> <on|off>`
//!   -> update the live permission mask for all active sessions.
//!   Sessions poll a shared revocation generation and permission generation via
//!   `tokio::sync::Notify`; changes apply to existing sessions immediately.

mod audio_plane;

use capture::{enumerate_monitors, probe_dxgi, CaptureError, DxgiCapture, FrameCapture};
use chat::{dispatch_chat_text, display_preview, make_chat_text};
use encoder::{Codec, MftEncoder, RawFrame, VideoEncoder};
use file_transfer::{FileManifest, FileSender, TransferQuota, TransferReceiver, MAX_CHUNK_SIZE};
use input::{InputDispatcher, InputError, InputSink, Win32InputSink};
use ipc::service::{
    self, AgentRegistration, Heartbeat, HeartbeatAck, Registered, ServiceRequest, CAP_CONTROL_PIPE,
    CAP_LIVE_INPUT, CAP_VIDEO,
};
use ipc::wire::WireStatus;
use networking::{CertPin, QuicServer};
use protocol::{Message, Permissions, PROTOCOL_VERSION};
use quinn::Connection;
use security::pairing;
use security::store;
use security::unattended::{self, UnattendedRecord, UNATTENDED_PROTOCOL_VERSION};
use security::update;
use security::{
    create_server_proof, device_id_matches, random_nonce, verify_client_proof, DeviceIdentity,
    SecurityError, SessionGrant,
};
use std::io::BufRead;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use telemetry::audit::AuditLog;
use zeroize::Zeroizing;

/// Shared control state for live sessions: an input-revocation generation
/// (bumped by the control pipe's `revoke`) and an async wake-up source so
/// blocked sessions notice immediately.
struct ControlSignals {
    revoked_generation: AtomicU64,
    notify: tokio::sync::Notify,
    /// Live upper-bound mask applied on top of every issued grant. The CLI
    /// policy still defines the immutable grant ceiling; this mask lets the
    /// host narrow (and later restore) input/clipboard/file access for active
    /// sessions without reconnecting.
    live_permissions: AtomicU16,
    permissions_generation: AtomicU64,
    permissions_notify: tokio::sync::Notify,
    release_generation: AtomicU64,
    release_notify: tokio::sync::Notify,
    active_sessions: AtomicUsize,
}

/// Decrements the active-session counter when an authenticated session ends
/// (normal completion, client disconnect, or task cancellation).
struct ActiveSessionGuard {
    signals: Arc<ControlSignals>,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        self.signals.active_sessions.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ControlSignals {
    fn new() -> Self {
        Self {
            revoked_generation: AtomicU64::new(0),
            notify: tokio::sync::Notify::new(),
            live_permissions: AtomicU16::new(Permissions::KNOWN_BITS),
            permissions_generation: AtomicU64::new(0),
            permissions_notify: tokio::sync::Notify::new(),
            release_generation: AtomicU64::new(0),
            release_notify: tokio::sync::Notify::new(),
            active_sessions: AtomicUsize::new(0),
        }
    }

    fn with_live_mask(mask: u16) -> Self {
        let signals = Self::new();
        signals
            .live_permissions
            .store(mask & Permissions::KNOWN_BITS, Ordering::SeqCst);
        signals
    }

    fn live_permissions(&self) -> u16 {
        self.live_permissions.load(Ordering::SeqCst)
    }

    /// Effective permissions for a session: the issued grant intersected with
    /// the host's live permission mask (never wider than the grant).
    fn session_permissions(&self, grant: &SessionGrant) -> Permissions {
        Permissions::from_bits(grant.permissions().bits() & self.live_permissions())
    }

    fn live_allows(&self, grant: &SessionGrant, capability: security::Capability) -> bool {
        grant.has_permission(capability)
            && self.live_permissions() & capability.bit() == capability.bit()
    }

    fn permissions_generation(&self) -> u64 {
        self.permissions_generation.load(Ordering::SeqCst)
    }

    /// Toggle one feature group in the live mask, notify sessions, and return
    /// the new generation + full mask.
    fn set_live_feature(&self, bits: u16, enabled: bool) -> (u64, u16) {
        let next = self
            .live_permissions
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                Some(if enabled {
                    current | bits
                } else {
                    current & !bits
                })
            })
            .map(|previous| {
                if enabled {
                    previous | bits
                } else {
                    previous & !bits
                }
            })
            .unwrap_or_else(|current| current);
        let generation = self.permissions_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.permissions_notify.notify_waiters();
        (generation, next)
    }

    async fn permissions_changed_since(&self, seen: u64) {
        loop {
            if self.permissions_generation() != seen {
                return;
            }
            let notified = self.permissions_notify.notified();
            if self.permissions_generation() != seen {
                return;
            }
            notified.await;
        }
    }

    /// Counts an authenticated session until the returned guard is dropped.
    fn track_session(self: &Arc<Self>) -> ActiveSessionGuard {
        self.active_sessions.fetch_add(1, Ordering::SeqCst);
        ActiveSessionGuard {
            signals: Arc::clone(self),
        }
    }

    fn active_sessions(&self) -> usize {
        self.active_sessions.load(Ordering::SeqCst)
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

const GOODBYE_BAD_GRANT: u16 = 2;
const GOODBYE_PERMISSION: u16 = 3;
const GOODBYE_GRANT_INVALID: u16 = 4;
const GOODBYE_EPOCH: u16 = 5;
const GOODBYE_STALE_SEQ: u16 = 6;
const GOODBYE_UNSUPPORTED: u16 = 7;
const GOODBYE_AUTH_FAILED: u16 = 8;
const GOODBYE_NOT_PAIRED: u16 = 9;
const GOODBYE_LOCKED_OUT: u16 = 10;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_GRANT_TTL_MS: u64 = 30 * 60 * 1000;
const MAX_GRANT_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Unattended password brute-force protection: after this many consecutive
/// invalid proofs the unattended path is locked for `UNATTENDED_LOCKOUT_MS`.
const MAX_UNATTENDED_FAILURES: u32 = 5;
const UNATTENDED_LOCKOUT_MS: u64 = 60_000;

/// Shared lockout state for unattended password authentication.
#[derive(Debug, Default)]
struct AuthLimiter {
    failures: u32,
    locked_until_ms: u64,
}

impl AuthLimiter {
    fn normalize(&mut self, now_ms: u64) {
        if self.locked_until_ms != 0 && now_ms >= self.locked_until_ms {
            self.locked_until_ms = 0;
            self.failures = 0;
        }
    }

    fn locked_remaining_ms(&self, now_ms: u64) -> Option<u64> {
        if self.locked_until_ms > now_ms {
            Some(self.locked_until_ms - now_ms)
        } else {
            None
        }
    }

    /// Count one failed proof. Returns `Some(lockout_ms)` when this failure
    /// triggers a lockout.
    fn record_failure(&mut self, now_ms: u64) -> Option<u64> {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= MAX_UNATTENDED_FAILURES {
            self.failures = 0;
            self.locked_until_ms = now_ms.saturating_add(UNATTENDED_LOCKOUT_MS);
            Some(UNATTENDED_LOCKOUT_MS)
        } else {
            None
        }
    }

    fn record_success(&mut self) {
        self.failures = 0;
        self.locked_until_ms = 0;
    }
}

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
            AgentSink::Live(sink) => sink.key_scan(scan_code, key_down),
        }
    }

    fn mouse_move_absolute(&mut self, x: i32, y: i32) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse move x={x} y={y} (dry-run)");
                Ok(())
            }
            // High-frequency path: never log per move; the dispatcher already
            // authorized it and the Win32 sink reports errors via Result.
            AgentSink::Live(sink) => sink.mouse_move_absolute(x, y),
        }
    }

    fn mouse_button(&mut self, button: u8, down: bool) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse button={button} down={down} (dry-run)");
                Ok(())
            }
            AgentSink::Live(sink) => sink.mouse_button(button, down),
        }
    }

    fn mouse_wheel(&mut self, delta_y: i16) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!("[agent] authorized mouse wheel delta_y={delta_y} (dry-run)");
                Ok(())
            }
            AgentSink::Live(sink) => sink.mouse_wheel(delta_y),
        }
    }

    fn clipboard_text(&mut self, text: &str) -> Result<(), InputError> {
        match self {
            AgentSink::DryRun => {
                eprintln!(
                    "[agent] authorized clipboard text (dry-run, len={})",
                    text.len()
                );
                Ok(())
            }
            AgentSink::Live(sink) => sink.clipboard_text(text),
        }
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Write clipboard text, retrying briefly when another process holds the
/// clipboard open (Win32 clipboard contention is normal and transient).
fn write_local_clipboard(text: &str) -> Result<(), String> {
    clipboard::write_clipboard_text_with_retry(text, 20, Duration::from_millis(25))
        .map_err(|e| e.to_string())
}

async fn feature_request(
    conn: &Connection,
    epoch: u64,
    msg: &Message,
    what: &str,
) -> Result<Message, String> {
    match tokio::time::timeout(
        Duration::from_secs(15),
        networking::request(conn, epoch, msg),
    )
    .await
    {
        Ok(Ok((_, reply))) => Ok(reply),
        Ok(Err(e)) => Err(format!("{what} request failed: {e}")),
        Err(_) => Err(format!("{what} timed out after 15s")),
    }
}

fn expect_file_result(reply: Message, transfer_id: u32, what: &str) -> Result<String, String> {
    match reply {
        Message::FileResult {
            transfer_id: tid,
            ok: true,
            detail,
        } if tid == transfer_id => Ok(detail),
        Message::FileResult {
            transfer_id: tid,
            ok: false,
            detail,
        } => Err(format!("{what} rejected (transfer_id={tid}): {detail}")),
        Message::FileResult {
            transfer_id: tid, ..
        } => Err(format!(
            "{what}: reply transfer_id {tid} does not match {transfer_id}"
        )),
        Message::Goodbye { reason } => Err(format!(
            "{what} rejected by viewer (Goodbye reason={reason})"
        )),
        other => Err(format!(
            "{what}: unexpected reply type {}",
            other.type_code()
        )),
    }
}

/// Agent-initiated file transfer to the viewer (FileOffer/Chunk/Complete).
async fn send_file_to_viewer(
    conn: &Connection,
    epoch: u64,
    grant: &SessionGrant,
    signals: &ControlSignals,
    audit: &AuditLog,
    transfer_id: u32,
    path: &std::path::Path,
) -> Result<String, String> {
    if let Err(e) = grant.require(unix_ms(), epoch, security::Capability::FileTransfer) {
        return Err(format!("grant no longer permits file transfer: {e}"));
    }
    if !signals.live_allows(grant, security::Capability::FileTransfer) {
        return Err("file transfer is disabled by host policy".into());
    }
    let mut sender = FileSender::open(path, MAX_CHUNK_SIZE as u32)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let manifest = sender.manifest().clone();
    let epoch_s = epoch.to_string();
    let tid_s = transfer_id.to_string();
    let len_s = manifest.total_len.to_string();
    let reply = feature_request(
        conn,
        epoch,
        &Message::FileOffer {
            transfer_id,
            name: manifest.name.clone(),
            total_len: manifest.total_len,
            chunk_size: manifest.chunk_size,
            chunk_count: manifest.chunk_count,
            checksum: manifest.checksum,
        },
        "outbound file offer",
    )
    .await?;
    expect_file_result(reply, transfer_id, "outbound file offer")?;
    for index in 0..manifest.chunk_count {
        if !signals.live_allows(grant, security::Capability::FileTransfer)
            || grant
                .require(unix_ms(), epoch, security::Capability::FileTransfer)
                .is_err()
        {
            return Err("file transfer disabled by host policy mid-transfer".into());
        }
        let data = sender
            .read_chunk(index)
            .map_err(|e| format!("read chunk {index}: {e}"))?;
        let reply = feature_request(
            conn,
            epoch,
            &Message::FileChunk {
                transfer_id,
                index,
                data,
            },
            &format!("outbound file chunk {index}"),
        )
        .await?;
        expect_file_result(reply, transfer_id, &format!("outbound file chunk {index}"))?;
    }
    let reply = feature_request(
        conn,
        epoch,
        &Message::FileComplete { transfer_id },
        "outbound file complete",
    )
    .await?;
    let detail = expect_file_result(reply, transfer_id, "outbound file complete")?;
    audit.record(
        "file.sent",
        &[
            ("session_epoch", epoch_s.as_str()),
            ("transfer_id", tid_s.as_str()),
            ("name", manifest.name.as_str()),
            ("total_len", len_s.as_str()),
            ("granted", "true"),
        ],
    );
    Ok(format!(
        "sent '{}' ({} bytes, {} chunks): {detail}",
        manifest.name, manifest.total_len, manifest.chunk_count
    ))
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
    /// Pairing allow-list file (trusted viewer Ed25519 public keys).
    pairings_path: PathBuf,
    /// Explicit development/testing override: skip pairing + unattended
    /// checks (loudly logged and audited).
    allow_unpaired: bool,
    /// Unattended-access Argon2id verifier profile, if enabled.
    unattended: Option<UnattendedRecord>,
    /// Structured audit sink (JSON lines with strict secret redaction).
    audit: Arc<AuditLog>,
    /// Shared lockout state for unattended password authentication.
    auth_limiter: Arc<Mutex<AuthLimiter>>,
    /// Destination directory for grant-gated incoming file transfers.
    receive_dir: PathBuf,
    /// Optional reverse/forward tunnel listener and peer-side target.
    tunnel_listen: Option<SocketAddr>,
    tunnel_target: Option<(String, u16)>,
    tunnel_remote: bool,
    /// Optional virtual printer spool directory redirected to the viewer.
    printer_spool: Option<PathBuf>,
    /// Agent-initiated chat messages sent to the viewer after handshake.
    send_chat: Vec<String>,
    /// Continuous bidirectional clipboard synchronization (`--clipboard-sync`).
    clipboard_sync: bool,
    /// Agent-initiated files sent to the viewer (`--send-file <path>`).
    send_files: Vec<PathBuf>,
}

fn goodbye_reason_security(err: &SecurityError) -> u16 {
    match err {
        SecurityError::PermissionDenied(_) => GOODBYE_PERMISSION,
        SecurityError::EpochMismatch { .. } => GOODBYE_EPOCH,
        SecurityError::GrantExpired { .. }
        | SecurityError::GrantNotYetValid { .. }
        | SecurityError::InvalidGrant(_)
        | SecurityError::Crypto(_) => GOODBYE_GRANT_INVALID,
    }
}

fn goodbye_reason(err: &InputError) -> u16 {
    match err {
        InputError::Security(e) => goodbye_reason_security(e),
        InputError::EpochMismatch { .. } => GOODBYE_EPOCH,
        InputError::StaleSequence { .. } => GOODBYE_STALE_SEQ,
        InputError::UnsupportedMessage(_) => GOODBYE_UNSUPPORTED,
        InputError::SendFailed(_) | InputError::Sink(_) | InputError::ClipboardError(_) => {
            GOODBYE_UNSUPPORTED
        }
    }
}

async fn accept_with_timeout(
    conn: &Connection,
) -> Result<(quinn::SendStream, u64, Message), String> {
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
async fn handshake(
    conn: &Connection,
    policy: &Policy,
) -> Result<(SessionGrant, String, &'static str), String> {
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

    // 5) Authorization method: paired device, explicit development override,
    //    or unattended password (Argon2id verifier + challenge-response).
    let paired = match pairing::load_pairings(&policy.pairings_path) {
        Ok(keys) => keys.iter().any(|k| k == &client_pk),
        Err(e) => {
            // Fail closed: a malformed/unreadable pairing store never widens
            // access.
            return Err(format!("pairing store error (failing closed): {e}"));
        }
    };
    let (method, permissions) = if paired {
        ("paired", policy.permissions)
    } else if policy.allow_unpaired {
        eprintln!(
            "[agent] WARNING: accepting UNPAIRED device {} (--allow-unpaired development override)",
            device_id
        );
        ("unpaired_override", policy.permissions)
    } else if let Some(record) = &policy.unattended {
        let effective_bits = record.profile_permissions() & policy.permissions.bits();
        if effective_bits & Permissions::SCREEN_VIEW == 0 {
            return Err(
                "unattended profile permissions are disabled by the current agent policy".into(),
            );
        }
        // Send the Argon2id challenge (parameters + salt, never the verifier).
        let params = record.params();
        networking::send_message(
            conn,
            0,
            &Message::PasswordChallenge {
                version: UNATTENDED_PROTOCOL_VERSION,
                m_cost_kib: params.m_cost_kib,
                t_cost: params.t_cost,
                p_cost: params.p_cost,
                salt: *record.salt(),
            },
        )
        .await
        .map_err(|e| format!("PasswordChallenge write: {e}"))?;

        let (mut send, _epoch, msg) = accept_with_timeout(conn).await?;
        let proof = match msg {
            Message::PasswordResponse { proof } => proof,
            _ => {
                send_goodbye(&mut send, GOODBYE_UNSUPPORTED).await;
                return Err("expected PasswordResponse".into());
            }
        };

        let attempt_now = unix_ms();
        let locked = {
            let mut limiter = policy
                .auth_limiter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            limiter.normalize(attempt_now);
            limiter.locked_remaining_ms(attempt_now)
        };
        if let Some(remaining) = locked {
            send_goodbye(&mut send, GOODBYE_LOCKED_OUT).await;
            return Err(format!(
                "unattended authentication locked out ({remaining}ms remaining)"
            ));
        }

        let transcript = unattended::build_transcript(
            UNATTENDED_PROTOCOL_VERSION,
            &client_nonce,
            &server_nonce,
            &client_pk,
            &params,
            record.salt(),
        );
        let valid = record.verify_proof(&transcript, &proof);
        let lockout = {
            let mut limiter = policy
                .auth_limiter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if valid {
                limiter.record_success();
                None
            } else {
                limiter.record_failure(attempt_now)
            }
        };
        if !valid {
            if let Some(lock_ms) = lockout {
                let failures_s = MAX_UNATTENDED_FAILURES.to_string();
                let lock_ms_s = lock_ms.to_string();
                policy.audit.record(
                    "auth.lockout",
                    &[
                        ("device_id", device_id.as_str()),
                        ("failures", failures_s.as_str()),
                        ("lockout_ms", lock_ms_s.as_str()),
                    ],
                );
                send_goodbye(&mut send, GOODBYE_LOCKED_OUT).await;
                return Err(format!(
                    "unattended authentication failed; locked out for {lock_ms}ms"
                ));
            }
            send_goodbye(&mut send, GOODBYE_AUTH_FAILED).await;
            return Err("unattended authentication failed (invalid password proof)".into());
        }

        // Acknowledge the password exchange on the request stream; the grant
        // itself is delivered on a fresh server-initiated stream below.
        networking::write_frame_to_stream(&mut send, 0, &Message::Heartbeat { seq: 0 })
            .await
            .map_err(|e| format!("PasswordResponse ack write: {e}"))?;
        ("unattended", Permissions::from_bits(effective_bits))
    } else {
        networking::send_message(
            conn,
            0,
            &Message::Goodbye {
                reason: GOODBYE_NOT_PAIRED,
            },
        )
        .await
        .map_err(|e| format!("not-paired reply write: {e}"))?;
        return Err(format!(
            "device {} is not paired and no unattended profile is configured",
            device_id
        ));
    };

    // 6) Agent-issued short-lived grant bound to a fresh random epoch.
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
        permissions,
        now,
        now + policy.grant_ttl_ms,
    )
    .map_err(|e| format!("grant issue failed: {e}"))?;
    networking::send_message(conn, epoch, &grant.to_message())
        .await
        .map_err(|e| format!("SessionGrant write: {e}"))?;
    eprintln!(
        "[agent] authenticated device_id={} session_epoch={} permissions=0x{:02X} ttl={}s method={}",
        device_id,
        epoch,
        grant.permissions().bits(),
        policy.grant_ttl_ms / 1000,
        method
    );
    Ok((grant, device_id, method))
}

fn resolve_codec(requested: Option<Codec>) -> Codec {
    if let Some(c) = requested {
        return c;
    }
    // A codec must be usable at both ends. The old auto path checked only
    // viewer decoder availability, then the shared worker exited if the host
    // had no encoder MFT for that codec (leaving the viewer connected/blank).
    let decoders = decoder::probe_decoders();
    let encoders = encoder::probe_mft_codecs();
    for codec in [Codec::Hevc, Codec::H264] {
        let decodable = decoders
            .iter()
            .any(|p| p.codec == codec && !p.decoders.is_empty());
        let encodable = encoders.iter().any(|p| {
            p.codec == codec && (!p.hardware_mfts.is_empty() || !p.software_mfts.is_empty())
        });
        if decodable && encodable {
            return codec;
        }
    }
    // Keep a deterministic choice so the worker can report its precise MFT
    // activation error instead of silently stalling during codec discovery.
    Codec::H264
}

/// Blocking capture -> encode -> QUIC DATAGRAM worker for one connection.
/// One encoded frame shared by every active session's sender task. Capture and
/// encoding run once per agent instead of once per connection, so a second
/// viewer no longer doubles capture/encoder load (and does not add cursor lag).
struct SharedVideoFrame {
    data: Vec<u8>,
    is_keyframe: bool,
    timestamp_us: u64,
    width: u32,
    height: u32,
    codec: Codec,
}

struct SharedVideoPipeline {
    tx: tokio::sync::broadcast::Sender<Arc<SharedVideoFrame>>,
    force_keyframe: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
}

struct VideoSubscription {
    rx: tokio::sync::broadcast::Receiver<Arc<SharedVideoFrame>>,
    force_keyframe: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
}

static VIDEO_PIPELINE: Mutex<Option<SharedVideoPipeline>> = Mutex::new(None);

struct WorkerAliveGuard(Arc<AtomicBool>);
impl Drop for WorkerAliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Subscribe the current session to the shared capture/encode pipeline,
/// starting the worker lazily on first use. A new subscriber always triggers a
/// keyframe so it can begin decoding a clean reference chain.
fn subscribe_shared_video(policy: &Arc<Policy>) -> VideoSubscription {
    let mut guard = VIDEO_PIPELINE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let needs_start = match guard.as_ref() {
        Some(p) => !p.alive.load(Ordering::SeqCst),
        None => true,
    };
    if needs_start {
        let (tx, _initial_rx) = tokio::sync::broadcast::channel::<Arc<SharedVideoFrame>>(8);
        let force_keyframe = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(true));
        let worker_tx = tx.clone();
        let worker_force = force_keyframe.clone();
        let worker_alive = alive.clone();
        let worker_policy = policy.clone();
        std::thread::spawn(move || {
            let _alive_guard = WorkerAliveGuard(worker_alive);
            run_shared_video_worker(worker_tx, worker_force, worker_policy);
        });
        *guard = Some(SharedVideoPipeline {
            tx,
            force_keyframe,
            alive,
        });
    }
    let pipeline = guard.as_ref().expect("shared video pipeline initialized");
    pipeline.force_keyframe.store(true, Ordering::SeqCst);
    VideoSubscription {
        rx: pipeline.tx.subscribe(),
        force_keyframe: pipeline.force_keyframe.clone(),
        alive: pipeline.alive.clone(),
    }
}

/// Single capture + encode loop feeding every session through a bounded
/// broadcast channel. It idles (no capture/encode) while no session is
/// subscribed, and stays alive between sessions so reconnects start quickly.
fn run_shared_video_worker(
    tx: tokio::sync::broadcast::Sender<Arc<SharedVideoFrame>>,
    force_keyframe: Arc<AtomicBool>,
    policy: Arc<Policy>,
) {
    let mut capture = match DxgiCapture::new() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[agent] video worker: DXGI capture unavailable: {e}");
            return;
        }
    };
    let preferred = resolve_codec(policy.codec);
    let mut encoder = match MftEncoder::new(preferred) {
        Ok(e) => e,
        Err(first) if policy.codec.is_none() && preferred != Codec::H264 => {
            eprintln!(
                "[agent] video worker: {} encoder activation failed ({first}); trying H.264",
                preferred.as_str()
            );
            match MftEncoder::new(Codec::H264) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("[agent] video worker: no compatible encoder available: {e}");
                    return;
                }
            }
        }
        Err(e) => {
            eprintln!(
                "[agent] video worker: no {} encoder available: {e}",
                preferred.as_str()
            );
            return;
        }
    };
    let codec = encoder.codec();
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

    let mut sent_frames: u64 = 0;
    loop {
        if tx.receiver_count() == 0 {
            // Pause capture/encode while nobody is watching.
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let captured = match capture.acquire_frame(100) {
            Ok(f) => f,
            Err(CaptureError::Timeout) => continue,
            Err(e) => {
                eprintln!("[agent] video worker capture error: {e}");
                break;
            }
        };
        if tx.receiver_count() == 0 {
            continue;
        }
        let raw = RawFrame::bgra8(
            captured.width,
            captured.height,
            captured.timestamp_us,
            captured.pixels,
        );
        let force = force_keyframe.swap(false, Ordering::SeqCst);
        let encoded = match encoder.encode(&raw, force) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("[agent] video worker encode error: {e}");
                break;
            }
        };
        if encoded.width > u16::MAX as u32 || encoded.height > u16::MAX as u32 {
            eprintln!("[agent] encoded dimensions exceed protocol u16");
            break;
        }
        let frame = Arc::new(SharedVideoFrame {
            data: encoded.data,
            is_keyframe: encoded.is_keyframe,
            timestamp_us: encoded.timestamp_us,
            width: encoded.width,
            height: encoded.height,
            codec,
        });
        if tx.send(frame).is_ok() {
            sent_frames += 1;
            if sent_frames <= 3 || sent_frames.is_multiple_of(120) {
                eprintln!(
                    "[agent] video captured frame {sent_frames} codec={} key={} captured={}x{}",
                    codec.as_str(),
                    encoded.is_keyframe,
                    captured.width,
                    captured.height
                );
            }
        }
    }
    eprintln!("[agent] shared video worker stopped: captured_frames={sent_frames}");
}

/// Per-session sender: consumes shared encoded frames and sends each as
/// datagram fragments to one viewer, handling keyframe waits and its own
/// frame numbering/reference chain.
fn run_video_subscriber(
    conn: Connection,
    rt: tokio::runtime::Handle,
    epoch: u64,
    policy: Arc<Policy>,
    mut subscription: VideoSubscription,
    stop: Arc<AtomicBool>,
) {
    let force_keyframe = subscription.force_keyframe.clone();
    let mut frame_id: u32 = 0;
    let mut prev_id: u32 = 0;
    let mut awaiting_keyframe = true;
    let mut sent_frames: u64 = 0;
    let mut send_errors: u64 = 0;
    if std::env::var_os("DESKOMEGA_MEDIA_DEBUG").is_some() {
        eprintln!(
            "[agent-debug] video subscriber max_datagram_size={:?} send_buffer_space={}",
            conn.max_datagram_size(),
            conn.datagram_send_buffer_space()
        );
    }
    loop {
        if stop.load(Ordering::Relaxed)
            || !subscription.alive.load(Ordering::SeqCst)
            || conn.close_reason().is_some()
        {
            break;
        }
        let received = rt.block_on(async {
            tokio::time::timeout(Duration::from_millis(100), subscription.rx.recv()).await
        });
        let frame = match received {
            Err(_) => continue,
            Ok(Ok(frame)) => frame,
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                eprintln!(
                    "[agent] video subscriber lagged by {skipped} frame(s); waiting for keyframe"
                );
                awaiting_keyframe = true;
                force_keyframe.store(true, Ordering::Relaxed);
                continue;
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
        };
        if awaiting_keyframe {
            if !frame.is_keyframe {
                continue;
            }
            let cfg = Message::VideoConfig {
                codec: frame.codec.wire_id(),
                width: frame.width as u16,
                height: frame.height as u16,
                fps: policy.fps.min(u16::MAX as u32) as u16,
            };
            match rt.block_on(networking::send_message(&conn, epoch, &cfg)) {
                Ok(()) => eprintln!(
                    "[agent] sent VideoConfig codec={} {}x{} @{}fps",
                    frame.codec.as_str(),
                    frame.width,
                    frame.height,
                    policy.fps
                ),
                Err(e) => {
                    eprintln!("[agent] failed to send VideoConfig: {e}");
                    break;
                }
            }
            awaiting_keyframe = false;
            prev_id = 0;
        }
        frame_id = frame_id.wrapping_add(1);
        if frame_id == 0 {
            frame_id = 1;
        }
        let ref_id = if frame.is_keyframe { 0 } else { prev_id };
        let send_result = networking::send_video_frame(
            &conn,
            epoch,
            frame_id,
            ref_id,
            frame.is_keyframe,
            frame.timestamp_us,
            &frame.data,
        );
        match send_result {
            Ok(fragments) => {
                prev_id = frame_id;
                sent_frames += 1;
                if sent_frames <= 3 || sent_frames.is_multiple_of(60) {
                    eprintln!(
                        "[agent] video frame {} codec={} key={} bytes={} fragments={} encoded={}x{}",
                        frame_id,
                        frame.codec.as_str(),
                        frame.is_keyframe,
                        frame.data.len(),
                        fragments,
                        frame.width,
                        frame.height
                    );
                }
            }
            Err(e) => {
                send_errors += 1;
                if conn.close_reason().is_some() {
                    break;
                }
                eprintln!("[agent] video send error (frame {frame_id} dropped): {e}");
                // Drop deltas until the shared worker produces a fresh keyframe.
                awaiting_keyframe = true;
                force_keyframe.store(true, Ordering::Relaxed);
            }
        }
    }
    eprintln!(
        "[agent] video subscriber stopped: sent_frames={sent_frames} send_errors={send_errors}"
    );
}

fn audit_record_tunnel_bind(audit: &AuditLog, epoch: u64, listen: &str, reason: &str) {
    let epoch_s = epoch.to_string();
    audit.record(
        "tunnel.listener_unavailable",
        &[
            ("session_epoch", epoch_s.as_str()),
            ("listen", listen),
            ("reason", reason),
        ],
    );
}

async fn run_printer_worker(
    conn: Connection,
    epoch: u64,
    grant: SessionGrant,
    signals: Arc<ControlSignals>,
    spool_dir: PathBuf,
    audit: Arc<AuditLog>,
    stop: Arc<AtomicBool>,
) {
    use std::collections::HashSet;
    let mut attempted: HashSet<String> = HashSet::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(500));
    let mut job_id: u32 = 0;
    let epoch_s = epoch.to_string();
    loop {
        ticker.tick().await;
        if stop.load(Ordering::Relaxed) || conn.close_reason().is_some() {
            break;
        }
        if let Err(e) = grant.require(unix_ms(), epoch, security::Capability::FileTransfer) {
            let reason = e.to_string();
            eprintln!("[agent] printer worker stopped: {reason}");
            audit.record(
                "printer.worker_stopped",
                &[
                    ("session_epoch", epoch_s.as_str()),
                    ("reason", reason.as_str()),
                ],
            );
            break;
        }
        if !signals.live_allows(&grant, security::Capability::FileTransfer) {
            continue;
        }
        let files = match virtual_printer::list_pending_spool_files(&spool_dir) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("[agent] printer spool scan failed: {e}");
                continue;
            }
        };
        for path in files {
            if stop.load(Ordering::Relaxed) || conn.close_reason().is_some() {
                break;
            }
            if !signals.live_allows(&grant, security::Capability::FileTransfer) {
                break;
            }
            let key = path.to_string_lossy().to_string();
            if attempted.contains(&key) {
                continue;
            }
            if attempted.len() >= 1024 {
                attempted.clear();
            }
            let display_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string();
            let job = match virtual_printer::read_spool_job(&path) {
                Ok(j) => j,
                Err(e) => {
                    let reason = e.to_string();
                    eprintln!(
                        "[agent] printer spool file '{}' skipped: {reason}",
                        display_name
                    );
                    audit.record(
                        "printer.job_rejected",
                        &[
                            ("session_epoch", epoch_s.as_str()),
                            ("name", display_name.as_str()),
                            ("reason", reason.as_str()),
                        ],
                    );
                    attempted.insert(key);
                    continue;
                }
            };
            job_id = job_id.wrapping_add(1).max(1);
            let job_id_s = job_id.to_string();
            let bytes_s = job.data.len().to_string();
            let checksum_s = format!("{:016x}", job.checksum);
            let msg = Message::PrintJob {
                job_id,
                name: job.name.clone(),
                checksum: job.checksum,
                data: job.data.clone(),
            };
            let reply = tokio::time::timeout(
                Duration::from_secs(15),
                networking::request(&conn, epoch, &msg),
            )
            .await;
            match reply {
                Ok(Ok((
                    _,
                    Message::PrintJobResult {
                        job_id: rid,
                        ok: true,
                        ..
                    },
                ))) if rid == job_id => {
                    match virtual_printer::mark_processed(&spool_dir, &path) {
                        Ok(moved) => eprintln!(
                            "[agent] printer job {job_id} '{}' redirected ({} bytes) -> {}",
                            job.name,
                            job.data.len(),
                            moved.display()
                        ),
                        Err(e) => eprintln!(
                            "[agent] printer job {job_id} sent but could not mark processed: {e}"
                        ),
                    }
                    audit.record(
                        "printer.job_sent",
                        &[
                            ("session_epoch", epoch_s.as_str()),
                            ("job_id", job_id_s.as_str()),
                            ("name", job.name.as_str()),
                            ("bytes", bytes_s.as_str()),
                            ("checksum", checksum_s.as_str()),
                            ("granted", "true"),
                        ],
                    );
                    attempted.insert(key);
                }
                Ok(Ok((
                    _,
                    Message::PrintJobResult {
                        ok: false, detail, ..
                    },
                ))) => {
                    eprintln!(
                        "[agent] printer job {job_id} '{}' rejected by viewer: {detail}",
                        job.name
                    );
                    audit.record(
                        "printer.job_rejected",
                        &[
                            ("session_epoch", epoch_s.as_str()),
                            ("job_id", job_id_s.as_str()),
                            ("name", job.name.as_str()),
                            ("bytes", bytes_s.as_str()),
                            ("reason", detail.as_str()),
                        ],
                    );
                    attempted.insert(key);
                }
                Ok(Ok((_, Message::Goodbye { reason }))) => {
                    let reason_s = reason.to_string();
                    eprintln!(
                        "[agent] printer job {job_id} '{}' rejected (Goodbye reason={reason})",
                        job.name
                    );
                    audit.record(
                        "printer.job_rejected",
                        &[
                            ("session_epoch", epoch_s.as_str()),
                            ("job_id", job_id_s.as_str()),
                            ("name", job.name.as_str()),
                            ("reason", reason_s.as_str()),
                        ],
                    );
                    attempted.insert(key);
                }
                Ok(Ok((_, other))) => {
                    eprintln!(
                        "[agent] printer job {job_id}: unexpected reply type {}",
                        other.type_code()
                    );
                    attempted.insert(key);
                }
                Ok(Err(e)) => {
                    let reason = e.to_string();
                    eprintln!("[agent] printer request failed: {reason}");
                    audit.record(
                        "printer.request_failed",
                        &[
                            ("session_epoch", epoch_s.as_str()),
                            ("job_id", job_id_s.as_str()),
                            ("name", job.name.as_str()),
                            ("reason", reason.as_str()),
                        ],
                    );
                    attempted.insert(key);
                }
                Err(_) => {
                    eprintln!("[agent] printer job {job_id} timed out waiting for viewer");
                    audit.record(
                        "printer.request_failed",
                        &[
                            ("session_epoch", epoch_s.as_str()),
                            ("job_id", job_id_s.as_str()),
                            ("name", job.name.as_str()),
                            ("reason", "timed out"),
                        ],
                    );
                    attempted.insert(key);
                }
            }
        }
    }
}

async fn handle_connection(conn: Connection, policy: Arc<Policy>) {
    let remote = conn.remote_address();
    eprintln!("[agent] QUIC connection from {remote}");
    let mut dispatcher = InputDispatcher::with_sink(AgentSink::new(policy.allow_live_input));
    let stop_video = Arc::new(AtomicBool::new(false));
    let mut force_keyframe = Arc::new(AtomicBool::new(false));
    // Record the revocation generation *before* issuing the grant so a revoke
    // that races with the handshake still applies to this session.
    let issued_generation = policy.signals.generation();

    let (grant, client_device_id, auth_method) = match handshake(&conn, &policy).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[agent] handshake with {remote} failed: {e}");
            let reason: String = e.chars().take(200).collect();
            let remote_s = remote.to_string();
            policy.audit.record(
                "auth.failed",
                &[("remote", remote_s.as_str()), ("reason", reason.as_str())],
            );
            // Give the final Goodbye frame (if any) a brief chance to be
            // delivered before the connection is torn down.
            tokio::time::sleep(Duration::from_millis(100)).await;
            conn.close(quinn::VarInt::from_u32(1), b"auth-failed");
            dispatcher.on_disconnect();
            return;
        }
    };
    // Track the authenticated session until this handler returns (or its task
    // is cancelled), so the control pipe can report accurate active sessions.
    let _session_guard = policy.signals.track_session();
    let epoch = grant.session_epoch();
    let mut session_permissions = policy.signals.session_permissions(&grant);
    {
        let perms_s = format!("0x{:02X}", session_permissions.bits());
        let epoch_s = epoch.to_string();
        let remote_s = remote.to_string();
        let expires_s = grant.expires_at_ms().to_string();
        policy.audit.record(
            "session.created",
            &[
                ("device_id", client_device_id.as_str()),
                ("auth_method", auth_method),
                ("permissions", perms_s.as_str()),
                ("session_epoch", epoch_s.as_str()),
                ("remote", remote_s.as_str()),
                ("expires_at_ms", expires_s.as_str()),
            ],
        );
    }
    // Inform the viewer of the host's current live mask immediately; the
    // issued grant stays the immutable ceiling, while PermissionUpdate carries
    // the currently effective subset.
    if let Err(e) = networking::send_message(
        &conn,
        epoch,
        &Message::PermissionUpdate {
            permissions: session_permissions,
            expires_at_ms: grant.expires_at_ms(),
        },
    )
    .await
    {
        eprintln!("[agent] failed to send initial permission state: {e}");
        conn.close(quinn::VarInt::from_u32(1), b"permission-update-failed");
        return;
    }
    if !policy.send_chat.is_empty() {
        if grant.has_permission(security::Capability::Chat) {
            let chat_conn = conn.clone();
            let chat_grant = grant.clone();
            let chat_audit = policy.audit.clone();
            let chat_msgs = policy.send_chat.clone();
            tokio::spawn(async move {
                for text in chat_msgs {
                    let now = unix_ms();
                    if let Err(e) =
                        dispatch_chat_text(&chat_grant, now, epoch, 0, &text, &chat_audit)
                    {
                        eprintln!("[agent] outbound chat blocked locally: {e}");
                        break;
                    }
                    match tokio::time::timeout(
                        Duration::from_secs(30),
                        networking::request(
                            &chat_conn,
                            epoch,
                            &Message::ChatText { text: text.clone() },
                        ),
                    )
                    .await
                    {
                        Ok(Ok((_, Message::Heartbeat { .. }))) => {
                            eprintln!(
                                "[agent] chat sent to viewer (text_len={} bytes; contents not audited)",
                                text.len()
                            );
                        }
                        Ok(Ok((_, Message::Goodbye { reason }))) => {
                            eprintln!(
                                "[agent] outbound chat rejected by viewer (Goodbye reason={reason})"
                            );
                            break;
                        }
                        Ok(Ok((_, other))) => {
                            eprintln!(
                                "[agent] outbound chat: unexpected reply type {}",
                                other.type_code()
                            );
                        }
                        Ok(Err(e)) => {
                            eprintln!("[agent] outbound chat send failed: {e}");
                            break;
                        }
                        Err(_) => {
                            eprintln!("[agent] outbound chat timed out waiting for viewer");
                            break;
                        }
                    }
                }
            });
        } else {
            eprintln!("[agent] --send-chat skipped: grant lacks Chat capability");
        }
    }
    let clipboard_monitor = Arc::new(Mutex::new(clipboard::ClipboardMonitor::new()));
    let clipboard_echo = Arc::new(Mutex::new(clipboard::ClipboardEchoGuard::new()));
    let _clipboard_sync_task = if policy.clipboard_sync {
        if grant.has_permission(security::Capability::ClipboardInput) {
            let conn2 = conn.clone();
            let grant2 = grant.clone();
            let signals2 = policy.signals.clone();
            let audit2 = policy.audit.clone();
            let monitor = clipboard_monitor.clone();
            let echo = clipboard_echo.clone();
            eprintln!(
                "[agent] clipboard sync enabled (polls local clipboard, grant allows Clipboard)"
            );
            Some(tokio::spawn(async move {
                // Record the current clipboard as the baseline so connecting
                // does not immediately overwrite the remote clipboard.
                if let Ok(mut m) = monitor.lock() {
                    let _ = m.poll();
                }
                loop {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    if !grant2.is_valid(unix_ms()) {
                        eprintln!("[agent] clipboard sync stopped: grant expired");
                        break;
                    }
                    if !signals2.live_allows(&grant2, security::Capability::ClipboardInput) {
                        // Track the current clipboard as the baseline while the
                        // host has disabled clipboard sync so re-enabling does
                        // not replay a stale change.
                        if let Ok(mut m) = monitor.lock() {
                            let _ = m.poll();
                        }
                        continue;
                    }
                    let seq = clipboard::clipboard_sequence_number();
                    let changed = monitor
                        .lock()
                        .map(|mut m| m.observe(seq).is_some())
                        .unwrap_or(false);
                    if !changed {
                        continue;
                    }
                    let text = match clipboard::read_clipboard_text_with_retry(
                        5,
                        Duration::from_millis(20),
                    ) {
                        Ok(t) => t,
                        // Empty clipboard or non-text contents is a normal
                        // state, not an error worth logging on every change.
                        Err(clipboard::ClipboardError::Empty) => continue,
                        Err(e) => {
                            eprintln!("[agent] clipboard sync read skipped: {e}");
                            continue;
                        }
                    };
                    if text.is_empty() {
                        continue;
                    }
                    if let Ok(mut guard) = echo.lock() {
                        if guard.is_suppressed(&text, Duration::from_secs(5)) {
                            continue;
                        }
                        // Record before the await so a same-host mirror of this
                        // write cannot race back into the poller.
                        guard.record(&text);
                    }
                    match feature_request(
                        &conn2,
                        epoch,
                        &Message::ClipboardText { text: text.clone() },
                        "clipboard sync",
                    )
                    .await
                    {
                        Ok(Message::Heartbeat { seq: 0 }) => {
                            let epoch_s = epoch.to_string();
                            let len_s = text.len().to_string();
                            audit2.record(
                                "clipboard.sent",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("text_len", len_s.as_str()),
                                    ("granted", "true"),
                                ],
                            );
                            eprintln!(
                                "[agent] clipboard synced to viewer (text_len={} bytes; contents not logged)",
                                text.len()
                            );
                        }
                        Ok(Message::Heartbeat { seq }) => {
                            // Non-zero ack: the viewer accepted the message
                            // under a valid grant but could not apply it to
                            // its local clipboard. Keep the session running.
                            let epoch_s = epoch.to_string();
                            let len_s = text.len().to_string();
                            audit2.record(
                                "clipboard.rejected",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("text_len", len_s.as_str()),
                                    ("granted", "true"),
                                    ("applied", "false"),
                                    ("reason", "viewer_local_apply_failed"),
                                    ("ack_seq", seq.to_string().as_str()),
                                ],
                            );
                            eprintln!(
                                "[agent] clipboard not applied by viewer (ack seq={seq}); session continues"
                            );
                        }
                        Ok(Message::Goodbye { reason }) => {
                            eprintln!(
                                "[agent] clipboard sync rejected by viewer (Goodbye reason={reason}); stopping"
                            );
                            break;
                        }
                        Ok(other) => {
                            eprintln!(
                                "[agent] clipboard sync: unexpected reply type {}",
                                other.type_code()
                            );
                        }
                        Err(e) => {
                            eprintln!("[agent] clipboard sync failed: {e}; stopping");
                            break;
                        }
                    }
                }
            }))
        } else {
            eprintln!(
                "[agent] clipboard sync not started: grant lacks Clipboard capability (pass --allow-clipboard)"
            );
            None
        }
    } else {
        None
    };

    let _outbound_file_task = if !policy.send_files.is_empty() {
        if grant.has_permission(security::Capability::FileTransfer) {
            let f_conn = conn.clone();
            let f_grant = grant.clone();
            let f_signals = policy.signals.clone();
            let f_audit = policy.audit.clone();
            let files = policy.send_files.clone();
            Some(tokio::spawn(async move {
                for (index, path) in files.iter().enumerate() {
                    let transfer_id = match u32::try_from(index + 1) {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    match send_file_to_viewer(
                        &f_conn,
                        epoch,
                        &f_grant,
                        &f_signals,
                        &f_audit,
                        transfer_id,
                        path,
                    )
                    .await
                    {
                        Ok(summary) => eprintln!("[agent] outbound file {summary}"),
                        Err(e) => {
                            let epoch_s = epoch.to_string();
                            let tid_s = transfer_id.to_string();
                            f_audit.record(
                                "file.send_failed",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("transfer_id", tid_s.as_str()),
                                    ("granted", "true"),
                                    ("reason", e.as_str()),
                                ],
                            );
                            eprintln!("[agent] outbound file '{}' failed: {e}", path.display());
                            break;
                        }
                    }
                }
            }))
        } else {
            eprintln!(
                "[agent] --send-file skipped: grant lacks FileTransfer capability (pass --allow-file-transfer)"
            );
            None
        }
    } else {
        None
    };

    let mut video_handle = None;
    if !policy.no_video && grant.has_permission(security::Capability::ScreenView) {
        let conn2 = conn.clone();
        let policy2 = policy.clone();
        let subscription = subscribe_shared_video(&policy);
        force_keyframe = subscription.force_keyframe.clone();
        let stop = stop_video.clone();
        let rt = tokio::runtime::Handle::current();
        video_handle = Some(std::thread::spawn(move || {
            run_video_subscriber(conn2, rt, epoch, policy2, subscription, stop)
        }));
    } else if policy.no_video {
        eprintln!("[agent] video disabled by --no-video");
    }

    // Audio planes (Opus over QUIC DATAGRAMs) start only when the issued grant
    // carries the explicit Audio/Mic capabilities; workers re-check the grant
    // on every packet/tick so expiry stops capture and playback immediately.
    // All four planes stay idle (no capture, no playback, zero datagrams)
    // until the viewer sends MediaState with the matching flag enabled.
    let user_audio_enabled = Arc::new(AtomicBool::new(false));
    let user_mic_enabled = Arc::new(AtomicBool::new(false));
    let admin_audio_enabled = Arc::new(AtomicBool::new(false));
    let admin_mic_enabled = Arc::new(AtomicBool::new(false));
    let audio_session = audio_plane::AgentAudioSession::start(
        conn.clone(),
        epoch,
        grant.clone(),
        policy.audit.clone(),
        user_audio_enabled.clone(),
        user_mic_enabled.clone(),
        admin_audio_enabled.clone(),
        admin_mic_enabled.clone(),
    );
    if audio_session.is_some() {
        eprintln!("[agent] audio plane enabled for session (Capability::Audio grant)");
    }

    // Phase 11: isolated tunnel gate + outbound pump. Every tunnel open, data
    // write and close is checked against Capability::TcpTunnel inside the hub
    // (screen-view permission never implies tunnel access).
    let (tunnel_tx, mut tunnel_rx) =
        tokio::sync::mpsc::unbounded_channel::<tunnel::TunnelOutbound>();
    let tunnel_hub = Arc::new(tunnel::TunnelHub::new(
        tunnel::policy_for_session(grant.permissions(), policy.tunnel_remote),
        tunnel_tx,
        policy.audit.clone(),
    ));
    let tunnel_pump = {
        let pump_conn = conn.clone();
        let pump_hub = tunnel_hub.clone();
        tokio::spawn(async move {
            while let Some(outbound) = tunnel_rx.recv().await {
                let (tunnel_id, msg) = match outbound {
                    tunnel::TunnelOutbound::Open {
                        tunnel_id,
                        host,
                        port,
                    } => (
                        tunnel_id,
                        Message::TcpTunnelOpen {
                            tunnel_id,
                            host,
                            port,
                        },
                    ),
                    tunnel::TunnelOutbound::Data { tunnel_id, data } => {
                        (tunnel_id, Message::TcpTunnelData { tunnel_id, data })
                    }
                    tunnel::TunnelOutbound::Close { tunnel_id } => {
                        (tunnel_id, Message::TcpTunnelClose { tunnel_id })
                    }
                };
                match tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    networking::request(&pump_conn, epoch, &msg),
                )
                .await
                {
                    Ok(Ok((_, Message::Heartbeat { .. }))) => {}
                    Ok(Ok((_, Message::TcpTunnelClose { tunnel_id: tid }))) => {
                        pump_hub.abort_local(epoch, tid, "peer rejected tunnel");
                        eprintln!("[agent] tunnel {tid} rejected/closed by viewer");
                    }
                    Ok(Ok((_, Message::Goodbye { reason }))) => {
                        eprintln!(
                            "[agent] tunnel {tunnel_id} rejected by viewer (Goodbye reason={reason})"
                        );
                        pump_hub.abort_local(epoch, tunnel_id, "viewer goodbye");
                        break;
                    }
                    Ok(Ok((_, other))) => {
                        eprintln!(
                            "[agent] tunnel {tunnel_id}: unexpected reply type {}",
                            other.type_code()
                        );
                    }
                    Ok(Err(e)) => {
                        eprintln!("[agent] tunnel outbound request failed: {e}");
                        if pump_conn.close_reason().is_some() {
                            break;
                        }
                    }
                    Err(_) => {
                        eprintln!("[agent] tunnel {tunnel_id} request timed out; closing");
                        pump_hub.abort_local(epoch, tunnel_id, "request timeout");
                    }
                }
            }
        })
    };
    let mut tunnel_listener_task: Option<tokio::task::JoinHandle<()>> = None;
    if let (Some(listen_addr), Some((target_host, target_port))) =
        (policy.tunnel_listen, policy.tunnel_target.clone())
    {
        if grant.has_permission(security::Capability::TcpTunnel) {
            match tokio::net::TcpListener::bind(listen_addr).await {
                Ok(listener) => {
                    let hub = tunnel_hub.clone();
                    let grant2 = grant.clone();
                    let audit = policy.audit.clone();
                    let host2 = target_host.clone();
                    let port2_s = target_port.to_string();
                    tunnel_listener_task = Some(tokio::spawn(async move {
                        let mut next_rev: u32 = 0;
                        loop {
                            match listener.accept().await {
                                Ok((stream, peer)) => {
                                    // Reverse tunnels use the high bit so they
                                    // can never collide with peer forward ids.
                                    let id = 0x8000_0000u32 | (next_rev & 0x7FFF_FFFF);
                                    next_rev = next_rev.wrapping_add(1);
                                    match hub
                                        .open_reverse(
                                            epoch,
                                            &grant2,
                                            id,
                                            stream,
                                            &host2,
                                            target_port,
                                        )
                                        .await
                                    {
                                        Ok(()) => {
                                            let id_s = id.to_string();
                                            let epoch_s = epoch.to_string();
                                            audit.record(
                                                "tunnel.listener_accepted",
                                                &[
                                                    ("session_epoch", epoch_s.as_str()),
                                                    ("tunnel_id", id_s.as_str()),
                                                    ("target_host", host2.as_str()),
                                                    ("target_port", port2_s.as_str()),
                                                ],
                                            );
                                            eprintln!(
                                                "[agent] tunnel listener accepted {peer} as tunnel_id={id} -> viewer target {host2}:{target_port}"
                                            );
                                        }
                                        Err(tunnel::TunnelError::Security(e)) => {
                                            eprintln!("[agent] tunnel listener stopped: {e}");
                                            break;
                                        }
                                        Err(e) => {
                                            eprintln!(
                                                "[agent] tunnel listener accept rejected: {e}"
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    eprintln!("[agent] tunnel listener accept failed: {e}");
                                    break;
                                }
                            }
                        }
                    }));
                    eprintln!(
                        "[agent] tunnel listener bound {listen_addr} -> viewer target {target_host}:{target_port}"
                    );
                }
                Err(e) => {
                    let reason = e.to_string();
                    audit_record_tunnel_bind(
                        &policy.audit,
                        epoch,
                        &listen_addr.to_string(),
                        &reason,
                    );
                    eprintln!("[agent] tunnel listener bind {listen_addr} failed: {reason}");
                }
            }
        } else {
            eprintln!("[agent] tunnel listener not started: grant lacks TcpTunnel capability");
        }
    }

    // Virtual printer redirection: completed spool files are sent to the
    // viewer as bounded, checksummed PrintJob requests gated by FileTransfer.
    let printer_stop = Arc::new(AtomicBool::new(false));
    let printer_task = if let Some(spool_dir) = policy.printer_spool.clone() {
        if grant.has_permission(security::Capability::FileTransfer) {
            eprintln!(
                "[agent] virtual printer spool watcher: {}",
                spool_dir.display()
            );
            let p_conn = conn.clone();
            let p_grant = grant.clone();
            let p_signals = policy.signals.clone();
            let p_audit = policy.audit.clone();
            let p_stop = printer_stop.clone();
            Some(tokio::spawn(async move {
                run_printer_worker(
                    p_conn, epoch, p_grant, p_signals, spool_dir, p_audit, p_stop,
                )
                .await;
            }))
        } else {
            None
        }
    } else {
        None
    };

    let mut input_revoked = false;
    let mut seen_revocation = issued_generation;
    let mut seen_permissions = policy.signals.permissions_generation();
    let mut seen_release = policy.signals.release_generation();
    let mut file_receiver: Option<TransferReceiver> = None;
    let mut file_transfer_id: Option<u32> = None;
    let mut file_quota = TransferQuota::default();
    loop {
        enum ControlEvent {
            Message(
                Result<
                    (quinn::SendStream, quinn::RecvStream, u64, Message),
                    networking::NetworkingError,
                >,
            ),
            Revoked,
            PermissionsChanged,
            ReleaseKeys,
        }
        let event = tokio::select! {
            r = networking::accept_message(&conn) => ControlEvent::Message(r),
            _ = policy.signals.changed_since(seen_revocation), if !input_revoked => ControlEvent::Revoked,
            _ = policy.signals.permissions_changed_since(seen_permissions) => ControlEvent::PermissionsChanged,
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
                {
                    let released_s = held.len().to_string();
                    let epoch_s = epoch.to_string();
                    policy.audit.record(
                        "permission.revoked",
                        &[
                            ("device_id", client_device_id.as_str()),
                            ("session_epoch", epoch_s.as_str()),
                            ("released_keys", released_s.as_str()),
                        ],
                    );
                }
                let remaining = Permissions::from_bits(
                    policy.signals.session_permissions(&grant).bits()
                        & !(Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT),
                );
                if let Err(e) = networking::send_message(
                    &conn,
                    epoch,
                    &Message::PermissionUpdate {
                        permissions: remaining,
                        expires_at_ms: now,
                    },
                )
                .await
                {
                    eprintln!("[agent] failed to notify client of input revocation: {e}");
                }
                continue;
            }
            ControlEvent::PermissionsChanged => {
                seen_permissions = policy.signals.permissions_generation();
                let next = policy.signals.session_permissions(&grant);
                let removed = session_permissions.bits() & !next.bits();
                session_permissions = next;
                let released =
                    if removed & (Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT) != 0 {
                        let held = dispatcher.held_keys();
                        dispatcher.release_held_keys();
                        if held.is_empty() {
                            String::new()
                        } else {
                            eprintln!(
                                "[agent] live permission update released {} held key(s) {:?}",
                                held.len(),
                                held
                            );
                            held.len().to_string()
                        }
                    } else {
                        String::new()
                    };
                if removed & Permissions::FILE_TRANSFER != 0 {
                    if let Some(rx) = file_receiver.take() {
                        rx.abort();
                    }
                    file_transfer_id = None;
                }
                let perms_s = format!("0x{:02X}", session_permissions.bits());
                let epoch_s = epoch.to_string();
                policy.audit.record(
                    "permission.updated",
                    &[
                        ("device_id", client_device_id.as_str()),
                        ("session_epoch", epoch_s.as_str()),
                        ("permissions", perms_s.as_str()),
                        ("released_keys", released.as_str()),
                    ],
                );
                eprintln!(
                    "[agent] live permissions updated for session (epoch={epoch}): permissions={perms_s}"
                );
                if let Err(e) = networking::send_message(
                    &conn,
                    epoch,
                    &Message::PermissionUpdate {
                        permissions: session_permissions,
                        expires_at_ms: grant.expires_at_ms(),
                    },
                )
                .await
                {
                    eprintln!("[agent] failed to notify client of permission update: {e}");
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
        let mut send_reply = true;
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
            Message::MediaState {
                user_audio,
                user_mic,
                admin_audio,
                admin_mic,
            } => {
                // Viewer-side per-role Audio/Mic toggles. Only allowed inside
                // the issued grant; a disabled/expired/revoked capability can
                // never be activated. One-way message: no reply stream write.
                let audio_ok = grant
                    .require(now, frame_epoch, security::Capability::Audio)
                    .is_ok();
                let mic_ok = grant
                    .require(now, frame_epoch, security::Capability::Mic)
                    .is_ok();
                // Both loopback captures can hear the other endpoint's played
                // stream. Controller-to-host audio wins when both are asked
                // for, so the received host stream is not echoed back.
                let user_audio_active = user_audio && audio_ok && !admin_audio;
                user_audio_enabled.store(user_audio_active, Ordering::SeqCst);
                user_mic_enabled.store(user_mic && mic_ok, Ordering::SeqCst);
                admin_audio_enabled.store(admin_audio && audio_ok, Ordering::SeqCst);
                admin_mic_enabled.store(admin_mic && mic_ok, Ordering::SeqCst);
                eprintln!(
                    "[agent] media state from viewer: user_audio={} user_mic={} admin_audio={} admin_mic={} (grant audio={} mic={})",
                    user_audio_active,
                    user_mic && mic_ok,
                    admin_audio && audio_ok,
                    admin_mic && mic_ok,
                    audio_ok,
                    mic_ok
                );
                reply = Message::Heartbeat { seq: 0 };
                close = false;
                send_reply = false;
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
            Message::ClipboardText { ref text } => {
                let text_len = text.len().to_string();
                let epoch_s = grant.session_epoch().to_string();
                if !policy
                    .signals
                    .live_allows(&grant, security::Capability::ClipboardInput)
                {
                    match grant.require(now, frame_epoch, security::Capability::ClipboardInput) {
                        Ok(()) => {
                            policy.audit.record(
                                "clipboard.rejected",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("text_len", text_len.as_str()),
                                    ("granted", "false"),
                                    ("reason", "host_disabled"),
                                ],
                            );
                            eprintln!("[agent] clipboard rejected: disabled by host policy");
                            reply = Message::Heartbeat { seq: 1 };
                            close = false;
                        }
                        Err(e) => {
                            let reason = e.to_string();
                            policy.audit.record(
                                "clipboard.rejected",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("text_len", text_len.as_str()),
                                    ("granted", "false"),
                                    ("reason", reason.as_str()),
                                ],
                            );
                            eprintln!("[agent] clipboard rejected (type {}): {e}", msg.type_code());
                            reply = Message::Goodbye {
                                reason: goodbye_reason_security(&e),
                            };
                            close = true;
                        }
                    }
                } else {
                    match dispatcher.dispatch_clipboard_text(&grant, now, frame_epoch, text) {
                        Ok(()) => {
                            // The live sink already wrote the clipboard inside
                            // dispatch_clipboard_text; the dry-run sink did not.
                            let mut applied = true;
                            let mut apply_error = String::new();
                            if !policy.allow_live_input {
                                if let Err(e) = write_local_clipboard(text) {
                                    applied = false;
                                    apply_error = e;
                                }
                            }
                            if applied && policy.clipboard_sync {
                                if let Ok(mut m) = clipboard_monitor.lock() {
                                    let _ = m.observe(clipboard::clipboard_sequence_number());
                                }
                                if let Ok(mut guard) = clipboard_echo.lock() {
                                    guard.record(text);
                                }
                            }
                            if applied {
                                policy.audit.record(
                                    "clipboard.received",
                                    &[
                                        ("session_epoch", epoch_s.as_str()),
                                        ("text_len", text_len.as_str()),
                                        ("granted", "true"),
                                        ("applied", "true"),
                                    ],
                                );
                                eprintln!(
                                "[agent] clipboard received from viewer (text_len={} bytes; applied=true)",
                                text.len()
                            );
                                reply = Message::Heartbeat { seq: 0 };
                                close = false;
                            } else {
                                // Authorized but the local desktop clipboard could
                                // not be updated (e.g. persistently held open by
                                // another process). Report a non-zero ack so the
                                // peer can audit it, but do not tear down the
                                // remote session over a local clipboard failure.
                                policy.audit.record(
                                    "clipboard.rejected",
                                    &[
                                        ("session_epoch", epoch_s.as_str()),
                                        ("text_len", text_len.as_str()),
                                        ("granted", "true"),
                                        ("applied", "false"),
                                        ("reason", apply_error.as_str()),
                                    ],
                                );
                                eprintln!(
                                "[agent] clipboard local apply failed (session continues): {apply_error}"
                            );
                                reply = Message::Heartbeat { seq: 1 };
                                close = false;
                            }
                        }
                        Err(e) => {
                            let reason = e.to_string();
                            policy.audit.record(
                                "clipboard.rejected",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("text_len", text_len.as_str()),
                                    ("granted", "false"),
                                    ("reason", reason.as_str()),
                                ],
                            );
                            eprintln!("[agent] clipboard rejected (type {}): {e}", msg.type_code());
                            reply = Message::Goodbye {
                                reason: goodbye_reason(&e),
                            };
                            close = true;
                        }
                    }
                }
            }
            Message::FileOffer {
                transfer_id,
                ref name,
                total_len,
                chunk_size,
                chunk_count,
                checksum,
            } => {
                let epoch_s = grant.session_epoch().to_string();
                let tid_s = transfer_id.to_string();
                let total_s = total_len.to_string();
                match grant.require(now, frame_epoch, security::Capability::FileTransfer) {
                    Err(e) => {
                        let reason = e.to_string();
                        policy.audit.record(
                            "file.offer_rejected",
                            &[
                                ("session_epoch", epoch_s.as_str()),
                                ("transfer_id", tid_s.as_str()),
                                ("granted", "false"),
                                ("reason", reason.as_str()),
                            ],
                        );
                        reply = Message::Goodbye {
                            reason: goodbye_reason_security(&e),
                        };
                        close = true;
                    }
                    Ok(())
                        if !policy
                            .signals
                            .live_allows(&grant, security::Capability::FileTransfer) =>
                    {
                        if let Some(rx) = file_receiver.take() {
                            rx.abort();
                        }
                        file_transfer_id = None;
                        policy.audit.record(
                            "file.offer_rejected",
                            &[
                                ("session_epoch", epoch_s.as_str()),
                                ("transfer_id", tid_s.as_str()),
                                ("granted", "true"),
                                ("reason", "host_disabled"),
                            ],
                        );
                        reply = Message::FileResult {
                            transfer_id,
                            ok: false,
                            detail: "file transfer is disabled by host policy".into(),
                        };
                        close = false;
                    }
                    Ok(()) => {
                        if file_receiver.is_some() {
                            let reason = "another transfer is already active";
                            policy.audit.record(
                                "file.offer_rejected",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("transfer_id", tid_s.as_str()),
                                    ("granted", "true"),
                                    ("reason", reason),
                                ],
                            );
                            reply = Message::FileResult {
                                transfer_id,
                                ok: false,
                                detail: reason.into(),
                            };
                            close = false;
                        } else {
                            let manifest = FileManifest {
                                name: name.clone(),
                                total_len,
                                chunk_size,
                                chunk_count,
                                checksum,
                            };
                            match TransferReceiver::begin(
                                &policy.receive_dir,
                                manifest,
                                &file_quota,
                                transfer_id,
                            ) {
                                Ok(rx) => {
                                    file_receiver = Some(rx);
                                    file_transfer_id = Some(transfer_id);
                                    policy.audit.record(
                                        "file.offer_accepted",
                                        &[
                                            ("session_epoch", epoch_s.as_str()),
                                            ("transfer_id", tid_s.as_str()),
                                            ("name", name.as_str()),
                                            ("total_len", total_s.as_str()),
                                            ("granted", "true"),
                                        ],
                                    );
                                    reply = Message::FileResult {
                                        transfer_id,
                                        ok: true,
                                        detail: "offer accepted".into(),
                                    };
                                    close = false;
                                }
                                Err(e) => {
                                    let reason = e.to_string();
                                    policy.audit.record(
                                        "file.offer_rejected",
                                        &[
                                            ("session_epoch", epoch_s.as_str()),
                                            ("transfer_id", tid_s.as_str()),
                                            ("name", name.as_str()),
                                            ("granted", "true"),
                                            ("reason", reason.as_str()),
                                        ],
                                    );
                                    reply = Message::FileResult {
                                        transfer_id,
                                        ok: false,
                                        detail: reason,
                                    };
                                    close = false;
                                }
                            }
                        }
                    }
                }
            }
            Message::FileChunk {
                transfer_id,
                index,
                ref data,
            } => {
                let epoch_s = grant.session_epoch().to_string();
                let tid_s = transfer_id.to_string();
                let index_s = index.to_string();
                match grant.require(now, frame_epoch, security::Capability::FileTransfer) {
                    Err(e) => {
                        let reason = e.to_string();
                        policy.audit.record(
                            "file.chunk_rejected",
                            &[
                                ("session_epoch", epoch_s.as_str()),
                                ("transfer_id", tid_s.as_str()),
                                ("index", index_s.as_str()),
                                ("granted", "false"),
                                ("reason", reason.as_str()),
                            ],
                        );
                        reply = Message::Goodbye {
                            reason: goodbye_reason_security(&e),
                        };
                        close = true;
                    }
                    Ok(())
                        if !policy
                            .signals
                            .live_allows(&grant, security::Capability::FileTransfer) =>
                    {
                        if let Some(rx) = file_receiver.take() {
                            rx.abort();
                        }
                        file_transfer_id = None;
                        policy.audit.record(
                            "file.chunk_rejected",
                            &[
                                ("session_epoch", epoch_s.as_str()),
                                ("transfer_id", tid_s.as_str()),
                                ("index", index_s.as_str()),
                                ("granted", "true"),
                                ("reason", "host_disabled"),
                            ],
                        );
                        reply = Message::FileResult {
                            transfer_id,
                            ok: false,
                            detail: "file transfer is disabled by host policy".into(),
                        };
                        close = false;
                    }
                    Ok(()) => {
                        let rejected = if file_transfer_id != Some(transfer_id) {
                            Some("no matching active transfer".to_string())
                        } else {
                            match file_receiver.as_mut() {
                                Some(rx) => rx.push_chunk(index, data).err().map(|e| e.to_string()),
                                None => Some("no matching active transfer".to_string()),
                            }
                        };
                        match rejected {
                            None => {
                                reply = Message::FileResult {
                                    transfer_id,
                                    ok: true,
                                    detail: String::new(),
                                };
                                close = false;
                            }
                            Some(reason) => {
                                if file_transfer_id == Some(transfer_id) {
                                    if let Some(rx) = file_receiver.take() {
                                        rx.abort();
                                    }
                                    file_transfer_id = None;
                                }
                                policy.audit.record(
                                    "file.chunk_rejected",
                                    &[
                                        ("session_epoch", epoch_s.as_str()),
                                        ("transfer_id", tid_s.as_str()),
                                        ("index", index_s.as_str()),
                                        ("granted", "true"),
                                        ("reason", reason.as_str()),
                                    ],
                                );
                                reply = Message::FileResult {
                                    transfer_id,
                                    ok: false,
                                    detail: reason,
                                };
                                close = false;
                            }
                        }
                    }
                }
            }
            Message::FileComplete { transfer_id } => {
                let epoch_s = grant.session_epoch().to_string();
                let tid_s = transfer_id.to_string();
                match grant.require(now, frame_epoch, security::Capability::FileTransfer) {
                    Err(e) => {
                        let reason = e.to_string();
                        policy.audit.record(
                            "file.complete_rejected",
                            &[
                                ("session_epoch", epoch_s.as_str()),
                                ("transfer_id", tid_s.as_str()),
                                ("granted", "false"),
                                ("reason", reason.as_str()),
                            ],
                        );
                        reply = Message::Goodbye {
                            reason: goodbye_reason_security(&e),
                        };
                        close = true;
                    }
                    Ok(())
                        if !policy
                            .signals
                            .live_allows(&grant, security::Capability::FileTransfer) =>
                    {
                        if let Some(rx) = file_receiver.take() {
                            rx.abort();
                        }
                        file_transfer_id = None;
                        policy.audit.record(
                            "file.complete_rejected",
                            &[
                                ("session_epoch", epoch_s.as_str()),
                                ("transfer_id", tid_s.as_str()),
                                ("granted", "true"),
                                ("reason", "host_disabled"),
                            ],
                        );
                        reply = Message::FileResult {
                            transfer_id,
                            ok: false,
                            detail: "file transfer is disabled by host policy".into(),
                        };
                        close = false;
                    }
                    Ok(()) => {
                        if file_transfer_id != Some(transfer_id) || file_receiver.is_none() {
                            let reason = "no matching active transfer";
                            policy.audit.record(
                                "file.complete_rejected",
                                &[
                                    ("session_epoch", epoch_s.as_str()),
                                    ("transfer_id", tid_s.as_str()),
                                    ("granted", "true"),
                                    ("reason", reason),
                                ],
                            );
                            reply = Message::FileResult {
                                transfer_id,
                                ok: false,
                                detail: reason.into(),
                            };
                            close = false;
                        } else {
                            let rx = file_receiver.take().expect("receiver checked above");
                            file_transfer_id = None;
                            match rx.finish(&mut file_quota) {
                                Ok(done) => {
                                    let total_s = done.total_len.to_string();
                                    let checksum_s = format!("{:016x}", done.checksum);
                                    policy.audit.record(
                                        "file.completed",
                                        &[
                                            ("session_epoch", epoch_s.as_str()),
                                            ("transfer_id", tid_s.as_str()),
                                            ("name", done.name.as_str()),
                                            ("total_len", total_s.as_str()),
                                            ("checksum", checksum_s.as_str()),
                                            ("granted", "true"),
                                        ],
                                    );
                                    reply = Message::FileResult {
                                        transfer_id,
                                        ok: true,
                                        detail: format!("stored as {}", done.name),
                                    };
                                    close = false;
                                }
                                Err(e) => {
                                    let reason = e.to_string();
                                    policy.audit.record(
                                        "file.complete_failed",
                                        &[
                                            ("session_epoch", epoch_s.as_str()),
                                            ("transfer_id", tid_s.as_str()),
                                            ("granted", "true"),
                                            ("reason", reason.as_str()),
                                        ],
                                    );
                                    reply = Message::FileResult {
                                        transfer_id,
                                        ok: false,
                                        detail: reason,
                                    };
                                    close = false;
                                }
                            }
                        }
                    }
                }
            }
            Message::FileResult { .. } => {
                reply = Message::Heartbeat { seq: 0 };
                close = false;
            }
            Message::ChatText { ref text } => {
                match dispatch_chat_text(&grant, now, frame_epoch, 0, text, &policy.audit) {
                    Ok(()) => {
                        eprintln!(
                            "[agent] chat from {client_device_id}: {}",
                            display_preview(text)
                        );
                        reply = Message::Heartbeat { seq: 0 };
                        close = false;
                    }
                    Err(e) => {
                        eprintln!("[agent] chat rejected (type {}): {e}", msg.type_code());
                        reply = Message::Goodbye {
                            reason: goodbye_reason(&e),
                        };
                        close = true;
                    }
                }
            }
            Message::TcpTunnelOpen {
                tunnel_id,
                ref host,
                port,
            } => match tunnel_hub.open(epoch, &grant, tunnel_id, host, port).await {
                Ok(()) => {
                    eprintln!("[agent] tunnel {tunnel_id} opened to {host}:{port}");
                    reply = Message::Heartbeat { seq: 0 };
                    close = false;
                }
                Err(tunnel::TunnelError::Security(ref e)) => {
                    let reason = e.to_string();
                    eprintln!("[agent] tunnel {tunnel_id} denied: {reason}");
                    reply = Message::Goodbye {
                        reason: goodbye_reason_security(e),
                    };
                    close = true;
                }
                Err(e) => {
                    eprintln!("[agent] tunnel {tunnel_id} open failed: {e}");
                    reply = Message::TcpTunnelClose { tunnel_id };
                    close = false;
                }
            },
            Message::TcpTunnelData {
                tunnel_id,
                ref data,
            } => match tunnel_hub.handle_data(epoch, &grant, tunnel_id, data).await {
                Ok(()) => {
                    reply = Message::Heartbeat { seq: 0 };
                    close = false;
                }
                Err(tunnel::TunnelError::Security(ref e)) => {
                    eprintln!("[agent] tunnel {tunnel_id} data denied: {e}");
                    reply = Message::Goodbye {
                        reason: goodbye_reason_security(e),
                    };
                    close = true;
                }
                Err(e) => {
                    eprintln!("[agent] tunnel {tunnel_id} data rejected: {e}");
                    reply = Message::TcpTunnelClose { tunnel_id };
                    close = false;
                }
            },
            Message::TcpTunnelClose { tunnel_id } => {
                match tunnel_hub.handle_close(epoch, &grant, tunnel_id) {
                    Ok(()) => {
                        reply = Message::Heartbeat { seq: 0 };
                        close = false;
                    }
                    Err(tunnel::TunnelError::Security(ref e)) => {
                        eprintln!("[agent] tunnel {tunnel_id} close denied: {e}");
                        reply = Message::Goodbye {
                            reason: goodbye_reason_security(e),
                        };
                        close = true;
                    }
                    Err(e) => {
                        eprintln!("[agent] tunnel {tunnel_id} close ignored: {e}");
                        reply = Message::Heartbeat { seq: 0 };
                        close = false;
                    }
                }
            }
            other => {
                let required_live_bits = match &other {
                    Message::KeyEvent { .. } => Permissions::KEYBOARD_INPUT,
                    Message::MouseMove { .. }
                    | Message::MouseButton { .. }
                    | Message::MouseWheel { .. } => Permissions::MOUSE_INPUT,
                    _ => 0,
                };
                let live_allowed = required_live_bits == 0
                    || policy.signals.live_permissions() & required_live_bits == required_live_bits;
                if !live_allowed {
                    // Live host mask disabled this input class. Still enforce
                    // grant time-window, epoch and capability so an expired or
                    // mismatched session is closed as usual; otherwise drop the
                    // event without calling the sink and keep the session alive
                    // so the host can re-enable it without reconnecting. Do not
                    // log per-event (high-frequency mouse moves).
                    let capability = if required_live_bits == Permissions::KEYBOARD_INPUT {
                        security::Capability::KeyboardInput
                    } else {
                        security::Capability::MouseInput
                    };
                    match grant.require(now, frame_epoch, capability) {
                        Ok(()) => {
                            reply = Message::Heartbeat { seq: 0 };
                            close = false;
                            // Input is sent one-way by the viewer (no reply
                            // stream, no per-event round trip).
                            send_reply = false;
                        }
                        Err(e) => {
                            reply = Message::Goodbye {
                                reason: goodbye_reason_security(&e),
                            };
                            close = true;
                        }
                    }
                } else {
                    match dispatcher.handle_protocol_input(&grant, now, frame_epoch, &other) {
                        Ok(()) => {
                            reply = Message::Heartbeat { seq: 0 };
                            close = false;
                            // Input is latency-sensitive: the viewer sends
                            // every input event one-way, so never write a reply.
                            send_reply = false;
                        }
                        Err(e) => {
                            eprintln!("[agent] input rejected (type {}): {e}", other.type_code());
                            reply = Message::Goodbye {
                                reason: goodbye_reason(&e),
                            };
                            close = true;
                        }
                    }
                }
            }
        }
        if !send_reply && !close {
            continue;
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

    // Stop the audio, tunnel, printer and video workers promptly, then release
    // any held keys.
    if let Some(audio) = audio_session {
        audio.stop();
    }
    if let Some(task) = tunnel_listener_task.take() {
        task.abort();
    }
    tunnel_hub.shutdown(epoch, "session_end");
    tunnel_pump.abort();
    printer_stop.store(true, Ordering::Relaxed);
    if let Some(task) = printer_task {
        task.abort();
    }
    stop_video.store(true, Ordering::Relaxed);
    if let Some(handle) = video_handle {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = handle.join();
        })
        .await;
    }
    dispatcher.on_disconnect();
    conn.close(quinn::VarInt::from_u32(0), b"session-end");
    {
        let epoch_s = epoch.to_string();
        let remote_s = remote.to_string();
        policy.audit.record(
            "session.ended",
            &[
                ("device_id", client_device_id.as_str()),
                ("auth_method", auth_method),
                ("session_epoch", epoch_s.as_str()),
                ("remote", remote_s.as_str()),
            ],
        );
    }
    eprintln!("[agent] connection from {remote} closed (client={client_device_id})");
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

/// A status poller closes its pipe after reading the reply, which ends the
/// next read with a broken/closed-pipe error. That is normal, not a failure.
fn is_benign_pipe_close(err: &ipc::IpcError) -> bool {
    matches!(err, ipc::IpcError::PeerClosed)
        || matches!(
            err,
            ipc::IpcError::Pipe {
                code: 109 | 232 | 233,
                ..
            }
        )
}

/// Parse `allow <input|clipboard|files> <on|off>` into the live-mask bits to
/// toggle. Returns `Ok(None)` for non-`allow` commands.
fn parse_allow_feature_command(text: &str) -> Result<Option<(u16, bool, &'static str)>, String> {
    let Some(rest) = text.trim().strip_prefix("allow ") else {
        return Ok(None);
    };
    let mut parts = rest.split_whitespace();
    let (Some(feature), Some(state), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("usage: allow <input|clipboard|files> <on|off>".into());
    };
    let (bits, label) = match feature {
        "input" => (
            Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT,
            "input",
        ),
        "clipboard" => (Permissions::CLIPBOARD, "clipboard"),
        "files" => (Permissions::FILE_TRANSFER, "files"),
        _ => return Err("unknown feature (expected input, clipboard or files)".into()),
    };
    let enabled = match state {
        "on" => true,
        "off" => false,
        _ => return Err("state must be on or off".into()),
    };
    Ok(Some((bits, enabled, label)))
}

fn spawn_control_pipe(signals: Arc<ControlSignals>) -> Result<std::thread::JoinHandle<()>, String> {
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
                    if !is_benign_pipe_close(&e) {
                        eprintln!("[agent] control pipe connection ended: {e}");
                    }
                    break;
                }
            };
            let text = String::from_utf8_lossy(&req);
            let response: Vec<u8> = match text.trim() {
                "ping" => b"pong".to_vec(),
                "status" => format!(
                    "agent: ok revoked_generation={} release_generation={} active_sessions={} mask=0x{:02X}",
                    signals.generation(),
                    signals.release_generation(),
                    signals.active_sessions(),
                    signals.live_permissions()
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
                other => match parse_allow_feature_command(other) {
                    Ok(Some((bits, enabled, feature))) => {
                        let (generation, mask) = signals.set_live_feature(bits, enabled);
                        let state = if enabled { "on" } else { "off" };
                        eprintln!(
                            "[agent] control pipe: allow {feature} {state} (generation={generation}, mask=0x{mask:02X})"
                        );
                        format!(
                            "allowed {feature} {state} mask=0x{mask:02X} generation={generation}"
                        )
                        .into_bytes()
                    }
                    Ok(None) => format!("unknown command: {other}").into_bytes(),
                    Err(e) => format!("error: {e}").into_bytes(),
                },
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
    grant_policy: u16,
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
                write!(
                    f,
                    "service rejected request: {} ({detail})",
                    status.as_str()
                )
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

    fn call(&mut self, req: &ServiceRequest) -> Result<ipc::wire::WireResponse, ServiceCallError> {
        let mut conn = ipc::PipeConnection::connect(&self.pipe_name, SERVICE_CONNECT_TIMEOUT_MS)
            .map_err(|e| ServiceCallError::Unreachable(e.to_string()))?;
        // Verify the server end of the pipe is a legitimate service: either
        // SYSTEM in Session 0 (deployed service) or another process of the
        // same user/session (foreground dev mode).
        let server = conn
            .peer_identity()
            .map_err(|e| ServiceCallError::Protocol(format!("peer identity: {e}")))?;
        let system_service =
            server.session_id == 0 && server.user_sid.eq_ignore_ascii_case("S-1-5-18");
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum AgentMode {
    Serve,
    Probe,
    Pair([u8; 32]),
    Unpair([u8; 32]),
    ListPaired,
    SetPassword,
    ClearPassword,
    UnattendedStatus,
    VerifyUpdate {
        manifest: PathBuf,
        artifact_dir: PathBuf,
        publisher: [u8; 32],
        channel: String,
        state: Option<PathBuf>,
        accept: bool,
    },
}

struct Config {
    mode: AgentMode,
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
    /// Initial live permission mask (intersected with each issued grant).
    /// Lets the host GUI keep all capabilities in the grant ceiling while
    /// starting with features disabled and enabling them live later.
    live_mask: u16,
    allow_tunnel: bool,
    allow_chat: bool,
    /// Agent-initiated chat messages (`--send-chat <text>`, repeatable).
    send_chat: Vec<String>,
    /// Watch the local clipboard and sync changes bidirectionally.
    clipboard_sync: bool,
    /// Agent-initiated files sent to the viewer (`--send-file <path>`).
    send_files: Vec<PathBuf>,
    /// Optional forward/reverse TCP tunnel listener (`--tunnel-listen`) and
    /// peer-side destination (`--tunnel-target <host:port>`).
    tunnel_listen: Option<SocketAddr>,
    tunnel_target: Option<(String, u16)>,
    /// Allow non-loopback tunnel destinations (`--tunnel-remote`).
    tunnel_remote: bool,
    /// Optional virtual printer spool directory to redirect to the viewer.
    printer_spool: Option<PathBuf>,
    /// Destination directory for incoming file transfers.
    receive_dir: Option<PathBuf>,
    grant_ttl_ms: u64,
    register_with_service: bool,
    /// DPAPI-protected Ed25519 identity file (default `%LOCALAPPDATA%\\DeskOmega\\agent-identity.bin`).
    identity_path: Option<PathBuf>,
    /// Plaintext paired-viewer public-key allow-list file.
    pairings_path: Option<PathBuf>,
    /// Explicit development override: accept unpaired devices.
    allow_unpaired: bool,
    /// `--unattended` enabled serve-mode password login.
    enable_unattended: bool,
    /// Explicit path for the DPAPI-protected unattended profile.
    unattended_file: Option<PathBuf>,
    /// JSON-lines audit log path (`stderr` only when absent).
    audit_log: Option<PathBuf>,
    // `--verify-update` option group (resolved into `AgentMode::VerifyUpdate`).
    verify_manifest: Option<PathBuf>,
    verify_artifact_dir: Option<PathBuf>,
    verify_publisher: Option<[u8; 32]>,
    verify_channel: String,
    verify_state: Option<PathBuf>,
    verify_accept: bool,
}

impl Config {
    fn permissions(&self) -> Permissions {
        let mut p = Permissions::SCREEN_VIEW;
        if self.allow_input {
            p |= Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT;
        }
        if self.allow_audio {
            // Audio (agent loopback -> viewer) and Mic (viewer -> agent
            // playback) are granted together by the single audio opt-in.
            p |= Permissions::AUDIO | Permissions::MIC;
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
        if self.allow_chat {
            p |= Permissions::CHAT;
        }
        Permissions::from_bits(p)
    }
}

fn set_mode(mode: &mut AgentMode, next: AgentMode) -> Result<(), String> {
    if *mode != AgentMode::Serve {
        return Err("conflicting agent modes requested (use only one of --probe, --pair, --unpair, --list-paired, --set-password, --clear-password, --unattended-status, --verify-update)".into());
    }
    *mode = next;
    Ok(())
}

fn parse_args() -> Result<Config, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    parse_args_from(&args)
}

fn parse_args_from(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config {
        mode: AgentMode::Serve,
        listen: "127.0.0.1:4433".parse().unwrap(),
        allow_input: false,
        dry_run_input: false,
        control_pipe: true,
        codec: None,
        // Smooth full-HD default; hardware Media Foundation encoders are
        // selected when available. Override for constrained VPN links.
        fps: 60,
        bitrate_bps: 20_000_000,
        no_video: false,
        cert_out: None,
        allow_audio: false,
        allow_clipboard: false,
        allow_file_transfer: false,
        live_mask: Permissions::KNOWN_BITS,
        allow_tunnel: false,
        allow_chat: false,
        send_chat: Vec::new(),
        clipboard_sync: false,
        send_files: Vec::new(),
        tunnel_listen: None,
        tunnel_target: None,
        tunnel_remote: false,
        printer_spool: None,
        receive_dir: None,
        grant_ttl_ms: DEFAULT_GRANT_TTL_MS,
        register_with_service: true,
        identity_path: None,
        pairings_path: None,
        allow_unpaired: false,
        enable_unattended: false,
        unattended_file: None,
        audit_log: None,
        verify_manifest: None,
        verify_artifact_dir: None,
        verify_publisher: None,
        verify_channel: "stable".into(),
        verify_state: None,
        verify_accept: false,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--probe" => set_mode(&mut cfg.mode, AgentMode::Probe)?,
            "--allow-input" => cfg.allow_input = true,
            "--dry-run-input" => cfg.dry_run_input = true,
            "--allow-audio" => cfg.allow_audio = true,
            "--allow-clipboard" => cfg.allow_clipboard = true,
            "--allow-file-transfer" => cfg.allow_file_transfer = true,
            "--live-mask" => {
                i += 1;
                let value = args.get(i).ok_or("--live-mask requires a hex mask")?;
                let hex = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                    .unwrap_or(value);
                let mask = u16::from_str_radix(hex, 16)
                    .map_err(|_| format!("invalid --live-mask '{value}' (expected hex u16)"))?;
                if mask & !Permissions::KNOWN_BITS != 0 {
                    return Err(format!(
                        "--live-mask 0x{mask:04X} contains unknown permission bits"
                    ));
                }
                cfg.live_mask = mask;
            }
            "--allow-tunnel" => cfg.allow_tunnel = true,
            "--allow-chat" => cfg.allow_chat = true,
            "--send-chat" => {
                i += 1;
                let value = args.get(i).ok_or("--send-chat requires message text")?;
                make_chat_text(value).map_err(|e| format!("invalid --send-chat message: {e}"))?;
                cfg.send_chat.push(value.clone());
            }
            "--clipboard-sync" => cfg.clipboard_sync = true,
            "--send-file" => {
                i += 1;
                let value = args.get(i).ok_or("--send-file requires a file path")?;
                let path = PathBuf::from(value);
                if !path.is_file() {
                    return Err(format!(
                        "--send-file '{}' is not an existing file",
                        path.display()
                    ));
                }
                cfg.send_files.push(path);
            }
            "--tunnel-remote" => cfg.tunnel_remote = true,
            "--tunnel-listen" => {
                i += 1;
                let value = args.get(i).ok_or("--tunnel-listen requires <ip:port>")?;
                cfg.tunnel_listen = Some(
                    value
                        .parse()
                        .map_err(|e| format!("invalid --tunnel-listen '{value}': {e}"))?,
                );
            }
            "--tunnel-target" => {
                i += 1;
                let value = args.get(i).ok_or("--tunnel-target requires <host:port>")?;
                cfg.tunnel_target = Some(
                    tunnel::parse_host_port(value)
                        .map_err(|e| format!("invalid --tunnel-target '{value}': {e}"))?,
                );
            }
            "--printer-spool" => {
                i += 1;
                let value = args.get(i).ok_or("--printer-spool requires a directory")?;
                cfg.printer_spool = Some(PathBuf::from(value));
            }
            "--receive-dir" => {
                i += 1;
                let value = args.get(i).ok_or("--receive-dir requires a directory")?;
                cfg.receive_dir = Some(PathBuf::from(value));
            }
            "--no-control-pipe" => cfg.control_pipe = false,
            "--no-service" => cfg.register_with_service = false,
            "--no-video" => cfg.no_video = true,
            "--allow-unpaired" => cfg.allow_unpaired = true,
            "--identity" => {
                i += 1;
                let value = args.get(i).ok_or("--identity requires a file path")?;
                cfg.identity_path = Some(PathBuf::from(value));
            }
            "--pairings" => {
                i += 1;
                let value = args.get(i).ok_or("--pairings requires a file path")?;
                cfg.pairings_path = Some(PathBuf::from(value));
            }
            "--audit-log" => {
                i += 1;
                let value = args.get(i).ok_or("--audit-log requires a file path")?;
                cfg.audit_log = Some(PathBuf::from(value));
            }
            "--pair" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or("--pair requires a 64-hex viewer public key")?;
                let key = security::parse_hex_key::<32>(value).ok_or_else(|| {
                    "--pair expects a 64-hex-character Ed25519 public key".to_string()
                })?;
                set_mode(&mut cfg.mode, AgentMode::Pair(key))?;
            }
            "--unpair" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or("--unpair requires a 64-hex viewer public key")?;
                let key = security::parse_hex_key::<32>(value).ok_or_else(|| {
                    "--unpair expects a 64-hex-character Ed25519 public key".to_string()
                })?;
                set_mode(&mut cfg.mode, AgentMode::Unpair(key))?;
            }
            "--list-paired" => set_mode(&mut cfg.mode, AgentMode::ListPaired)?,
            "--set-password" => set_mode(&mut cfg.mode, AgentMode::SetPassword)?,
            "--clear-password" => set_mode(&mut cfg.mode, AgentMode::ClearPassword)?,
            "--unattended-status" => set_mode(&mut cfg.mode, AgentMode::UnattendedStatus)?,
            "--unattended" => {
                cfg.enable_unattended = true;
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        cfg.unattended_file = Some(PathBuf::from(next));
                        i += 1;
                    }
                }
            }
            "--verify-update" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or("--verify-update requires a manifest file")?;
                cfg.verify_manifest = Some(PathBuf::from(value));
            }
            "--artifact-dir" => {
                i += 1;
                let value = args.get(i).ok_or("--artifact-dir requires a directory")?;
                cfg.verify_artifact_dir = Some(PathBuf::from(value));
            }
            "--publisher" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or("--publisher requires a 64-hex publisher public key")?;
                let key = security::parse_hex_key::<32>(value).ok_or_else(|| {
                    "--publisher expects a 64-hex-character Ed25519 public key".to_string()
                })?;
                cfg.verify_publisher = Some(key);
            }
            "--channel" => {
                i += 1;
                let value = args.get(i).ok_or("--channel requires a channel name")?;
                if value.is_empty()
                    || value.len() > update::MAX_CHANNEL_LEN
                    || !value.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                    })
                {
                    return Err(format!(
                        "invalid --channel '{value}' (expected [a-z0-9_-]{{1,32}})"
                    ));
                }
                cfg.verify_channel = value.clone();
            }
            "--state" => {
                i += 1;
                let value = args.get(i).ok_or("--state requires a file path")?;
                cfg.verify_state = Some(PathBuf::from(value));
            }
            "--accept" => cfg.verify_accept = true,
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
                    other => {
                        return Err(format!(
                            "unsupported --codec '{other}' (use auto|h264|hevc)"
                        ))
                    }
                };
            }
            "--fps" => {
                i += 1;
                let value = args.get(i).ok_or("--fps requires a value")?;
                let fps: u32 = value
                    .parse()
                    .map_err(|e| format!("invalid --fps '{value}': {e}"))?;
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
    // Resolve the `--verify-update` option group.
    if cfg.verify_manifest.is_some()
        || cfg.verify_artifact_dir.is_some()
        || cfg.verify_publisher.is_some()
        || cfg.verify_state.is_some()
        || cfg.verify_accept
    {
        let manifest = cfg
            .verify_manifest
            .clone()
            .ok_or("--artifact-dir/--publisher/--accept require --verify-update <manifest>")?;
        let artifact_dir = cfg
            .verify_artifact_dir
            .clone()
            .ok_or("--verify-update requires --artifact-dir <dir>")?;
        let publisher = cfg
            .verify_publisher
            .ok_or("--verify-update requires --publisher <64-hex key>")?;
        set_mode(
            &mut cfg.mode,
            AgentMode::VerifyUpdate {
                manifest,
                artifact_dir,
                publisher,
                channel: cfg.verify_channel.clone(),
                state: cfg.verify_state.clone(),
                accept: cfg.verify_accept,
            },
        )?;
    }
    if cfg.tunnel_listen.is_some() != cfg.tunnel_target.is_some() {
        return Err(
            "--tunnel-listen <ip:port> and --tunnel-target <host:port> must be supplied together"
                .into(),
        );
    }
    if (cfg.tunnel_listen.is_some() || cfg.tunnel_remote) && !cfg.allow_tunnel {
        return Err(
            "tunnel options require --allow-tunnel (explicit tcp_tunnel grant; screen-view never implies tunnel access)"
                .into(),
        );
    }
    if cfg.clipboard_sync && !cfg.allow_clipboard {
        return Err(
            "--clipboard-sync requires --allow-clipboard (independent clipboard grant)".into(),
        );
    }
    if !cfg.send_files.is_empty() && !cfg.allow_file_transfer {
        return Err(
            "--send-file requires --allow-file-transfer (independent file_transfer grant)".into(),
        );
    }
    if !cfg.send_chat.is_empty() && !cfg.allow_chat {
        return Err(
            "--send-chat requires --allow-chat (independent chat grant; other capabilities never imply chat)"
                .into(),
        );
    }
    if cfg.printer_spool.is_some() && !cfg.allow_file_transfer {
        return Err(
            "--printer-spool requires --allow-file-transfer (printer redirection is gated by the file_transfer capability)"
                .into(),
        );
    }
    if cfg.mode != AgentMode::Serve && cfg.allow_tunnel && cfg.tunnel_listen.is_some() {
        return Err("tunnel listener options are only valid in serve mode".into());
    }
    Ok(cfg)
}

fn resolve_store_path(explicit: Option<PathBuf>, default_file: &str) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => Ok(p),
        None => store::default_data_path(default_file).map_err(|e| e.to_string()),
    }
}

fn open_audit(path: Option<&PathBuf>) -> Result<AuditLog, String> {
    match path {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "cannot create audit log directory {}: {e}",
                            parent.display()
                        )
                    })?;
                }
            }
            AuditLog::stderr_and_file(path)
                .map_err(|e| format!("cannot open audit log {}: {e}", path.display()))
        }
        None => Ok(AuditLog::stderr()),
    }
}

fn read_password_line() -> Result<Zeroizing<String>, String> {
    let mut line = Zeroizing::new(String::new());
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let n = lock
        .read_line(&mut line)
        .map_err(|e| format!("failed to read password from stdin: {e}"))?;
    if n == 0 {
        return Err("no password provided on stdin".into());
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Verify an update manifest + artifacts and emit `update.verified` /
/// `update.rejected` audit events (never including key material or secrets).
fn run_verify_update(
    manifest_path: &std::path::Path,
    artifact_dir: &std::path::Path,
    publisher: &[u8; 32],
    channel: &str,
    state_path: &std::path::Path,
    accept: bool,
    audit: &AuditLog,
) -> Result<update::VerifiedUpdate, String> {
    let manifest_bytes = std::fs::read(manifest_path).map_err(|e| {
        format!(
            "cannot read update manifest {}: {e}",
            manifest_path.display()
        )
    })?;
    let manifest_sha_hex = security::hex_encode(&update::sha256_bytes(&manifest_bytes));
    let publisher_hex = security::hex_encode(publisher);
    let result = if manifest_bytes.len() > update::MAX_MANIFEST_BYTES {
        Err(update::UpdateError::Malformed(format!(
            "manifest exceeds {} bytes",
            update::MAX_MANIFEST_BYTES
        )))
    } else {
        update::verify_update(
            &manifest_bytes,
            artifact_dir,
            publisher,
            &[channel],
            state_path,
            accept,
            unix_ms(),
        )
    };
    match result {
        Ok(verified) => {
            let sequence = verified.manifest.sequence().to_string();
            let version = format!(
                "{}.{}.{}",
                verified.manifest.version().0,
                verified.manifest.version().1,
                verified.manifest.version().2
            );
            let artifacts = verified.manifest.artifacts().len().to_string();
            let state_updated = if verified.state_updated {
                "true"
            } else {
                "false"
            };
            let accept_requested = if accept { "true" } else { "false" };
            audit.record(
                "update.verified",
                &[
                    ("publisher_hex", publisher_hex.as_str()),
                    ("channel", verified.manifest.channel()),
                    ("sequence", sequence.as_str()),
                    ("version", version.as_str()),
                    ("manifest_sha256", manifest_sha_hex.as_str()),
                    ("artifacts", artifacts.as_str()),
                    ("accept_requested", accept_requested),
                    ("state_updated", state_updated),
                ],
            );
            Ok(verified)
        }
        Err(e) => {
            let reason = e.to_string();
            audit.record(
                "update.rejected",
                &[
                    ("publisher_hex", publisher_hex.as_str()),
                    ("channel", channel),
                    ("manifest_sha256", manifest_sha_hex.as_str()),
                    ("reason", reason.as_str()),
                ],
            );
            Err(format!("update verification failed: {e}"))
        }
    }
}

fn print_help() {
    println!("DeskOmega agent");
    println!("USAGE:");
    println!("  agent [--listen <ip:port>] [--allow-input] [--dry-run-input] [--no-control-pipe]");
    println!("        [--no-service]");
    println!("        [--codec auto|h264|hevc] [--fps <1-120>] [--bitrate <bps>]");
    println!("        [--no-video] [--cert-out <pinned-cert.der>] [--grant-ttl-sec <s>]");
    println!(
        "        [--live-mask <hex>] [--allow-audio] [--allow-clipboard] [--allow-file-transfer]"
    );
    println!("        [--allow-tunnel] [--allow-chat]");
    println!("        [--send-chat <text>]... [--clipboard-sync] [--send-file <path>]...");
    println!("        [--receive-dir <dir>] [--identity <file>] [--pairings <file>] [--audit-log <file>]");
    println!("        [--unattended [<profile-file>]] [--allow-unpaired]");
    println!("  agent --probe      Print hardware/runtime probes and exit");
    println!("  agent --pair <64-hex viewer public key> [--pairings <file>]");
    println!("  agent --unpair <64-hex viewer public key> [--pairings <file>]");
    println!("  agent --list-paired [--pairings <file>]");
    println!("  agent --set-password [--unattended <profile-file>] [--allow-input] ...");
    println!("  agent --clear-password [--unattended <profile-file>]");
    println!("  agent --unattended-status [--unattended <profile-file>]");
    println!("  agent --verify-update <manifest> --artifact-dir <dir> --publisher <64-hex key>");
    println!("        [--channel <name>] [--state <file>] [--accept] [--audit-log <file>]");
    println!("  agent --help       Show this help");
    println!("  agent --version    Show version");
    println!();
    println!("Defaults: --listen 127.0.0.1:4433, video is native primary-display resolution");
    println!("at 60 fps / 20 Mbps CBR by default (override with --fps / --bitrate), input sink is a dry-run");
    println!("logger, grant is screen_view only for 30 minutes. Pass --allow-input to grant keyboard/mouse");
    println!("and route authorized input to Win32 SendInput; add --dry-run-input to keep the");
    println!("dry-run logger while still granting input permission (for safe testing).");
    println!("Authentication: the agent requires viewers to be paired (see --pair) or to");
    println!("authenticate with the unattended Argon2id password profile (see --set-password);");
    println!("--allow-unpaired is an insecure development override. Secrets live in");
    println!("DPAPI-protected files under %LOCALAPPDATA%\\DeskOmega (override with --identity /");
    println!("--unattended). Pairing keys are public and stored in pairings.txt.");
    println!("--set-password reads one line from stdin, derives an Argon2id verifier and never");
    println!("stores or transmits the password. Unattended logins are capped at the profile");
    println!("permissions intersected with the current agent policy and rate-limited/locked");
    println!("out after repeated failures. --audit-log appends JSON-lines audit events");
    println!("(session/auth/pairing/permission/update) with secret fields redacted.");
    println!("--allow-chat grants the independent Chat capability (never implied by other");
    println!(
        "capabilities); --send-chat <text> sends a chat message to the viewer after handshake"
    );
    println!("(repeatable; requires --allow-chat). Incoming viewer chat is displayed on stderr.");
    println!("--clipboard-sync watches the agent clipboard and syncs changes both ways with");
    println!("viewer --clipboard-sync (requires --allow-clipboard; contents never logged).");
    println!("--send-file <path> sends an existing file to the viewer (repeatable; requires");
    println!("--allow-file-transfer and viewer --receive-dir).");
    println!("--receive-dir sets the confined destination for incoming file transfers (default");
    println!("%LOCALAPPDATA%\\DeskOmega\\Received); per-session quota is 512 MiB.");
    println!("--live-mask <hex> sets the initial live permission mask intersected with each");
    println!("issued grant; the grant stays the immutable ceiling. Control pipe commands:");
    println!("ping, status, release (release held keys), revoke (drop input for all active");
    println!("sessions immediately; video keeps streaming), and allow <input|clipboard|files>");
    println!("<on|off> to narrow or restore features live without disconnecting sessions.");
    println!("Disabled clipboard/file/input actions are rejected non-fatally while the");
    println!("session stays open; an issued grant is never widened.");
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

    let audit_log = match open_audit(cfg.audit_log.as_ref()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("agent: {e}");
            std::process::exit(1);
        }
    };

    match &cfg.mode {
        AgentMode::Probe => {
            print_probe();
            return;
        }
        AgentMode::Pair(key) => {
            let path = match resolve_store_path(cfg.pairings_path.clone(), "pairings.txt") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            match pairing::add_pairing(&path, *key) {
                Ok((keys, added)) => {
                    let hex = security::hex_encode(key);
                    let count = keys.len().to_string();
                    let added_s = if added { "true" } else { "false" };
                    audit_log.record(
                        "pairing.added",
                        &[
                            ("viewer_hex", hex.as_str()),
                            ("added", added_s),
                            ("paired_count", count.as_str()),
                        ],
                    );
                    println!(
                        "[agent] paired viewer {} ({}) in {} ({} paired device(s))",
                        hex,
                        if added { "added" } else { "already present" },
                        path.display(),
                        keys.len()
                    );
                    return;
                }
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            }
        }
        AgentMode::Unpair(key) => {
            let path = match resolve_store_path(cfg.pairings_path.clone(), "pairings.txt") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            match pairing::remove_pairing(&path, key) {
                Ok((keys, removed)) => {
                    let hex = security::hex_encode(key);
                    let count = keys.len().to_string();
                    let removed_s = if removed { "true" } else { "false" };
                    audit_log.record(
                        "pairing.removed",
                        &[
                            ("viewer_hex", hex.as_str()),
                            ("removed", removed_s),
                            ("paired_count", count.as_str()),
                        ],
                    );
                    println!(
                        "[agent] unpair viewer {} ({}) in {} ({} paired device(s) remaining)",
                        hex,
                        if removed { "removed" } else { "was not paired" },
                        path.display(),
                        keys.len()
                    );
                    return;
                }
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            }
        }
        AgentMode::ListPaired => {
            let path = match resolve_store_path(cfg.pairings_path.clone(), "pairings.txt") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            match pairing::load_pairings(&path) {
                Ok(keys) => {
                    println!(
                        "[agent] pairing store {}: {} paired device(s)",
                        path.display(),
                        keys.len()
                    );
                    for key in keys {
                        println!("{}", security::hex_encode(&key));
                    }
                    return;
                }
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            }
        }
        AgentMode::SetPassword => {
            let path = match resolve_store_path(cfg.unattended_file.clone(), "unattended.bin") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            let password = match read_password_line() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            let permissions = cfg.permissions();
            let record = match UnattendedRecord::create(
                password.as_bytes(),
                permissions.bits(),
                unix_ms(),
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = record.save(&path) {
                eprintln!(
                    "agent: failed to save unattended profile {}: {e}",
                    path.display()
                );
                std::process::exit(1);
            }
            let params = record.params();
            let perms_hex = format!("0x{:02X}", permissions.bits());
            let m_cost = params.m_cost_kib.to_string();
            let t_cost = params.t_cost.to_string();
            let p_cost = params.p_cost.to_string();
            audit_log.record(
                "unattended.configured",
                &[
                    ("permissions", perms_hex.as_str()),
                    ("m_cost_kib", m_cost.as_str()),
                    ("t_cost", t_cost.as_str()),
                    ("p_cost", p_cost.as_str()),
                ],
            );
            println!(
                "[agent] unattended profile written to {} (Argon2id m_cost_kib={} t_cost={} p_cost={} permissions={})",
                path.display(),
                params.m_cost_kib,
                params.t_cost,
                params.p_cost,
                perms_hex
            );
            return;
        }
        AgentMode::ClearPassword => {
            let path = match resolve_store_path(cfg.unattended_file.clone(), "unattended.bin") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            let removed = match std::fs::remove_file(&path) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => {
                    eprintln!(
                        "agent: cannot remove unattended profile {}: {e}",
                        path.display()
                    );
                    std::process::exit(1);
                }
            };
            audit_log.record(
                "unattended.cleared",
                &[("removed", if removed { "true" } else { "false" })],
            );
            if removed {
                println!("[agent] unattended profile removed: {}", path.display());
            } else {
                println!("[agent] no unattended profile at {}", path.display());
            }
            return;
        }
        AgentMode::UnattendedStatus => {
            let path = match resolve_store_path(cfg.unattended_file.clone(), "unattended.bin") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            if !path.exists() {
                println!(
                    "[agent] unattended login: not configured ({})",
                    path.display()
                );
                return;
            }
            match UnattendedRecord::load(&path) {
                Ok(r) => {
                    let params = r.params();
                    let effective = r.profile_permissions() & cfg.permissions().bits();
                    println!(
                        "[agent] unattended login: configured profile={} kdf=Argon2id m_cost_kib={} t_cost={} p_cost={} profile_permissions=0x{:02X} effective_permissions=0x{:02X} created_ms={}",
                        path.display(),
                        params.m_cost_kib,
                        params.t_cost,
                        params.p_cost,
                        r.profile_permissions(),
                        effective,
                        r.created_at_ms()
                    );
                    return;
                }
                Err(e) => {
                    eprintln!(
                        "agent: cannot load unattended profile {}: {e}",
                        path.display()
                    );
                    std::process::exit(1);
                }
            }
        }
        AgentMode::VerifyUpdate {
            manifest,
            artifact_dir,
            publisher,
            channel,
            state,
            accept,
        } => {
            let state_path = match resolve_store_path(state.clone(), "update-state.bin") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            };
            match run_verify_update(
                manifest,
                artifact_dir,
                publisher,
                channel,
                &state_path,
                *accept,
                &audit_log,
            ) {
                Ok(verified) => {
                    let m = &verified.manifest;
                    println!(
                        "[agent] update verified: publisher_hex={} channel={} sequence={} version={}.{}.{} artifacts={} manifest_sha256={} accept_requested={} state_updated={}",
                        security::hex_encode(m.publisher()),
                        m.channel(),
                        m.sequence(),
                        m.version().0,
                        m.version().1,
                        m.version().2,
                        m.artifacts().len(),
                        security::hex_encode(&m.sha256()),
                        *accept,
                        verified.state_updated
                    );
                    for artifact in m.artifacts() {
                        println!(
                            "[agent]   artifact {} size={} sha256={}",
                            artifact.name,
                            artifact.size,
                            security::hex_encode(&artifact.sha256)
                        );
                    }
                    println!("[agent] rollback state: {}", state_path.display());
                    return;
                }
                Err(e) => {
                    eprintln!("agent: {e}");
                    std::process::exit(1);
                }
            }
        }
        AgentMode::Serve => {}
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

    // Persistent Ed25519 identity, DPAPI-protected (never regenerated on
    // corruption; fails closed).
    let identity_path = match resolve_store_path(cfg.identity_path.clone(), "agent-identity.bin") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("agent: {e}");
            std::process::exit(1);
        }
    };
    let (identity, identity_created) = match store::load_or_create_identity(&identity_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "agent: cannot load identity {} (failing closed): {e}",
                identity_path.display()
            );
            std::process::exit(1);
        }
    };
    eprintln!(
        "[agent] device identity: device_id={} public_key={} ({}, {})",
        identity.device_id(),
        security::hex_encode(&identity.public_key()),
        if identity_created {
            "created"
        } else {
            "loaded"
        },
        identity_path.display()
    );

    let pairings_path = match resolve_store_path(cfg.pairings_path.clone(), "pairings.txt") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("agent: {e}");
            std::process::exit(1);
        }
    };
    let paired_keys = match pairing::load_pairings(&pairings_path) {
        Ok(keys) => keys,
        Err(e) => {
            eprintln!(
                "agent: cannot load pairing store {} (failing closed): {e}",
                pairings_path.display()
            );
            std::process::exit(1);
        }
    };

    let permissions = cfg.permissions();
    let unattended = if cfg.enable_unattended {
        let path = match resolve_store_path(cfg.unattended_file.clone(), "unattended.bin") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("agent: {e}");
                std::process::exit(1);
            }
        };
        match UnattendedRecord::load(&path) {
            Ok(record) => {
                let effective = record.profile_permissions() & permissions.bits();
                eprintln!(
                    "[agent] unattended login enabled: profile={} Argon2id m_cost_kib={} t_cost={} p_cost={} effective_permissions=0x{:02X}",
                    path.display(),
                    record.params().m_cost_kib,
                    record.params().t_cost,
                    record.params().p_cost,
                    effective
                );
                Some(record)
            }
            Err(e) => {
                eprintln!(
                    "agent: cannot load unattended profile {} (failing closed): {e}",
                    path.display()
                );
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    if cfg.allow_unpaired {
        eprintln!(
            "[agent] WARNING: --allow-unpaired development override active: viewers that are not paired will be accepted without password authentication"
        );
    } else if paired_keys.is_empty() && unattended.is_none() {
        eprintln!(
            "[agent] warning: no paired viewers in {} and unattended login disabled; every incoming session will be rejected until a viewer is paired (agent --pair <viewer-public-key>) or --unattended is configured",
            pairings_path.display()
        );
    }
    eprintln!(
        "[agent] authentication: paired_devices={} unattended={} allow_unpaired={} pairing_store={}",
        paired_keys.len(),
        unattended.is_some(),
        cfg.allow_unpaired,
        pairings_path.display()
    );
    {
        let device_id = identity.device_id().to_string();
        let paired_s = paired_keys.len().to_string();
        let unattended_s = if unattended.is_some() {
            "true"
        } else {
            "false"
        };
        let allow_unpaired_s = if cfg.allow_unpaired { "true" } else { "false" };
        let perms_s = format!("0x{:02X}", permissions.bits());
        audit_log.record(
            "agent.started",
            &[
                ("device_id", device_id.as_str()),
                ("paired_devices", paired_s.as_str()),
                ("unattended_enabled", unattended_s),
                ("allow_unpaired", allow_unpaired_s),
                ("permissions", perms_s.as_str()),
            ],
        );
    }

    let signals = Arc::new(ControlSignals::with_live_mask(cfg.live_mask));
    let live_sink = cfg.allow_input && !cfg.dry_run_input;
    let receive_dir = cfg.receive_dir.clone().unwrap_or_else(|| {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("DeskOmega").join("Received")
    });
    eprintln!(
        "[agent] file transfer receive dir: {}",
        receive_dir.display()
    );
    let policy = Arc::new(Policy {
        identity,
        permissions,
        codec: cfg.codec,
        fps: cfg.fps,
        bitrate_bps: cfg.bitrate_bps,
        no_video: cfg.no_video,
        allow_live_input: live_sink,
        grant_ttl_ms: cfg.grant_ttl_ms,
        signals: signals.clone(),
        pairings_path,
        allow_unpaired: cfg.allow_unpaired,
        unattended,
        audit: Arc::new(audit_log),
        auth_limiter: Arc::new(Mutex::new(AuthLimiter::default())),
        receive_dir,
        tunnel_listen: cfg.tunnel_listen,
        tunnel_target: cfg.tunnel_target.clone(),
        tunnel_remote: cfg.tunnel_remote,
        printer_spool: cfg.printer_spool.clone(),
        send_chat: cfg.send_chat.clone(),
        clipboard_sync: cfg.clipboard_sync,
        send_files: cfg.send_files.clone(),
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

    #[test]
    fn active_session_guards_track_and_release_sessions() {
        let signals = Arc::new(ControlSignals::new());
        assert_eq!(signals.active_sessions(), 0);
        {
            let _first = signals.track_session();
            let _second = signals.track_session();
            assert_eq!(signals.active_sessions(), 2);
        }
        assert_eq!(signals.active_sessions(), 0);
    }

    #[test]
    fn auth_limiter_locks_out_after_five_failures_and_resets() {
        let mut l = AuthLimiter::default();
        assert_eq!(l.locked_remaining_ms(1_000), None);
        for _ in 0..4 {
            assert_eq!(l.record_failure(1_000), None);
        }
        assert_eq!(l.locked_remaining_ms(1_000), None);
        assert_eq!(l.record_failure(1_000), Some(UNATTENDED_LOCKOUT_MS));
        assert_eq!(l.locked_remaining_ms(1_000), Some(UNATTENDED_LOCKOUT_MS));

        // Just before expiry the lockout is still active.
        let just_before = 1_000 + UNATTENDED_LOCKOUT_MS - 1;
        l.normalize(just_before);
        assert_eq!(l.locked_remaining_ms(just_before), Some(1));
        // At expiry the limiter clears and counters restart from zero.
        let expired = 1_000 + UNATTENDED_LOCKOUT_MS;
        l.normalize(expired);
        assert_eq!(l.locked_remaining_ms(expired), None);
        assert_eq!(l.record_failure(expired), None);
        // A success resets the failure count.
        l.record_success();
        for _ in 0..4 {
            assert_eq!(l.record_failure(expired), None);
        }
        assert_eq!(l.record_failure(expired), Some(UNATTENDED_LOCKOUT_MS));
    }

    #[test]
    fn cli_parses_phase8_modes_and_rejects_conflicts() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let cfg =
            parse_args_from(&args(&["--pair", &"ab".repeat(32), "--pairings", "p.txt"])).unwrap();
        assert_eq!(cfg.mode, AgentMode::Pair([0xabu8; 32]));
        assert_eq!(cfg.pairings_path, Some(PathBuf::from("p.txt")));
        assert!(parse_args_from(&args(&["--pair", "nothex"])).is_err());
        assert!(parse_args_from(&args(&["--pair", &"ab".repeat(32), "--list-paired"])).is_err());

        let cfg = parse_args_from(&args(&[
            "--set-password",
            "--unattended",
            "u.bin",
            "--allow-input",
            "--audit-log",
            "audit.jsonl",
        ]))
        .unwrap();
        assert_eq!(cfg.mode, AgentMode::SetPassword);
        assert!(cfg.enable_unattended);
        assert_eq!(cfg.unattended_file, Some(PathBuf::from("u.bin")));
        assert!(cfg.allow_input);
        assert_eq!(cfg.audit_log, Some(PathBuf::from("audit.jsonl")));

        let cfg = parse_args_from(&args(&[
            "--verify-update",
            "m.txt",
            "--artifact-dir",
            "d",
            "--publisher",
            &"cd".repeat(32),
            "--channel",
            "beta",
            "--accept",
        ]))
        .unwrap();
        assert!(matches!(
            &cfg.mode,
            AgentMode::VerifyUpdate { accept: true, channel, .. } if channel == "beta"
        ));
        assert!(parse_args_from(&args(&["--verify-update", "m.txt"])).is_err());
        assert!(parse_args_from(&args(&["--accept"])).is_err());

        let cfg = parse_args_from(&args(&["--allow-unpaired", "--unattended"])).unwrap();
        assert_eq!(cfg.mode, AgentMode::Serve);
        assert!(cfg.allow_unpaired);
        assert!(cfg.enable_unattended);
        assert_eq!(cfg.unattended_file, None);
    }
    #[test]
    fn cli_parses_chat_clipboard_and_file_flags_with_independent_grants() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // --send-chat requires --allow-chat, and --allow-chat alone is enough.
        assert!(parse_args_from(&args(&["--send-chat", "hello"])).is_err());
        assert!(parse_args_from(&args(&["--allow-clipboard", "--send-chat", "hello"])).is_err());
        assert!(
            parse_args_from(&args(&["--allow-file-transfer", "--send-chat", "hello"])).is_err()
        );
        let cfg = parse_args_from(&args(&[
            "--allow-chat",
            "--send-chat",
            "hello",
            "--send-chat",
            "world",
        ]))
        .unwrap();
        assert!(cfg.allow_chat);
        assert_eq!(
            cfg.send_chat,
            vec!["hello".to_string(), "world".to_string()]
        );
        let perms = cfg.permissions();
        assert!(perms.contains(Permissions::CHAT));
        assert!(perms.contains(Permissions::SCREEN_VIEW));
        assert!(!perms.contains(Permissions::KEYBOARD_INPUT));
        assert!(!perms.contains(Permissions::AUDIO));
        assert!(!perms.contains(Permissions::CLIPBOARD));
        assert!(!perms.contains(Permissions::FILE_TRANSFER));
        assert!(!perms.contains(Permissions::TCP_TUNNEL));
        // Overlong / control chat payloads are rejected at CLI parse time.
        let long = "x".repeat(chat::MAX_CHAT_PAYLOAD + 1);
        assert!(parse_args_from(&args(&["--allow-chat", "--send-chat", &long])).is_err());
        // Control characters are permitted on the wire (other clients may
        // send them) but are escaped for local display, never rendered raw.
        let cfg = parse_args_from(&args(&["--allow-chat", "--send-chat", "a\u{0007}b"])).unwrap();
        let preview = display_preview(&cfg.send_chat[0]);
        assert_eq!(preview, "a\\u{7}b");
        assert!(!preview.contains('\u{0007}'));

        // --clipboard-sync requires --allow-clipboard and grants only clipboard.
        assert!(parse_args_from(&args(&["--clipboard-sync"])).is_err());
        let cfg = parse_args_from(&args(&["--allow-clipboard", "--clipboard-sync"])).unwrap();
        assert!(cfg.clipboard_sync);
        assert!(cfg.permissions().contains(Permissions::CLIPBOARD));
        assert!(!cfg.permissions().contains(Permissions::CHAT));
        assert!(!cfg.permissions().contains(Permissions::FILE_TRANSFER));

        // --send-file requires --allow-file-transfer and an existing regular file.
        assert!(parse_args_from(&args(&["--send-file", "missing-file.bin"])).is_err());
        assert!(parse_args_from(&args(&["--send-file", "Cargo.toml"])).is_err());
        let cfg = parse_args_from(&args(&[
            "--allow-file-transfer",
            "--send-file",
            "Cargo.toml",
        ]))
        .unwrap();
        assert_eq!(cfg.send_files, vec![PathBuf::from("Cargo.toml")]);
        assert!(cfg.permissions().contains(Permissions::FILE_TRANSFER));
        assert!(!cfg.permissions().contains(Permissions::CLIPBOARD));
        assert!(!cfg.permissions().contains(Permissions::CHAT));
    }

    #[test]
    fn control_pipe_allow_commands_and_live_mask_flag_parse() {
        assert_eq!(
            parse_allow_feature_command("allow input off").unwrap(),
            Some((
                Permissions::KEYBOARD_INPUT | Permissions::MOUSE_INPUT,
                false,
                "input"
            ))
        );
        assert_eq!(
            parse_allow_feature_command("allow clipboard on").unwrap(),
            Some((Permissions::CLIPBOARD, true, "clipboard"))
        );
        assert_eq!(
            parse_allow_feature_command("allow files off").unwrap(),
            Some((Permissions::FILE_TRANSFER, false, "files"))
        );
        assert_eq!(parse_allow_feature_command("status").unwrap(), None);
        assert_eq!(parse_allow_feature_command("ping").unwrap(), None);
        assert!(parse_allow_feature_command("allow camera on").is_err());
        assert!(parse_allow_feature_command("allow input maybe").is_err());
        assert!(parse_allow_feature_command("allow input on extra").is_err());
        assert!(parse_allow_feature_command("allow input").is_err());

        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let cfg = parse_args_from(&args(&[
            "--allow-input",
            "--allow-clipboard",
            "--allow-file-transfer",
            "--live-mask",
            "0x13",
        ]))
        .unwrap();
        assert_eq!(
            cfg.live_mask,
            Permissions::SCREEN_VIEW | Permissions::KEYBOARD_INPUT | Permissions::CLIPBOARD
        );
        // The CLI policy still defines the full immutable grant ceiling; the
        // live mask only narrows the initial effective permissions.
        let perms = cfg.permissions();
        assert!(perms.contains(Permissions::KEYBOARD_INPUT));
        assert!(perms.contains(Permissions::MOUSE_INPUT));
        assert!(perms.contains(Permissions::CLIPBOARD));
        assert!(perms.contains(Permissions::FILE_TRANSFER));
        assert!(parse_args_from(&args(&["--live-mask", "0xFFFF"])).is_err());
        assert!(parse_args_from(&args(&["--live-mask", "not-hex"])).is_err());
        assert!(parse_args_from(&args(&["--live-mask"])).is_err());
        // Omitting --live-mask keeps the full known mask so the grant itself is
        // the only ceiling (unchanged existing CLI behavior).
        assert_eq!(
            parse_args_from(&args(&[])).unwrap().live_mask,
            Permissions::KNOWN_BITS
        );
    }

    #[tokio::test]
    async fn live_permission_mask_narrows_and_restores_within_grant() {
        let signals = Arc::new(ControlSignals::with_live_mask(Permissions::KNOWN_BITS));
        let full = Permissions::from_bits(
            Permissions::SCREEN_VIEW
                | Permissions::KEYBOARD_INPUT
                | Permissions::MOUSE_INPUT
                | Permissions::CLIPBOARD,
        );
        let grant = SessionGrant::issue([0xAB; 16], 7, full, 1_000, 9_000).unwrap();
        let view_only = SessionGrant::issue(
            [0xAB; 16],
            8,
            Permissions::from_bits(Permissions::SCREEN_VIEW),
            1_000,
            9_000,
        )
        .unwrap();
        assert_eq!(signals.session_permissions(&grant), full);
        assert!(signals.live_allows(&grant, security::Capability::ClipboardInput));
        // A feature outside the issued grant is never allowed regardless of
        // the live mask.
        assert!(!signals.live_allows(&grant, security::Capability::FileTransfer));

        let seen = signals.permissions_generation();
        let waiter = {
            let s = signals.clone();
            tokio::spawn(async move {
                s.permissions_changed_since(seen).await;
                s.live_permissions()
            })
        };
        tokio::task::yield_now().await;
        let (generation, mask) = signals.set_live_feature(Permissions::CLIPBOARD, false);
        assert_eq!(generation, 1);
        assert_eq!(mask & Permissions::CLIPBOARD, 0);
        let observed = tokio::time::timeout(Duration::from_millis(200), waiter)
            .await
            .expect("live change must wake waiting sessions")
            .unwrap();
        assert_eq!(observed & Permissions::CLIPBOARD, 0);
        assert!(!signals.live_allows(&grant, security::Capability::ClipboardInput));
        assert!(!signals
            .session_permissions(&grant)
            .contains(Permissions::CLIPBOARD));

        // Narrowing file transfer when it is not in the grant changes nothing
        // in the ceiling; restoring clipboard only restores within the grant.
        let (_, _) = signals.set_live_feature(Permissions::FILE_TRANSFER, false);
        let (generation, mask) = signals.set_live_feature(Permissions::CLIPBOARD, true);
        assert_eq!(generation, 3);
        assert!(mask & Permissions::CLIPBOARD != 0);
        assert!(signals.live_allows(&grant, security::Capability::ClipboardInput));
        assert!(!signals.live_allows(&view_only, security::Capability::ClipboardInput));
        assert_eq!(
            signals.session_permissions(&view_only),
            Permissions::from_bits(Permissions::SCREEN_VIEW)
        );
        assert_eq!(signals.session_permissions(&grant), full);
    }
}
