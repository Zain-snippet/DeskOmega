//! Isolated forward/reverse TCP tunneling gate.
//!
//! This is deliberately **not a VPN**: each tunnel is an explicit, bounded TCP
//! stream pair identified by a `tunnel_id`, opened only after
//! `SessionGrant::require(..., Capability::TcpTunnel)` passes. Screen-view
//! permission never implies tunnel permission. Every open, data write and
//! close re-checks the grant, destination validation and payload bounds.
//!
//! Transport is supplied by the caller as a channel of [`TunnelOutbound`]
//! frames (the session pump maps them onto reliable `TcpTunnel{Open,Data,Close}`
//! protocol messages). Incoming frames are fed back through [`TunnelHub::open`],
//! [`TunnelHub::handle_data`] and [`TunnelHub::handle_close`].

use protocol::{MAX_TUNNEL_PAYLOAD, Permissions};
use security::{Capability, SecurityError, SessionGrant};
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use telemetry::audit::AuditLog;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::AbortHandle;

/// Maximum tunnel payload bytes carried by one protocol message: the message
/// payload cap minus the 4-byte `tunnel_id` prefix.
pub const MAX_TUNNEL_CHUNK: usize = MAX_TUNNEL_PAYLOAD - 4;
/// Chunk size used when reading from a local TCP socket into protocol frames.
pub const TUNNEL_CHUNK_BYTES: usize = 8 * 1024;
/// Dial timeout for outbound tunnel destinations.
pub const TUNNEL_DIAL_TIMEOUT_MS: u64 = 5_000;
/// Write timeout when handing peer bytes to the local destination socket.
pub const TUNNEL_WRITE_TIMEOUT_MS: u64 = 5_000;

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug)]
pub enum TunnelError {
    Security(SecurityError),
    InvalidTunnelId(u32),
    InvalidDestination(String),
    PolicyDenied(String),
    TooManyTunnels {
        max: usize,
    },
    DuplicateTunnel(u32),
    UnknownTunnel(u32),
    PayloadTooLarge {
        len: usize,
        max: usize,
    },
    EmptyPayload,
    Dial(String),
    Io(String),
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelError::Security(e) => write!(f, "tunnel denied by grant: {e}"),
            TunnelError::InvalidTunnelId(id) => write!(f, "tunnel_id {id} must be non-zero"),
            TunnelError::InvalidDestination(why) => write!(f, "invalid tunnel destination: {why}"),
            TunnelError::PolicyDenied(why) => write!(f, "tunnel destination denied by policy: {why}"),
            TunnelError::TooManyTunnels { max } => {
                write!(f, "tunnel limit reached (max {max} concurrent tunnels)")
            }
            TunnelError::DuplicateTunnel(id) => write!(f, "tunnel_id {id} already active"),
            TunnelError::UnknownTunnel(id) => write!(f, "tunnel_id {id} is not active"),
            TunnelError::PayloadTooLarge { len, max } => {
                write!(f, "tunnel payload of {len} bytes exceeds {max}")
            }
            TunnelError::EmptyPayload => write!(f, "tunnel payload must not be empty"),
            TunnelError::Dial(why) => write!(f, "tunnel dial failed: {why}"),
            TunnelError::Io(why) => write!(f, "tunnel I/O failed: {why}"),
        }
    }
}

impl std::error::Error for TunnelError {}

impl From<SecurityError> for TunnelError {
    fn from(e: SecurityError) -> Self {
        TunnelError::Security(e)
    }
}

/// Destination restrictions for tunnel dialing. Defaults to loopback-only,
/// any port, at most 8 concurrent tunnels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelPolicy {
    /// Allow dialing non-loopback hosts. Off by default so a forwarded port is
    /// not an implicit LAN proxy.
    pub allow_remote_targets: bool,
    /// If non-empty, only these destination ports are allowed.
    pub allowed_ports: Vec<u16>,
    /// Maximum concurrent active tunnels on this endpoint.
    pub max_tunnels: usize,
}

impl Default for TunnelPolicy {
    fn default() -> Self {
        Self {
            allow_remote_targets: false,
            allowed_ports: Vec::new(),
            max_tunnels: 8,
        }
    }
}

impl TunnelPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_remote_targets(mut self, allow: bool) -> Self {
        self.allow_remote_targets = allow;
        self
    }

    pub fn allow_port(mut self, port: u16) -> Self {
        if !self.allowed_ports.contains(&port) {
            self.allowed_ports.push(port);
        }
        self
    }

    pub fn with_max_tunnels(mut self, max: usize) -> Self {
        self.max_tunnels = max.max(1);
        self
    }

    pub fn validate(&self, host: &str, port: u16) -> Result<(), TunnelError> {
        validate_target_syntax(host, port)?;
        if !self.allowed_ports.is_empty() && !self.allowed_ports.contains(&port) {
            return Err(TunnelError::PolicyDenied(format!(
                "port {port} is not in the allowed tunnel port list"
            )));
        }
        let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
        if !loopback && !self.allow_remote_targets {
            return Err(TunnelError::PolicyDenied(
                "non-loopback tunnel target requires explicit --tunnel-remote policy".into(),
            ));
        }
        Ok(())
    }
}

fn validate_target_syntax(host: &str, port: u16) -> Result<(), TunnelError> {
    if host.is_empty() || host.len() > 255 {
        return Err(TunnelError::InvalidDestination(
            "host must be 1..=255 bytes".into(),
        ));
    }
    if host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\' || c == '\0')
    {
        return Err(TunnelError::InvalidDestination(
            "host contains invalid characters".into(),
        ));
    }
    if port == 0 {
        return Err(TunnelError::InvalidDestination(
            "port must be non-zero".into(),
        ));
    }
    Ok(())
}

/// Outbound tunnel frames for the session pump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelOutbound {
    Open {
        tunnel_id: u32,
        host: String,
        port: u16,
    },
    Data {
        tunnel_id: u32,
        data: Vec<u8>,
    },
    Close {
        tunnel_id: u32,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelStats {
    pub opened: u64,
    pub closed: u64,
    pub rejected: u64,
    pub bytes_local_to_peer: u64,
    pub bytes_peer_to_local: u64,
    pub active: usize,
}

struct TunnelEntry {
    writer: Arc<AsyncMutex<OwnedWriteHalf>>,
    abort: Arc<Mutex<Option<AbortHandle>>>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
}

struct HubState {
    tunnels: HashMap<u32, TunnelEntry>,
}

struct HubInner {
    state: Mutex<HubState>,
    outbound: mpsc::UnboundedSender<TunnelOutbound>,
    policy: TunnelPolicy,
    audit: Arc<AuditLog>,
    opened: AtomicU64,
    closed: AtomicU64,
    rejected: AtomicU64,
    bytes_local_to_peer: AtomicU64,
    bytes_peer_to_local: AtomicU64,
}

impl HubInner {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn reject(&self, epoch: u64, tunnel_id: u32, reason: &str) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        let epoch_s = epoch.to_string();
        let id_s = tunnel_id.to_string();
        self.audit.record(
            "tunnel.rejected",
            &[
                ("session_epoch", epoch_s.as_str()),
                ("tunnel_id", id_s.as_str()),
                ("reason", reason),
            ],
        );
    }

    fn audit_closed(
        &self,
        epoch: u64,
        tunnel_id: u32,
        reason: &str,
        rx_bytes: u64,
        tx_bytes: u64,
    ) {
        self.closed.fetch_add(1, Ordering::Relaxed);
        let epoch_s = epoch.to_string();
        let id_s = tunnel_id.to_string();
        let rx_s = rx_bytes.to_string();
        let tx_s = tx_bytes.to_string();
        self.audit.record(
            "tunnel.closed",
            &[
                ("session_epoch", epoch_s.as_str()),
                ("tunnel_id", id_s.as_str()),
                ("reason", reason),
                ("bytes_local_to_peer", rx_s.as_str()),
                ("bytes_peer_to_local", tx_s.as_str()),
            ],
        );
    }
}

/// Per-session tunnel state machine and TCP stream registry.
pub struct TunnelHub {
    inner: Arc<HubInner>,
}

impl TunnelHub {
    pub fn new(
        policy: TunnelPolicy,
        outbound: mpsc::UnboundedSender<TunnelOutbound>,
        audit: Arc<AuditLog>,
    ) -> Self {
        Self {
            inner: Arc::new(HubInner {
                state: Mutex::new(HubState {
                    tunnels: HashMap::new(),
                }),
                outbound,
                policy,
                audit,
                opened: AtomicU64::new(0),
                closed: AtomicU64::new(0),
                rejected: AtomicU64::new(0),
                bytes_local_to_peer: AtomicU64::new(0),
                bytes_peer_to_local: AtomicU64::new(0),
            }),
        }
    }

    pub fn policy(&self) -> &TunnelPolicy {
        &self.inner.policy
    }

    pub fn active(&self) -> usize {
        self.inner.lock_state().tunnels.len()
    }

    pub fn stats(&self) -> TunnelStats {
        let active = self.inner.lock_state().tunnels.len();
        TunnelStats {
            opened: self.inner.opened.load(Ordering::Relaxed),
            closed: self.inner.closed.load(Ordering::Relaxed),
            rejected: self.inner.rejected.load(Ordering::Relaxed),
            bytes_local_to_peer: self.inner.bytes_local_to_peer.load(Ordering::Relaxed),
            bytes_peer_to_local: self.inner.bytes_peer_to_local.load(Ordering::Relaxed),
            active,
        }
    }

    /// Dial `host:port` on this endpoint for a peer-requested tunnel.
    ///
    /// Grant cap, destination policy, tunnel-id uniqueness and concurrency cap
    /// are all checked before any socket is opened.
    pub async fn open(
        &self,
        epoch: u64,
        grant: &SessionGrant,
        tunnel_id: u32,
        host: &str,
        port: u16,
    ) -> Result<(), TunnelError> {
        if let Err(e) = grant.require(unix_ms(), epoch, Capability::TcpTunnel) {
            self.inner.reject(epoch, tunnel_id, &format!("grant: {e}"));
            return Err(TunnelError::Security(e));
        }
        if tunnel_id == 0 {
            self.inner.reject(epoch, tunnel_id, "invalid tunnel_id 0");
            return Err(TunnelError::InvalidTunnelId(tunnel_id));
        }
        if let Err(e) = self.inner.policy.validate(host, port) {
            self.inner.reject(epoch, tunnel_id, &format!("policy: {e}"));
            return Err(e);
        }
        {
            let state = self.inner.lock_state();
            if state.tunnels.contains_key(&tunnel_id) {
                let reason = format!("duplicate tunnel_id {tunnel_id}");
                drop(state);
                self.inner.reject(epoch, tunnel_id, &reason);
                return Err(TunnelError::DuplicateTunnel(tunnel_id));
            }
            if state.tunnels.len() >= self.inner.policy.max_tunnels {
                let max = self.inner.policy.max_tunnels;
                drop(state);
                self.inner.reject(
                    epoch,
                    tunnel_id,
                    &format!("tunnel limit reached (max {max})"),
                );
                return Err(TunnelError::TooManyTunnels { max });
            }
        }
        let dial = tokio::time::timeout(
            std::time::Duration::from_millis(TUNNEL_DIAL_TIMEOUT_MS),
            TcpStream::connect((host, port)),
        )
        .await;
        let stream = match dial {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                let reason = format!("dial {host}:{port}: {e}");
                self.inner.reject(epoch, tunnel_id, &reason);
                return Err(TunnelError::Dial(e.to_string()));
            }
            Err(_) => {
                let reason = format!("dial {host}:{port}: timed out");
                self.inner.reject(epoch, tunnel_id, &reason);
                return Err(TunnelError::Dial("timed out".into()));
            }
        };
        self.spawn_reader(epoch, tunnel_id, stream, host, port, "dial").map_err(|e| {
            self.inner.reject(epoch, tunnel_id, &e.to_string());
            e
        })
    }

    /// Bind an already-accepted local listener connection to `tunnel_id` and
    /// ask the peer to dial `host:port` (reverse/forward listener entry).
    pub async fn open_reverse(
        &self,
        epoch: u64,
        grant: &SessionGrant,
        tunnel_id: u32,
        stream: TcpStream,
        host: &str,
        port: u16,
    ) -> Result<(), TunnelError> {
        if let Err(e) = grant.require(unix_ms(), epoch, Capability::TcpTunnel) {
            self.inner.reject(epoch, tunnel_id, &format!("grant: {e}"));
            return Err(TunnelError::Security(e));
        }
        if tunnel_id == 0 {
            self.inner.reject(epoch, tunnel_id, "invalid tunnel_id 0");
            return Err(TunnelError::InvalidTunnelId(tunnel_id));
        }
        if let Err(e) = validate_target_syntax(host, port) {
            self.inner.reject(epoch, tunnel_id, &format!("target syntax: {e}"));
            return Err(e);
        }
        let peer = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".into());
        self.spawn_reader(epoch, tunnel_id, stream, &peer, 0, "listener").map_err(|e| {
            self.inner.reject(epoch, tunnel_id, &e.to_string());
            e
        })?;
        if self
            .inner
            .outbound
            .send(TunnelOutbound::Open {
                tunnel_id,
                host: host.to_owned(),
                port,
            })
            .is_err()
        {
            // Peer pump is gone; drop the registered stream.
            self.close_entry(epoch, tunnel_id, "peer channel closed", true);
            return Err(TunnelError::Io("peer tunnel pump unavailable".into()));
        }
        Ok(())
    }

    fn spawn_reader(
        &self,
        epoch: u64,
        tunnel_id: u32,
        stream: TcpStream,
        host: &str,
        port: u16,
        direction: &str,
    ) -> Result<(), TunnelError> {
        {
            let state = self.inner.lock_state();
            if state.tunnels.contains_key(&tunnel_id) {
                return Err(TunnelError::DuplicateTunnel(tunnel_id));
            }
            if state.tunnels.len() >= self.inner.policy.max_tunnels {
                return Err(TunnelError::TooManyTunnels {
                    max: self.inner.policy.max_tunnels,
                });
            }
        }
        let _ = stream.set_nodelay(true);
        let (reader, writer) = stream.into_split();
        let writer = Arc::new(AsyncMutex::new(writer));
        let abort_slot: Arc<Mutex<Option<AbortHandle>>> = Arc::new(Mutex::new(None));
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let tx_bytes = Arc::new(AtomicU64::new(0));
        {
            let mut state = self.inner.lock_state();
            if state.tunnels.contains_key(&tunnel_id) {
                return Err(TunnelError::DuplicateTunnel(tunnel_id));
            }
            if state.tunnels.len() >= self.inner.policy.max_tunnels {
                return Err(TunnelError::TooManyTunnels {
                    max: self.inner.policy.max_tunnels,
                });
            }
            state.tunnels.insert(
                tunnel_id,
                TunnelEntry {
                    writer,
                    abort: abort_slot.clone(),
                    rx_bytes: rx_bytes.clone(),
                    tx_bytes: tx_bytes.clone(),
                },
            );
        }
        let inner = self.inner.clone();
        let task = tokio::spawn(async move {
            reader_loop(inner, epoch, tunnel_id, reader, rx_bytes, tx_bytes).await;
        });
        let abort = task.abort_handle();
        {
            let mut slot = abort_slot.lock().unwrap_or_else(|p| p.into_inner());
            *slot = Some(abort.clone());
        }
        // If the tunnel was closed between insert and abort-handle storage the
        // reader no longer has an entry; abort it so it does not linger.
        let still_open = self.inner.lock_state().tunnels.contains_key(&tunnel_id);
        if !still_open {
            abort.abort();
        }
        self.inner.opened.fetch_add(1, Ordering::Relaxed);
        let epoch_s = epoch.to_string();
        let id_s = tunnel_id.to_string();
        let port_s = port.to_string();
        self.inner.audit.record(
            "tunnel.opened",
            &[
                ("session_epoch", epoch_s.as_str()),
                ("tunnel_id", id_s.as_str()),
                ("host", host),
                ("port", port_s.as_str()),
                ("direction", direction),
            ],
        );
        Ok(())
    }

    /// Deliver peer bytes to the local destination socket.
    pub async fn handle_data(
        &self,
        epoch: u64,
        grant: &SessionGrant,
        tunnel_id: u32,
        data: &[u8],
    ) -> Result<(), TunnelError> {
        if let Err(e) = grant.require(unix_ms(), epoch, Capability::TcpTunnel) {
            self.inner.reject(epoch, tunnel_id, &format!("grant: {e}"));
            return Err(TunnelError::Security(e));
        }
        if data.is_empty() {
            return Err(TunnelError::EmptyPayload);
        }
        if data.len() > MAX_TUNNEL_CHUNK {
            let err = TunnelError::PayloadTooLarge {
                len: data.len(),
                max: MAX_TUNNEL_CHUNK,
            };
            self.inner.reject(epoch, tunnel_id, &err.to_string());
            return Err(err);
        }
        let (writer, tx_bytes) = {
            let state = self.inner.lock_state();
            match state.tunnels.get(&tunnel_id) {
                Some(entry) => (entry.writer.clone(), entry.tx_bytes.clone()),
                None => return Err(TunnelError::UnknownTunnel(tunnel_id)),
            }
        };
        let mut w = writer.lock().await;
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(TUNNEL_WRITE_TIMEOUT_MS),
            w.write_all(data),
        )
        .await;
        match result {
            Ok(Ok(())) => {
                tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                self.inner
                    .bytes_peer_to_local
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                Ok(())
            }
            Ok(Err(e)) => {
                drop(w);
                let reason = format!("local write: {e}");
                self.close_entry(epoch, tunnel_id, &reason, true);
                Err(TunnelError::Io(e.to_string()))
            }
            Err(_) => {
                drop(w);
                self.close_entry(epoch, tunnel_id, "local write timed out", true);
                Err(TunnelError::Io("local write timed out".into()))
            }
        }
    }

    /// Close an active tunnel and notify the peer.
    pub fn handle_close(
        &self,
        epoch: u64,
        grant: &SessionGrant,
        tunnel_id: u32,
    ) -> Result<(), TunnelError> {
        if let Err(e) = grant.require(unix_ms(), epoch, Capability::TcpTunnel) {
            self.inner.reject(epoch, tunnel_id, &format!("grant: {e}"));
            return Err(TunnelError::Security(e));
        }
        if self.close_entry(epoch, tunnel_id, "peer closed", true) {
            Ok(())
        } else {
            Err(TunnelError::UnknownTunnel(tunnel_id))
        }
    }

    fn close_entry(&self, epoch: u64, tunnel_id: u32, reason: &str, notify_peer: bool) -> bool {
        let entry = self.inner.lock_state().tunnels.remove(&tunnel_id);
        let Some(entry) = entry else {
            return false;
        };
        if let Some(abort) = entry
            .abort
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            abort.abort();
        }
        let rx = entry.rx_bytes.load(Ordering::Relaxed);
        let tx = entry.tx_bytes.load(Ordering::Relaxed);
        if notify_peer {
            let _ = self.inner.outbound.send(TunnelOutbound::Close { tunnel_id });
        }
        self.inner.audit_closed(epoch, tunnel_id, reason, rx, tx);
        true
    }

    /// Drop local tunnel state without notifying the peer (used when the peer
    /// rejected an open request or replied with `TcpTunnelClose`).
    pub fn abort_local(&self, epoch: u64, tunnel_id: u32, reason: &str) -> bool {
        self.close_entry(epoch, tunnel_id, reason, false)
    }

    /// Close every tunnel for this session (disconnect / grant loss).
    pub fn shutdown(&self, epoch: u64, reason: &str) {
        let drained: Vec<(u32, TunnelEntry)> = {
            let mut state = self.inner.lock_state();
            state.tunnels.drain().collect()
        };
        for (tunnel_id, entry) in drained {
            if let Some(abort) = entry
                .abort
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                abort.abort();
            }
            let rx = entry.rx_bytes.load(Ordering::Relaxed);
            let tx = entry.tx_bytes.load(Ordering::Relaxed);
            self.inner.audit_closed(epoch, tunnel_id, reason, rx, tx);
        }
    }
}

async fn reader_loop(
    inner: Arc<HubInner>,
    epoch: u64,
    tunnel_id: u32,
    mut reader: OwnedReadHalf,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
) {
    let mut buf = vec![0u8; TUNNEL_CHUNK_BYTES];
    let mut reason = "local eof";
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                inner
                    .bytes_local_to_peer
                    .fetch_add(n as u64, Ordering::Relaxed);
                if inner
                    .outbound
                    .send(TunnelOutbound::Data {
                        tunnel_id,
                        data: buf[..n].to_vec(),
                    })
                    .is_err()
                {
                    reason = "peer pump closed";
                    break;
                }
            }
            Err(_) => {
                reason = "local read error";
                break;
            }
        }
    }
    let entry = inner.lock_state().tunnels.remove(&tunnel_id);
    if let Some(entry) = entry {
        // Drop any stored abort handle without aborting this task; dropping the
        // entry drops the destination write half, closing the TCP connection.
        drop(entry);
        let _ = inner.outbound.send(TunnelOutbound::Close { tunnel_id });
        let rx = rx_bytes.load(Ordering::Relaxed);
        let tx = tx_bytes.load(Ordering::Relaxed);
        inner.audit_closed(epoch, tunnel_id, reason, rx, tx);
    }
}

/// Parse `<host>:<port>` or `<ip>:<port>` into destination parts.
pub fn parse_host_port(value: &str) -> Result<(String, u16), String> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("expected <host>:<port>, got '{value}'"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port
        .parse()
        .map_err(|e| format!("invalid port in '{value}': {e}"))?;
    validate_target_syntax(host, port).map_err(|e| e.to_string())?;
    Ok((host.to_owned(), port))
}

/// True when the permission bitfield includes the explicit tunnel capability.
pub fn tunnel_permitted(permissions: Permissions) -> bool {
    permissions.contains(Permissions::TCP_TUNNEL)
}

/// Build a policy from a permission bitfield and CLI options.
pub fn policy_for_session(permissions: Permissions, allow_remote: bool) -> TunnelPolicy {
    let _ = permissions;
    TunnelPolicy::default().with_remote_targets(allow_remote)
}

/// Format a peer socket address for logs/audit.
pub fn display_addr(addr: SocketAddr) -> String {
    addr.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use security::Permissions;
    use tokio::net::TcpListener;
    use tokio::time::{timeout, Duration};

    const EPOCH: u64 = 77;

    fn audit() -> Arc<AuditLog> {
        Arc::new(AuditLog::stderr())
    }

    fn grant(perms: u16, epoch: u64, ttl_ms: u64) -> SessionGrant {
        let now = unix_ms();
        SessionGrant::issue(
            [0x42; 16],
            epoch,
            Permissions::from_bits(perms),
            now.saturating_sub(1_000),
            now.saturating_add(ttl_ms.max(60_000)),
        )
        .unwrap()
    }

    fn hub_with(
        policy: TunnelPolicy,
    ) -> (
        Arc<TunnelHub>,
        mpsc::UnboundedReceiver<TunnelOutbound>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(TunnelHub::new(policy, tx, audit())), rx)
    }

    fn allow_tunnel() -> SessionGrant {
        grant(Permissions::TCP_TUNNEL, EPOCH, 60_000)
    }

    #[test]
    fn policy_defaults_to_loopback_only_and_bounded_ports() {
        let p = TunnelPolicy::default();
        assert!(p.validate("127.0.0.1", 80).is_ok());
        assert!(p.validate("localhost", 8080).is_ok());
        assert!(p.validate("::1", 443).is_ok());
        assert!(matches!(
            p.validate("10.0.0.5", 80),
            Err(TunnelError::PolicyDenied(_))
        ));
        assert!(matches!(
            p.validate("", 80),
            Err(TunnelError::InvalidDestination(_))
        ));
        assert!(matches!(
            p.validate("127.0.0.1", 0),
            Err(TunnelError::InvalidDestination(_))
        ));
        assert!(matches!(
            p.validate("127.0.0.1\n", 80),
            Err(TunnelError::InvalidDestination(_))
        ));
        let remote = p.clone().with_remote_targets(true).allow_port(443);
        assert!(remote.validate("10.0.0.5", 443).is_ok());
        assert!(matches!(
            remote.validate("10.0.0.5", 80),
            Err(TunnelError::PolicyDenied(_))
        ));
        assert_eq!(p.with_max_tunnels(0).max_tunnels, 1);
    }

    #[tokio::test]
    async fn screen_view_grant_cannot_open_or_use_tunnels() {
        let (hub, _rx) = hub_with(TunnelPolicy::default());
        let screen = grant(Permissions::SCREEN_VIEW, EPOCH, 60_000);
        assert!(matches!(
            hub.open(EPOCH, &screen, 1, "127.0.0.1", 1).await,
            Err(TunnelError::Security(SecurityError::PermissionDenied(
                Capability::TcpTunnel
            )))
        ));
        assert!(matches!(
            hub.handle_data(EPOCH, &screen, 1, b"x").await,
            Err(TunnelError::Security(_))
        ));
        assert!(matches!(
            hub.handle_close(EPOCH, &screen, 1),
            Err(TunnelError::Security(_))
        ));
        // Wrong epoch / expired with tunnel bit are still denied.
        let tunnel = allow_tunnel();
        assert!(matches!(
            hub.open(EPOCH + 1, &tunnel, 1, "127.0.0.1", 1).await,
            Err(TunnelError::Security(SecurityError::EpochMismatch { .. }))
        ));
        // Missing-tunnel grant cannot bind a listener stream either.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (accepted, _) = listener.accept().await.unwrap();
        let stream = client.await.unwrap();
        assert!(matches!(
            hub.open_reverse(EPOCH, &screen, 7, accepted, "127.0.0.1", 9)
                .await,
            Err(TunnelError::Security(_))
        ));
        drop(stream);
        let stats = hub.stats();
        assert!(stats.rejected >= 4);
        assert_eq!(stats.opened, 0);
    }

    #[tokio::test]
    async fn payload_bounds_and_unknown_tunnel_checks() {
        let (hub, _rx) = hub_with(TunnelPolicy::default());
        let g = allow_tunnel();
        assert!(matches!(
            hub.handle_data(EPOCH, &g, 3, b"").await,
            Err(TunnelError::EmptyPayload)
        ));
        assert!(matches!(
            hub.handle_data(EPOCH, &g, 3, &vec![0u8; MAX_TUNNEL_CHUNK + 1])
                .await,
            Err(TunnelError::PayloadTooLarge { .. })
        ));
        assert!(matches!(
            hub.handle_data(EPOCH, &g, 3, b"ok").await,
            Err(TunnelError::UnknownTunnel(3))
        ));
        assert!(matches!(
            hub.handle_close(EPOCH, &g, 3),
            Err(TunnelError::UnknownTunnel(3))
        ));
        assert!(matches!(
            hub.open(EPOCH, &g, 0, "127.0.0.1", 9).await,
            Err(TunnelError::InvalidTunnelId(0))
        ));
    }

    #[tokio::test]
    async fn loopback_tunnel_roundtrip_close_and_stats() {
        let (hub, mut outbound) = hub_with(TunnelPolicy::default());
        let g = allow_tunnel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            s.write_all(b"world").await.unwrap();
            // Keep the socket open until the test closes the tunnel.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        hub.open(EPOCH, &g, 1, "127.0.0.1", port).await.unwrap();
        assert_eq!(hub.active(), 1);
        hub.handle_data(EPOCH, &g, 1, b"hello").await.unwrap();

        let data = timeout(Duration::from_secs(2), outbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            data,
            TunnelOutbound::Data {
                tunnel_id: 1,
                data: b"world".to_vec()
            }
        );
        // Same tunnel id is rejected while active.
        assert!(matches!(
            hub.open(EPOCH, &g, 1, "127.0.0.1", port).await,
            Err(TunnelError::DuplicateTunnel(1))
        ));
        assert!(hub.handle_close(EPOCH, &g, 1).is_ok());
        assert_eq!(hub.active(), 0);
        let closed = timeout(Duration::from_secs(1), outbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed, TunnelOutbound::Close { tunnel_id: 1 });
        let stats = hub.stats();
        assert_eq!(stats.opened, 1);
        assert_eq!(stats.closed, 1);
        assert_eq!(stats.bytes_peer_to_local, 5);
        assert_eq!(stats.bytes_local_to_peer, 5);
        // Closing twice reports unknown but never panics.
        assert!(matches!(
            hub.handle_close(EPOCH, &g, 1),
            Err(TunnelError::UnknownTunnel(1))
        ));
        hub.shutdown(EPOCH, "test_end");
        target.abort();
    }

    #[tokio::test]
    async fn max_tunnels_and_open_reverse_queue_open() {
        let (hub, mut outbound) = hub_with(TunnelPolicy::default().with_max_tunnels(1));
        let g = allow_tunnel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (accepted, _) = listener.accept().await.unwrap();
        let _client = client.await.unwrap();
        hub.open_reverse(EPOCH, &g, 9, accepted, "127.0.0.1", 1234)
            .await
            .unwrap();
        let opened = timeout(Duration::from_secs(1), outbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            opened,
            TunnelOutbound::Open {
                tunnel_id: 9,
                host: "127.0.0.1".into(),
                port: 1234
            }
        );
        // Capacity 1 is now full.
        let client2 = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (accepted2, _) = listener.accept().await.unwrap();
        let _client2 = client2.await.unwrap();
        assert!(matches!(
            hub.open_reverse(EPOCH, &g, 10, accepted2, "127.0.0.1", 1234)
                .await,
            Err(TunnelError::TooManyTunnels { max: 1 })
        ));
        // Bad syntax is rejected before taking a slot.
        assert!(matches!(
            parse_host_port("127.0.0.1"),
            Err(_)
        ));
        assert_eq!(
            parse_host_port("127.0.0.1:443").unwrap(),
            ("127.0.0.1".to_string(), 443)
        );
        hub.shutdown(EPOCH, "test_end");
        assert_eq!(hub.active(), 0);
    }
}
