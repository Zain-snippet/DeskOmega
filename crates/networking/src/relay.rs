//! Opaque relay packet framing and relay client.
//!
//! The relay forwarder only ever sees `RelayPacket` framing plus an opaque
//! `payload` (end-to-end encrypted media/control). It must never attempt to
//! decrypt or parse the payload.

use crate::error::NetworkingError;
use crate::quic::{client_config_pinned, install_crypto_provider, CertPin};
use protocol::{Reader, Writer};
use quinn::{Connection, Endpoint};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

/// Hard cap for an opaque relayed payload.
pub const MAX_RELAY_PAYLOAD: usize = 64 * 1024;

/// Opaque relayed packet: 16-byte routing tag + bounded payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPacket {
    pub session_tag: [u8; 16],
    pub payload: Vec<u8>,
}

impl RelayPacket {
    /// Wire format: `[payload_len u32][session_tag 16 bytes][payload]`.
    pub fn encode(&self) -> Result<Vec<u8>, NetworkingError> {
        if self.payload.len() > MAX_RELAY_PAYLOAD {
            return Err(NetworkingError::Relay(format!(
                "relay payload {} exceeds max {}",
                self.payload.len(),
                MAX_RELAY_PAYLOAD
            )));
        }
        let mut w = Writer::with_capacity(4 + 16 + self.payload.len());
        w.u32(self.payload.len() as u32);
        w.raw(&self.session_tag);
        w.raw(&self.payload);
        Ok(w.into_vec())
    }

    /// Decode relay framing, enforcing the payload cap before allocation.
    pub fn decode(bytes: &[u8]) -> Result<Self, NetworkingError> {
        let mut r = Reader::new(bytes);
        let len = r
            .u32()
            .map_err(|e| NetworkingError::Relay(format!("len: {e}")))? as usize;
        if len > MAX_RELAY_PAYLOAD {
            return Err(NetworkingError::Relay(format!(
                "relay payload {len} exceeds max {MAX_RELAY_PAYLOAD}"
            )));
        }
        let tag = r
            .raw(16)
            .map_err(|e| NetworkingError::Relay(format!("tag: {e}")))?;
        let mut session_tag = [0u8; 16];
        session_tag.copy_from_slice(tag);
        let payload = r
            .raw(len)
            .map_err(|e| NetworkingError::Relay(format!("payload: {e}")))?
            .to_vec();
        r.finish()
            .map_err(|e| NetworkingError::Relay(format!("trailing: {e}")))?;
        Ok(Self {
            session_tag,
            payload,
        })
    }
}

/// Client that exchanges opaque relay packets through a relay server.
pub struct RelayClient {
    endpoint: Endpoint,
    conn: Connection,
    session_tag: [u8; 16],
}

impl RelayClient {
    /// Connect to a relay server (authenticated by pinned certificate) and
    /// associate this connection with `session_tag`.
    pub async fn connect(
        relay_addr: SocketAddr,
        server_name: &str,
        pin: CertPin,
        session_tag: [u8; 16],
    ) -> Result<Self, NetworkingError> {
        install_crypto_provider();
        let mut endpoint = Endpoint::client("0.0.0.0:0".parse().expect("valid bind addr"))?;
        endpoint.set_default_client_config(client_config_pinned(pin)?);
        let conn = endpoint
            .connect(relay_addr, server_name)
            .map_err(|e| NetworkingError::Relay(format!("connect: {e}")))?
            .await
            .map_err(|e| NetworkingError::Relay(format!("handshake: {e}")))?;
        // Register the session tag with the relay via an empty opaque payload.
        let register = RelayPacket {
            session_tag,
            payload: Vec::new(),
        }
        .encode()?;
        let (mut send, _recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetworkingError::Relay(format!("register open_bi: {e}")))?;
        send.write_all(&register)
            .await
            .map_err(|e| NetworkingError::Relay(format!("register write: {e}")))?;
        let _ = send.finish();
        Ok(Self {
            endpoint,
            conn,
            session_tag,
        })
    }

    /// Send an opaque payload to the relay (the relay forwards it unmodified).
    pub async fn send_opaque(&self, payload: &[u8]) -> Result<(), NetworkingError> {
        let packet = RelayPacket {
            session_tag: self.session_tag,
            payload: payload.to_vec(),
        };
        let bytes = packet.encode()?;
        let (mut send, _recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| NetworkingError::Relay(format!("open_bi: {e}")))?;
        send.write_all(&bytes)
            .await
            .map_err(|e| NetworkingError::Relay(format!("write: {e}")))?;
        let _ = send.finish();
        Ok(())
    }

    /// Receive one opaque payload forwarded by the relay.
    pub async fn recv_opaque(&self) -> Result<RelayPacket, NetworkingError> {
        let (_send, mut recv) = self
            .conn
            .accept_bi()
            .await
            .map_err(|e| NetworkingError::Relay(format!("accept_bi: {e}")))?;
        let bytes = recv
            .read_to_end(4 + 16 + MAX_RELAY_PAYLOAD)
            .await
            .map_err(|e| NetworkingError::Relay(format!("read: {e}")))?;
        RelayPacket::decode(&bytes)
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn session_tag(&self) -> [u8; 16] {
        self.session_tag
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NetworkingError> {
        Ok(self.endpoint.local_addr()?)
    }
}

/// Read one opaque [`RelayPacket`] sent on a fresh bi-directional stream by a
/// relay client.
pub async fn read_relay_packet(conn: &Connection) -> Result<RelayPacket, NetworkingError> {
    let (_send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| NetworkingError::Relay(format!("accept_bi: {e}")))?;
    let bytes = recv
        .read_to_end(4 + 16 + MAX_RELAY_PAYLOAD)
        .await
        .map_err(|e| NetworkingError::Relay(format!("read: {e}")))?;
    RelayPacket::decode(&bytes)
}

/// Forward one opaque [`RelayPacket`] to a client on a fresh bi-directional
/// stream. The relay never inspects or modifies `packet.payload`.
pub async fn write_relay_packet(
    conn: &Connection,
    packet: &RelayPacket,
) -> Result<(), NetworkingError> {
    let bytes = packet.encode()?;
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| NetworkingError::Relay(format!("open_bi: {e}")))?;
    send.write_all(&bytes)
        .await
        .map_err(|e| NetworkingError::Relay(format!("write: {e}")))?;
    let _ = send.finish();
    Ok(())
}

type RouteEntry = (u64, mpsc::Sender<RelayPacket>);

/// Opaque relay hub: tracks connections per 16-byte session tag and forwards
/// each bounded [`RelayPacket`] verbatim to every *other* connection with the
/// same tag. Empty payloads are treated as registration probes and are not
/// forwarded.
#[derive(Default)]
pub struct RelayHub {
    next_conn_id: AtomicU64,
    routes: Mutex<HashMap<[u8; 16], Vec<RouteEntry>>>,
}

impl RelayHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Serve one accepted relay-client connection until it disconnects.
    pub async fn serve_connection(self: &Arc<Self>, conn: Connection) {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::channel::<RelayPacket>(64);
        let writer_conn = conn.clone();
        let writer = tokio::spawn(async move {
            while let Some(packet) = rx.recv().await {
                if write_relay_packet(&writer_conn, &packet).await.is_err() {
                    break;
                }
            }
        });

        let mut registered_tag: Option<[u8; 16]> = None;
        loop {
            let packet = match read_relay_packet(&conn).await {
                Ok(p) => p,
                Err(_) => break,
            };
            let tag = packet.session_tag;
            if registered_tag != Some(tag) {
                if let Some(old) = registered_tag.take() {
                    self.remove_route(old, conn_id).await;
                }
                let mut routes = self.routes.lock().await;
                routes.entry(tag).or_default().push((conn_id, tx.clone()));
                drop(routes);
                registered_tag = Some(tag);
            }
            if packet.payload.is_empty() {
                continue; // registration probe only
            }
            let routes = self.routes.lock().await;
            if let Some(peers) = routes.get(&tag) {
                for (peer_id, peer_tx) in peers {
                    if *peer_id != conn_id {
                        let _ = peer_tx.try_send(packet.clone());
                    }
                }
            }
        }

        if let Some(tag) = registered_tag {
            self.remove_route(tag, conn_id).await;
        }
        drop(tx);
        // Closing the connection unblocks any writer waiting on open_bi.
        conn.close(quinn::VarInt::from_u32(0), b"relay-bye");
        let _ = writer.await;
    }

    async fn remove_route(&self, tag: [u8; 16], conn_id: u64) {
        let mut routes = self.routes.lock().await;
        if let Some(peers) = routes.get_mut(&tag) {
            peers.retain(|(id, _)| *id != conn_id);
            if peers.is_empty() {
                routes.remove(&tag);
            }
        }
    }

    /// Number of connections currently registered for `tag` (diagnostics/tests).
    pub async fn route_count(&self, tag: &[u8; 16]) -> usize {
        self.routes
            .lock()
            .await
            .get(tag)
            .map(|v| v.len())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_hub_empty_initially() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let hub = RelayHub::new();
            assert_eq!(hub.route_count(&[0u8; 16]).await, 0);
        });
    }

    #[test]
    fn relay_packet_roundtrip() {
        let p = RelayPacket {
            session_tag: [0x5A; 16],
            payload: vec![1, 2, 3, 4, 5],
        };
        let bytes = p.encode().unwrap();
        assert_eq!(RelayPacket::decode(&bytes).unwrap(), p);
    }

    #[test]
    fn relay_packet_rejects_oversize() {
        let p = RelayPacket {
            session_tag: [0; 16],
            payload: vec![0u8; MAX_RELAY_PAYLOAD + 1],
        };
        assert!(p.encode().is_err());
        // Hostile declared length
        let mut w = Writer::new();
        w.u32((MAX_RELAY_PAYLOAD + 1) as u32);
        w.raw(&[0u8; 16]);
        assert!(RelayPacket::decode(&w.into_vec()).is_err());
    }

    #[test]
    fn relay_packet_rejects_truncated_and_trailing() {
        let p = RelayPacket {
            session_tag: [1; 16],
            payload: vec![9, 8],
        };
        let bytes = p.encode().unwrap();
        assert!(RelayPacket::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes;
        extra.push(0);
        assert!(RelayPacket::decode(&extra).is_err());
    }
}
