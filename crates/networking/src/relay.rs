//! Opaque relay packet framing and relay client.
//!
//! The relay forwarder only ever sees `RelayPacket` framing plus an opaque
//! `payload` (end-to-end encrypted media/control). It must never attempt to
//! decrypt or parse the payload.

use crate::error::NetworkingError;
use crate::quic::{client_config_insecure, install_crypto_provider};
use protocol::{Reader, Writer};
use quinn::{Connection, Endpoint};
use std::net::SocketAddr;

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
    /// Connect to a relay server and associate this connection with `session_tag`.
    pub async fn connect(
        relay_addr: SocketAddr,
        server_name: &str,
        session_tag: [u8; 16],
    ) -> Result<Self, NetworkingError> {
        install_crypto_provider();
        let mut endpoint = Endpoint::client("0.0.0.0:0".parse().expect("valid bind addr"))?;
        endpoint.set_default_client_config(client_config_insecure()?);
        let conn = endpoint
            .connect(relay_addr, server_name)
            .map_err(|e| NetworkingError::Relay(format!("connect: {e}")))?
            .await
            .map_err(|e| NetworkingError::Relay(format!("handshake: {e}")))?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
