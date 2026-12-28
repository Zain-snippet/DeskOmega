//! Quinn-based QUIC transport.
//!
//! * Reliable control/input messages use bi-directional QUIC streams.
//! * Real-time media uses QUIC DATAGRAMs (stale frames may be dropped).
//! * Clients pin the server certificate DER, its SHA-256 fingerprint, or a
//!   6-character Connection ID derived from that fingerprint (see
//!   `protocol::connection_code`); the default
//!   client verifier rejects any non-matching certificate. A skip-verification
//!   config exists only behind the non-default `dev-insecure` feature for local
//!   experiments.

#![allow(deprecated)]

use crate::error::NetworkingError;
use bytes::Bytes;
use protocol::{decode_frame, encode_frame, Message, HEADER_LEN, MAX_VIDEO_PAYLOAD};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, RecvStream, SendStream,
    ServerConfig, TransportConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use socket2::{Domain, Socket, Type};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

/// OS-level UDP socket buffer size (4 MiB) to absorb keyframe datagram bursts
/// without dropping fragments in the kernel socket queue.
const UDP_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// Create a UDP bound socket with enlarged send/receive buffers for QUIC.
fn bind_udp_socket(addr: SocketAddr) -> Result<UdpSocket, NetworkingError> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, None)
        .map_err(|e| NetworkingError::Config(format!("create UDP socket: {e}")))?;
    socket
        .set_recv_buffer_size(UDP_BUFFER_SIZE)
        .map_err(|e| NetworkingError::Config(format!("set UDP recv buffer: {e}")))?;
    socket
        .set_send_buffer_size(UDP_BUFFER_SIZE)
        .map_err(|e| NetworkingError::Config(format!("set UDP send buffer: {e}")))?;
    socket
        .bind(&addr.into())
        .map_err(|e| NetworkingError::Config(format!("bind UDP socket: {e}")))?;
    let std_socket: UdpSocket = socket.into();
    Ok(std_socket)
}

const MAX_STREAM_FRAME: usize = HEADER_LEN + MAX_VIDEO_PAYLOAD;

/// How a client authenticates the server's TLS certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertPin {
    /// Exact DER bytes of the expected server certificate.
    Der(Vec<u8>),
    /// SHA-256 fingerprint of the expected server certificate DER.
    Sha256([u8; 32]),
    /// Six-character Connection ID derived from the certificate's SHA-256
    /// digest (see `protocol::connection_code`). This validates the
    /// certificate against a short user-entered code and still verifies the
    /// TLS handshake signature; full [`CertPin::Sha256`] pinning is stronger.
    ConnectionCode(String),
}

/// SHA-256 of a DER-encoded certificate.
pub fn cert_sha256(cert_der: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(cert_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lowercase hex encoding helper (fingerprints, file names).
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Install the process-wide rustls ring provider exactly once.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Generate a self-signed certificate (for dev / loopback / relay test).
pub fn self_signed(
    names: Vec<String>,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), NetworkingError> {
    let certified = rcgen::generate_simple_self_signed(names)
        .map_err(|e| NetworkingError::Config(format!("rcgen: {e}")))?;
    let cert = certified.cert.der().clone();
    let key_der = PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    Ok((vec![cert], PrivateKeyDer::Pkcs8(key_der)))
}

fn transport_config() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    // Enable application datagrams for lossy real-time media.
    // A full-HD keyframe can exceed 100 KiB and is sent as ~200 unreliable
    // datagrams. Keep enough application-level queueing to absorb one keyframe
    // burst plus the next P-frame without dropping the decoder's access unit.
    t.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    t.datagram_send_buffer_size(4 * 1024 * 1024);
    if let Ok(timeout) = IdleTimeout::try_from(Duration::from_secs(30)) {
        t.max_idle_timeout(Some(timeout));
    }
    t.keep_alive_interval(Some(Duration::from_secs(5)));
    Arc::new(t)
}

/// Server config using a fresh self-signed certificate.
pub fn server_config() -> Result<ServerConfig, NetworkingError> {
    install_crypto_provider();
    let (certs, key) = self_signed(vec!["localhost".into(), "deskomega".into()])?;
    let mut cfg = ServerConfig::with_single_cert(certs, key)
        .map_err(|e| NetworkingError::Config(format!("server cert: {e}")))?;
    cfg.transport_config(transport_config());
    Ok(cfg)
}

/// Verifier that accepts only the exact pinned certificate (DER match or
/// SHA-256 fingerprint match) and still performs real TLS handshake signature
/// verification against that certificate using the rustls crypto provider.
#[derive(Debug)]
struct PinnedCertVerifier {
    pin: CertPin,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let matches = match &self.pin {
            CertPin::Der(expected) => expected.as_slice() == end_entity.as_ref(),
            CertPin::Sha256(expected) => cert_sha256(end_entity) == *expected,
            CertPin::ConnectionCode(expected) => {
                protocol::connection_code_matches(&cert_sha256(end_entity), expected)
            }
        };
        if matches {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match pinned identity".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a QUIC client config that accepts only the pinned server
/// certificate. This is the production client configuration.
pub fn client_config_pinned(pin: CertPin) -> Result<ClientConfig, NetworkingError> {
    install_crypto_provider();
    if let CertPin::Der(der) = &pin {
        if der.is_empty() {
            return Err(NetworkingError::Config(
                "pinned certificate DER is empty".into(),
            ));
        }
    }
    if let CertPin::ConnectionCode(code) = &pin {
        if protocol::normalize_connection_code(code).as_deref() != Some(code.as_str()) {
            return Err(NetworkingError::Config(
                "Connection ID must be 6 characters using the Connection ID alphabet".into(),
            ));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        pin,
        provider: provider.clone(),
    });
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetworkingError::Config(format!("tls versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let quic_crypto = QuicClientConfig::try_from(tls)
        .map_err(|e| NetworkingError::Config(format!("quic client crypto: {e}")))?;
    let mut cfg = ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(transport_config());
    Ok(cfg)
}

/// A QUIC server endpoint bound to a local address.
pub struct QuicServer {
    endpoint: Endpoint,
    cert_der: Vec<u8>,
}

impl QuicServer {
    pub fn bind(addr: SocketAddr) -> Result<Self, NetworkingError> {
        install_crypto_provider();
        let (certs, key) = self_signed(vec!["localhost".into(), "deskomega".into()])?;
        let cert_der = certs[0].as_ref().to_vec();
        let mut cfg = ServerConfig::with_single_cert(certs, key)
            .map_err(|e| NetworkingError::Config(format!("server cert: {e}")))?;
        cfg.transport_config(transport_config());
        let socket = bind_udp_socket(addr)?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(cfg),
            socket,
            quinn::default_runtime().expect("quinn default runtime"),
        )
        .map_err(|e| NetworkingError::Config(format!("create server endpoint: {e}")))?;
        Ok(Self { endpoint, cert_der })
    }

    /// DER bytes of the certificate presented by this server. Distribute this
    /// (or its SHA-256 fingerprint) to clients out of band for pinning.
    pub fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn certificate_sha256(&self) -> [u8; 32] {
        cert_sha256(&self.cert_der)
    }

    pub fn fingerprint_hex(&self) -> String {
        hex_lower(&self.certificate_sha256())
    }

    pub fn pin(&self) -> CertPin {
        CertPin::Sha256(self.certificate_sha256())
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NetworkingError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Accept the next incoming connection.
    ///
    /// A failed handshake (for example a client that rejected our pinned
    /// certificate) is skipped instead of being reported as endpoint closure,
    /// so accept loops keep serving subsequent clients.
    pub async fn accept(&self) -> Option<Connection> {
        loop {
            let incoming = self.endpoint.accept().await?;
            match incoming.await {
                Ok(conn) => return Some(conn),
                Err(_) => continue,
            }
        }
    }

    pub fn close(&self, code: u32, reason: &[u8]) {
        self.endpoint.close(quinn::VarInt::from_u32(code), reason);
    }
}

/// A QUIC client endpoint authenticating the server against a pinned
/// certificate.
pub struct QuicClient {
    endpoint: Endpoint,
}

impl QuicClient {
    pub fn bind_pinned(pin: CertPin) -> Result<Self, NetworkingError> {
        let socket = bind_udp_socket("0.0.0.0:0".parse().expect("valid bind addr"))?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            None::<ServerConfig>,
            socket,
            quinn::default_runtime().expect("quinn default runtime"),
        )
        .map_err(|e| NetworkingError::Config(format!("create client endpoint: {e}")))?;
        let mut endpoint = endpoint;
        endpoint.set_default_client_config(client_config_pinned(pin)?);
        Ok(Self { endpoint })
    }

    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connection, NetworkingError> {
        let connecting = self
            .endpoint
            .connect(addr, server_name)
            .map_err(|e| NetworkingError::Connect(format!("{e}")))?;
        connecting
            .await
            .map_err(|e| NetworkingError::Connect(format!("{e}")))
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}

/// Write one protocol frame to an existing send stream.
pub async fn write_frame_to_stream(
    send: &mut SendStream,
    session_epoch: u64,
    msg: &Message,
) -> Result<(), NetworkingError> {
    let bytes = encode_frame(session_epoch, msg)?;
    send.write_all(&bytes)
        .await
        .map_err(|e| NetworkingError::Stream(format!("write_all: {e}")))?;
    let _ = send.finish();
    Ok(())
}

/// Write one protocol frame and wait until the peer acknowledges all stream
/// data. Use this for a final reply right before closing/dropping a connection
/// (e.g. `Goodbye`), otherwise dropping the connection can race the reply.
pub async fn write_frame_and_wait(
    send: &mut SendStream,
    session_epoch: u64,
    msg: &Message,
) -> Result<(), NetworkingError> {
    write_frame_to_stream(send, session_epoch, msg).await?;
    let _ = send.stopped().await;
    Ok(())
}

/// Read one protocol frame from a receive stream (bounded by channel cap).
pub async fn read_frame_from_stream(
    recv: &mut RecvStream,
) -> Result<(u64, Message), NetworkingError> {
    let bytes = recv
        .read_to_end(MAX_STREAM_FRAME)
        .await
        .map_err(|e| NetworkingError::Stream(format!("read_to_end: {e}")))?;
    let frame = decode_frame(&bytes)?;
    Ok((frame.session_epoch, frame.message))
}

/// Send a reliable control/input message on a fresh bi-directional stream.
pub async fn send_message(
    conn: &Connection,
    session_epoch: u64,
    msg: &Message,
) -> Result<(), NetworkingError> {
    let (mut send, _recv) = conn
        .open_bi()
        .await
        .map_err(|e| NetworkingError::Stream(format!("open_bi: {e}")))?;
    write_frame_to_stream(&mut send, session_epoch, msg).await
}

/// Accept the next bi-directional stream and read one reliable message.
pub async fn recv_message(conn: &Connection) -> Result<(u64, Message), NetworkingError> {
    let (_send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| NetworkingError::Stream(format!("accept_bi: {e}")))?;
    read_frame_from_stream(&mut recv).await
}

/// Accept the next bi-directional stream and read one reliable message,
/// returning the send handle so a reply can be written on the same stream.
pub async fn accept_message(
    conn: &Connection,
) -> Result<(SendStream, RecvStream, u64, Message), NetworkingError> {
    let (send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| NetworkingError::Stream(format!("accept_bi: {e}")))?;
    let bytes = recv
        .read_to_end(MAX_STREAM_FRAME)
        .await
        .map_err(|e| NetworkingError::Stream(format!("read_to_end: {e}")))?;
    let frame = decode_frame(&bytes)?;
    Ok((send, recv, frame.session_epoch, frame.message))
}

/// Client-side request/response: open a bi stream, send one message, finish
/// the send side and read the single reply frame.
pub async fn request(
    conn: &Connection,
    session_epoch: u64,
    msg: &Message,
) -> Result<(u64, Message), NetworkingError> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| NetworkingError::Stream(format!("open_bi: {e}")))?;
    write_frame_to_stream(&mut send, session_epoch, msg).await?;
    let bytes = recv
        .read_to_end(MAX_STREAM_FRAME)
        .await
        .map_err(|e| NetworkingError::Stream(format!("read_to_end reply: {e}")))?;
    let frame = decode_frame(&bytes)?;
    Ok((frame.session_epoch, frame.message))
}

/// Send a QUIC DATAGRAM (lossy, for video/audio).
pub fn send_datagram(conn: &Connection, payload: &[u8]) -> Result<(), NetworkingError> {
    conn.send_datagram(Bytes::copy_from_slice(payload))
        .map_err(|e| NetworkingError::Stream(format!("send_datagram: {e}")))
}

/// Receive the next QUIC DATAGRAM.
pub async fn recv_datagram(conn: &Connection) -> Result<Bytes, NetworkingError> {
    conn.read_datagram()
        .await
        .map_err(|e| NetworkingError::Stream(format!("read_datagram: {e}")))
}
