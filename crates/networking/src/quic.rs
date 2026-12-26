//! Quinn-based QUIC transport.
//!
//! * Reliable control/input messages use bi-directional QUIC streams.
//! * Real-time media uses QUIC DATAGRAMs (stale frames may be dropped).
//! * Dev/test endpoints generate short-lived self-signed certificates and use
//!   a test-only certificate verifier. Production should use pinned device
//!   identities / real PKI.

#![allow(deprecated)]

use crate::error::NetworkingError;
use bytes::Bytes;
use protocol::{decode_frame, encode_frame, Message, HEADER_LEN, MAX_VIDEO_PAYLOAD};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig, Connection, Endpoint, IdleTimeout, RecvStream, SendStream, ServerConfig,
    TransportConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const MAX_STREAM_FRAME: usize = HEADER_LEN + MAX_VIDEO_PAYLOAD;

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
    t.datagram_receive_buffer_size(Some(1024 * 1024));
    t.datagram_send_buffer_size(1024 * 1024);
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

/// Test/development-only verifier that accepts any certificate.
///
/// **Never use in production.** Production endpoints must authenticate each
/// other against pinned device identities / real PKI.
#[derive(Debug)]
struct SkipServerVerification(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a QUIC client config. Uses the dev-only certificate verifier.
pub fn client_config_insecure() -> Result<ClientConfig, NetworkingError> {
    install_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(SkipServerVerification(provider.clone()));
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
}

impl QuicServer {
    pub fn bind(addr: SocketAddr) -> Result<Self, NetworkingError> {
        let cfg = server_config()?;
        let endpoint = Endpoint::server(cfg, addr)?;
        Ok(Self { endpoint })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NetworkingError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Accept the next incoming connection.
    pub async fn accept(&self) -> Option<Connection> {
        let incoming = self.endpoint.accept().await?;
        match incoming.await {
            Ok(conn) => Some(conn),
            Err(_) => None,
        }
    }

    pub fn close(&self, code: u32, reason: &[u8]) {
        self.endpoint.close(quinn::VarInt::from_u32(code), reason);
    }
}

/// A QUIC client endpoint (dev/insecure verifier).
pub struct QuicClient {
    endpoint: Endpoint,
}

impl QuicClient {
    pub fn bind_any() -> Result<Self, NetworkingError> {
        let mut endpoint = Endpoint::client("0.0.0.0:0".parse().expect("valid bind addr"))?;
        endpoint.set_default_client_config(client_config_insecure()?);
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
