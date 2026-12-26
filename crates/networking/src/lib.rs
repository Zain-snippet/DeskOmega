//! DeskOmega networking: Quinn QUIC transport and opaque relay client.

pub mod error;
pub mod quic;
pub mod relay;

pub use error::NetworkingError;
pub use quic::{
    client_config_insecure, install_crypto_provider, recv_datagram, recv_message,
    read_frame_from_stream, self_signed, send_datagram, send_message, server_config,
    write_frame_to_stream, QuicClient, QuicServer,
};
pub use relay::{RelayClient, RelayPacket, MAX_RELAY_PAYLOAD};
