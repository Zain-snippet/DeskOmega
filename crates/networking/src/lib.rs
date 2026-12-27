//! DeskOmega networking: Quinn QUIC transport and opaque relay client.

pub mod error;
pub mod media;
pub mod quic;
pub mod relay;

pub use error::NetworkingError;
pub use media::{
    recv_video_datagram, send_video_frame, AssembledVideoFrame, ReassemblyError,
    VideoReassembler,
};
pub use quic::{
    accept_message, client_config_insecure, install_crypto_provider, recv_datagram,
    recv_message, read_frame_from_stream, request, self_signed, send_datagram, send_message,
    server_config, write_frame_and_wait, write_frame_to_stream, QuicClient, QuicServer,
};
pub use relay::{
    read_relay_packet, write_relay_packet, RelayClient, RelayHub, RelayPacket, MAX_RELAY_PAYLOAD,
};
