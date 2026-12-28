//! DeskOmega networking: Quinn QUIC transport and opaque relay client.

pub mod error;
pub mod media;
pub mod quic;
pub mod relay;

pub use error::NetworkingError;
pub use media::{
    recv_audio_datagram, recv_video_datagram, send_audio_packet, send_video_frame,
    send_video_keyframe_wait, AssembledVideoFrame, ReassemblyError, VideoReassembler,
};
pub use quic::{
    accept_message, cert_sha256, client_config_pinned, hex_lower, install_crypto_provider,
    read_frame_from_stream, recv_datagram, recv_message, request, self_signed, send_datagram,
    send_message, server_config, write_frame_and_wait, write_frame_to_stream, CertPin, QuicClient,
    QuicServer,
};
pub use relay::{
    read_relay_packet, write_relay_packet, RelayClient, RelayHub, RelayPacket, MAX_RELAY_PAYLOAD,
};
