//! Deterministic stable-Rust fuzz smoke for the same entry points exercised by
//! the `fuzz/` cargo-fuzz targets.
//!
//! `cargo-fuzz` requires a nightly toolchain; these harnesses run a
//! reproducible structured + random corpus through every untrusted parser on
//! stable Rust so malformed packets are continuously verified to return `Err`
//! (never panic or allocate unbounded memory). The `fuzz/fuzz_targets/*`
//! binaries can be used for coverage-guided fuzzing when a nightly toolchain +
//! cargo-fuzz are installed.

use ipc::service::{
    AgentList, AgentRegistration, AgentSummary, Heartbeat, HeartbeatAck, Pong, Registered,
    ServiceInfo, ServiceRequest, Unregister,
};
use ipc::wire::{decode_request, decode_response, Reader as IpcReader};
use networking::{RelayPacket, VideoReassembler};
use protocol::{
    decode_audio_datagram, decode_frame, decode_video_datagram, encode_frame, FrameHeader, Message,
    HEADER_LEN, PROTOCOL_VERSION,
};

pub const ITERATIONS: usize = 40_000;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 32) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() as usize) % n
        }
    }
}

fn random_bytes(rng: &mut Rng, max_len: usize) -> Vec<u8> {
    let len = rng.below(max_len + 1);
    let mut out = vec![0u8; len];
    for b in &mut out {
        *b = rng.byte();
    }
    out
}

fn structured_protocol_frame(rng: &mut Rng, max_payload: usize) -> Vec<u8> {
    let types: [u16; 15] = [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 20, 30, 40];
    let msg_type = if rng.next() & 1 == 0 {
        types[rng.below(types.len())]
    } else {
        (rng.next() & 0xFFFF) as u16
    };
    let len_choice = match rng.below(6) {
        0 => rng.below(max_payload + 1) as u32,
        1 => max_payload as u32,
        2 => (max_payload as u32).saturating_add(1),
        3 => u32::MAX,
        4 => rng.next() as u32,
        _ => 0,
    };
    let mut buf = Vec::with_capacity(HEADER_LEN + max_payload.min(4096));
    buf.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    buf.extend_from_slice(&rng.next().to_le_bytes());
    buf.extend_from_slice(&msg_type.to_le_bytes());
    buf.extend_from_slice(&len_choice.to_le_bytes());
    let actual = match rng.below(4) {
        0 => max_payload.min(4096),
        1 => max_payload,
        _ => rng.below(max_payload.min(4096) + 1),
    };
    for _ in 0..actual {
        buf.push(rng.byte());
    }
    buf
}

fn structured_ipc_frame(rng: &mut Rng) -> Vec<u8> {
    let mut buf = Vec::new();
    if rng.next() & 1 == 0 {
        buf.extend_from_slice(b"DOIP");
    } else {
        buf.extend_from_slice(&(rng.next() as u32).to_le_bytes());
    }
    buf.push(if rng.next() & 1 == 0 { 1 } else { rng.byte() });
    buf.push(if rng.next() & 1 == 0 {
        rng.below(10) as u8
    } else {
        rng.byte()
    });
    let flags: u16 = if rng.next() & 1 == 0 {
        0
    } else {
        rng.next() as u16
    };
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&(rng.next() as u32).to_le_bytes());
    let len = match rng.below(5) {
        0 => rng.below(128) as u32,
        1 => 4096,
        2 => 4097,
        3 => u32::MAX,
        _ => rng.next() as u32,
    };
    buf.extend_from_slice(&len.to_le_bytes());
    let actual = rng.below(160);
    for _ in 0..actual {
        buf.push(rng.byte());
    }
    buf
}

/// Feed `iterations` random + structured protocol frames/datagrams through the
/// protocol and relay decoders; returns the number of malformed inputs tried.
pub fn run_protocol_smoke(iterations: usize) -> usize {
    let mut rng = Rng::new(0x0D35_C0DE_1234_5678);
    let mut cases = 0usize;
    for _ in 0..iterations {
        let raw = random_bytes(&mut rng, 512);
        let _ = FrameHeader::decode(&raw);
        let _ = decode_frame(&raw);
        let _ = decode_video_datagram(&raw);
        let _ = decode_audio_datagram(&raw);
        let _ = RelayPacket::decode(&raw);
        cases += 5;

        let frame = structured_protocol_frame(&mut rng, 1024);
        let _ = FrameHeader::decode(&frame);
        if let Ok(decoded) = decode_frame(&frame) {
            if let Ok(again_bytes) = encode_frame(decoded.session_epoch, &decoded.message) {
                let again = decode_frame(&again_bytes).expect("re-encoded frame decodes");
                assert_eq!(again.message, decoded.message);
            }
            if let Message::AudioDatagram(header) = decoded.message {
                let mut with_payload = frame.clone();
                with_payload.extend_from_slice(&[0u8; 1]);
                let _ = decode_audio_datagram(&with_payload);
                let _ = header.opus_len;
            }
        }
        if let Ok(video) = decode_video_datagram(&frame) {
            let mut r = VideoReassembler::new();
            let _ = r.push(video.header, &video.payload);
        }
        let _ = decode_audio_datagram(&frame);
        cases += 5;
    }
    cases
}

/// Feed `iterations` random + structured IPC frames and service payloads
/// through the IPC wire/service decoders; returns the number of cases tried.
pub fn run_ipc_smoke(iterations: usize) -> usize {
    let mut rng = Rng::new(0x1BC0_FFEE_0BAD_F00D);
    let mut cases = 0usize;
    for _ in 0..iterations {
        let raw = random_bytes(&mut rng, 512);
        let _ = decode_request(&raw);
        let _ = decode_response(&raw);
        let ipc_frame = structured_ipc_frame(&mut rng);
        let _ = decode_request(&ipc_frame);
        let _ = decode_response(&ipc_frame);
        cases += 4;

        let mut r = IpcReader::new(&raw);
        let _ = r.u8();
        let _ = r.bool();
        let _ = r.u16();
        let _ = r.u32();
        let _ = r.u64();
        let _ = r.string();
        let _ = r.finish();

        if raw.is_empty() {
            continue;
        }
        let op = raw[0];
        let payload = &raw[1..];
        let _ = ServiceRequest::from_frame(op, payload);
        for op in 0u8..=10 {
            let _ = ServiceRequest::from_frame(op, payload);
        }
        let _ = AgentRegistration::from_payload(payload);
        let _ = Pong::from_payload(payload);
        let _ = ServiceInfo::from_payload(payload);
        let _ = Registered::from_payload(payload);
        let _ = Heartbeat::from_payload(payload);
        let _ = HeartbeatAck::from_payload(payload);
        let _ = Unregister::from_payload(payload);
        let _ = AgentSummary::from_payload(payload);
        let _ = AgentList::from_payload(payload);
        cases += 19;
    }
    cases
}

/// Boundary/oversized framing checks that must reject before allocating.
pub fn run_boundary_checks() -> usize {
    let mut cases = 0usize;
    for msg_type in [20u16, 30, 40, 50, 60, 70, 80] {
        for declared in [0u32, 1, 64 * 1024, 64 * 1024 + 1, u32::MAX] {
            let mut buf = Vec::with_capacity(HEADER_LEN);
            buf.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
            buf.extend_from_slice(&1u64.to_le_bytes());
            buf.extend_from_slice(&msg_type.to_le_bytes());
            buf.extend_from_slice(&declared.to_le_bytes());
            assert!(decode_frame(&buf).is_err());
            buf.extend_from_slice(&[0u8; 64]);
            let _ = decode_frame(&buf);
            let _ = decode_video_datagram(&buf);
            let _ = decode_audio_datagram(&buf);
            cases += 4;
        }
    }
    // Over-cap media datagrams must be rejected before any large allocation.
    let huge = vec![0u8; protocol::MAX_MEDIA_DATAGRAM + 1];
    assert!(decode_video_datagram(&huge).is_err());
    assert!(decode_audio_datagram(&huge).is_err());
    cases += 2;
    // Over-cap IPC payload framing.
    let mut ipc = Vec::new();
    ipc.extend_from_slice(b"DOIP");
    ipc.push(1);
    ipc.push(1);
    ipc.extend_from_slice(&0u16.to_le_bytes());
    ipc.extend_from_slice(&7u32.to_le_bytes());
    ipc.extend_from_slice(&(ipc::wire::MAX_WIRE_PAYLOAD as u32 + 1).to_le_bytes());
    assert!(decode_request(&ipc).is_err());
    assert!(decode_response(&ipc).is_err());
    cases += 2;
    cases
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_protocol_frames_and_datagrams_never_panic() {
        assert_eq!(run_protocol_smoke(ITERATIONS), ITERATIONS * 10);
    }

    #[test]
    fn malformed_ipc_frames_and_service_payloads_never_panic() {
        let cases = run_ipc_smoke(ITERATIONS);
        assert!(cases >= ITERATIONS * 4);
    }

    #[test]
    fn boundary_payload_caps_are_rejected_not_panicked() {
        assert_eq!(run_boundary_checks(), 7 * 5 * 4 + 4);
    }
}
