//! Narrow, versioned wire framing + bounded payload codec for DeskOmega IPC.
//!
//! Every IPC request and response is a single message-mode pipe message with a
//! fixed 16-byte header:
//!
//! ```text
//! offset  size  field
//! 0       4     magic  = "DOIP"
//! 4       1     version = 1
//! 5       1     op (request) | status (response)
//! 6       2     flags/reserved (must be 0)
//! 8       4     request_id (u32 LE)
//! 12      4     payload_len (u32 LE, <= MAX_WIRE_PAYLOAD)
//! 16      ...   payload (exactly payload_len bytes)
//! ```
//!
//! Decoding is strict: wrong magic, unsupported version, non-zero reserved
//! flags, oversized lengths, truncated payloads and trailing bytes are all
//! rejected before any allocation beyond the bounded pipe message itself.

use crate::{IpcError, PipeConnection};

pub const WIRE_MAGIC: [u8; 4] = *b"DOIP";
pub const WIRE_VERSION: u8 = 1;
pub const WIRE_HEADER_LEN: usize = 16;
/// Hard cap for any single IPC wire payload (narrow control schemas only).
pub const MAX_WIRE_PAYLOAD: usize = 4096;
/// Hard cap for any single string field carried in a payload.
pub const MAX_WIRE_STRING: usize = 512;

fn wire_err(reason: &'static str) -> IpcError {
    IpcError::Wire(reason)
}

/// Request frame decoded from the wire (header + typed op).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    pub op: u8,
    pub request_id: u32,
    pub payload: Vec<u8>,
}

/// Response status byte in the wire header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireStatus {
    Ok = 0,
    BadRequest = 1,
    Unauthorized = 2,
    NotFound = 3,
    Expired = 4,
    Unsupported = 5,
    Internal = 6,
    Denied = 7,
}

impl WireStatus {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => WireStatus::Ok,
            1 => WireStatus::BadRequest,
            2 => WireStatus::Unauthorized,
            3 => WireStatus::NotFound,
            4 => WireStatus::Expired,
            5 => WireStatus::Unsupported,
            6 => WireStatus::Internal,
            7 => WireStatus::Denied,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            WireStatus::Ok => "ok",
            WireStatus::BadRequest => "bad-request",
            WireStatus::Unauthorized => "unauthorized",
            WireStatus::NotFound => "not-found",
            WireStatus::Expired => "expired",
            WireStatus::Unsupported => "unsupported",
            WireStatus::Internal => "internal",
            WireStatus::Denied => "denied",
        }
    }
}

/// Response frame decoded from the wire (header + typed status).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireResponse {
    pub status: WireStatus,
    pub request_id: u32,
    pub payload: Vec<u8>,
}

fn put_header(out: &mut Vec<u8>, version: u8, op_or_status: u8, request_id: u32, len: usize) {
    out.extend_from_slice(&WIRE_MAGIC);
    out.push(version);
    out.push(op_or_status);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(&(len as u32).to_le_bytes());
}

fn parse_header(bytes: &[u8]) -> Result<(u8, u32, &[u8]), IpcError> {
    if bytes.len() < WIRE_HEADER_LEN {
        return Err(wire_err("frame shorter than header"));
    }
    if bytes[0..4] != WIRE_MAGIC {
        return Err(wire_err("bad magic"));
    }
    if bytes[4] != WIRE_VERSION {
        return Err(wire_err("unsupported wire version"));
    }
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    if flags != 0 {
        return Err(wire_err("non-zero reserved flags"));
    }
    let request_id = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let payload_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if payload_len > MAX_WIRE_PAYLOAD {
        return Err(wire_err("payload exceeds wire cap"));
    }
    let end = WIRE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(wire_err("payload length overflow"))?;
    if end != bytes.len() {
        return Err(wire_err("payload length does not match frame length"));
    }
    Ok((bytes[5], request_id, &bytes[WIRE_HEADER_LEN..end]))
}

pub fn encode_request(op: u8, request_id: u32, payload: &[u8]) -> Result<Vec<u8>, IpcError> {
    if payload.len() > MAX_WIRE_PAYLOAD {
        return Err(IpcError::MessageTooLarge {
            len: payload.len(),
            max: MAX_WIRE_PAYLOAD,
        });
    }
    let mut out = Vec::with_capacity(WIRE_HEADER_LEN + payload.len());
    put_header(&mut out, WIRE_VERSION, op, request_id, payload.len());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_request(bytes: &[u8]) -> Result<WireRequest, IpcError> {
    let (op, request_id, payload) = parse_header(bytes)?;
    Ok(WireRequest {
        op,
        request_id,
        payload: payload.to_vec(),
    })
}

pub fn encode_response(
    status: WireStatus,
    request_id: u32,
    payload: &[u8],
) -> Result<Vec<u8>, IpcError> {
    if payload.len() > MAX_WIRE_PAYLOAD {
        return Err(IpcError::MessageTooLarge {
            len: payload.len(),
            max: MAX_WIRE_PAYLOAD,
        });
    }
    let mut out = Vec::with_capacity(WIRE_HEADER_LEN + payload.len());
    put_header(
        &mut out,
        WIRE_VERSION,
        status as u8,
        request_id,
        payload.len(),
    );
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_response(bytes: &[u8]) -> Result<WireResponse, IpcError> {
    let (raw_status, request_id, payload) = parse_header(bytes)?;
    let status = WireStatus::from_u8(raw_status).ok_or(wire_err("unknown response status"))?;
    Ok(WireResponse {
        status,
        request_id,
        payload: payload.to_vec(),
    })
}

/// Write one encoded request frame to a pipe connection.
pub fn send_request(
    conn: &mut PipeConnection,
    op: u8,
    request_id: u32,
    payload: &[u8],
) -> Result<(), IpcError> {
    let frame = encode_request(op, request_id, payload)?;
    conn.write_message(&frame)
}

/// Read one request frame from a pipe connection. Runs the bounded frame
/// decoder; frames with trailing bytes or oversized lengths fail the message.
pub fn recv_request(conn: &mut PipeConnection) -> Result<Option<WireRequest>, IpcError> {
    match conn.read_message() {
        Ok(bytes) => decode_request(&bytes).map(Some),
        Err(IpcError::Pipe { .. }) | Err(IpcError::PeerClosed) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write one encoded response frame to a pipe connection.
pub fn send_response(
    conn: &mut PipeConnection,
    status: WireStatus,
    request_id: u32,
    payload: &[u8],
) -> Result<(), IpcError> {
    let frame = encode_response(status, request_id, payload)?;
    conn.write_message(&frame)
}

/// Read one response frame from a pipe connection.
pub fn recv_response(conn: &mut PipeConnection) -> Result<WireResponse, IpcError> {
    let bytes = conn.read_message()?;
    decode_response(&bytes)
}

/// Bounded little-endian payload writer.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.buf.push(value);
        self
    }

    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.buf.push(u8::from(value));
        self
    }

    pub fn u16(&mut self, value: u16) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u64(&mut self, value: u64) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    /// Length-prefixed (`u16`) string, capped at [`MAX_WIRE_STRING`] bytes.
    /// Returns `false` (without writing) if the string is too long.
    pub fn string(&mut self, value: &str) -> bool {
        if value.len() > MAX_WIRE_STRING || value.len() > u16::MAX as usize {
            return false;
        }
        self.u16(value.len() as u16);
        self.buf.extend_from_slice(value.as_bytes());
        true
    }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Bounded little-endian payload reader. Every accessor checks remaining
/// length; trailing bytes are rejected by [`Reader::finish`].
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], IpcError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(wire_err("reader offset overflow"))?;
        if end > self.buf.len() {
            return Err(wire_err("truncated payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn u8(&mut self) -> Result<u8, IpcError> {
        Ok(self.take(1)?[0])
    }

    pub fn bool(&mut self) -> Result<bool, IpcError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(wire_err("invalid bool encoding")),
        }
    }

    pub fn u16(&mut self) -> Result<u16, IpcError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, IpcError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, IpcError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn string(&mut self) -> Result<String, IpcError> {
        let len = self.u16()? as usize;
        if len > MAX_WIRE_STRING {
            return Err(wire_err("string exceeds wire cap"));
        }
        let bytes = self.take(len)?;
        let s = core::str::from_utf8(bytes).map_err(|_| wire_err("string is not UTF-8"))?;
        if s.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(wire_err("string contains control characters"));
        }
        Ok(s.to_string())
    }

    pub fn bytes(&mut self, len: usize) -> Result<&'a [u8], IpcError> {
        self.take(len)
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Reject any trailing bytes not consumed by the schema.
    pub fn finish(self) -> Result<(), IpcError> {
        if self.pos != self.buf.len() {
            return Err(wire_err("trailing bytes in payload"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_frames_roundtrip() {
        let req = encode_request(7, 0xDEAD_BEEF, b"payload").unwrap();
        assert_eq!(&req[0..4], b"DOIP");
        assert_eq!(req[4], WIRE_VERSION);
        assert_eq!(req.len(), WIRE_HEADER_LEN + 7);
        let decoded = decode_request(&req).unwrap();
        assert_eq!(decoded.op, 7);
        assert_eq!(decoded.request_id, 0xDEAD_BEEF);
        assert_eq!(decoded.payload, b"payload");

        let resp = encode_response(WireStatus::NotFound, 42, b"nope").unwrap();
        let decoded = decode_response(&resp).unwrap();
        assert_eq!(decoded.status, WireStatus::NotFound);
        assert_eq!(decoded.request_id, 42);
        assert_eq!(decoded.payload, b"nope");
    }

    #[test]
    fn malformed_headers_are_rejected() {
        let good = encode_request(1, 1, b"abc").unwrap();

        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(decode_request(&bad_magic).is_err());

        let mut bad_version = good.clone();
        bad_version[4] = WIRE_VERSION + 1;
        assert!(decode_request(&bad_version).is_err());

        let mut bad_flags = good.clone();
        bad_flags[6] = 1;
        assert!(decode_request(&bad_flags).is_err());

        assert!(decode_request(&good[..WIRE_HEADER_LEN - 1]).is_err());
        assert!(decode_request(&good[..good.len() - 1]).is_err());

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(decode_request(&trailing).is_err());

        // Oversized declared length is rejected before allocation.
        let mut oversized = good.clone();
        oversized[12..16].copy_from_slice(&(u32::MAX).to_le_bytes());
        assert!(decode_request(&oversized).is_err());
        let mut huge = good;
        huge[12..16].copy_from_slice(&((MAX_WIRE_PAYLOAD as u32) + 1).to_le_bytes());
        assert!(decode_request(&huge).is_err());

        let mut bad_status = encode_response(WireStatus::Ok, 1, b"").unwrap();
        bad_status[5] = 200;
        assert!(decode_response(&bad_status).is_err());
    }

    #[test]
    fn payload_writer_rejects_oversized_payload() {
        let big = vec![0u8; MAX_WIRE_PAYLOAD + 1];
        assert!(matches!(
            encode_request(1, 1, &big),
            Err(IpcError::MessageTooLarge { .. })
        ));
        assert!(matches!(
            encode_response(WireStatus::Ok, 1, &big),
            Err(IpcError::MessageTooLarge { .. })
        ));
    }

    #[test]
    fn bounded_reader_roundtrips_all_scalar_types() {
        let mut w = Writer::new();
        w.u8(0xAB)
            .bool(true)
            .u16(0x1234)
            .u32(0xDEAD_BEEF)
            .u64(0x0123_4567_89AB_CDEF);
        assert!(w.string("agent-0.1.0"));
        let bytes = w.into_vec();

        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8().unwrap(), 0xAB);
        assert!(r.bool().unwrap());
        assert_eq!(r.u16().unwrap(), 0x1234);
        assert_eq!(r.u32().unwrap(), 0xDEAD_BEEF);
        assert_eq!(r.u64().unwrap(), 0x0123_4567_89AB_CDEF);
        assert_eq!(r.string().unwrap(), "agent-0.1.0");
        r.finish().unwrap();
    }

    #[test]
    fn reader_rejects_truncation_trailing_bytes_and_bad_strings() {
        let mut r = Reader::new(&[0x01, 0x02]);
        assert!(r.u32().is_err());

        let mut r = Reader::new(&[0x01]);
        assert!(r.u16().is_err());
        // bool accepts only 0/1
        let mut r = Reader::new(&[2]);
        assert!(r.bool().is_err());

        let mut w = Writer::new();
        assert!(w.string("ok"));
        w.u8(9);
        let bytes = w.into_vec();
        let mut r = Reader::new(&bytes);
        let _ = r.string().unwrap();
        assert!(r.finish().is_err());

        // string length larger than remaining buffer
        let mut r = Reader::new(&[2, 0, b'a']);
        assert!(r.string().is_err());

        // non-UTF-8
        let mut r = Reader::new(&[1, 0, 0xFF]);
        assert!(r.string().is_err());

        // control characters rejected
        let mut r = Reader::new(&[1, 0, b'\n']);
        assert!(r.string().is_err());

        // string larger than MAX_WIRE_STRING is rejected by writer
        let mut w = Writer::new();
        assert!(!w.string(&"a".repeat(MAX_WIRE_STRING + 1)));
        assert!(w.is_empty());
    }
}
