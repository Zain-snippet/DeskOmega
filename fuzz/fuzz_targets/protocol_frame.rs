#![no_main]

use libfuzzer_sys::fuzz_target;
use protocol::{decode_frame, encode_frame, FrameHeader, HEADER_LEN};

fuzz_target!(|data: &[u8]| {
    let _ = FrameHeader::decode(data);
    if data.len() > HEADER_LEN {
        let _ = FrameHeader::decode(&data[..HEADER_LEN]);
    }
    if let Ok(frame) = decode_frame(data) {
        // Any successfully decoded message must re-encode and decode back to
        // exactly the same value without panicking or growing unboundedly.
        if let Ok(bytes) = encode_frame(frame.session_epoch, &frame.message) {
            let again = decode_frame(&bytes).expect("re-encoded frame must decode");
            assert_eq!(again.session_epoch, frame.session_epoch);
            assert_eq!(again.message, frame.message);
        }
    }
});
