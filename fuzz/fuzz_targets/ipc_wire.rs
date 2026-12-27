#![no_main]

use ipc::wire::{decode_request, decode_response, encode_request, encode_response, Reader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let input = if data.len() > 8192 {
        &data[..8192]
    } else {
        data
    };
    if let Ok(req) = decode_request(input) {
        let encoded = encode_request(req.op, req.request_id, &req.payload)
            .expect("decoded request re-encodes");
        let again = decode_request(&encoded).expect("re-encoded request decodes");
        assert_eq!(again, req);
    }
    if let Ok(resp) = decode_response(input) {
        let encoded = encode_response(resp.status, resp.request_id, &resp.payload)
            .expect("decoded response re-encodes");
        let again = decode_response(&encoded).expect("re-encoded response decodes");
        assert_eq!(again, resp);
    }
    // Exercise the bounded primitive reader over arbitrary bytes.
    let mut r = Reader::new(input);
    let _ = r.u8();
    let _ = r.bool();
    let _ = r.u16();
    let _ = r.u32();
    let _ = r.u64();
    let _ = r.string();
    let _ = r.finish();
    let mut w = ipc::wire::Writer::new();
    if w.string(&String::from_utf8_lossy(input)) {
        let bytes = w.into_vec();
        let mut r2 = Reader::new(&bytes);
        let _ = r2.string();
        let _ = r2.finish();
    }
});
