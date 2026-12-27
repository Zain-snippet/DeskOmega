#![no_main]

use libfuzzer_sys::fuzz_target;
use networking::RelayPacket;

fuzz_target!(|data: &[u8]| {
    if let Ok(packet) = RelayPacket::decode(data) {
        // A decoded packet must be within the framing bounds and re-encode.
        assert!(packet.payload.len() <= networking::MAX_RELAY_PAYLOAD);
        let encoded = packet.encode().expect("decoded relay packet re-encodes");
        let again = RelayPacket::decode(&encoded).expect("re-encoded relay packet decodes");
        assert_eq!(again, packet);
    }
});
