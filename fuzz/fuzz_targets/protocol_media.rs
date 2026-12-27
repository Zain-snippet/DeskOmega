#![no_main]

use libfuzzer_sys::fuzz_target;
use networking::VideoReassembler;
use protocol::{
    decode_audio_datagram, decode_video_datagram, encode_audio_datagram, MAX_MEDIA_DATAGRAM,
};

fuzz_target!(|data: &[u8]| {
    // Cap the input before decoders see it (they enforce this too, but keeps
    // the harness from spending time on huge libFuzzer buffers).
    let input = if data.len() > MAX_MEDIA_DATAGRAM + 64 {
        &data[..MAX_MEDIA_DATAGRAM + 64]
    } else {
        data
    };
    if let Ok(audio) = decode_audio_datagram(input) {
        if let Ok(bytes) = encode_audio_datagram(
            audio.session_epoch,
            audio.header.seq,
            audio.header.timestamp_us,
            &audio.payload,
        ) {
            let again = decode_audio_datagram(&bytes).expect("re-encoded audio datagram");
            assert_eq!(again, audio);
        }
    }
    if let Ok(video) = decode_video_datagram(input) {
        let mut reassembler = VideoReassembler::new();
        let _ = reassembler.push(video.header, &video.payload);
        let _ = reassembler.buffered_bytes();
        let _ = reassembler.completed();
    }
});
