//! DeskOmega decoder: Media Foundation decoder MFT (H.264 / HEVC) that
//! converts decoded NV12 frames to tightly packed BGRA8 for the viewer.

pub mod convert;
pub mod mf;

pub use convert::nv12_to_bgra;
pub use mf::{probe_decoders, DecodedFrame, DecoderError, DecoderProbe, MfVideoDecoder};

#[cfg(test)]
mod tests {
    use super::*;
    use encoder::{Codec, MftEncoder, RawFrame, VideoEncoder};

    fn gradient_bgra(width: u32, height: u32, shift: u8) -> Vec<u8> {
        let mut data = Vec::with_capacity((width * height * 4) as usize);
        for y in 0..height {
            for x in 0..width {
                data.push(((x + shift as u32) & 0xFF) as u8);
                data.push(((y + shift as u32) & 0xFF) as u8);
                data.push(((x ^ y) & 0xFF) as u8);
                data.push(0xFF);
            }
        }
        data
    }

    #[test]
    fn probes_registered_decoder_mfts() {
        let probes = probe_decoders();
        assert_eq!(probes.len(), 2);
        for p in &probes {
            eprintln!("decoder probe {}: {:?}", p.codec.as_str(), p.decoders);
        }
    }

    fn live_roundtrip(codec: Codec) {
        let mut enc = match MftEncoder::new(codec) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("SKIP {} encode: {e}", codec.as_str());
                return;
            }
        };
        let mut dec = match MfVideoDecoder::new(codec) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("SKIP {} decode: {e}", codec.as_str());
                return;
            }
        };
        run_roundtrip(codec, &mut enc, &mut dec);
    }

    fn run_roundtrip(codec: Codec, enc: &mut MftEncoder, dec: &mut MfVideoDecoder) {
        eprintln!(
            "live {} pipeline: encoder='{}' hw={} | decoder='{}' hw={}",
            codec.as_str(),
            enc.mft_name(),
            enc.is_hardware(),
            dec.mft_name(),
            dec.is_hardware()
        );
        let w = 320u32;
        let h = 240u32;
        let mut decoded_total = 0usize;
        let mut first_out_dims = None;
        for i in 0..6u8 {
            let frame = RawFrame::bgra8(
                w,
                h,
                1_000_000 + i as u64 * 33_333,
                gradient_bgra(w, h, i * 35),
            );
            let out = enc.encode(&frame, false).expect("encode");
            assert!(!out.data.is_empty());
            eprintln!(
                "enc frame {i}: {} bytes key={} first={:02X?}",
                out.data.len(),
                out.is_keyframe,
                &out.data[..out.data.len().min(24)]
            );
            if i == 0 {
                dec.configure(out.width, out.height)
                    .expect("decoder configure");
            }
            let frames = dec
                .decode_with_keyframe(&out.data, out.timestamp_us, out.is_keyframe)
                .unwrap_or_else(|e| {
                    panic!(
                        "{} decode of frame {i} ({} bytes, key={}) failed on '{}': {e}",
                        codec.as_str(),
                        out.data.len(),
                        out.is_keyframe,
                        dec.mft_name()
                    )
                });
            for f in frames {
                assert_eq!(f.width, w);
                assert_eq!(f.height, h);
                assert_eq!(f.bgra.len(), (w * h * 4) as usize);
                assert_eq!(f.stride, w * 4);
                assert!(f.bgra.as_chunks::<4>().0.iter().any(|px| px[3] == 0xFF));
                // Real picture content must not be a single flat color.
                let first = &f.bgra[0..3];
                assert!(
                    f.bgra
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .any(|px| &px[0..3] != first),
                    "decoded frame is flat"
                );
                decoded_total += 1;
                first_out_dims = Some((f.width, f.height));
                eprintln!(
                    "decoded frame ts_us={} {}x{} bytes={}",
                    f.timestamp_us,
                    f.width,
                    f.height,
                    f.bgra.len()
                );
            }
        }
        assert!(
            decoded_total >= 3,
            "expected several decoded frames from {} pipeline, got {decoded_total}",
            codec.as_str()
        );
        assert_eq!(first_out_dims, Some((w, h)));
        let probes: Vec<String> = probe_decoders()
            .into_iter()
            .map(|p| format!("{}={:?}", p.codec.as_str(), p.decoders))
            .collect();
        eprintln!("decoder probes: {}", probes.join(" | "));
    }

    #[test]
    fn live_h264_encode_decode_roundtrip() {
        live_roundtrip(Codec::H264);
    }

    #[test]
    fn live_software_h264_encode_decode_roundtrip() {
        let mut enc = match MftEncoder::new_software(Codec::H264) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("SKIP software H.264 encode: {e}");
                return;
            }
        };
        let mut dec = match MfVideoDecoder::new(Codec::H264) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("SKIP H.264 decode: {e}");
                return;
            }
        };
        run_roundtrip(Codec::H264, &mut enc, &mut dec);
    }

    #[test]
    fn live_hevc_encode_decode_roundtrip_if_available() {
        match MfVideoDecoder::new(Codec::Hevc) {
            Ok(_) => live_roundtrip(Codec::Hevc),
            Err(e) => eprintln!("SKIP HEVC live roundtrip (no HEVC decoder on this host): {e}"),
        }
    }
}
