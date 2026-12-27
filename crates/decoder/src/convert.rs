//! NV12 → BGRA conversion (BT.709 limited range) for decoded video frames.

/// Convert a decoded NV12 buffer to tightly packed BGRA8.
///
/// `nv12` must contain `luma_stride * height` luma bytes followed by
/// `chroma_stride * ceil(height/2)` interleaved UV bytes. Invalid/short input
/// returns `None` instead of panicking.
pub fn nv12_to_bgra(
    nv12: &[u8],
    width: u32,
    height: u32,
    luma_stride: usize,
    chroma_stride: usize,
) -> Option<Vec<u8>> {
    if width == 0 || height == 0 {
        return None;
    }
    let w = width as usize;
    let h = height as usize;
    if luma_stride < w || chroma_stride < w || chroma_stride % 2 != 0 {
        return None;
    }
    let chroma_h = (h + 1) / 2;
    let luma_len = luma_stride.checked_mul(h)?;
    let chroma_len = chroma_stride.checked_mul(chroma_h)?;
    let total = luma_len.checked_add(chroma_len)?;
    if nv12.len() < total {
        return None;
    }
    let y_plane = &nv12[..luma_len];
    let uv_plane = &nv12[luma_len..luma_len + chroma_len];
    let mut out = vec![0u8; w.checked_mul(h)?.checked_mul(4)?];
    for row in 0..h {
        let y_row = &y_plane[row * luma_stride..row * luma_stride + w];
        let uv_row = &uv_plane[(row / 2) * chroma_stride..(row / 2) * chroma_stride + w];
        let out_row = &mut out[row * w * 4..(row + 1) * w * 4];
        for col in 0..w {
            let c = (y_row[col] as i32 - 16).max(0) * 255;
            let y = (c + 109) / 219;
            let cb = uv_row[(col & !1)] as i32 - 128;
            let cr = uv_row[(col | 1)] as i32 - 128;
            // BT.709 limited-range inverse matrix (fixed point ×256).
            let r = (y * 256 + 403 * cr + 128) >> 8;
            let g = (y * 256 - 48 * cb - 120 * cr + 128) >> 8;
            let b = (y * 256 + 475 * cb + 128) >> 8;
            let px = &mut out_row[col * 4..col * 4 + 4];
            px[0] = b.clamp(0, 255) as u8;
            px[1] = g.clamp(0, 255) as u8;
            px[2] = r.clamp(0, 255) as u8;
            px[3] = 0xFF;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn black_white_and_red_reconstruct() {
        // 2x2 NV12: 4 luma bytes + interleaved U,V chroma pair.
        // Black: Y=16, UV=128.
        let nv12 = vec![16u8, 16, 16, 16, 128, 128];
        let bgra = nv12_to_bgra(&nv12, 2, 2, 2, 2).unwrap();
        assert_eq!(&bgra[0..4], &[0, 0, 0, 255]);
        assert_eq!(&bgra[12..16], &[0, 0, 0, 255]);
        // White: Y=235, UV=128.
        let nv12 = vec![235u8, 235, 235, 235, 128, 128];
        let bgra = nv12_to_bgra(&nv12, 2, 2, 2, 2).unwrap();
        assert!(bgra[0] >= 254 && bgra[1] >= 254 && bgra[2] >= 254);
        // Pure-ish red: Y=63, Cb(U)=102, Cr(V)=240.
        let nv12 = vec![63u8, 63, 63, 63, 102, 240];
        let bgra = nv12_to_bgra(&nv12, 2, 2, 2, 2).unwrap();
        assert!(bgra[2] > 200 && bgra[1] < 60 && bgra[0] < 60);
    }

    #[test]
    fn rejects_short_or_invalid_buffers() {
        assert!(nv12_to_bgra(&[], 2, 2, 2, 2).is_none());
        // 2x2 NV12 needs 4 luma + 2 chroma = 6 bytes.
        assert!(nv12_to_bgra(&vec![0u8; 5], 2, 2, 2, 2).is_none());
        assert!(nv12_to_bgra(&vec![0u8; 12], 2, 2, 1, 2).is_none());
        assert!(nv12_to_bgra(&vec![0u8; 12], 2, 2, 2, 3).is_none());
        assert!(nv12_to_bgra(&vec![0u8; 12], 0, 2, 2, 2).is_none());
    }

    #[test]
    fn honors_strides() {
        // Width 2, height 2 with luma stride 4 and chroma stride 4.
        let mut nv12 = vec![0u8; 4 * 2 + 4];
        nv12[0] = 16;
        nv12[1] = 16;
        nv12[4] = 16;
        nv12[5] = 16;
        nv12[8..12].copy_from_slice(&[128, 128, 128, 128]);
        let bgra = nv12_to_bgra(&nv12, 2, 2, 4, 4).unwrap();
        assert_eq!(bgra.len(), 16);
        assert_eq!(&bgra[0..4], &[0, 0, 0, 255]);
        assert_eq!(&bgra[12..16], &[0, 0, 0, 255]);
    }
}
