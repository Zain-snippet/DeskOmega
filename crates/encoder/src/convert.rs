//! Colour-space conversion from packed BGRA8 desktop frames into planar
//! NV12 buffers accepted by Media Foundation video encoders.
//!
//! Uses limited-range BT.709 coefficients (the standard for HD video) with
//! 2x2 chroma down-sampling, and pads odd dimensions up to 16-pixel
//! alignment so hardware MFTs accept the media type.

/// Round a dimension up to a 16-pixel macroblock alignment (at least 16).
pub fn align16(v: u32) -> u32 {
    if v == 0 {
        16
    } else {
        (v + 15) & !15
    }
}

/// Round a dimension up to even (required by NV12 chroma sub-sampling).
pub fn align2(v: u32) -> u32 {
    if v == 0 {
        2
    } else {
        (v + 1) & !1
    }
}

/// Tightly packed NV12 frame: `width * height` luma bytes followed by
/// `width * height / 2` interleaved U/V bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nv12Frame {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

/// Convert tightly packed/strided BGRA8 to NV12, padding to the requested
/// (even) output dimensions. Pixels outside the source are zero-padded
/// (black in limited-range YUV).
pub fn bgra_to_nv12(
    src: &[u8],
    width: u32,
    height: u32,
    src_stride: u32,
    out_width: u32,
    out_height: u32,
) -> Result<Nv12Frame, String> {
    if width == 0 || height == 0 {
        return Err("BGRA frame has zero dimensions".into());
    }
    if out_width < align2(width) || out_height < align2(height) {
        return Err(format!(
            "NV12 output {}x{} smaller than aligned source {}x{}",
            out_width,
            out_height,
            align2(width),
            align2(height)
        ));
    }
    if !out_width.is_multiple_of(2) || !out_height.is_multiple_of(2) {
        return Err(format!(
            "NV12 output dimensions must be even, got {}x{}",
            out_width, out_height
        ));
    }
    let stride = if src_stride == 0 {
        width * 4
    } else {
        src_stride
    } as usize;
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| "BGRA row byte overflow".to_string())?;
    if stride < row_bytes {
        return Err(format!(
            "BGRA stride {stride} smaller than row bytes {row_bytes}"
        ));
    }
    let needed = stride
        .checked_mul(height as usize)
        .ok_or_else(|| "BGRA buffer size overflow".to_string())?;
    if src.len() < needed {
        return Err(format!(
            "BGRA buffer too short: {} bytes, need {needed}",
            src.len()
        ));
    }

    let ow = out_width as usize;
    let oh = out_height as usize;
    let y_len = ow
        .checked_mul(oh)
        .ok_or_else(|| "NV12 luma size overflow".to_string())?;
    let chroma_len = y_len / 2;
    let mut out = vec![0u8; y_len + chroma_len];

    // NV12 limited-range default for padded pixels: Y=16, U=V=128.
    out[..y_len].fill(16);
    out[y_len..].fill(128);

    let w = width as usize;
    let h = height as usize;

    // Luma: BT.709 limited range.
    // Y = 16 + (47*R + 157*G + 16*B + 128) >> 8
    for y in 0..h {
        let src_row = &src[y * stride..y * stride + row_bytes];
        let dst_row = &mut out[y * ow..y * ow + w];
        for x in 0..w {
            let b = src_row[x * 4] as i32;
            let g = src_row[x * 4 + 1] as i32;
            let r = src_row[x * 4 + 2] as i32;
            let yv = ((47 * r + 157 * g + 16 * b + 128) >> 8) + 16;
            dst_row[x] = yv.clamp(0, 255) as u8;
        }
    }

    // Chroma: average each 2x2 BGRA block (edge-clamped when odd).
    // U = 128 + ((-26*R - 86*G + 112*B + 128) >> 8)
    // V = 128 + ((112*R - 102*G - 10*B + 128) >> 8)
    let uv_base = y_len;
    let cw = ow / 2;
    for cy in 0..(oh / 2) {
        for cx in 0..cw {
            let mut r_sum = 0i32;
            let mut g_sum = 0i32;
            let mut b_sum = 0i32;
            let mut count = 0i32;
            for dy in 0..2 {
                let py = (cy * 2 + dy).min(h - 1);
                let row = &src[py * stride..py * stride + row_bytes];
                for dx in 0..2 {
                    let px = (cx * 2 + dx).min(w - 1);
                    b_sum += row[px * 4] as i32;
                    g_sum += row[px * 4 + 1] as i32;
                    r_sum += row[px * 4 + 2] as i32;
                    count += 1;
                }
            }
            let r = (r_sum + count / 2) / count;
            let g = (g_sum + count / 2) / count;
            let b = (b_sum + count / 2) / count;
            let u = 128 + ((-26 * r - 86 * g + 112 * b + 128) >> 8);
            let v = 128 + ((112 * r - 102 * g - 10 * b + 128) >> 8);
            let off = uv_base + cy * ow + cx * 2;
            out[off] = u.clamp(0, 255) as u8;
            out[off + 1] = v.clamp(0, 255) as u8;
        }
    }

    Ok(Nv12Frame {
        width: out_width,
        height: out_height,
        data: out,
    })
}

/// Repack an NV12 source (possibly strided, possibly smaller than the padded
/// output) into a tightly packed NV12 buffer of `out_width x out_height`.
pub fn repack_nv12(
    src: &[u8],
    width: u32,
    height: u32,
    src_stride: u32,
    out_width: u32,
    out_height: u32,
) -> Result<Nv12Frame, String> {
    if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
        return Err(format!(
            "NV12 source must have non-zero even dimensions, got {width}x{height}"
        ));
    }
    if out_width < width
        || out_height < height
        || !out_width.is_multiple_of(2)
        || !out_height.is_multiple_of(2)
    {
        return Err(format!(
            "invalid NV12 output dimensions {out_width}x{out_height} for source {width}x{height}"
        ));
    }
    let stride = if src_stride == 0 { width } else { src_stride };
    if stride < width || stride % 2 != 0 {
        return Err(format!(
            "NV12 stride {stride} must be even and >= width {width}"
        ));
    }
    let stride = stride as usize;
    let y_bytes = stride
        .checked_mul(height as usize)
        .ok_or_else(|| "NV12 luma plane size overflow".to_string())?;
    let uv_bytes = stride
        .checked_mul((height / 2) as usize)
        .ok_or_else(|| "NV12 chroma plane size overflow".to_string())?;
    let needed = y_bytes
        .checked_add(uv_bytes)
        .ok_or_else(|| "NV12 buffer size overflow".to_string())?;
    if src.len() < needed {
        return Err(format!(
            "NV12 buffer too short: {} bytes, need {needed}",
            src.len()
        ));
    }
    if width == out_width && height == out_height && stride == width as usize {
        // Already tightly packed with matching dimensions.
        return Ok(Nv12Frame {
            width,
            height,
            data: src[..needed].to_vec(),
        });
    }

    let ow = out_width as usize;
    let oh = out_height as usize;
    let y_len = ow * oh;
    let mut out = vec![0u8; y_len + y_len / 2];
    out[..y_len].fill(16);
    out[y_len..].fill(128);
    let w = width as usize;
    let h = height as usize;
    for y in 0..h {
        let s = y * stride;
        let d = y * ow;
        out[d..d + w].copy_from_slice(&src[s..s + w]);
    }
    let uv_base = y_len;
    let src_uv = y_bytes;
    for cy in 0..(h / 2) {
        let s = src_uv + cy * stride;
        let d = uv_base + cy * ow;
        out[d..d + w].copy_from_slice(&src[s..s + w]);
    }
    Ok(Nv12Frame {
        width: out_width,
        height: out_height,
        data: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid_bgra(width: u32, height: u32, b: u8, g: u8, r: u8) -> Vec<u8> {
        let mut v = Vec::with_capacity((width * height * 4) as usize);
        for _ in 0..(width * height) {
            v.extend_from_slice(&[b, g, r, 0xFF]);
        }
        v
    }

    #[test]
    fn alignment_helpers() {
        assert_eq!(align16(0), 16);
        assert_eq!(align16(1), 16);
        assert_eq!(align16(16), 16);
        assert_eq!(align16(17), 32);
        assert_eq!(align16(1536), 1536);
        assert_eq!(align16(864), 864);
        assert_eq!(align2(0), 2);
        assert_eq!(align2(1), 2);
        assert_eq!(align2(3), 4);
    }

    #[test]
    fn black_and_white_map_to_limited_range_endpoints() {
        let black = solid_bgra(4, 4, 0, 0, 0);
        let nv = bgra_to_nv12(&black, 4, 4, 16, 4, 4).unwrap();
        assert_eq!(nv.data.len(), 4 * 4 * 3 / 2);
        assert!(nv.data[..16].iter().all(|&y| y == 16));
        assert!(nv.data[16..].iter().all(|&c| c == 128));

        let white = solid_bgra(4, 4, 255, 255, 255);
        let nv = bgra_to_nv12(&white, 4, 4, 16, 4, 4).unwrap();
        for &y in &nv.data[..16] {
            assert!((234..=235).contains(&y), "white luma {y}");
        }
        assert!(nv.data[16..].iter().all(|&c| (128..=129).contains(&c)));
    }

    #[test]
    fn red_green_blue_chroma_signs() {
        // Pure red: V should be high (>128), U slightly below 128.
        let red = solid_bgra(4, 4, 0, 0, 255);
        let nv = bgra_to_nv12(&red, 4, 4, 16, 4, 4).unwrap();
        let u = nv.data[16];
        let v = nv.data[17];
        assert!(v > 200, "red V={v}");
        assert!(u < 128, "red U={u}");
        // Pure blue: U should be high, V below 128.
        let blue = solid_bgra(4, 4, 255, 0, 0);
        let nv = bgra_to_nv12(&blue, 4, 4, 16, 4, 4).unwrap();
        assert!(nv.data[16] > 200, "blue U={}", nv.data[16]);
        assert!(nv.data[17] < 128, "blue V={}", nv.data[17]);
    }

    #[test]
    fn padding_and_stride_are_honored() {
        // 3x2 BGRA in a 6x2 padded NV12 output with a 16-byte source stride.
        let mut src = vec![0u8; 2 * 16];
        for px in 0..3 {
            src[px * 4 + 2] = 255; // red in row 0
        }
        let nv = bgra_to_nv12(&src, 3, 2, 16, 6, 2).unwrap();
        assert_eq!(nv.width, 6);
        assert_eq!(nv.height, 2);
        assert_eq!(nv.data.len(), 6 * 2 * 3 / 2);
        // Column 3..5 in both rows are padded to Y=16.
        for y in 0..2 {
            assert_eq!(nv.data[y * 6 + 4], 16);
            assert_eq!(nv.data[y * 6 + 5], 16);
        }
    }

    #[test]
    fn short_buffer_rejected() {
        let err = bgra_to_nv12(&[0u8; 4], 4, 4, 16, 4, 4).unwrap_err();
        assert!(err.contains("too short"), "{err}");
    }

    #[test]
    fn repack_nv12_copies_strided_rows() {
        let w = 4u32;
        let h = 2u32;
        let stride = 8usize;
        let mut src = vec![0u8; stride * h as usize * 3 / 2];
        for i in 0..w as usize * h as usize {
            let y = i / w as usize;
            let x = i % w as usize;
            src[y * stride + x] = 100 + x as u8;
        }
        for cy in 0..(h / 2) as usize {
            for i in 0..w as usize {
                src[stride * h as usize + cy * stride + i] = 50 + i as u8;
            }
        }
        let out = repack_nv12(&src, w, h, stride as u32, 8, 4).unwrap();
        assert_eq!(out.data.len(), 8 * 4 * 3 / 2);
        assert_eq!(&out.data[0..4], &[100, 101, 102, 103]);
        assert_eq!(&out.data[8..12], &[100, 101, 102, 103]);
        // Padded columns are Y=16 / chroma=128.
        assert_eq!(out.data[4], 16);
        assert_eq!(out.data[8 * 4 + 4], 128);
    }
}
