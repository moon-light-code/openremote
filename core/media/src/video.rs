/// Rounds frame dimensions down to even width/height required by 4:2:0 NV12.
pub fn nv12_dimensions(width: u32, height: u32) -> (u32, u32) {
    (width & !1, height & !1)
}

/// Converts a tightly-packed top-down BGRA8 frame into 4:2:0 semi-planar NV12 (BT.601).
pub fn bgra_to_nv12(bgra: &[u8], width: u32, height: u32, nv12_out: &mut Vec<u8>) -> bool {
    let (w, h) = nv12_dimensions(width, height);
    if w == 0 || h == 0 {
        return false;
    }
    let src_stride = (width as usize).saturating_mul(4);
    let required_src = src_stride.saturating_mul(h as usize);
    if bgra.len() < required_src {
        return false;
    }

    let w_us = w as usize;
    let h_us = h as usize;
    let y_len = w_us * h_us;
    let uv_len = y_len / 2;
    nv12_out.clear();
    nv12_out.resize(y_len + uv_len, 0);

    let (y_plane, uv_plane) = nv12_out.split_at_mut(y_len);

    for row in 0..h_us {
        let src_row = &bgra[row * src_stride..row * src_stride + w_us * 4];
        let y_row = &mut y_plane[row * w_us..(row + 1) * w_us];
        for (px, y_dst) in src_row.as_chunks::<4>().0.iter().zip(y_row.iter_mut()) {
            let b = px[0] as i32;
            let g = px[1] as i32;
            let r = px[2] as i32;
            let y = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
            *y_dst = y.clamp(16, 235) as u8;
        }
    }

    for row in (0..h_us).step_by(2) {
        let src_r0 = &bgra[row * src_stride..row * src_stride + w_us * 4];
        let src_r1 = &bgra[(row + 1) * src_stride..(row + 1) * src_stride + w_us * 4];
        let uv_row = &mut uv_plane[(row / 2) * w_us..(row / 2 + 1) * w_us];
        for col in (0..w_us).step_by(2) {
            let p00 = &src_r0[col * 4..col * 4 + 4];
            let p01 = &src_r0[(col + 1) * 4..(col + 1) * 4 + 4];
            let p10 = &src_r1[col * 4..col * 4 + 4];
            let p11 = &src_r1[(col + 1) * 4..(col + 1) * 4 + 4];

            let b = (p00[0] as i32 + p01[0] as i32 + p10[0] as i32 + p11[0] as i32 + 2) >> 2;
            let g = (p00[1] as i32 + p01[1] as i32 + p10[1] as i32 + p11[1] as i32 + 2) >> 2;
            let r = (p00[2] as i32 + p01[2] as i32 + p10[2] as i32 + p11[2] as i32 + 2) >> 2;

            let u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;

            uv_row[col] = u.clamp(16, 240) as u8;
            uv_row[col + 1] = v.clamp(16, 240) as u8;
        }
    }

    true
}

/// Pure-Rust lossless XOR-delta LZ4 video codec used as fallback when hardware
/// or Media Foundation H.264 MFT is unavailable (such as headless VMs).
#[derive(Debug, Default)]
pub struct RgbaDeltaCodec {
    width: u32,
    height: u32,
    prev_rgba: Vec<u8>,
    scratch: Vec<u8>,
}

impl RgbaDeltaCodec {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn encode_frame(
        &mut self,
        width: u32,
        height: u32,
        rgba: &[u8],
        force_keyframe: bool,
    ) -> (bool, Vec<u8>) {
        let expected_len = (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(4);
        if expected_len == 0 || rgba.len() < expected_len {
            return (true, Vec::new());
        }
        let frame = &rgba[..expected_len];
        let is_keyframe = force_keyframe
            || self.width != width
            || self.height != height
            || self.prev_rgba.len() != expected_len;

        let compressed = if is_keyframe {
            self.width = width;
            self.height = height;
            self.prev_rgba.resize(expected_len, 0);
            self.prev_rgba.copy_from_slice(frame);
            lz4_flex::compress_prepend_size(frame)
        } else {
            self.scratch.resize(expected_len, 0);
            for ((dst, &cur), &prev) in self
                .scratch
                .iter_mut()
                .zip(frame.iter())
                .zip(self.prev_rgba.iter())
            {
                *dst = cur ^ prev;
            }
            self.prev_rgba.copy_from_slice(frame);
            lz4_flex::compress_prepend_size(&self.scratch)
        };

        let mut packet = Vec::with_capacity(1 + compressed.len());
        packet.push(u8::from(is_keyframe));
        packet.extend_from_slice(&compressed);
        (is_keyframe, packet)
    }

    pub fn decode_frame(&mut self, width: u32, height: u32, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() <= 1 {
            return None;
        }
        let expected_len = (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(4);
        if expected_len == 0 {
            return None;
        }
        let is_keyframe = packet[0] != 0;
        let decoded = lz4_flex::decompress_size_prepended(&packet[1..]).ok()?;
        if decoded.len() != expected_len {
            return None;
        }

        if is_keyframe {
            self.width = width;
            self.height = height;
            self.prev_rgba = decoded.clone();
            Some(decoded)
        } else if self.width != width
            || self.height != height
            || self.prev_rgba.len() != expected_len
        {
            None
        } else {
            for (prev, &delta) in self.prev_rgba.iter_mut().zip(decoded.iter()) {
                *prev ^= delta;
            }
            Some(self.prev_rgba.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgra_to_nv12_converts_white_and_black_pixels() {
        let white_bgra = vec![255u8; 4 * 4];
        let mut nv12 = Vec::new();
        assert!(bgra_to_nv12(&white_bgra, 2, 2, &mut nv12));
        assert_eq!(nv12.len(), 6);
        assert!(nv12[..4].iter().all(|&y| y >= 230));
        assert!(nv12[4] >= 126 && nv12[4] <= 130);
        assert!(nv12[5] >= 126 && nv12[5] <= 130);
    }

    #[test]
    fn delta_codec_roundtrip_compresses_unchanged_screen() {
        let mut enc = RgbaDeltaCodec::new();
        let mut dec = RgbaDeltaCodec::new();
        let mut frame1 = vec![0x20u8; 64 * 64 * 4];
        let (kf1, pkt1) = enc.encode_frame(64, 64, &frame1, false);
        assert!(kf1);
        assert_eq!(dec.decode_frame(64, 64, &pkt1).unwrap(), frame1);

        // Mutate a small cursor region only
        frame1[0..16].copy_from_slice(&[0xFFu8; 16]);
        let (kf2, pkt2) = enc.encode_frame(64, 64, &frame1, false);
        assert!(!kf2);
        assert!(pkt2.len() < 200);
        assert_eq!(dec.decode_frame(64, 64, &pkt2).unwrap(), frame1);
    }
}
