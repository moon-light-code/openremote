const INDEX_TABLE: [i8; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

const STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

#[derive(Copy, Clone, Debug, Default)]
struct AdpcmChannelState {
    predictor: i32,
    step_index: usize,
}

impl AdpcmChannelState {
    fn encode_sample(&mut self, sample: i16) -> u8 {
        let mut step = STEP_TABLE[self.step_index];
        let mut diff = sample as i32 - self.predictor;
        let mut nibble = 0u8;
        if diff < 0 {
            nibble = 8;
            diff = -diff;
        }

        let mut delta = step >> 3;
        if diff >= step {
            nibble |= 4;
            diff -= step;
            delta += step;
        }
        step >>= 1;
        if diff >= step {
            nibble |= 2;
            diff -= step;
            delta += step;
        }
        step >>= 1;
        if diff >= step {
            nibble |= 1;
            delta += step;
        }

        if (nibble & 8) != 0 {
            self.predictor -= delta;
        } else {
            self.predictor += delta;
        }
        self.predictor = self.predictor.clamp(-32768, 32767);
        let next_idx = (self.step_index as i32) + INDEX_TABLE[nibble as usize] as i32;
        self.step_index = next_idx.clamp(0, 88) as usize;
        nibble
    }

    fn decode_sample(&mut self, nibble: u8) -> i16 {
        let step = STEP_TABLE[self.step_index];
        let mut delta = step >> 3;
        if (nibble & 4) != 0 {
            delta += step;
        }
        if (nibble & 2) != 0 {
            delta += step >> 1;
        }
        if (nibble & 1) != 0 {
            delta += step >> 2;
        }
        if (nibble & 8) != 0 {
            self.predictor -= delta;
        } else {
            self.predictor += delta;
        }
        self.predictor = self.predictor.clamp(-32768, 32767);
        let next_idx = (self.step_index as i32) + INDEX_TABLE[(nibble & 0x0f) as usize] as i32;
        self.step_index = next_idx.clamp(0, 88) as usize;
        self.predictor as i16
    }
}

/// Converts normalized IEEE f32 PCM samples (`-1.0..1.0`) to signed 16-bit PCM.
pub fn pcm_f32_to_i16(samples: &[f32]) -> Vec<i16> {
    samples
        .iter()
        .map(|&s| (s.clamp(-1.0, 1.0) * 32767.0).round() as i16)
        .collect()
}

/// Pure-Rust stateful IMA-ADPCM packet encoder (~4x lossless-headered PCM compression).
#[derive(Debug, Default)]
pub struct ImaAdpcmEncoder;

impl ImaAdpcmEncoder {
    /// Encodes interleaved 16-bit PCM samples (`channels` = 1 or 2) into a self-contained packet.
    pub fn encode_packet(channels: u8, pcm: &[i16]) -> Vec<u8> {
        let ch = channels.clamp(1, 2) as usize;
        if pcm.len() < ch {
            return Vec::new();
        }
        let frames = pcm.len() / ch;
        let sample_count = frames - 1;
        let nibble_bytes = (sample_count * ch).div_ceil(2);
        let mut out = Vec::with_capacity(1 + ch * 3 + nibble_bytes);
        out.push(ch as u8);

        let mut states = [AdpcmChannelState::default(); 2];
        for (c, state) in states.iter_mut().take(ch).enumerate() {
            state.predictor = pcm[c] as i32;
            out.extend_from_slice(&pcm[c].to_le_bytes());
            out.push(state.step_index as u8);
        }

        let mut cur_byte = 0u8;
        let mut high = false;
        for f in 1..frames {
            for (c, state) in states.iter_mut().take(ch).enumerate() {
                let nib = state.encode_sample(pcm[f * ch + c]);
                if !high {
                    cur_byte = nib & 0x0f;
                    high = true;
                } else {
                    cur_byte |= (nib & 0x0f) << 4;
                    out.push(cur_byte);
                    cur_byte = 0;
                    high = false;
                }
            }
        }
        if high {
            out.push(cur_byte);
        }
        out
    }
}

/// Decodes a self-contained IMA-ADPCM packet back to interleaved `i16` PCM samples.
#[derive(Debug, Default)]
pub struct ImaAdpcmDecoder;

impl ImaAdpcmDecoder {
    pub fn decode_packet(packet: &[u8]) -> Option<(u8, Vec<i16>)> {
        if packet.is_empty() {
            return None;
        }
        let ch = packet[0] as usize;
        if ch != 1 && ch != 2 {
            return None;
        }
        let header_len = 1 + ch * 3;
        if packet.len() < header_len {
            return None;
        }

        let mut states = [AdpcmChannelState::default(); 2];
        let mut out = Vec::with_capacity(ch + (packet.len() - header_len) * 2);

        for (c, state) in states.iter_mut().take(ch).enumerate() {
            let base = 1 + c * 3;
            let pred = i16::from_le_bytes([packet[base], packet[base + 1]]);
            let step_idx = (packet[base + 2] as usize).min(88);
            state.predictor = pred as i32;
            state.step_index = step_idx;
            out.push(pred);
        }

        let payload = &packet[header_len..];
        let total_nibbles = payload.len() * 2;
        let mut nib_iter = payload
            .iter()
            .flat_map(|&b| [b & 0x0f, (b >> 4) & 0x0f])
            .take(total_nibbles);

        loop {
            if ch == 1 {
                let Some(n0) = nib_iter.next() else { break };
                out.push(states[0].decode_sample(n0));
            } else {
                let Some(n0) = nib_iter.next() else { break };
                let Some(n1) = nib_iter.next() else { break };
                out.push(states[0].decode_sample(n0));
                out.push(states[1].decode_sample(n1));
            }
        }

        Some((ch as u8, out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ima_adpcm_stereo_roundtrip_tracks_waveform() {
        let mut pcm = Vec::with_capacity(960);
        for i in 0..480 {
            let v = ((i as f32 * 0.035).sin() * 12000.0) as i16;
            pcm.push(v);
            pcm.push(-v);
        }
        let encoded = ImaAdpcmEncoder::encode_packet(2, &pcm);
        assert!(encoded.len() < pcm.len() * 2 / 3);

        let (ch, decoded) = ImaAdpcmDecoder::decode_packet(&encoded).unwrap();
        assert_eq!(ch, 2);
        assert_eq!(decoded.len(), pcm.len());
        let sum_err: u64 = pcm
            .iter()
            .zip(decoded.iter())
            .map(|(&a, &b)| (a as i32 - b as i32).unsigned_abs() as u64)
            .sum();
        let mean_err = sum_err / (pcm.len() as u64);
        assert!(mean_err < 450, "unexpected ADPCM distortion: {mean_err}");
    }
}
