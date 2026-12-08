use openremote_media::{pcm_f32_to_i16, ImaAdpcmEncoder};
use openremote_protocol::CodecKind;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum AudioQualityMode {
    Off,
    BalancedAdpcm,
    HighPcm,
}

impl AudioQualityMode {
    pub fn from_setting(s: &str) -> Self {
        match s {
            "Off" => Self::Off,
            "HighPcm" => Self::HighPcm,
            _ => Self::BalancedAdpcm,
        }
    }
}

pub fn encode_audio_packet(
    mode: AudioQualityMode,
    channels: u8,
    pcm: &[i16],
) -> Option<(CodecKind, Vec<u8>)> {
    if pcm.is_empty() || mode == AudioQualityMode::Off {
        return None;
    }
    // Skip pure digital silence to save P2P bandwidth.
    if pcm.iter().all(|&s| s.abs() < 4) {
        return None;
    }
    match mode {
        AudioQualityMode::Off => None,
        AudioQualityMode::BalancedAdpcm => {
            let bytes = ImaAdpcmEncoder::encode_packet(channels, pcm);
            if bytes.is_empty() {
                None
            } else {
                Some((CodecKind::ImaAdpcm, bytes))
            }
        }
        AudioQualityMode::HighPcm => {
            let mut out = Vec::with_capacity(pcm.len() * 2);
            for s in pcm {
                out.extend_from_slice(&s.to_le_bytes());
            }
            Some((CodecKind::PcmS16Le, out))
        }
    }
}

#[cfg(windows)]
pub struct WasapiLoopbackCapturer {
    audio_client: windows::Win32::Media::Audio::IAudioClient,
    capture_client: windows::Win32::Media::Audio::IAudioCaptureClient,
    pub sample_rate: u32,
    pub channels: u8,
    is_float: bool,
    bits_per_sample: u16,
}

#[cfg(windows)]
impl WasapiLoopbackCapturer {
    pub fn try_new() -> Result<Self, String> {
        use windows::Win32::Media::Audio::{
            eConsole, eRender, IAudioCaptureClient, IAudioClient, IMMDeviceEnumerator,
            MMDeviceEnumerator, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK,
        };
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_ALL, COINIT_MULTITHREADED,
        };

        // SAFETY: Initializes COM MTA and opens default render endpoint in WASAPI loopback mode.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let enumerator: IMMDeviceEnumerator =
                CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                    .map_err(|e| format!("MMDeviceEnumerator: {e}"))?;
            let device = enumerator
                .GetDefaultAudioEndpoint(eRender, eConsole)
                .map_err(|e| format!("GetDefaultAudioEndpoint: {e}"))?;
            let audio_client: IAudioClient = device
                .Activate(CLSCTX_ALL, None)
                .map_err(|e| format!("Activate IAudioClient: {e}"))?;

            let fmt_ptr = audio_client
                .GetMixFormat()
                .map_err(|e| format!("GetMixFormat: {e}"))?;
            let fmt = *fmt_ptr;
            let sample_rate = fmt.nSamplesPerSec;
            let channels = fmt.nChannels.clamp(1, 2) as u8;
            let bits = fmt.wBitsPerSample;
            // WAVE_FORMAT_IEEE_FLOAT = 3, WAVE_FORMAT_EXTENSIBLE = 0xFFFE
            let is_float = fmt.wFormatTag == 3 || (fmt.wFormatTag == 0xFFFE && bits == 32);

            let init_res = audio_client.Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_LOOPBACK,
                200_000,
                0,
                fmt_ptr,
                None,
            );
            CoTaskMemFree(Some(fmt_ptr.cast()));
            init_res.map_err(|e| format!("IAudioClient::Initialize loopback: {e}"))?;

            let capture_client: IAudioCaptureClient = audio_client
                .GetService()
                .map_err(|e| format!("GetService IAudioCaptureClient: {e}"))?;
            audio_client
                .Start()
                .map_err(|e| format!("IAudioClient::Start: {e}"))?;

            Ok(Self {
                audio_client,
                capture_client,
                sample_rate,
                channels,
                is_float,
                bits_per_sample: bits,
            })
        }
    }

    pub fn poll_pcm_i16(&self) -> Result<Option<Vec<i16>>, String> {
        let mut out = Vec::new();
        // SAFETY: Reads available WASAPI loopback packets and releases each packet buffer immediately.
        unsafe {
            loop {
                let packet_frames = self
                    .capture_client
                    .GetNextPacketSize()
                    .map_err(|e| format!("GetNextPacketSize: {e}"))?;
                if packet_frames == 0 {
                    break;
                }
                let mut data_ptr: *mut u8 = std::ptr::null_mut();
                let mut num_frames = 0u32;
                let mut flags = 0u32;
                self.capture_client
                    .GetBuffer(&mut data_ptr, &mut num_frames, &mut flags, None, None)
                    .map_err(|e| format!("GetBuffer: {e}"))?;

                let sample_count = (num_frames as usize) * (self.channels as usize);
                if (flags & 0x2) != 0 || data_ptr.is_null() {
                    // AUDCLNT_BUFFERFLAGS_SILENT
                    out.resize(out.len() + sample_count, 0);
                } else if self.is_float && self.bits_per_sample == 32 {
                    let fslice =
                        std::slice::from_raw_parts(data_ptr as *const f32, sample_count);
                    out.extend(pcm_f32_to_i16(fslice));
                } else if self.bits_per_sample == 16 {
                    let islice =
                        std::slice::from_raw_parts(data_ptr as *const i16, sample_count);
                    out.extend_from_slice(islice);
                }

                self.capture_client
                    .ReleaseBuffer(num_frames)
                    .map_err(|e| format!("ReleaseBuffer: {e}"))?;
            }
        }
        if out.is_empty() {
            Ok(None)
        } else {
            Ok(Some(out))
        }
    }
}

#[cfg(windows)]
impl Drop for WasapiLoopbackCapturer {
    fn drop(&mut self) {
        // SAFETY: Stops active loopback stream cleanly on thread shutdown.
        unsafe {
            let _ = self.audio_client.Stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_non_silent_audio_and_skips_silence() {
        let silence = vec![0i16; 960];
        assert!(encode_audio_packet(AudioQualityMode::BalancedAdpcm, 2, &silence).is_none());

        let tone: Vec<i16> = (0..480).map(|i| ((i * 500) % 20000) as i16).collect();
        let (codec, pkt) =
            encode_audio_packet(AudioQualityMode::BalancedAdpcm, 2, &tone).unwrap();
        assert_eq!(codec, CodecKind::ImaAdpcm);
        assert!(!pkt.is_empty());
    }
}
