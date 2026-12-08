use openremote_media::{bgra_to_nv12, nv12_dimensions, RgbaDeltaCodec};
use openremote_protocol::CodecKind;

pub fn bgra_to_rgba_inplace(buf: &mut [u8]) {
    for px in buf.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }
}

#[cfg(windows)]
pub struct MfH264Encoder {
    mft: windows::Win32::Media::MediaFoundation::IMFTransform,
    width: u32,
    height: u32,
    fps: u8,
    bitrate_bps: u32,
    timestamp_100ns: i64,
    nv12_scratch: Vec<u8>,
}

#[cfg(windows)]
impl MfH264Encoder {
    pub fn try_new(width: u32, height: u32, fps: u8, bitrate_kbps: u32) -> Result<Self, String> {
        use windows::Win32::Media::MediaFoundation::{
            CLSID_CMSH264EncoderMFT, IMFMediaType, IMFTransform, MFCreateMediaType, MFStartup,
            MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive, MFMediaType_Video,
            MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
            MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
            MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE, MFSTARTUP_NOSOCKET, MF_VERSION,
        };
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
        };

        let (w, h) = nv12_dimensions(width, height);
        if w < 16 || h < 16 {
            return Err("frame dimensions too small for H.264 MFT".into());
        }
        let bitrate_bps = bitrate_kbps.saturating_mul(1000).max(200_000);
        let fps_u32 = fps.max(1) as u32;

        // SAFETY: Initializes COM MTA + Media Foundation platform and configures inbox H.264 MFT.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET)
                .map_err(|e| format!("MFStartup failed: {e}"))?;

            let mft: IMFTransform =
                CoCreateInstance(&CLSID_CMSH264EncoderMFT, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("H.264 MFT instantiation failed: {e}"))?;

            let out_type: IMFMediaType =
                MFCreateMediaType().map_err(|e| format!("MFCreateMediaType out: {e}"))?;
            out_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(|e| format!("SetGUID major out: {e}"))?;
            out_type
                .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                .map_err(|e| format!("SetGUID sub H264: {e}"))?;
            out_type
                .SetUINT32(&MF_MT_AVG_BITRATE, bitrate_bps)
                .map_err(|e| format!("SetUINT32 bitrate: {e}"))?;
            out_type
                .SetUINT32(
                    &MF_MT_INTERLACE_MODE,
                    MFVideoInterlace_Progressive.0 as u32,
                )
                .map_err(|e| format!("SetUINT32 interlace: {e}"))?;
            out_type
                .SetUINT64(&MF_MT_FRAME_SIZE, ((w as u64) << 32) | (h as u64))
                .map_err(|e| format!("SetUINT64 frame size: {e}"))?;
            out_type
                .SetUINT64(&MF_MT_FRAME_RATE, ((fps_u32 as u64) << 32) | 1)
                .map_err(|e| format!("SetUINT64 fps: {e}"))?;
            // Baseline Profile = 66 for universal WebCodecs + Android MediaCodec compatibility
            let _ = out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, 66);

            mft.SetOutputType(0, &out_type, 0)
                .map_err(|e| format!("SetOutputType H.264 failed: {e}"))?;

            let in_type: IMFMediaType =
                MFCreateMediaType().map_err(|e| format!("MFCreateMediaType in: {e}"))?;
            in_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(|e| format!("SetGUID major in: {e}"))?;
            in_type
                .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)
                .map_err(|e| format!("SetGUID sub NV12: {e}"))?;
            in_type
                .SetUINT32(
                    &MF_MT_INTERLACE_MODE,
                    MFVideoInterlace_Progressive.0 as u32,
                )
                .map_err(|e| format!("SetUINT32 interlace in: {e}"))?;
            in_type
                .SetUINT64(&MF_MT_FRAME_SIZE, ((w as u64) << 32) | (h as u64))
                .map_err(|e| format!("SetUINT64 size in: {e}"))?;
            in_type
                .SetUINT64(&MF_MT_FRAME_RATE, ((fps_u32 as u64) << 32) | 1)
                .map_err(|e| format!("SetUINT64 fps in: {e}"))?;

            mft.SetInputType(0, &in_type, 0)
                .map_err(|e| format!("SetInputType NV12 failed: {e}"))?;

            mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .map_err(|e| format!("BEGIN_STREAMING: {e}"))?;
            mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                .map_err(|e| format!("START_OF_STREAM: {e}"))?;

            Ok(Self {
                mft,
                width: w,
                height: h,
                fps: fps.max(1),
                bitrate_bps,
                timestamp_100ns: 0,
                nv12_scratch: Vec::with_capacity((w as usize) * (h as usize) * 3 / 2),
            })
        }
    }

    pub fn encode_bgra(&mut self, bgra: &[u8]) -> Result<Option<(bool, Vec<u8>)>, String> {
        use std::mem::ManuallyDrop;
        use windows::Win32::Media::MediaFoundation::{
            MFCreateMemoryBuffer, MFCreateSample, MF_E_TRANSFORM_NEED_MORE_INPUT,
            MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
        };

        if !bgra_to_nv12(bgra, self.width, self.height, &mut self.nv12_scratch) {
            return Err("bgra_to_nv12 buffer mismatch".into());
        }

        let duration_100ns = 10_000_000i64 / (self.fps as i64);

        // SAFETY: Creates Media Foundation sample/buffer, locks buffer bytes safely, passes to
        // synchronous H.264 MFT, and drains Annex-B encoded NAL output.
        unsafe {
            let sample = MFCreateSample().map_err(|e| format!("MFCreateSample: {e}"))?;
            let buffer = MFCreateMemoryBuffer(self.nv12_scratch.len() as u32)
                .map_err(|e| format!("MFCreateMemoryBuffer: {e}"))?;

            let mut dst_ptr: *mut u8 = std::ptr::null_mut();
            let mut max_len: u32 = 0;
            buffer
                .Lock(&mut dst_ptr, Some(&mut max_len), None)
                .map_err(|e| format!("IMFMediaBuffer::Lock: {e}"))?;
            if (max_len as usize) < self.nv12_scratch.len() {
                let _ = buffer.Unlock();
                return Err("MFT buffer too small".into());
            }
            std::ptr::copy_nonoverlapping(
                self.nv12_scratch.as_ptr(),
                dst_ptr,
                self.nv12_scratch.len(),
            );
            let _ = buffer.Unlock();
            buffer
                .SetCurrentLength(self.nv12_scratch.len() as u32)
                .map_err(|e| format!("SetCurrentLength: {e}"))?;
            sample
                .AddBuffer(&buffer)
                .map_err(|e| format!("AddBuffer: {e}"))?;
            let _ = sample.SetSampleTime(self.timestamp_100ns);
            let _ = sample.SetSampleDuration(duration_100ns);
            self.timestamp_100ns += duration_100ns;

            self.mft
                .ProcessInput(0, &sample, 0)
                .map_err(|e| format!("ProcessInput: {e}"))?;

            let out_info = self
                .mft
                .GetOutputStreamInfo(0)
                .map_err(|e| format!("GetOutputStreamInfo: {e}"))?;
            let alloc_sample =
                (out_info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32) == 0;
            let out_sample = if alloc_sample {
                let s = MFCreateSample().map_err(|e| format!("out MFCreateSample: {e}"))?;
                let b = MFCreateMemoryBuffer(out_info.cbSize.max(512 * 1024))
                    .map_err(|e| format!("out MFCreateMemoryBuffer: {e}"))?;
                s.AddBuffer(&b)
                    .map_err(|e| format!("out AddBuffer: {e}"))?;
                Some(s)
            } else {
                None
            };

            let mut out_buf = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: ManuallyDrop::new(out_sample),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            }];
            let mut status: u32 = 0;

            match self.mft.ProcessOutput(0, &mut out_buf, &mut status) {
                Ok(()) => {
                    let s = ManuallyDrop::take(&mut out_buf[0].pSample);
                    let _ = ManuallyDrop::take(&mut out_buf[0].pEvents);
                    let Some(s) = s else {
                        return Ok(None);
                    };
                    let contig = s
                        .ConvertToContiguousBuffer()
                        .map_err(|e| format!("ConvertToContiguousBuffer: {e}"))?;
                    let mut p: *mut u8 = std::ptr::null_mut();
                    let mut cur_len: u32 = 0;
                    contig
                        .Lock(&mut p, None, Some(&mut cur_len))
                        .map_err(|e| format!("out Lock: {e}"))?;
                    let bytes = if p.is_null() || cur_len == 0 {
                        Vec::new()
                    } else {
                        std::slice::from_raw_parts(p, cur_len as usize).to_vec()
                    };
                    let _ = contig.Unlock();
                    if bytes.is_empty() {
                        Ok(None)
                    } else {
                        let keyframe = contains_h264_idr(&bytes);
                        Ok(Some((keyframe, bytes)))
                    }
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                    let _ = ManuallyDrop::take(&mut out_buf[0].pSample);
                    let _ = ManuallyDrop::take(&mut out_buf[0].pEvents);
                    Ok(None)
                }
                Err(e) => {
                    let _ = ManuallyDrop::take(&mut out_buf[0].pSample);
                    let _ = ManuallyDrop::take(&mut out_buf[0].pEvents);
                    Err(format!("ProcessOutput: {e}"))
                }
            }
        }
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn bitrate_kbps(&self) -> u32 {
        self.bitrate_bps / 1000
    }
}

pub fn contains_h264_idr(annex_b: &[u8]) -> bool {
    let mut i = 0;
    while i + 4 < annex_b.len() {
        if annex_b[i] == 0 && annex_b[i + 1] == 0 {
            let nal_offset = if annex_b[i + 2] == 1 {
                i + 3
            } else if annex_b[i + 2] == 0 && annex_b[i + 3] == 1 {
                i + 4
            } else {
                i += 1;
                continue;
            };
            if nal_offset < annex_b.len() && (annex_b[nal_offset] & 0x1F) == 5 {
                return true;
            }
            i = nal_offset + 1;
        } else {
            i += 1;
        }
    }
    false
}

pub enum WindowsVideoEncoder {
    #[cfg(windows)]
    MfH264(Box<MfH264Encoder>),
    RgbaDelta(Box<RgbaDeltaCodec>),
}

impl WindowsVideoEncoder {
    pub fn new(width: u32, height: u32, fps: u8, bitrate_kbps: u32) -> Self {
        #[cfg(windows)]
        {
            if let Ok(mft) = MfH264Encoder::try_new(width, height, fps, bitrate_kbps) {
                return Self::MfH264(Box::new(mft));
            }
        }
        let _ = (width, height, fps, bitrate_kbps);
        Self::RgbaDelta(Box::new(RgbaDeltaCodec::new()))
    }

    pub fn encode_bgra_frame(
        &mut self,
        width: u32,
        height: u32,
        bgra: &mut [u8],
        force_keyframe: bool,
    ) -> (CodecKind, u32, u32, bool, Vec<u8>) {
        #[cfg(windows)]
        if let Self::MfH264(mft) = self {
            let (mw, mh) = mft.dimensions();
            let (ew, eh) = nv12_dimensions(width, height);
            if mw == ew && mh == eh {
                if let Ok(Some((kf, h264))) = mft.encode_bgra(bgra) {
                    return (CodecKind::H264, mw, mh, kf, h264);
                }
                if force_keyframe {
                    // Continue feeding next sample if MFT is buffering first B/P-frame
                }
            }
        }

        let Self::RgbaDelta(delta) = self else {
            return (CodecKind::H264, width, height, false, Vec::new());
        };
        bgra_to_rgba_inplace(bgra);
        let (kf, bytes) = delta.encode_frame(width, height, bgra, force_keyframe);
        (CodecKind::RgbaLz4Tiles, width, height, kf, bytes)
    }

    pub fn codec_label(&self) -> &'static str {
        match self {
            #[cfg(windows)]
            Self::MfH264(_) => "Media Foundation H.264",
            Self::RgbaDelta(_) => "RGBA XOR-LZ4 Fallback",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_h264_idr_nal_unit() {
        let annex_b = [0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x65, 0x88];
        assert!(contains_h264_idr(&annex_b));
        let p_frame = [0, 0, 1, 0x41, 0x9A];
        assert!(!contains_h264_idr(&p_frame));
    }
}
