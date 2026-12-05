use openremote_protocol::CodecKind;
use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum QualityPreset {
    Auto,
    High1080p60,
    Balanced720p30,
    LowBandwidth540p20,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct VideoStreamConfig {
    pub codec: CodecKind,
    pub max_width: u32,
    pub max_height: u32,
    pub target_fps: u8,
    pub bitrate_kbps: u32,
    pub monitor_id: u32,
}

impl VideoStreamConfig {
    pub fn from_preset(preset: QualityPreset, monitor_id: u32) -> Self {
        match preset {
            QualityPreset::Auto | QualityPreset::Balanced720p30 => Self {
                codec: CodecKind::H264,
                max_width: 1280,
                max_height: 720,
                target_fps: 30,
                bitrate_kbps: 2_500,
                monitor_id,
            },
            QualityPreset::High1080p60 => Self {
                codec: CodecKind::H264,
                max_width: 1920,
                max_height: 1080,
                target_fps: 60,
                bitrate_kbps: 6_000,
                monitor_id,
            },
            QualityPreset::LowBandwidth540p20 => Self {
                codec: CodecKind::H264,
                max_width: 960,
                max_height: 540,
                target_fps: 20,
                bitrate_kbps: 900,
                monitor_id,
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AudioStreamConfig {
    pub enabled: bool,
    pub muted: bool,
    pub codec: CodecKind,
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub bitrate_kbps: u32,
}

impl Default for AudioStreamConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            muted: false,
            codec: CodecKind::Opus,
            sample_rate_hz: 48_000,
            channels: 2,
            bitrate_kbps: 96,
        }
    }
}

/// Adjusts video bitrate and framerate dynamically from measured RTT and packet loss.
#[derive(Debug)]
pub struct AdaptiveQualityController {
    min_bitrate_kbps: u32,
    max_bitrate_kbps: u32,
    current: VideoStreamConfig,
}

impl AdaptiveQualityController {
    pub fn new(initial: VideoStreamConfig, min_bitrate_kbps: u32, max_bitrate_kbps: u32) -> Self {
        Self {
            min_bitrate_kbps,
            max_bitrate_kbps: max_bitrate_kbps.max(min_bitrate_kbps),
            current: initial,
        }
    }

    pub fn current(&self) -> &VideoStreamConfig {
        &self.current
    }

    pub fn update_network_metrics(
        &mut self,
        rtt_ms: u32,
        packet_loss_ppm: u32,
    ) -> &VideoStreamConfig {
        // packet_loss_ppm: 10_000 = 1% packet loss
        if packet_loss_ppm > 30_000 || rtt_ms > 280 {
            self.current.bitrate_kbps =
                ((self.current.bitrate_kbps as f32 * 0.7) as u32).max(self.min_bitrate_kbps);
            self.current.target_fps = self.current.target_fps.min(20);
        } else if packet_loss_ppm > 10_000 || rtt_ms > 150 {
            self.current.bitrate_kbps =
                ((self.current.bitrate_kbps as f32 * 0.85) as u32).max(self.min_bitrate_kbps);
            self.current.target_fps = self.current.target_fps.min(30);
        } else if packet_loss_ppm < 2_000 && rtt_ms < 70 {
            self.current.bitrate_kbps =
                (self.current.bitrate_kbps + 250).min(self.max_bitrate_kbps);
            if self.current.bitrate_kbps >= 3_500 {
                self.current.target_fps = self.current.target_fps.max(30);
            }
        }
        &self.current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_controller_scales_down_on_loss_and_recovers() {
        let initial = VideoStreamConfig::from_preset(QualityPreset::High1080p60, 0);
        let mut ctrl = AdaptiveQualityController::new(initial, 500, 8_000);

        let degraded = ctrl.update_network_metrics(320, 45_000).clone();
        assert!(degraded.bitrate_kbps < 6_000);
        assert!(degraded.target_fps <= 20);

        let mut recovered_bitrate = degraded.bitrate_kbps;
        for _ in 0..8 {
            recovered_bitrate = ctrl.update_network_metrics(25, 0).bitrate_kbps;
        }
        assert!(recovered_bitrate > degraded.bitrate_kbps);
    }
}
