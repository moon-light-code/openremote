//! Media encoding configuration and adaptive quality/bitrate control
//! shared between Windows and Android OpenRemote nodes.

pub mod quality;

pub use quality::{
    AdaptiveQualityController, AudioStreamConfig, QualityPreset, VideoStreamConfig,
};
