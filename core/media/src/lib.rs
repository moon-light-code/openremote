//! Media encoding configuration and adaptive quality/bitrate control
//! shared between Windows and Android OpenRemote nodes.

pub mod audio;
pub mod quality;
pub mod video;

pub use audio::{pcm_f32_to_i16, ImaAdpcmDecoder, ImaAdpcmEncoder};
pub use quality::{AdaptiveQualityController, AudioStreamConfig, QualityPreset, VideoStreamConfig};
pub use video::{bgra_to_nv12, nv12_dimensions, RgbaDeltaCodec};
