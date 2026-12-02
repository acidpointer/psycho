//! Names and phase identity shared by effect configuration and scheduling.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EmbeddedEffectKind {
    FastAmbientOcclusion,
    ContactAmbientOcclusion,
    VolumetricFog,
    VolumetricLighting,
    BloomingHdr,
    ColorGrade,
    Sunshafts,
    DepthOfField,
    MotionBlur,
    FastFxaa,
    Nfaa,
    Axaa,
    Dlaa,
    Smaa,
    TemporalAa,
}

impl EmbeddedEffectKind {
    pub(crate) fn is_atmosphere(self) -> bool {
        matches!(self, Self::VolumetricFog | Self::VolumetricLighting)
    }

    pub(crate) fn owns_world_boundary(self) -> bool {
        self == Self::TemporalAa || self.is_atmosphere()
    }

    pub(crate) fn is_final_color(self) -> bool {
        matches!(self, Self::BloomingHdr | Self::ColorGrade)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ShaderPhase {
    ScenePreImageSpace,
    ScenePostImageSpace,
    #[default]
    FinalImageSpace,
}

impl ShaderPhase {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::ScenePreImageSpace => "scene_pre_image_space",
            Self::ScenePostImageSpace => "scene_post_image_space",
            Self::FinalImageSpace => "final_image_space",
        }
    }
}
