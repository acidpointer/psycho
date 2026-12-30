//! Persisted OMV graphics configuration and Current Look serialization.
//!
//! Schema-one creative effects remain preset-owned under
//! `graphics.embedded_effects`. Machine/session preferences such as depth and
//! adaptive display response stay in top-level graphics configuration, so
//! applying a shareable preset cannot silently change them. Every untrusted
//! float is sanitized before it reaches runtime constants or a saved document.
//!
//! # Startup-sensitive ownership
//!
//! [`PsychoGraphicsConfig`], [`GraphicsConfig`], and [`GraphicsMenuConfig`] are
//! constructed and copied from `NVSEPlugin_Load`. Their Rust layouts are part
//! of OMV's frozen pre-Deferred compatibility footprint, not ordinary structs
//! that can be widened whenever a new effect needs controls. The rejected
//! Shadows startup path proved that even plain config fields plus atomic-only
//! publication can perturb the known BaseObjectSwapper fault before any OMV
//! render hook executes.
//!
//! Deferred engine features must keep their persisted TOML table but must not
//! become fields of these startup-owned types. Give the feature a detached
//! config type and a focused loader called from `DeferredInit`; expose a
//! coherent post-Deferred snapshot to ImGui and the persistence worker. Native
//! Shadows is the reference implementation. Never solve this constraint by
//! removing the table, controls, or feature.

use std::sync::OnceLock;
use std::{fs, path::Path};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::shader_phases::{EmbeddedEffectKind, ShaderPhase};

#[path = "support/config_persistence.rs"]
mod persistence;
pub(crate) use persistence::save_menu_config;
#[cfg(test)]
use persistence::{
    save_adaptive_tone_config, save_color_grade_config, save_diagnostics_config,
    save_embedded_effect_config, save_native_shadows_config,
};

fn finite_clamp(value: f32, fallback: f32, min: f32, max: f32) -> f32 {
    if value.is_finite() {
        value.clamp(min, max)
    } else {
        fallback
    }
}

pub(crate) const CONFIG_PATH: &str = "Data/NVSE/plugins/omv/omv.toml";
pub(crate) const DEFAULT_CONFIG_PATH: &str = "Data/NVSE/plugins/omv/omv.default.toml";
pub(crate) const CONFIG_SCHEMA_VERSION: u32 = 1;

static CONFIG: OnceLock<PsychoGraphicsConfig> = OnceLock::new();

/// Frozen typed configuration loaded during `NVSEPlugin_Load`.
///
/// Adding a nested deferred-feature value here changes the startup value graph
/// transitively. Such features require an isolated DeferredInit loader instead.
#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct PsychoGraphicsConfig {
    pub(crate) config_schema_version: u32,
    pub(crate) graphics: GraphicsConfig,
    pub(crate) diagnostics: DiagnosticsConfig,
}

impl Default for PsychoGraphicsConfig {
    fn default() -> Self {
        Self {
            config_schema_version: CONFIG_SCHEMA_VERSION,
            graphics: GraphicsConfig::default(),
            diagnostics: DiagnosticsConfig::default(),
        }
    }
}

/// Frozen graphics portion of the plugin-load configuration graph.
///
/// Do not add route-specific settings whose operational lifetime begins at
/// DeferredInit. Unknown durable TOML tables may remain on disk and are
/// handled by their deferred owner, as `[graphics.native_shadows]` is.
#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct GraphicsConfig {
    pub(crate) screen_space_shaders: bool,
    pub(crate) native_pbr: NativePbrConfig,
    pub(crate) native_sky: NativeSkyConfig,
    pub(crate) embedded_effects: EmbeddedEffectsConfig,
    pub(crate) depth_provider: DepthProviderConfig,
    pub(crate) menu_toggle_key: u32,
    pub(crate) shader_scan_interval_ms: u64,
    /// Camera/display adaptation is a user preference rather than a creative
    /// preset value. Keeping it outside `EmbeddedEffectsConfig` preserves the
    /// frozen schema-1 preset payload while still persisting Current Look.
    pub(crate) adaptive_tone: AdaptiveToneConfig,
}

impl Default for GraphicsConfig {
    fn default() -> Self {
        Self {
            screen_space_shaders: true,
            native_pbr: NativePbrConfig::default(),
            native_sky: NativeSkyConfig::default(),
            embedded_effects: EmbeddedEffectsConfig::default(),
            depth_provider: DepthProviderConfig::default(),
            menu_toggle_key: 0x2D,
            shader_scan_interval_ms: 200,
            adaptive_tone: AdaptiveToneConfig::default(),
        }
    }
}

/// Resolution tier shared by exterior and interior dynamic point shadows.
///
/// The tier changes only point-light cube-map dimensions. It deliberately
/// leaves light selection, receiver reconstruction, and the experimental sun
/// branch unchanged, so one persisted value has the same meaning in every
/// location.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DynamicShadowQuality {
    /// 256-square cube faces for bandwidth- or memory-constrained GPUs.
    Performance,
    /// 512-square cube faces matching the released dynamic-shadow profile.
    #[default]
    High,
    /// 1024-square cube faces for the sharpest available dynamic silhouettes.
    Ultra,
}

impl DynamicShadowQuality {
    /// Returns the in-game menu index for this tier.
    pub(crate) const fn index(self) -> i32 {
        match self {
            Self::Performance => 0,
            Self::High => 1,
            Self::Ultra => 2,
        }
    }

    /// Decodes a bounded in-game menu index.
    pub(crate) const fn from_index(value: i32) -> Self {
        match value {
            0 => Self::Performance,
            2 => Self::Ultra,
            _ => Self::High,
        }
    }

    /// Returns the square face dimension used by every dynamic-shadow cube.
    pub(crate) const fn cube_resolution(self) -> u32 {
        match self {
            Self::Performance => 256,
            Self::High => 512,
            Self::Ultra => 1024,
        }
    }

    /// Returns the stable TOML spelling for this tier.
    pub(crate) const fn config_value(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::High => "high",
            Self::Ultra => "ultra",
        }
    }
}

/// Controls the single native Shadows effect and its two location branches.
///
/// Dynamic-shadow defaults reproduce modern NVR's bounded local-light profile.
/// The directional custom/high profile remains available, but its experimental
/// admission defaults off. The controls expose appearance and expensive
/// coverage dimensions without allowing invalid resource sizes or shader
/// permutations into the render path.
/// This type is deliberately detached from [`GraphicsConfig`] and
/// [`GraphicsMenuConfig`]. Keep it that way: the table is loaded at
/// DeferredInit and later exchanged through the shadow module's coherent
/// atomics so adding controls cannot widen the plugin-load value graph.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub(crate) struct NativeShadowsConfig {
    /// Enable OMV ownership of the common shadow transaction.
    pub(crate) enabled: bool,
    /// Produce replacement point-light shadows in exterior-like cells.
    pub(crate) exterior_enabled: bool,
    /// Produce replacement point shadows in interior cells.
    pub(crate) interior_enabled: bool,
    /// Maximum exterior point-shadow darkness and, when opted in, sun darkness.
    pub(crate) exterior_darkness: f32,
    /// Maximum camera distance covered by the four directional cascades.
    pub(crate) exterior_distance: f32,
    /// Practical split blend between uniform (zero) and logarithmic (one).
    pub(crate) cascade_split_lambda: f32,
    /// Enable stable EVSM refinement that restores fine contact detail.
    pub(crate) contact_shadows: bool,
    /// Maximum reconstructed view depth evaluated by contact shadows.
    pub(crate) contact_distance: f32,
    /// World-space length of the screen-depth ray used for contact evidence.
    ///
    /// The persisted field name is retained for schema-one compatibility.
    pub(crate) contact_ray_distance: f32,
    /// Maximum interior point-shadow darkness; one permits full black.
    pub(crate) interior_darkness: f32,
    /// Maximum number of nearby lights receiving a quality-tier cube map.
    pub(crate) interior_shadowed_lights: i32,
    /// Deprecated point-cube radius multiplier retained for schema compatibility.
    ///
    /// Rendering deliberately ignores this value. Removing or retyping it
    /// would change the released schema-one startup value graph.
    pub(crate) interior_light_radius_multiplier: f32,
    /// Upper bound for admitting nearby point-light influence.
    pub(crate) interior_light_draw_distance: f32,
    /// Normalized radial-depth receiver bias for point shadows.
    pub(crate) interior_receiver_bias: f32,
    /// Produce the experimental directional sun-shadow family outdoors.
    ///
    /// This field is appended to the detached schema-one table so every
    /// previously persisted control keeps its name, type, and relative order.
    /// Missing values deliberately default to false: dynamic point shadows are
    /// the supported primary path, while the high-cost cascade path remains an
    /// explicit opt-in.
    pub(crate) sun_shadows: bool,
    /// Cube-map resolution shared by exterior and interior dynamic shadows.
    ///
    /// This field follows `sun_shadows` in the detached schema-one table.
    /// Missing values retain the released 512-square profile, while live
    /// changes replace the complete point resource family transactionally.
    pub(crate) dynamic_shadow_quality: DynamicShadowQuality,
    /// Seconds used to reveal a newly admitted dynamic-shadow cube.
    ///
    /// This shared exterior/interior control is appended to the detached
    /// schema-one table. It affects presentation weight only; cube generation
    /// and native scene lighting remain complete throughout the transition.
    pub(crate) dynamic_shadow_fade_seconds: f32,
    /// Enable lightweight aggregated shadow diagnostics in the log.
    ///
    /// Appended after `dynamic_shadow_fade_seconds`. It gates only rate-limited
    /// summary logging in the shadow producer; it never changes rendering.
    pub(crate) debug_logging: bool,
}

impl Default for NativeShadowsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            exterior_enabled: true,
            interior_enabled: true,
            exterior_darkness: 0.75,
            exterior_distance: 6_000.0,
            cascade_split_lambda: 0.9,
            contact_shadows: true,
            contact_distance: 180_000.0,
            contact_ray_distance: 2_000.0,
            interior_darkness: 0.65,
            interior_shadowed_lights: 12,
            interior_light_radius_multiplier: 1.5,
            interior_light_draw_distance: 8_000.0,
            interior_receiver_bias: 0.018,
            sun_shadows: false,
            dynamic_shadow_quality: DynamicShadowQuality::High,
            dynamic_shadow_fade_seconds: 0.75,
            debug_logging: false,
        }
    }
}

impl NativeShadowsConfig {
    /// Clamp untrusted TOML values to the resource and shader contract.
    pub(crate) fn sanitized(mut self) -> Self {
        let defaults = Self::default();
        self.exterior_darkness =
            finite_clamp(self.exterior_darkness, defaults.exterior_darkness, 0.0, 1.0);
        self.exterior_distance = finite_clamp(
            self.exterior_distance,
            defaults.exterior_distance,
            1_000.0,
            20_000.0,
        );
        self.cascade_split_lambda = finite_clamp(
            self.cascade_split_lambda,
            defaults.cascade_split_lambda,
            0.0,
            1.0,
        );
        self.contact_distance = finite_clamp(
            self.contact_distance,
            defaults.contact_distance,
            1_000.0,
            250_000.0,
        );
        self.contact_ray_distance = finite_clamp(
            self.contact_ray_distance,
            defaults.contact_ray_distance,
            50.0,
            8_000.0,
        );
        self.interior_darkness =
            finite_clamp(self.interior_darkness, defaults.interior_darkness, 0.0, 1.0);
        if !(1..=16).contains(&self.interior_shadowed_lights) {
            self.interior_shadowed_lights = defaults.interior_shadowed_lights;
        }
        self.interior_light_radius_multiplier = finite_clamp(
            self.interior_light_radius_multiplier,
            defaults.interior_light_radius_multiplier,
            0.5,
            4.0,
        );
        self.interior_light_draw_distance = finite_clamp(
            self.interior_light_draw_distance,
            defaults.interior_light_draw_distance,
            1_000.0,
            20_000.0,
        );
        self.interior_receiver_bias = finite_clamp(
            self.interior_receiver_bias,
            defaults.interior_receiver_bias,
            0.0,
            0.1,
        );
        self.dynamic_shadow_fade_seconds = finite_clamp(
            self.dynamic_shadow_fade_seconds,
            defaults.dynamic_shadow_fade_seconds,
            0.05,
            5.0,
        );
        self
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct NativeSkyConfig {
    pub(crate) enabled: bool,
    pub(crate) atmosphere_thickness: f32,
    pub(crate) sun_influence: f32,
    pub(crate) sun_strength: f32,
    pub(crate) glare_strength: f32,
    pub(crate) star_strength: f32,
    pub(crate) star_twinkle: f32,
    pub(crate) cloud_transparency: f32,
    pub(crate) cloud_brightness: f32,
    pub(crate) cloud_normals: bool,
    pub(crate) use_sun_disk_color: bool,
    pub(crate) sunset_red: f32,
    pub(crate) sunset_green: f32,
    pub(crate) sunset_blue: f32,
    pub(crate) sky_multiplier: f32,
}

impl Default for NativeSkyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            atmosphere_thickness: 0.7068965,
            sun_influence: 1.0,
            sun_strength: 1.0,
            glare_strength: 0.8965517,
            star_strength: 1.0,
            star_twinkle: 1.0,
            cloud_transparency: 1.0,
            cloud_brightness: 1.0,
            cloud_normals: false,
            use_sun_disk_color: true,
            sunset_red: 0.0,
            sunset_green: 0.0,
            sunset_blue: 0.0,
            sky_multiplier: 1.0,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct NativePbrConfig {
    pub(crate) enabled: bool,
    pub(crate) debug_log_draws: bool,
    pub(crate) object_roughness_scale: f32,
    pub(crate) object_light_scale: f32,
    pub(crate) object_ambient_scale: f32,
    pub(crate) object_albedo_saturation: f32,
    #[serde(alias = "metallicness")]
    pub(crate) terrain_metallicness: f32,
    #[serde(alias = "roughness_scale")]
    pub(crate) terrain_roughness_scale: f32,
    #[serde(alias = "light_scale")]
    pub(crate) terrain_light_scale: f32,
    #[serde(alias = "ambient_scale")]
    pub(crate) terrain_ambient_scale: f32,
    #[serde(alias = "albedo_saturation")]
    pub(crate) terrain_albedo_saturation: f32,
    pub(crate) terrain_lod_noise_scale: f32,
    pub(crate) terrain_lod_noise_tile: f32,
}

impl Default for NativePbrConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            debug_log_draws: false,
            object_roughness_scale: 1.0,
            object_light_scale: 1.0,
            object_ambient_scale: 1.0,
            object_albedo_saturation: 1.0,
            terrain_metallicness: 0.0,
            terrain_roughness_scale: 0.82,
            terrain_light_scale: 1.15,
            terrain_ambient_scale: 1.0,
            terrain_albedo_saturation: 1.0,
            terrain_lod_noise_scale: 1.0,
            terrain_lod_noise_tile: 1.75,
        }
    }
}

impl NativePbrConfig {
    fn sanitized(mut self) -> Self {
        self.terrain_lod_noise_scale = finite_clamp(self.terrain_lod_noise_scale, 1.0, 0.0, 1.0);
        self
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct EmbeddedEffectsConfig {
    pub(crate) fast_ao: FastAoConfig,
    pub(crate) contact_ao: ContactAoConfig,
    pub(crate) volumetric_fog: VolumetricFogConfig,
    pub(crate) volumetric_lighting: VolumetricLightingConfig,
    pub(crate) blooming_hdr: BloomingHdrConfig,
    pub(crate) color_grade: ColorGradeConfig,
    pub(crate) sunshafts: SunshaftsConfig,
    pub(crate) depth_of_field: DepthOfFieldConfig,
    pub(crate) motion_blur: MotionBlurConfig,
    pub(crate) temporal_aa: TemporalAaConfig,
    pub(crate) fast_fxaa: FastFxaaConfig,
    pub(crate) nfaa: NfaaConfig,
    pub(crate) axaa: AxaaConfig,
    pub(crate) dlaa: DlaaConfig,
    pub(crate) smaa: SmaaConfig,
}

impl Default for EmbeddedEffectsConfig {
    fn default() -> Self {
        Self {
            fast_ao: FastAoConfig::default(),
            contact_ao: ContactAoConfig::default(),
            volumetric_fog: VolumetricFogConfig::default(),
            volumetric_lighting: VolumetricLightingConfig::default(),
            blooming_hdr: BloomingHdrConfig::default(),
            color_grade: ColorGradeConfig::default(),
            sunshafts: SunshaftsConfig::default(),
            depth_of_field: DepthOfFieldConfig::default(),
            motion_blur: MotionBlurConfig::default(),
            temporal_aa: TemporalAaConfig::default(),
            fast_fxaa: FastFxaaConfig::default(),
            nfaa: NfaaConfig::default(),
            axaa: AxaaConfig::default(),
            dlaa: DlaaConfig::default(),
            smaa: SmaaConfig::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AtmosphereQuality {
    Performance,
    #[default]
    High,
    Ultra,
}

impl AtmosphereQuality {
    pub(crate) fn index(self) -> i32 {
        match self {
            Self::Performance => 0,
            Self::High => 1,
            Self::Ultra => 2,
        }
    }

    pub(crate) fn from_index(value: i32) -> Self {
        match value {
            0 => Self::Performance,
            2 => Self::Ultra,
            _ => Self::High,
        }
    }

    fn config_value(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::High => "high",
            Self::Ultra => "ultra",
        }
    }
}

/// Chooses the world-occlusion source for directional volumetric scattering.
///
/// The directional sun contribution no longer implicitly requires the native
/// four-cascade EVSM shadow producer. `screen_space` (the shipped default) uses
/// the existing reduced-depth shaft field, `cascades` opts into the retained
/// world-shadow atlas for true per-ray visibility, and `off` keeps base
/// in-scattering with no shadow occlusion. Only `cascades` sets the world
/// directional-shadow requirement.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DirectionalOcclusionSource {
    /// Reduced-depth projected shaft visibility; no cascade producer.
    #[default]
    ScreenSpace,
    /// Retained world-shadow cascade atlas marched along the view ray.
    Cascades,
    /// No directional shadow occlusion; base in-scattering only.
    Off,
}

impl DirectionalOcclusionSource {
    /// Returns the in-game menu index for this source.
    pub(crate) const fn index(self) -> i32 {
        match self {
            Self::ScreenSpace => 0,
            Self::Cascades => 1,
            Self::Off => 2,
        }
    }

    /// Decodes a bounded in-game menu index.
    pub(crate) const fn from_index(value: i32) -> Self {
        match value {
            1 => Self::Cascades,
            2 => Self::Off,
            _ => Self::ScreenSpace,
        }
    }

    /// Returns the stable TOML spelling for this source.
    fn config_value(self) -> &'static str {
        match self {
            Self::ScreenSpace => "screen_space",
            Self::Cascades => "cascades",
            Self::Off => "off",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct VolumetricFogConfig {
    pub(crate) enabled: bool,
    pub(crate) quality: AtmosphereQuality,
    pub(crate) density: f32,
    pub(crate) height_density: f32,
    pub(crate) height_falloff: f32,
    pub(crate) base_height: f32,
    pub(crate) max_distance: f32,
    pub(crate) scattering_albedo: f32,
    pub(crate) noise_amount: f32,
    pub(crate) noise_scale: f32,
    pub(crate) noise_speed: f32,
    pub(crate) temporal_stability: f32,
    pub(crate) debug_view: i32,
}

impl Default for VolumetricFogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            quality: AtmosphereQuality::High,
            density: 0.0,
            height_density: 0.000003,
            height_falloff: 0.00006,
            base_height: 0.0,
            max_distance: 120_000.0,
            scattering_albedo: 0.88,
            noise_amount: 0.18,
            noise_scale: 0.00035,
            noise_speed: 0.02,
            temporal_stability: 0.9,
            debug_view: 0,
        }
    }
}

impl VolumetricFogConfig {
    fn sanitized(mut self) -> Self {
        self.density = finite_clamp(self.density, 0.0, 0.0, 0.001);
        self.height_density = finite_clamp(self.height_density, 0.000003, 0.0, 0.001);
        self.height_falloff = finite_clamp(self.height_falloff, 0.00006, 0.000001, 0.01);
        self.base_height = finite_clamp(self.base_height, 0.0, -100_000.0, 100_000.0);
        self.max_distance = finite_clamp(self.max_distance, 120_000.0, 1_000.0, 250_000.0);
        self.scattering_albedo = finite_clamp(self.scattering_albedo, 0.88, 0.0, 1.0);
        self.noise_amount = finite_clamp(self.noise_amount, 0.18, 0.0, 1.0);
        self.noise_scale = finite_clamp(self.noise_scale, 0.00035, 0.000001, 0.05);
        self.noise_speed = finite_clamp(self.noise_speed, 0.02, 0.0, 1.0);
        self.temporal_stability = finite_clamp(self.temporal_stability, 0.9, 0.0, 0.98);
        self.debug_view = self.debug_view.clamp(0, 8);
        self
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct VolumetricLightingConfig {
    pub(crate) enabled: bool,
    pub(crate) intensity: f32,
    pub(crate) medium_density: f32,
    pub(crate) max_distance: f32,
    pub(crate) anisotropy: f32,
    pub(crate) shaft_strength: f32,
    pub(crate) sun_disk_boost: f32,
    pub(crate) shaft_quality: AtmosphereQuality,
    /// World-occlusion source for the directional sun contribution.
    ///
    /// Skipped from generic serialization like `local_lights_fade_seconds` so
    /// the frozen schema-one preset payload is unchanged; the explicit TOML
    /// writer persists it.
    #[serde(skip_serializing)]
    pub(crate) directional_occlusion: DirectionalOcclusionSource,
    pub(crate) local_lights_enabled: bool,
    pub(crate) local_lights_intensity: f32,
    pub(crate) local_lights_quality: AtmosphereQuality,
    pub(crate) temporal_stability: f32,
    pub(crate) debug_view: i32,
    /// Deprecated local-light admission-fade duration.
    ///
    /// Local lights are screen-space only and draw every on-screen source
    /// immediately, so this value has no runtime, menu, or shader consumer. The
    /// field stays in its schema-one position so existing working configs load,
    /// sanitize, and serialize unchanged.
    #[serde(skip_serializing)]
    pub(crate) local_lights_fade_seconds: f32,
}

impl Default for VolumetricLightingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            intensity: 0.95,
            medium_density: 0.000002,
            max_distance: 120_000.0,
            anisotropy: 0.58,
            shaft_strength: 1.0,
            sun_disk_boost: 0.0,
            shaft_quality: AtmosphereQuality::High,
            directional_occlusion: DirectionalOcclusionSource::ScreenSpace,
            local_lights_enabled: true,
            local_lights_intensity: 1.5,
            local_lights_quality: AtmosphereQuality::High,
            temporal_stability: 0.9,
            debug_view: 0,
            local_lights_fade_seconds: 0.75,
        }
    }
}

impl VolumetricLightingConfig {
    fn sanitized(mut self) -> Self {
        self.intensity = finite_clamp(self.intensity, 0.95, 0.0, 8.0);
        self.medium_density = finite_clamp(self.medium_density, 0.000002, 0.0, 0.001);
        self.max_distance = finite_clamp(self.max_distance, 120_000.0, 1_000.0, 250_000.0);
        self.anisotropy = finite_clamp(self.anisotropy, 0.58, -0.8, 0.9);
        self.shaft_strength = finite_clamp(self.shaft_strength, 1.0, 0.0, 1.0);
        self.sun_disk_boost = finite_clamp(self.sun_disk_boost, 0.0, 0.0, 8.0);
        self.directional_occlusion =
            DirectionalOcclusionSource::from_index(self.directional_occlusion.index());
        self.local_lights_intensity = finite_clamp(self.local_lights_intensity, 1.5, 0.0, 4.0);
        self.temporal_stability = finite_clamp(self.temporal_stability, 0.9, 0.0, 0.98);
        self.debug_view = self.debug_view.clamp(0, 8);
        self.local_lights_fade_seconds =
            finite_clamp(self.local_lights_fade_seconds, 0.75, 0.05, 5.0);
        self
    }
}

impl EmbeddedEffectsConfig {
    fn sanitized(mut self) -> Self {
        self.volumetric_fog = self.volumetric_fog.sanitized();
        self.volumetric_lighting = self.volumetric_lighting.sanitized();
        self.blooming_hdr = self.blooming_hdr.sanitized();
        self.color_grade = self.color_grade.sanitized();
        self.sunshafts = self.sunshafts.sanitized();
        self.motion_blur = self.motion_blur.sanitized();
        self
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct TemporalAaConfig {
    pub(crate) enabled: bool,
    pub(crate) history_weight: f32,
    pub(crate) clamp_strength: f32,
    pub(crate) sharpness: f32,
    pub(crate) jitter_scale: f32,
}

impl Default for TemporalAaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            history_weight: 0.90,
            clamp_strength: 1.0,
            sharpness: 0.10,
            jitter_scale: 1.0,
        }
    }
}

/// Compile-time motion-blur sample tier.
///
/// Every tier keeps the same reconstruction and edge-rejection equations; only
/// the number of shutter samples changes, so lowering quality does not disable
/// camera cuts, depth protection, or first-person isolation.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MotionBlurQuality {
    /// Five shutter taps for bandwidth-constrained GPUs.
    Performance,
    /// Seven shutter taps for the recommended quality/performance balance.
    #[default]
    High,
    /// Nine shutter taps for the smoothest long exposure paths.
    Ultra,
}

impl MotionBlurQuality {
    /// Returns the in-game menu index for this tier.
    pub(crate) const fn index(self) -> i32 {
        match self {
            Self::Performance => 0,
            Self::High => 1,
            Self::Ultra => 2,
        }
    }

    /// Decodes a bounded in-game menu index.
    pub(crate) const fn from_index(value: i32) -> Self {
        match value {
            0 => Self::Performance,
            2 => Self::Ultra,
            _ => Self::High,
        }
    }

    /// Returns the compile-time bounded shutter sample count.
    pub(crate) const fn sample_count(self) -> u32 {
        match self {
            Self::Performance => 5,
            Self::High => 7,
            Self::Ultra => 9,
        }
    }

    /// Returns the stable TOML spelling for this tier.
    pub(crate) const fn config_value(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::High => "high",
            Self::Ultra => "ultra",
        }
    }
}

/// User-facing controls for OMV's camera motion blur.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub(crate) struct MotionBlurConfig {
    /// Master effect switch.
    pub(crate) enabled: bool,
    /// Compile-time shutter sample tier.
    pub(crate) quality: MotionBlurQuality,
    /// Exposure fraction in physical shutter degrees, from 0 through 360.
    pub(crate) shutter_angle: f32,
    /// Maximum complete exposure path in output pixels.
    pub(crate) max_blur_pixels: f32,
    /// Camera-velocity threshold below which OMV skips the draw.
    pub(crate) minimum_velocity_pixels: f32,
    /// Deprecated schema-1 compatibility value; world-only rendering ignores it.
    ///
    /// Retaining the field avoids a startup-time config and preset migration.
    /// First-person exclusion is now established by engine render ordering, so
    /// this value must not be consumed by the shader or runtime draw path.
    pub(crate) first_person_strength: f32,
}

impl Default for MotionBlurConfig {
    fn default() -> Self {
        Self {
            // Half-frame exposure retains camera-motion cues while keeping
            // world detail readable. Tap count and the fast-turn cap stay fixed.
            enabled: true,
            quality: MotionBlurQuality::High,
            shutter_angle: 180.0,
            max_blur_pixels: 36.0,
            minimum_velocity_pixels: 0.15,
            first_person_strength: 0.2,
        }
    }
}

impl MotionBlurConfig {
    fn sanitized(mut self) -> Self {
        let defaults = Self::default();
        self.shutter_angle = finite_clamp(self.shutter_angle, defaults.shutter_angle, 0.0, 360.0);
        self.max_blur_pixels =
            finite_clamp(self.max_blur_pixels, defaults.max_blur_pixels, 0.0, 48.0);
        self.minimum_velocity_pixels = finite_clamp(
            self.minimum_velocity_pixels,
            defaults.minimum_velocity_pixels,
            0.0,
            2.0,
        );
        self.first_person_strength = finite_clamp(
            self.first_person_strength,
            defaults.first_person_strength,
            0.0,
            1.0,
        );
        self
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct FastFxaaConfig {
    pub(crate) enabled: bool,
    pub(crate) edge_threshold: f32,
    pub(crate) reduce: f32,
    pub(crate) span: f32,
    pub(crate) blend: f32,
}

impl Default for FastFxaaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            edge_threshold: 0.08,
            reduce: 0.25,
            span: 3.0,
            blend: 0.75,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct NfaaConfig {
    pub(crate) enabled: bool,
    pub(crate) aa_power: f32,
    pub(crate) mask_adjust: f32,
    pub(crate) debug_view: i32,
}

impl Default for NfaaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            aa_power: 16.0,
            mask_adjust: 1.0,
            debug_view: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct AxaaConfig {
    pub(crate) enabled: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct DlaaConfig {
    pub(crate) enabled: bool,
    pub(crate) debug_view: i32,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct SmaaConfig {
    pub(crate) enabled: bool,
    pub(crate) edge_detection: i32,
    pub(crate) threshold: f32,
    pub(crate) corner_rounding: f32,
    pub(crate) debug_view: i32,
}

impl Default for SmaaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            edge_detection: 1,
            threshold: 0.10,
            corner_rounding: 25.0,
            debug_view: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct FastAoConfig {
    pub(crate) enabled: bool,
    pub(crate) strength: f32,
    pub(crate) radius_scale: f32,
    pub(crate) max_radius_pixels: f32,
    pub(crate) range_scale: f32,
    pub(crate) debug_depth: bool,
    pub(crate) depth_reversed: bool,
    pub(crate) min_ambient: f32,
    pub(crate) luminance_protection: f32,
    pub(crate) stability: f32,
    pub(crate) first_person_mask: f32,
    pub(crate) fog_fade: f32,
}

impl Default for FastAoConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            strength: 0.9,
            radius_scale: 71.698_27,
            max_radius_pixels: 7.6,
            range_scale: 0.07976293,
            debug_depth: false,
            depth_reversed: true,
            min_ambient: 0.4,
            luminance_protection: 0.45,
            stability: 0.5875,
            first_person_mask: 1.0,
            fog_fade: 1.0,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct ContactAoConfig {
    pub(crate) enabled: bool,
    pub(crate) strength: f32,
    pub(crate) radius_pixels: f32,
    pub(crate) range_scale: f32,
    pub(crate) bias_scale: f32,
    pub(crate) depth_reversed: bool,
    pub(crate) min_ambient: f32,
    pub(crate) stability: f32,
    pub(crate) first_person_mask: f32,
    pub(crate) fog_fade: f32,
}

impl Default for ContactAoConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            strength: 0.4291376,
            radius_pixels: 4.3,
            range_scale: 0.031,
            bias_scale: 0.0,
            depth_reversed: true,
            min_ambient: 0.67,
            stability: 0.63,
            first_person_mask: 1.0,
            fog_fade: 1.0,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct BloomingHdrConfig {
    pub(crate) enabled: bool,
    pub(crate) bloom_intensity: f32,
    pub(crate) bright_threshold: f32,
    pub(crate) radius_pixels: f32,
    pub(crate) soft_knee: f32,
    pub(crate) exposure_bias: f32,
    pub(crate) highlight_shoulder: f32,
    pub(crate) saturation: f32,
    pub(crate) warmth: f32,
    pub(crate) shadow_lift: f32,
    pub(crate) dither: f32,
    pub(crate) debug_bloom: bool,
    pub(crate) atmosphere: f32,
    /// Working-look A/B preference. Frozen schema-one presets stay portable.
    #[serde(skip_serializing)]
    pub(crate) multiscale: bool,
}

impl Default for BloomingHdrConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bloom_intensity: 0.34,
            bright_threshold: 0.62,
            radius_pixels: 2.8,
            soft_knee: 0.28,
            exposure_bias: 0.02,
            highlight_shoulder: 0.58,
            saturation: 0.92,
            warmth: 0.18,
            shadow_lift: 0.10,
            dither: 0.32,
            debug_bloom: false,
            atmosphere: 0.24,
            multiscale: false,
        }
    }
}

impl BloomingHdrConfig {
    fn sanitized(mut self) -> Self {
        self.bloom_intensity = finite_clamp(self.bloom_intensity, 0.34, 0.0, 1.5);
        self.bright_threshold = finite_clamp(self.bright_threshold, 0.62, 0.25, 0.95);
        self.radius_pixels = finite_clamp(self.radius_pixels, 2.8, 0.5, 7.0);
        self.soft_knee = finite_clamp(self.soft_knee, 0.28, 0.02, 0.65);
        self.exposure_bias = finite_clamp(self.exposure_bias, 0.02, -0.5, 0.5);
        self.highlight_shoulder = finite_clamp(self.highlight_shoulder, 0.58, 0.0, 1.0);
        self.saturation = finite_clamp(self.saturation, 0.92, 0.0, 1.5);
        self.warmth = finite_clamp(self.warmth, 0.18, -1.0, 1.0);
        self.shadow_lift = finite_clamp(self.shadow_lift, 0.10, 0.0, 1.0);
        self.dither = finite_clamp(self.dither, 0.32, 0.0, 1.0);
        self.atmosphere = finite_clamp(self.atmosphere, 0.24, 0.0, 1.0);
        self
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct ColorGradeConfig {
    pub(crate) enabled: bool,
    pub(crate) strength: f32,
    pub(crate) color_grading_enabled: bool,
    pub(crate) exposure: f32,
    pub(crate) contrast: f32,
    pub(crate) saturation: f32,
    pub(crate) vibrance: f32,
    pub(crate) temperature: f32,
    pub(crate) tint: f32,
    pub(crate) black_fade: f32,
    pub(crate) highlight_rolloff: f32,
    pub(crate) lut_enabled: bool,
    pub(crate) lut_file_id: u32,
    pub(crate) lut_strength: f32,
    pub(crate) environment_response: f32,
    pub(crate) deband_enabled: bool,
    pub(crate) deband: f32,
    pub(crate) film_grain_enabled: bool,
    pub(crate) film_grain: f32,
    pub(crate) film_grain_size: f32,
    pub(crate) vignette_enabled: bool,
    pub(crate) vignette: f32,
    pub(crate) halation_enabled: bool,
    pub(crate) halation: f32,
    pub(crate) chromatic_aberration_enabled: bool,
    pub(crate) chromatic_aberration: f32,
    pub(crate) debug_split: bool,
}

impl Default for ColorGradeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            strength: 0.68,
            color_grading_enabled: true,
            exposure: 0.0,
            contrast: 0.045,
            saturation: 0.98,
            vibrance: 0.075,
            temperature: 0.015,
            tint: 0.006,
            black_fade: 0.012,
            highlight_rolloff: 0.16,
            lut_enabled: true,
            lut_file_id: 97_154_384,
            lut_strength: 0.42,
            environment_response: 0.45,
            deband_enabled: true,
            deband: 0.55,
            film_grain_enabled: true,
            film_grain: 0.12,
            film_grain_size: 1.743_985,
            vignette_enabled: true,
            vignette: 0.035,
            halation_enabled: true,
            halation: 0.209_262_6,
            chromatic_aberration_enabled: true,
            chromatic_aberration: 0.4,
            debug_split: false,
        }
    }
}

impl ColorGradeConfig {
    /// Chroma multiplier before vibrance and the display gamut limit.
    pub(crate) const MAX_SATURATION: f32 = 3.0;

    fn sanitized(mut self) -> Self {
        self.strength = finite_clamp(self.strength, 0.68, 0.0, 1.0);
        self.exposure = finite_clamp(self.exposure, 0.0, -1.5, 1.5);
        self.contrast = finite_clamp(self.contrast, 0.045, -0.5, 0.5);
        self.saturation = finite_clamp(self.saturation, 0.98, 0.0, Self::MAX_SATURATION);
        self.vibrance = finite_clamp(self.vibrance, 0.075, -1.0, 1.0);
        self.temperature = finite_clamp(self.temperature, 0.015, -1.0, 1.0);
        self.tint = finite_clamp(self.tint, 0.006, -1.0, 1.0);
        self.black_fade = finite_clamp(self.black_fade, 0.012, 0.0, 1.0);
        self.highlight_rolloff = finite_clamp(self.highlight_rolloff, 0.16, 0.0, 1.0);
        self.lut_strength = finite_clamp(self.lut_strength, 0.42, 0.0, 1.0);
        self.environment_response = finite_clamp(self.environment_response, 0.45, 0.0, 1.0);
        self.deband = finite_clamp(self.deband, 0.55, 0.0, 1.0);
        self.film_grain = finite_clamp(self.film_grain, 0.354_463_1, 0.0, 2.0);
        self.film_grain_size = finite_clamp(self.film_grain_size, 1.743_985, 0.3, 3.0);
        self.vignette = finite_clamp(self.vignette, 0.035, 0.0, 1.0);
        self.halation = finite_clamp(self.halation, 0.209_262_6, 0.0, 1.0);
        self.chromatic_aberration = finite_clamp(self.chromatic_aberration, 3.038_874, 0.0, 12.0);
        self
    }
}

/// Display-referred tone-mapping policy used by the fused final-color pass.
///
/// OMV receives Fallout's already display-mapped image, so these modes shape
/// its remaining luminance distribution; they do not replace the native HDR
/// shader family or claim to recover clipped scene radiance.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ToneMapperMode {
    /// Preserve the established final-color equation exactly.
    Off,
    /// Apply a fixed, hue-preserving photographic luminance curve.
    Neutral,
    /// Modulate the photographic curve from the native and Bloom highlight tail.
    #[default]
    Automatic,
}

impl ToneMapperMode {
    /// Returns the stable in-game menu index for this mode.
    pub(crate) const fn index(self) -> i32 {
        match self {
            Self::Off => 0,
            Self::Neutral => 1,
            Self::Automatic => 2,
        }
    }

    /// Decodes a bounded in-game menu index.
    pub(crate) const fn from_index(value: i32) -> Self {
        match value {
            0 => Self::Off,
            1 => Self::Neutral,
            2 => Self::Automatic,
            _ => Self::Off,
        }
    }

    /// Returns the stable TOML spelling for this mode.
    pub(crate) const fn config_value(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Neutral => "neutral",
            Self::Automatic => "automatic",
        }
    }
}

/// User-facing camera exposure and display tone-mapping controls.
///
/// The exposed surface deliberately stays small. Separate bright/dark rates,
/// metering weights, and automatic-response limits are calibrated
/// implementation invariants; one speed scalar gives users useful control
/// without inviting unstable or contradictory combinations.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub(crate) struct AdaptiveToneConfig {
    /// Enables GPU-metered transient adaptation between changing views.
    pub(crate) auto_exposure_enabled: bool,
    /// Symmetric maximum transient response in approximate display-linear stops.
    pub(crate) exposure_range_ev: f32,
    /// Scalar applied to the calibrated asymmetric eye-adaptation rates.
    pub(crate) adaptation_speed: f32,
    /// Selects disabled, fixed, or automatically modulated display response.
    pub(crate) tone_mapper_mode: ToneMapperMode,
    /// Controls display contrast and highlight shoulder strength.
    pub(crate) tone_mapper_strength: f32,
}

impl Default for AdaptiveToneConfig {
    fn default() -> Self {
        Self {
            auto_exposure_enabled: true,
            exposure_range_ev: 0.75,
            adaptation_speed: 1.0,
            tone_mapper_mode: ToneMapperMode::Automatic,
            tone_mapper_strength: 0.65,
        }
    }
}

impl AdaptiveToneConfig {
    /// Largest transient exposure excursion accepted from disk or the menu.
    pub(crate) const MAX_EXPOSURE_RANGE_EV: f32 = 3.0;
    /// Slowest supported multiplier for the calibrated adaptation half-lives.
    pub(crate) const MIN_ADAPTATION_SPEED: f32 = 0.10;
    /// Fastest supported multiplier for the calibrated adaptation half-lives.
    pub(crate) const MAX_ADAPTATION_SPEED: f32 = 4.0;
    /// Largest photographic tone-curve exponent accepted from user input.
    pub(crate) const MAX_TONE_MAPPER_STRENGTH: f32 = 3.0;

    /// Returns the exact legacy final-color policy used by compatibility and
    /// preset-shape code that must not acquire non-preset camera preferences.
    pub(crate) const fn legacy_disabled() -> Self {
        Self {
            auto_exposure_enabled: false,
            exposure_range_ev: 0.75,
            adaptation_speed: 1.0,
            tone_mapper_mode: ToneMapperMode::Off,
            tone_mapper_strength: 0.65,
        }
    }

    /// Returns finite render-boundary values within the supported response.
    pub(crate) fn sanitized(mut self) -> Self {
        self.exposure_range_ev = finite_clamp(
            self.exposure_range_ev,
            0.75,
            0.0,
            Self::MAX_EXPOSURE_RANGE_EV,
        );
        self.adaptation_speed = finite_clamp(
            self.adaptation_speed,
            1.0,
            Self::MIN_ADAPTATION_SPEED,
            Self::MAX_ADAPTATION_SPEED,
        );
        self.tone_mapper_strength = finite_clamp(
            self.tone_mapper_strength,
            0.65,
            0.0,
            Self::MAX_TONE_MAPPER_STRENGTH,
        );
        self
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct SunshaftsConfig {
    pub(crate) enabled: bool,
    pub(crate) intensity: f32,
    pub(crate) exposure: f32,
    pub(crate) decay: f32,
    pub(crate) density: f32,
    pub(crate) force: f32,
    pub(crate) bright_threshold: f32,
    pub(crate) warmth: f32,
    pub(crate) first_person_occlusion: f32,
    pub(crate) sun_falloff: f32,
    pub(crate) depth_reversed: bool,
    pub(crate) debug_mask: bool,
    pub(crate) sun_sample_px: i32,
    /// Serialized compatibility value; directional rays have no sprite radius.
    pub(crate) glare_radius: f32,
    pub(crate) medium_response: f32,
    pub(crate) occlusion_softness: f32,
}

impl Default for SunshaftsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            intensity: 0.34,
            exposure: 0.85,
            decay: 1.0,
            density: 0.9709481,
            force: 2.05,
            bright_threshold: 0.7188362,
            warmth: 0.9675861,
            first_person_occlusion: 1.0,
            sun_falloff: 1.088103,
            depth_reversed: true,
            debug_mask: false,
            sun_sample_px: 32,
            glare_radius: 0.07175863,
            medium_response: 1.0,
            occlusion_softness: 0.42,
        }
    }
}

impl SunshaftsConfig {
    fn sanitized(mut self) -> Self {
        let defaults = Self::default();
        self.intensity = finite_clamp(self.intensity, defaults.intensity, 0.0, 2.5);
        self.exposure = finite_clamp(self.exposure, defaults.exposure, 0.0, 2.8);
        // Preserve schema-one presets; the shader bounds decay to unity so
        // legacy values above one cannot amplify the radial integral.
        self.decay = finite_clamp(self.decay, defaults.decay, 0.65, 1.035);
        self.density = finite_clamp(self.density, defaults.density, 0.2, 1.35);
        self.force = finite_clamp(self.force, defaults.force, 0.0, 4.0);
        self.bright_threshold =
            finite_clamp(self.bright_threshold, defaults.bright_threshold, 0.0, 1.0);
        self.warmth = finite_clamp(self.warmth, defaults.warmth, 0.0, 1.0);
        self.first_person_occlusion = finite_clamp(
            self.first_person_occlusion,
            defaults.first_person_occlusion,
            0.0,
            1.0,
        );
        self.sun_falloff = finite_clamp(self.sun_falloff, defaults.sun_falloff, 0.16, 1.2);
        self.sun_sample_px = self.sun_sample_px.clamp(2, 48);
        self.glare_radius = finite_clamp(self.glare_radius, defaults.glare_radius, 0.01, 0.08);
        self.medium_response =
            finite_clamp(self.medium_response, defaults.medium_response, 0.0, 2.0);
        self.occlusion_softness = finite_clamp(
            self.occlusion_softness,
            defaults.occlusion_softness,
            0.0,
            0.75,
        );
        self
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DofFocusMode {
    #[default]
    Auto,
    Manual,
}

impl DofFocusMode {
    pub(crate) fn index(self) -> i32 {
        match self {
            Self::Auto => 0,
            Self::Manual => 1,
        }
    }

    pub(crate) fn from_index(value: i32) -> Self {
        if value == 1 { Self::Manual } else { Self::Auto }
    }

    fn config_value(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DofQuality {
    Balanced,
    #[default]
    High,
    Ultra,
}

impl DofQuality {
    pub(crate) fn index(self) -> i32 {
        match self {
            Self::Balanced => 0,
            Self::High => 1,
            Self::Ultra => 2,
        }
    }

    pub(crate) fn from_index(value: i32) -> Self {
        match value {
            0 => Self::Balanced,
            2 => Self::Ultra,
            _ => Self::High,
        }
    }

    fn config_value(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::High => "high",
            Self::Ultra => "ultra",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DofBlurStyle {
    Round,
    #[default]
    Soft,
}

impl DofBlurStyle {
    pub(crate) fn index(self) -> i32 {
        match self {
            Self::Round => 0,
            Self::Soft => 1,
        }
    }

    pub(crate) fn from_index(value: i32) -> Self {
        if value == 0 { Self::Round } else { Self::Soft }
    }

    fn config_value(self) -> &'static str {
        match self {
            Self::Round => "round",
            Self::Soft => "soft",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct DepthOfFieldConfig {
    pub(crate) enabled: bool,
    pub(crate) respect_vanilla_dof: bool,
    pub(crate) focus_mode: DofFocusMode,
    pub(crate) quality: DofQuality,
    pub(crate) blur_style: DofBlurStyle,
    pub(crate) manual_focus_distance: f32,
    pub(crate) focus_sample_radius: f32,
    pub(crate) focus_cluster_tolerance: f32,
    pub(crate) focus_deadband: f32,
    pub(crate) focus_near_seconds: f32,
    pub(crate) focus_far_seconds: f32,
    pub(crate) focus_range: f32,
    pub(crate) far_focus_range: f32,
    pub(crate) near_strength: f32,
    pub(crate) far_strength: f32,
    pub(crate) near_radius_pixels: f32,
    pub(crate) far_radius_pixels: f32,
    pub(crate) first_person_strength: f32,
    pub(crate) distant_blur_strength: f32,
    pub(crate) distant_blur_start: f32,
    pub(crate) distant_blur_end: f32,
    pub(crate) sky_blur_strength: f32,
    pub(crate) softness: f32,
}

impl Default for DepthOfFieldConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            respect_vanilla_dof: true,
            focus_mode: DofFocusMode::Auto,
            quality: DofQuality::High,
            blur_style: DofBlurStyle::Round,
            manual_focus_distance: 2_000.0,
            focus_sample_radius: 0.055,
            focus_cluster_tolerance: 0.18,
            focus_deadband: 0.025,
            focus_near_seconds: 0.12,
            focus_far_seconds: 0.28,
            focus_range: 10.18059,
            far_focus_range: 0.7314683,
            near_strength: 3.154982,
            far_strength: 0.6359164,
            near_radius_pixels: 4.238622,
            far_radius_pixels: 15.59164,
            first_person_strength: 0.3130381,
            distant_blur_strength: 0.3148831,
            distant_blur_start: 21_551.82,
            distant_blur_end: 6_291.923,
            sky_blur_strength: 0.1385609,
            softness: 0.0,
        }
    }
}

/// Machine-local depth producer; intentionally excluded from visual presets.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DepthProviderConfig {
    /// Disable OMV depth consumption and production.
    None,
    /// Select OMV's FNV-native world and first-person producer.
    #[default]
    #[serde(alias = "d3d9_auto")]
    #[serde(alias = "fallout_new_vegas_image_space")]
    #[serde(alias = "fallout_new_vegas_d3d_depth")]
    FalloutNewVegas,
    /// Borrow Depth Resolve's world-only texture without an OMV copy.
    DepthResolve,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct DiagnosticsConfig {
    pub(crate) debug_log: bool,
    // Deprecated compatibility field. Runtime frame summaries use a fixed
    // cadence, but older working configs must continue to load and round-trip.
    pub(crate) frame_pacing_update_interval_ms: u32,
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        Self {
            debug_log: false,
            frame_pacing_update_interval_ms: 500,
        }
    }
}

pub(crate) fn load_config() -> &'static PsychoGraphicsConfig {
    CONFIG.get_or_init(load_startup_config)
}

pub(crate) fn load_menu_config_from_disk() -> Result<GraphicsMenuConfig> {
    let config =
        load_working_config().with_context(|| format!("failed to reload {CONFIG_PATH}"))?;
    Ok(GraphicsMenuConfig::from(&config))
}

/// Sample counts supported by the native world target factory (B6D170).
/// Stored outside the startup and shareable preset graphs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Msaa {
    #[default]
    Off = 0,
    X2 = 2,
    X4 = 4,
    X8 = 8,
}

// The worker and UI only exchange a requested count. The render thread
// admits it independently, so a device fallback never overwrites the choice.
static REQUESTED_MSAA: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

impl Msaa {
    pub(crate) fn from_samples(samples: u8) -> Self {
        match samples {
            2 => Self::X2,
            4 => Self::X4,
            8 => Self::X8,
            _ => Self::Off,
        }
    }

    /// Current machine preference, first published at DeferredInit.
    pub(crate) fn requested() -> Self {
        Self::from_samples(REQUESTED_MSAA.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Publish without touching native state from ImGui or the IO worker.
    pub(crate) fn request(self) {
        REQUESTED_MSAA.store(self as u8, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::X2 => "2x",
            Self::X4 => "4x",
            Self::X8 => "8x",
        }
    }
}

/// Machine settings owned by the deferred renderer and Current Look worker.
#[derive(Default)]
pub(crate) struct DeferredGraphics {
    pub(crate) shadows: NativeShadowsConfig,
    pub(crate) msaa: Msaa,
}

/// Load deferred settings without widening the plugin-load config graph.
///
/// Callers must run at or after `DeferredInit`, or on an already-established
/// persistence worker. Keeping this parser separate is a startup-safety
/// requirement: BaseObjectSwapper is sensitive to otherwise harmless changes
/// in OMV's values and publications while xNVSE is still loading plugin data.
pub(crate) fn load_deferred_graphics() -> Result<DeferredGraphics> {
    let content = match fs::read_to_string(CONFIG_PATH) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match fs::read_to_string(DEFAULT_CONFIG_PATH) {
                Ok(content) => content,
                Err(default_err) if default_err.kind() == std::io::ErrorKind::NotFound => {
                    include_str!("../config/omv.toml").to_owned()
                }
                Err(default_err) => {
                    return Err(default_err)
                        .with_context(|| format!("failed to read {DEFAULT_CONFIG_PATH}"));
                }
            }
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {CONFIG_PATH}"));
        }
    };
    parse_deferred_graphics(&content)
}

#[cfg(test)]
fn parse_native_shadows_config(content: &str) -> Result<NativeShadowsConfig> {
    Ok(parse_deferred_graphics(content)?.shadows)
}

fn parse_deferred_graphics(content: &str) -> Result<DeferredGraphics> {
    let value = content
        .parse::<toml::Value>()
        .context("configuration is not valid TOML")?;
    let declared_version = value
        .get("config_schema_version")
        .and_then(toml::Value::as_integer)
        .unwrap_or(0);
    if declared_version < 0 {
        anyhow::bail!("config_schema_version cannot be negative");
    }
    let declared_version = declared_version as u32;
    match declared_version {
        0 | CONFIG_SCHEMA_VERSION => {}
        version if version > CONFIG_SCHEMA_VERSION => anyhow::bail!(
            "configuration schema {version} is newer than supported schema {CONFIG_SCHEMA_VERSION}"
        ),
        version => anyhow::bail!("configuration schema {version} has no registered migration"),
    }

    let Some(graphics) = value.get("graphics") else {
        return Ok(DeferredGraphics::default());
    };
    let msaa = match graphics.get("msaa_samples") {
        None => Msaa::Off,
        Some(value) => match value.as_integer() {
            Some(count @ (0 | 2 | 4 | 8)) => Msaa::from_samples(count as u8),
            _ => {
                log::warn!("[MSAA] Invalid graphics.msaa_samples, using Off");
                Msaa::Off
            }
        },
    };
    let shadows = match graphics.get("native_shadows") {
        Some(table) => table
            .clone()
            .try_into::<NativeShadowsConfig>()
            .context("graphics.native_shadows does not match schema one")?
            .sanitized(),
        None => NativeShadowsConfig::default(),
    };
    Ok(DeferredGraphics { shadows, msaa })
}

fn load_startup_config() -> PsychoGraphicsConfig {
    load_working_config().unwrap_or_else(|err| {
        log::error!("[CONFIG] Could not load OMV configuration: {err:#}");
        shipped_default_config().unwrap_or_else(|default_err| {
            log::error!("[CONFIG] Embedded default is invalid: {default_err:#}");
            PsychoGraphicsConfig::default()
        })
    })
}

fn load_working_config() -> Result<PsychoGraphicsConfig> {
    match fs::read_to_string(CONFIG_PATH) {
        Ok(content) => parse_versioned_config(&content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match fs::read_to_string(DEFAULT_CONFIG_PATH) {
                Ok(content) => parse_versioned_config(&content)
                    .with_context(|| format!("failed to parse {DEFAULT_CONFIG_PATH}")),
                Err(default_err) if default_err.kind() == std::io::ErrorKind::NotFound => {
                    shipped_default_config()
                }
                Err(default_err) => Err(default_err)
                    .with_context(|| format!("failed to read {DEFAULT_CONFIG_PATH}")),
            }
        }
        Err(err) => Err(err).with_context(|| format!("failed to read {CONFIG_PATH}")),
    }
}

fn shipped_default_config() -> Result<PsychoGraphicsConfig> {
    parse_versioned_config(include_str!("../config/omv.toml"))
        .context("failed to parse embedded default configuration")
}

fn parse_versioned_config(content: &str) -> Result<PsychoGraphicsConfig> {
    let value = content
        .parse::<toml::Value>()
        .context("configuration is not valid TOML")?;
    let declared_version = value
        .get("config_schema_version")
        .and_then(toml::Value::as_integer)
        .unwrap_or(0);
    if declared_version < 0 {
        anyhow::bail!("config_schema_version cannot be negative");
    }
    let declared_version = declared_version as u32;
    match declared_version {
        0 | CONFIG_SCHEMA_VERSION => {}
        version if version > CONFIG_SCHEMA_VERSION => anyhow::bail!(
            "configuration schema {version} is newer than supported schema {CONFIG_SCHEMA_VERSION}"
        ),
        version => anyhow::bail!("configuration schema {version} has no registered migration"),
    }
    value
        .try_into::<PsychoGraphicsConfig>()
        .context("configuration does not match its declared schema")
}

/// Frozen menu/settings handoff created during `NVSEPlugin_Load`.
///
/// Do not add state for a deferred engine route here. This value is embedded
/// in `RuntimeSettings`, the live runtime owner, and Current Look messages, so
/// one field widens several pre-Deferred allocations and copies. Deferred
/// features must provide their menu with a separate post-Deferred snapshot.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GraphicsMenuConfig {
    pub(crate) screen_space_shaders: bool,
    pub(crate) native_pbr: NativePbrConfig,
    pub(crate) native_sky: NativeSkyConfig,
    pub(crate) embedded_effects: EmbeddedEffectsConfig,
    pub(crate) depth_provider: DepthProviderConfig,
    pub(crate) menu_toggle_key: u32,
    pub(crate) shader_scan_interval_ms: u64,
    pub(crate) debug_log: bool,
    // Retained so Current Look autosave preserves the deprecated working
    // config field without exposing its old cadence control in the UI.
    pub(crate) frame_pacing_update_interval_ms: u32,
    /// Non-preset camera/display adaptation staged with the working config.
    pub(crate) adaptive_tone: AdaptiveToneConfig,
}

impl Default for GraphicsMenuConfig {
    fn default() -> Self {
        let graphics = GraphicsConfig::default();
        let diagnostics = DiagnosticsConfig::default();
        Self {
            screen_space_shaders: graphics.screen_space_shaders,
            native_pbr: graphics.native_pbr,
            native_sky: graphics.native_sky,
            embedded_effects: graphics.embedded_effects,
            depth_provider: graphics.depth_provider,
            menu_toggle_key: graphics.menu_toggle_key,
            shader_scan_interval_ms: graphics.shader_scan_interval_ms,
            debug_log: diagnostics.debug_log,
            frame_pacing_update_interval_ms: diagnostics.frame_pacing_update_interval_ms,
            adaptive_tone: graphics.adaptive_tone,
        }
    }
}

impl From<&PsychoGraphicsConfig> for GraphicsMenuConfig {
    fn from(value: &PsychoGraphicsConfig) -> Self {
        Self {
            screen_space_shaders: value.graphics.screen_space_shaders,
            native_pbr: value.graphics.native_pbr.sanitized(),
            native_sky: value.graphics.native_sky,
            embedded_effects: value.graphics.embedded_effects.sanitized(),
            depth_provider: value.graphics.depth_provider,
            menu_toggle_key: value.graphics.menu_toggle_key,
            shader_scan_interval_ms: value.graphics.shader_scan_interval_ms,
            debug_log: value.diagnostics.debug_log,
            frame_pacing_update_interval_ms: sanitize_frame_pacing_update_interval_ms(
                value.diagnostics.frame_pacing_update_interval_ms,
            ),
            adaptive_tone: value.graphics.adaptive_tone.sanitized(),
        }
    }
}

pub(crate) fn sanitize_frame_pacing_update_interval_ms(interval_ms: u32) -> u32 {
    if interval_ms == 0 {
        0
    } else {
        interval_ms.clamp(50, 2_000)
    }
}

impl DepthProviderConfig {
    pub(crate) fn config_value(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FalloutNewVegas => "fallout_new_vegas",
            Self::DepthResolve => "depth_resolve",
        }
    }
}

impl EmbeddedEffectsConfig {
    pub(crate) fn phase_for_kind(kind: EmbeddedEffectKind) -> ShaderPhase {
        match kind {
            EmbeddedEffectKind::FastAmbientOcclusion
            | EmbeddedEffectKind::ContactAmbientOcclusion => ShaderPhase::ScenePreImageSpace,
            EmbeddedEffectKind::VolumetricFog | EmbeddedEffectKind::VolumetricLighting => {
                ShaderPhase::ScenePostImageSpace
            }
            EmbeddedEffectKind::BloomingHdr | EmbeddedEffectKind::ColorGrade => {
                ShaderPhase::FinalImageSpace
            }
            EmbeddedEffectKind::FastFxaa
            | EmbeddedEffectKind::Nfaa
            | EmbeddedEffectKind::Axaa
            | EmbeddedEffectKind::Dlaa
            | EmbeddedEffectKind::Smaa => ShaderPhase::FinalImageSpace,
            EmbeddedEffectKind::Sunshafts
            | EmbeddedEffectKind::DepthOfField
            | EmbeddedEffectKind::MotionBlur
            | EmbeddedEffectKind::TemporalAa => ShaderPhase::ScenePostImageSpace,
        }
    }
}

#[cfg(test)]
#[path = "support/config_tests.rs"]
mod tests;
