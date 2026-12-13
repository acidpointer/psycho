//! Runtime atmosphere settings and admission thresholds derived from menu configuration.

use super::*;

#[derive(Clone, Copy, Debug)]
pub(crate) struct AtmosphereSettings {
    pub(super) fog_enabled: bool,
    pub(super) lighting_enabled: bool,
    pub(super) density: f32,
    pub(super) height_density: f32,
    pub(super) height_falloff: f32,
    pub(super) base_height: f32,
    pub(crate) max_distance: f32,
    pub(super) scattering_albedo: f32,
    pub(super) noise_amount: f32,
    pub(super) noise_scale: f32,
    pub(super) noise_speed: f32,
    pub(super) temporal_stability: f32,
    pub(super) debug_view: i32,
    pub(super) quality: AtmosphereQuality,
    pub(super) lighting_intensity: f32,
    pub(super) lighting_medium_density: f32,
    pub(super) anisotropy: f32,
    pub(super) shaft_strength: f32,
    pub(super) sun_disk_boost: f32,
    pub(super) shaft_quality: AtmosphereQuality,
    pub(super) directional_occlusion: DirectionalOcclusionSource,
    pub(crate) local_lights_enabled: bool,
    pub(super) local_lights_intensity: f32,
    pub(super) local_lights_quality: AtmosphereQuality,
}

impl AtmosphereSettings {
    pub(crate) fn from_config(
        fog: VolumetricFogConfig,
        lighting: VolumetricLightingConfig,
    ) -> Self {
        Self {
            fog_enabled: fog.enabled,
            lighting_enabled: lighting.enabled,
            density: finite(fog.density, 0.0).clamp(0.0, 0.001),
            height_density: finite(fog.height_density, 0.000003).clamp(0.0, 0.001),
            height_falloff: finite(fog.height_falloff, 0.00006).clamp(0.000001, 0.01),
            base_height: finite(fog.base_height, 0.0).clamp(-100_000.0, 100_000.0),
            max_distance: if fog.enabled {
                finite(fog.max_distance, 120_000.0).clamp(1_000.0, 250_000.0)
            } else {
                finite(lighting.max_distance, 120_000.0).clamp(1_000.0, 250_000.0)
            },
            scattering_albedo: finite(fog.scattering_albedo, 0.88).clamp(0.0, 1.0),
            noise_amount: finite(fog.noise_amount, 0.18).clamp(0.0, 1.0),
            noise_scale: finite(fog.noise_scale, 0.00035).clamp(0.000001, 0.05),
            noise_speed: finite(fog.noise_speed, 0.02).clamp(0.0, 1.0),
            temporal_stability: finite(fog.temporal_stability, 0.9).clamp(0.0, 0.98),
            debug_view: selected_debug_view(fog.debug_view, lighting.debug_view),
            quality: if fog.enabled {
                fog.quality
            } else {
                lighting.shaft_quality
            },
            lighting_intensity: finite(lighting.intensity, 0.95).clamp(0.0, 8.0),
            lighting_medium_density: finite(lighting.medium_density, 0.000002).clamp(0.0, 0.001),
            anisotropy: finite(lighting.anisotropy, 0.58).clamp(-0.8, 0.9),
            shaft_strength: finite(lighting.shaft_strength, 1.0).clamp(0.0, 1.0),
            sun_disk_boost: finite(lighting.sun_disk_boost, 0.0).clamp(0.0, 8.0),
            shaft_quality: lighting.shaft_quality,
            directional_occlusion: lighting.directional_occlusion,
            local_lights_enabled: lighting.local_lights_enabled,
            local_lights_intensity: finite(lighting.local_lights_intensity, 1.5).clamp(0.0, 4.0),
            local_lights_quality: lighting.local_lights_quality,
        }
    }

    pub(crate) fn from_sources(
        fog: Option<&ScreenShaderSource>,
        lighting: Option<&ScreenShaderSource>,
    ) -> Self {
        let fog_constants = fog.map(|source| source.option_constants.as_slice());
        let lighting_constants = lighting.map(|source| source.option_constants.as_slice());
        let fog_enabled = fog.is_some();
        let lighting_enabled = lighting.is_some();
        let density = option_component(fog_constants, 0, 0, 0.0);
        let height_density = option_component(fog_constants, 0, 1, 0.000003);
        let height_falloff = option_component(fog_constants, 0, 2, 0.00006);
        let base_height = option_component(fog_constants, 0, 3, 0.0);
        let max_distance = option_component(fog_constants, 1, 0, 120_000.0);
        let scattering_albedo = option_component(fog_constants, 1, 1, 0.88);
        let noise_amount = option_component(fog_constants, 1, 2, 0.18);
        let noise_scale = option_component(fog_constants, 1, 3, 0.00035);
        let noise_speed = option_component(fog_constants, 2, 0, 0.02);
        let temporal_stability = option_component(fog_constants, 2, 1, 0.9);
        let fog_debug = fog_constants
            .and_then(|constants| constants.get(2))
            .map_or(0, |value| finite_i32(value[3]));
        let lighting_intensity = option_component(lighting_constants, 0, 0, 0.95);
        let lighting_medium_density = option_component(lighting_constants, 0, 1, 0.000002);
        let lighting_max_distance = option_component(lighting_constants, 0, 2, 120_000.0);
        let anisotropy = option_component(lighting_constants, 0, 3, 0.58);
        let shaft_strength = option_component(lighting_constants, 1, 0, 1.0);
        let sun_disk_boost = option_component(lighting_constants, 1, 1, 0.0);
        let lighting_debug = lighting_constants
            .and_then(|constants| constants.get(2))
            .map_or(0, |value| finite_i32(value[3]));
        let fog_quality = fog_constants
            .and_then(|constants| constants.get(2))
            .map(|value| AtmosphereQuality::from_index(finite_i32(value[2])));
        let lighting_quality = lighting_constants
            .and_then(|constants| constants.get(1))
            .map(|value| AtmosphereQuality::from_index(finite_i32(value[2])));
        let local_lights_enabled = lighting_constants
            .and_then(|constants| constants.get(2))
            .is_some_and(|value| value[0] >= 0.5);
        let local_lights_intensity = option_component(lighting_constants, 2, 1, 1.5);
        let local_lights_quality = lighting_constants
            .and_then(|constants| constants.get(2))
            .map_or(AtmosphereQuality::High, |value| {
                AtmosphereQuality::from_index(finite_i32(value[2]))
            });
        let directional_occlusion = DirectionalOcclusionSource::from_index(
            lighting_constants
                .and_then(|constants| constants.get(4))
                .map_or(0, |value| finite_i32(value[0])),
        );
        let quality = fog_quality.or(lighting_quality).unwrap_or_default();

        Self {
            fog_enabled,
            lighting_enabled,
            density: finite(density, 0.0).clamp(0.0, 0.001),
            height_density: finite(height_density, 0.000003).clamp(0.0, 0.001),
            height_falloff: finite(height_falloff, 0.00006).clamp(0.000001, 0.01),
            base_height: finite(base_height, 0.0).clamp(-100_000.0, 100_000.0),
            max_distance: if fog_enabled {
                finite(max_distance, 120_000.0).clamp(1_000.0, 250_000.0)
            } else {
                finite(lighting_max_distance, 120_000.0).clamp(1_000.0, 250_000.0)
            },
            scattering_albedo: finite(scattering_albedo, 0.88).clamp(0.0, 1.0),
            noise_amount: finite(noise_amount, 0.18).clamp(0.0, 1.0),
            noise_scale: finite(noise_scale, 0.00035).clamp(0.000001, 0.05),
            noise_speed: finite(noise_speed, 0.02).clamp(0.0, 1.0),
            temporal_stability: finite(temporal_stability, 0.9).clamp(0.0, 0.98),
            debug_view: selected_debug_view(fog_debug, lighting_debug),
            quality,
            lighting_intensity: finite(lighting_intensity, 0.95).clamp(0.0, 8.0),
            lighting_medium_density: finite(lighting_medium_density, 0.000002).clamp(0.0, 0.001),
            anisotropy: finite(anisotropy, 0.58).clamp(-0.8, 0.9),
            shaft_strength: finite(shaft_strength, 1.0).clamp(0.0, 1.0),
            sun_disk_boost: finite(sun_disk_boost, 0.0).clamp(0.0, 8.0),
            shaft_quality: lighting_quality.unwrap_or_default(),
            directional_occlusion,
            local_lights_enabled,
            local_lights_intensity: finite(local_lights_intensity, 1.5).clamp(0.0, 4.0),
            local_lights_quality,
        }
    }

    pub(crate) fn requires_world_color(self) -> bool {
        self.requires_integration() || self.debug_view != 0
    }

    pub(crate) fn requires_depth(self) -> bool {
        self.requires_integration() || self.debug_view != 0
    }

    /// The local pass may use fog's medium even with directional lighting off.
    pub(crate) fn requires_local_lights(self) -> bool {
        self.local_lights_enabled
            && self.local_lights_intensity > 0.0
            && self.requires_world_color()
    }

    pub(crate) fn requires_integration(self) -> bool {
        (self.fog_enabled && (self.density > 0.0 || self.height_density > 0.0))
            || (self.lighting_enabled && self.lighting_medium_density > 0.0)
            // Local volumetric lights are an independent lighting family.
            // Users may intentionally keep them while directional sunlight is
            // disabled, so this condition must not inherit lighting_enabled.
            || (self.local_lights_enabled
                && self.local_lights_intensity > 0.0
                && self.lighting_medium_density > 0.0)
    }

    pub(crate) fn estimated_horizontal_transmittance(self, frame: AtmosphereFrame) -> f32 {
        if !self.fog_enabled {
            return (-(self.effective_uniform_density(false)) * frame.distance_bound)
                .exp()
                .clamp(0.0, 1.0);
        }
        let camera_height = frame.camera.world_transform.translation[2];
        let height_density = self.height_density
            * (-(camera_height - self.base_height) * self.height_falloff)
                .exp()
                .clamp(0.0, 64.0);
        (-(self.effective_uniform_density(true) + height_density) * frame.distance_bound)
            .exp()
            .clamp(0.0, 1.0)
    }

    pub(super) fn target_scale(self, local_ready: bool) -> u32 {
        let mut quality = self.quality;
        if self.lighting_enabled
            && self.lighting_intensity > 0.0
            && self.shaft_quality.index() > quality.index()
        {
            quality = self.shaft_quality;
        }
        if local_ready
            && self.local_lights_enabled
            && self.local_lights_intensity > 0.0
            && self.local_lights_quality.index() > quality.index()
        {
            quality = self.local_lights_quality;
        }
        match quality {
            AtmosphereQuality::Performance => 4,
            AtmosphereQuality::High | AtmosphereQuality::Ultra => 2,
        }
    }

    pub(super) fn sample_count(self) -> u32 {
        match self.quality {
            AtmosphereQuality::Performance => 8,
            AtmosphereQuality::High => 12,
            AtmosphereQuality::Ultra => 20,
        }
    }

    pub(super) fn shader_index(self) -> usize {
        self.quality.index() as usize
    }

    pub(super) fn shaft_sample_count(self) -> u32 {
        match self.shaft_quality {
            AtmosphereQuality::Performance => 24,
            AtmosphereQuality::High => 40,
            AtmosphereQuality::Ultra => 56,
        }
    }

    pub(super) fn shaft_shader_index(self) -> usize {
        self.shaft_quality.index() as usize
    }

    pub(super) fn world_shadow_sample_count(self) -> u32 {
        // The quarter-resolution world march has its own 8/12/20 budget;
        // 24/40/56 belongs to the projected radial fallback. Fog Quality must
        // not override the independently selected directional-light tier.
        match self.shaft_quality {
            AtmosphereQuality::Performance => 8,
            AtmosphereQuality::High => 12,
            AtmosphereQuality::Ultra => 20,
        }
    }

    pub(super) fn local_shader_index(self) -> usize {
        self.local_lights_quality.index() as usize
    }

    pub(super) fn lighting_debug_view(self) -> i32 {
        (self.debug_view - LIGHTING_DEBUG_BASE).max(0)
    }

    pub(super) fn fog_debug_view(self) -> i32 {
        if self.debug_view <= LIGHTING_DEBUG_BASE {
            self.debug_view
        } else {
            0
        }
    }

    pub(super) fn effective_uniform_density(self, fog_active: bool) -> f32 {
        // Lighting needs aerosol even where the height fog has dissipated.
        // Use a shared lower bound, not a second independently emitting medium.
        let lighting_density = if self.lighting_enabled || self.local_lights_enabled {
            self.lighting_medium_density
        } else {
            0.0
        };
        if fog_active {
            self.density.max(lighting_density)
        } else {
            lighting_density
        }
    }

    pub(super) fn effective_scattering_albedo(self, fog_active: bool) -> f32 {
        if fog_active {
            self.scattering_albedo
        } else {
            1.0
        }
    }
}

pub(super) fn selected_debug_view(fog: i32, lighting: i32) -> i32 {
    let lighting = lighting.clamp(0, 8);
    if lighting != 0 {
        LIGHTING_DEBUG_BASE + lighting
    } else {
        fog.clamp(0, LIGHTING_DEBUG_BASE)
    }
}
