//! World-only volumetric atmosphere foundation.
//!
//! Atmosphere admission is deliberately split from depth-backed rendering.
//! [`atmosphere_admission`] consumes only CPU-published scene state and may
//! reject work solely when the effect is proven to have no visible output.
//! Missing or incoherent state is conservative: the render transaction
//! continues so the later depth-backed gate retains the established fallback
//! behavior. This ordering prevents a no-contribution frame from paying for a
//! full-resolution MSAA depth resolve, color copy, shader initialization, or
//! render-state transaction.
//!
//! Directional shadow integration reuses quarter-resolution shaft targets:
//! a complete reduced-depth interval feeds an FP16 blocked-scattering field,
//! which both ordinary haze layers reconstruct with depth-aware taps. The
//! existing prepared mask slot owns field generation and projected fallback;
//! static owner/config layouts and preparation lifecycle remain unchanged.
//! Device-owned targets die on reset. Missing maps retain projected fallback.
//! Uniform air evaluates segment extinction once per endpoint; varying fog
//! retains the general evaluator. Existing reduced depth supplies field input,
//! and capable devices write both haze layers in one MRT draw. Secondary
//! program admission is device-owned; complete primary programs remain usable.
//!
//! Local lights are a screen-space glow: one closed-form camera-ray segment per
//! reduced pixel and light, clipped by opaque depth, with no point-shadow
//! resource and no per-segment probe ladder. Every on-screen source light is
//! drawn in the current frame; there is no admission budget, lease, or fade, so
//! a light appears and retires with the exact source epoch. Equal-depth far
//! cells skip unused local work. Half/quarter target profiles are retained after
//! first use to avoid camera-driven reallocations, and die with this device owner.

mod settings;
pub(crate) use settings::AtmosphereSettings;
#[cfg(test)]
use settings::selected_debug_view;

mod bytecode;
mod medium;
mod passes;
pub(crate) use bytecode::service_preparation;
use bytecode::{AtmosphereBytecode, LocalLightBytecode, PixelPrograms, ShaftBytecode};
#[cfg(test)]
use passes::{
    ScissorRect, draw_depth_reduce_to, draw_interval_reduce_to, draw_local_light_batch,
    local_light_shader_instruction_work, local_phase_control, union_scissor, view_to_world_rows,
    write_batched_light_constants,
};

pub(crate) use medium::atmosphere_admission;
#[cfg(test)]
use medium::{
    atmosphere_layer_blend, encode_extended_srgb, fog_integration_gate, layered_tap_weight,
    resolve_directional_light, resolve_medium_color,
};
use medium::{
    base_medium_density, directional_source_transient, fog_composition_gate,
    fog_integration_gate_with, resolve_contributions, resolve_projected_shaft_light,
    retain_directional_light,
};

use passes::{
    IntegrationPass, LocalShadowMode, UsableLocalLight, draw_composition, draw_debug,
    draw_depth_reduce, draw_integration, draw_local_lights, draw_shaft_mask, draw_shaft_radial,
    draw_world_field_depth, local_light_draw_count, local_light_scissor, log_composition_gate,
};

#[cfg(test)]
use super::directional_sky::decode_extended_srgb;
use super::directional_sky::{linearize_native_color, resolve_directional_sky_source};

use std::{
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use anyhow::Result;
use libpsycho::os::windows::directx9::{
    D3DBLEND_ONE, D3DBLENDOP_ADD, D3DCULL_NONE, D3DFMT_A8R8G8B8, D3DFMT_A16B16G16R16F,
    D3DFMT_G16R16F, D3DFORMAT, D3DPOOL_MANAGED, D3DRS_ADAPTIVETESS_Y, D3DRS_ALPHABLENDENABLE,
    D3DRS_ALPHATESTENABLE, D3DRS_BLENDOP, D3DRS_COLORWRITEENABLE, D3DRS_COLORWRITEENABLE1,
    D3DRS_CULLMODE, D3DRS_DESTBLEND, D3DRS_MULTISAMPLEANTIALIAS, D3DRS_MULTISAMPLEMASK,
    D3DRS_POINTSIZE, D3DRS_SCISSORTESTENABLE, D3DRS_SRCBLEND, D3DRS_SRGBWRITEENABLE,
    D3DRS_STENCILENABLE, D3DRS_ZENABLE, D3DRS_ZWRITEENABLE, D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV,
    D3DSAMP_ADDRESSW, D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER, D3DSAMP_MIPFILTER, D3DSAMP_SRGBTEXTURE,
    D3DSURFACE_DESC, D3DTA_TEXTURE, D3DTADDRESS_CLAMP, D3DTADDRESS_WRAP, D3DTEXF_LINEAR,
    D3DTEXF_NONE, D3DTEXF_POINT, D3DTOP_SELECTARG1, D3DTSS_ALPHAARG1, D3DTSS_ALPHAOP,
    D3DTSS_COLORARG1, D3DTSS_COLOROP, D3DVIEWPORT9, Device9Ref, Direct3DResult, PixelShader9,
    ScreenVertex, Surface9, Texture9, USAGE_RENDER_TARGET, direct3d_failure,
};

use crate::{
    backend::{AtmosphereFrame, DepthTexture},
    config::{
        AtmosphereQuality, DirectionalOcclusionSource, VolumetricFogConfig,
        VolumetricLightingConfig,
    },
    effects::shadows,
    shaders::{self, ScreenShaderSource},
};
use parking_lot::Mutex;

const COLOR_WRITE_ALL: u32 = 0x0F;
const AMD_ALPHA_TO_COVERAGE_OFF: u32 = u32::from_le_bytes(*b"A2M0");
const MAX_CONTRACT_LOGS: u32 = 32;
const DEPTH_REDUCE_SHADER: &[u8] =
    include_bytes!("../../../../shaders/embedded/atmosphere_depth_reduce.hlsl");
const INTEGRATE_SHADER: &[u8] =
    include_bytes!("../../../../shaders/embedded/atmosphere_integrate.hlsl");
const COMPOSE_SHADER: &[u8] =
    include_bytes!("../../../../shaders/embedded/atmosphere_compose.hlsl");
const DEBUG_SHADER: &[u8] = include_bytes!("../../../../shaders/embedded/atmosphere_debug.hlsl");
const SHAFT_MASK_SHADER: &[u8] =
    include_bytes!("../../../../shaders/embedded/atmosphere_shaft_mask.hlsl");
const SHAFT_RADIAL_SHADER: &[u8] =
    include_bytes!("../../../../shaders/embedded/atmosphere_shaft_radial.hlsl");
const LOCAL_LIGHT_SHADER: &[u8] =
    include_bytes!("../../../../shaders/embedded/atmosphere_local_light.hlsl");
const DENSITY_NOISE_SIZE: u32 = 64;
const DENSITY_NOISE_SEED: u32 = 0xA7F4_31D9;
const LIGHTING_DEBUG_BASE: i32 = 8;
const SHAFT_TARGET_SCALE: u32 = 4;
const LOCAL_LIGHT_RENDER_CAPACITY: usize = crate::fnv_local_lights::LOCAL_LIGHT_CAPACITY;
const LOCAL_LIGHT_BATCH_SIZE: usize = 4;

static COMPILE_STARTED: AtomicBool = AtomicBool::new(false);
static COMPILE_FAILED: AtomicBool = AtomicBool::new(false);
static COMPILE_READY: AtomicBool = AtomicBool::new(false);
static LOCAL_LIGHT_CULL_WARNED: AtomicBool = AtomicBool::new(false);
static BYTECODE: LazyLock<Mutex<Option<AtmosphereBytecode>>> = LazyLock::new(|| Mutex::new(None));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AtmosphereSourceTransfer {
    ExtendedSrgb,
}

impl AtmosphereSourceTransfer {
    const fn label(self) -> &'static str {
        match self {
            Self::ExtendedSrgb => "extended-srgb",
        }
    }
}

const SOURCE_TRANSFER: AtmosphereSourceTransfer = AtmosphereSourceTransfer::ExtendedSrgb;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FogIntegrationGate {
    Disabled,
    EmptyMedium,
    MissingDepthContract,
    MissingWorldTransform,
    ExteriorUnknown,
    Interior,
    UnderwaterUnknown,
    Underwater,
    NoReadyContribution,
    Ready,
}

/// Result of the CPU-only atmosphere admission test.
///
/// `RequiredOrUncertain` includes both known visible work and incomplete
/// publication contracts. Treating uncertainty as required is intentional:
/// only `NoVisibleContribution` is allowed to bypass depth and color work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AtmosphereAdmission {
    RequiredOrUncertain,
    NoVisibleContribution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FogCompositionGate {
    DebugView,
    IntegrationUnavailable,
    MissingWorldColor,
    UnsupportedWorldTarget,
    TaaAlphaUnavailable,
    Ready,
}

impl FogCompositionGate {
    fn label(self) -> &'static str {
        match self {
            Self::DebugView => "debug_view",
            Self::IntegrationUnavailable => "integration_unavailable",
            Self::MissingWorldColor => "missing_world_color",
            Self::UnsupportedWorldTarget => "unsupported_world_target",
            Self::TaaAlphaUnavailable => "taa_alpha_unavailable",
            Self::Ready => "ready",
        }
    }
}

impl FogIntegrationGate {
    fn label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::EmptyMedium => "empty_medium",
            Self::MissingDepthContract => "missing_depth_contract",
            Self::MissingWorldTransform => "missing_world_transform",
            Self::ExteriorUnknown => "exterior_unknown",
            Self::Interior => "interior",
            Self::UnderwaterUnknown => "underwater_unknown",
            Self::Underwater => "underwater",
            Self::NoReadyContribution => "no_ready_contribution",
            Self::Ready => "ready",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct MediumColor {
    linear_rgb: [f32; 3],
}

#[derive(Clone, Copy, Debug)]
struct DirectionalLight {
    world_direction: [f32; 3],
    linear_color: [f32; 3],
    linear_disk_delta: [f32; 3],
    radiance_scale: f32,
    projection: crate::backend::SunProjectionFrame,
}

#[derive(Clone, Copy, Debug)]
struct AtmosphereContributions {
    medium_color: [f32; 3],
    zenith_delta: [f32; 3],
    fog: bool,
    light: Option<DirectionalLight>,
}

impl AtmosphereContributions {
    fn retain_light(
        &mut self,
        previous: Option<DirectionalLight>,
        transient: bool,
    ) -> Option<DirectionalLight> {
        let (light, retained) = retain_directional_light(previous, self.light, transient);
        self.light = light;
        retained
    }

    fn projected_shaft(self, admitted: bool) -> Option<DirectionalLight> {
        self.light
            .filter(|_| admitted)
            .and_then(resolve_projected_shaft_light)
    }

    fn any(self) -> bool {
        self.fog || self.light.is_some()
    }

    fn lighting_ready(self) -> bool {
        self.light.is_some()
    }
}

#[cfg(test)]
fn henyey_greenstein(mu: f32, anisotropy: f32) -> f32 {
    let mu = finite(mu, 0.0).clamp(-1.0, 1.0);
    let g = finite(anisotropy, 0.0).clamp(-0.8, 0.9);
    let denominator = (1.0 + g * g - 2.0 * g * mu).max(0.000001);
    (1.0 - g * g) / (4.0 * core::f32::consts::PI * denominator.powf(1.5))
}

#[cfg(test)]
fn directional_phase_response(mu: f32, anisotropy: f32) -> f32 {
    henyey_greenstein(mu, anisotropy) * 4.0 * core::f32::consts::PI
}

#[cfg(test)]
fn directional_scatter_amount(
    medium_transmittance: f32,
    scattering_albedo: f32,
    lighting_density: f32,
    distance: f32,
) -> f32 {
    let fog_amount = (1.0 - finite(medium_transmittance, 1.0).clamp(0.0, 1.0))
        * finite(scattering_albedo, 0.0).clamp(0.0, 1.0);
    let lighting_optical_depth =
        (finite(lighting_density, 0.0).max(0.0) * finite(distance, 0.0).max(0.0)).clamp(0.0, 40.0);
    fog_amount.max(1.0 - (-lighting_optical_depth).exp())
}

#[cfg(test)]
fn bounded_shaft_visibility(field: f32, projection_fade: f32, strength: f32) -> f32 {
    let field = finite(field, 1.0).clamp(0.0, 1.0);
    let influence =
        finite(projection_fade, 0.0).clamp(0.0, 1.0) * finite(strength, 0.0).clamp(0.0, 1.0);
    1.0 + (field - 1.0) * influence
}

#[cfg(test)]
fn shaft_visibility_from_blocked_fraction(
    blocked_fraction: f32,
    projection_fade: f32,
    strength: f32,
) -> f32 {
    let field = (-12.0 * finite(blocked_fraction, 0.0).clamp(0.0, 1.0)).exp();
    bounded_shaft_visibility(field, projection_fade, strength)
}

#[cfg(test)]
fn directional_radiance(
    base: [f32; 3],
    disk_delta: [f32; 3],
    disk_boost: f32,
    mu: f32,
) -> [f32; 3] {
    let disk_lobe = smooth01(((finite(mu, 0.0) - 0.995) / (0.9999 - 0.995)).clamp(0.0, 1.0));
    let boost = finite(disk_boost, 0.0).clamp(0.0, 8.0) * disk_lobe;
    [
        finite(base[0], 0.0).max(0.0) + finite(disk_delta[0], 0.0).max(0.0) * boost,
        finite(base[1], 0.0).max(0.0) + finite(disk_delta[1], 0.0).max(0.0) * boost,
        finite(base[2], 0.0).max(0.0) + finite(disk_delta[2], 0.0).max(0.0) * boost,
    ]
}

fn project_sun_from_captured_camera(
    camera: crate::backend::CameraFrame,
    world_direction: [f32; 3],
) -> crate::backend::SunProjectionFrame {
    crate::backend::project_world_direction(camera, world_direction)
}

#[cfg(test)]
fn smooth01(value: f32) -> f32 {
    let value = finite(value, 0.0).clamp(0.0, 1.0);
    value * value * (3.0 - 2.0 * value)
}

fn dot3(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

#[cfg(test)]
fn ray_sphere_interval(
    origin: [f32; 3],
    direction: [f32; 3],
    center: [f32; 3],
    radius: f32,
    depth_distance: f32,
    max_distance: f32,
) -> Option<(f32, f32)> {
    if !origin.into_iter().all(f32::is_finite)
        || !direction.into_iter().all(f32::is_finite)
        || !center.into_iter().all(f32::is_finite)
        || !radius.is_finite()
        || radius <= 0.0
    {
        return None;
    }
    let to_center = [
        center[0] - origin[0],
        center[1] - origin[1],
        center[2] - origin[2],
    ];
    let projected_center = dot3(to_center, direction);
    let discriminant =
        projected_center * projected_center - (dot3(to_center, to_center) - radius * radius);
    if !discriminant.is_finite() || discriminant <= 0.0 {
        return None;
    }
    let root = discriminant.sqrt();
    let entry = (projected_center - root).max(0.0);
    let exit = (projected_center + root)
        .min(depth_distance)
        .min(max_distance);
    (exit - entry > 0.0001).then_some((entry, exit))
}

#[cfg(test)]
fn project_native_shadow(matrix: [[f32; 4]; 4], position: [f32; 3]) -> Option<([f32; 2], f32)> {
    let homogeneous = [position[0], position[1], position[2], 1.0];
    let shadow = matrix.map(|row| {
        row[0] * homogeneous[0] + row[1] * homogeneous[1] + row[2] * homogeneous[2] + row[3]
    });
    if !shadow.into_iter().all(f32::is_finite) || shadow[3] <= 0.000001 {
        return None;
    }
    let uv = [
        0.5 * shadow[0] / shadow[3] + 0.5,
        0.5 - 0.5 * shadow[1] / shadow[3],
    ];
    (uv.into_iter()
        .all(|value| value.is_finite() && (0.0..=1.0).contains(&value)))
    .then_some((uv, shadow[2]))
}

#[cfg(test)]
fn integrated_uniform_scatter(density: f32, distance: f32, samples: u32) -> f32 {
    let step = distance / samples.max(1) as f32;
    let step_transmittance = (-density.max(0.0) * step).exp();
    let mut transmittance = 1.0;
    let mut result = 0.0;
    for _ in 0..samples.max(1) {
        result += transmittance * (1.0 - step_transmittance);
        transmittance *= step_transmittance;
    }
    result
}

pub(crate) struct AtmosphereEffect {
    depth_reduce_half_shader: PixelShader9,
    depth_reduce_quarter_shader: PixelPrograms,
    shaft_pipeline: Option<ShaftPipeline>,
    local_light_pipeline: Option<LocalLightPipeline>,
    integrate_shaders: [PixelPrograms; 3],
    compose_shader: PixelShader9,
    debug_shader: PixelShader9,
    density_noise: Texture9,
    neutral_visibility: Texture9,
    targets: Option<AtmosphereTargets>,
    shaft_targets: Option<ShaftTargets>,
    failed_target_size: Option<(u32, u32, u32)>,
    failed_shaft_size: Option<(u32, u32)>,
    last_contract: Option<u16>,
    last_fog_signature: Option<[i32; 6]>,
    contract_logs: u32,
    last_integration_gate: Option<FogIntegrationGate>,
    integration_gate_logs: u32,
    last_composition_gate: Option<FogCompositionGate>,
    composition_gate_logs: u32,
    integration_draws: u64,
    shaft_draws: u64,
    local_light_draws: u64,
    /// Retained alternate atmosphere target profile for camera-driven quality
    /// changes. Both profiles die with this device-owned effect.
    local_light_profiles: Option<AtmosphereTargets>,
    render_target_count: usize,
    /// Last valid directional source. Retained across a transient native-sky
    /// read failure until the engine proves a no-sun state (interior, night, or
    /// underwater), so the sun light cannot hard-switch off during cell,
    /// streaming, or weather transitions.
    retained_directional: Option<DirectionalLight>,
    composition_draws: u64,
    debug_draws: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AtmosphereDrawOutcome {
    Skipped,
    NoVisibleContribution,
    Composed,
    ComposedWithLighting,
    DebugDrawn,
    LightingDebugDrawn,
}

impl AtmosphereDrawOutcome {
    pub(crate) fn drew(self) -> bool {
        matches!(
            self,
            Self::Composed
                | Self::ComposedWithLighting
                | Self::DebugDrawn
                | Self::LightingDebugDrawn
        )
    }

    pub(crate) fn completes_pre_alpha(self) -> bool {
        self.drew() || self == Self::NoVisibleContribution
    }
}

impl AtmosphereEffect {
    /// Create device-owned atmosphere resources from prepared bytecode.
    ///
    /// `Ok(None)` is a normal nonblocking result while process preparation is
    /// active. Capability failures for shafts or local FP16 blending remain
    /// isolated to those optional sub-pipelines.
    pub(crate) fn create(device: &Device9Ref<'_>) -> Direct3DResult<Option<Self>> {
        service_preparation();
        if COMPILE_FAILED.load(Ordering::Acquire) {
            return Err(direct3d_failure());
        }
        if !COMPILE_READY.load(Ordering::Acquire) {
            return Ok(None);
        }
        let Some(bytecode) = BYTECODE.try_lock() else {
            return Ok(None);
        };
        let Some(bytecode) = bytecode.as_ref() else {
            return Ok(None);
        };

        device
            .direct3d()?
            .check_default_render_target_texture_support(D3DFMT_G16R16F)?;
        device
            .direct3d()?
            .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)?;
        Self::create_from_bytecode(device, bytecode).map(Some)
    }

    fn create_from_bytecode(
        device: &Device9Ref<'_>,
        bytecode: &AtmosphereBytecode,
    ) -> Direct3DResult<Self> {
        let render_target_count = device.simultaneous_render_target_count()?.clamp(1, 4) as usize;
        let shaft_pipeline = match ShaftPipeline::create(device, &bytecode.shaft) {
            Ok(pipeline) => Some(pipeline),
            Err(err) => {
                log::warn!(
                    "[ATMOSPHERE] Optional shaft pipeline unavailable; base directional scattering remains active: {err}"
                );
                None
            }
        };
        let local_light_pipeline = match LocalLightPipeline::create(device, &bytecode.local_light) {
            Ok(pipeline) => Some(pipeline),
            Err(err) => {
                log::warn!(
                    "[ATMOSPHERE LOCAL] Optional FP16 additive pipeline unavailable; fog and directional lighting remain active: {err}"
                );
                None
            }
        };
        Ok(Self {
            depth_reduce_half_shader: device.create_pixel_shader(&bytecode.depth_reduce_half)?,
            depth_reduce_quarter_shader: PixelPrograms::create(
                device,
                &bytecode.depth_reduce_quarter,
                true,
                "Interval reduction",
            )?,
            shaft_pipeline,
            local_light_pipeline,
            integrate_shaders: [
                PixelPrograms::create(
                    device,
                    &bytecode.integrate[0],
                    render_target_count >= 2,
                    "Paired integration",
                )?,
                PixelPrograms::create(
                    device,
                    &bytecode.integrate[1],
                    render_target_count >= 2,
                    "Paired integration",
                )?,
                PixelPrograms::create(
                    device,
                    &bytecode.integrate[2],
                    render_target_count >= 2,
                    "Paired integration",
                )?,
            ],
            compose_shader: device.create_pixel_shader(&bytecode.compose)?,
            debug_shader: device.create_pixel_shader(&bytecode.debug)?,
            density_noise: create_density_noise(device)?,
            neutral_visibility: create_neutral_visibility(device)?,
            targets: None,
            shaft_targets: None,
            failed_target_size: None,
            failed_shaft_size: None,
            last_contract: None,
            last_fog_signature: None,
            contract_logs: 0,
            last_integration_gate: None,
            integration_gate_logs: 0,
            last_composition_gate: None,
            composition_gate_logs: 0,
            integration_draws: 0,
            shaft_draws: 0,
            local_light_draws: 0,
            local_light_profiles: None,
            render_target_count,
            retained_directional: None,
            composition_draws: 0,
            debug_draws: 0,
        })
    }

    /// Resolve the directional contribution with retention across a transient
    /// native-sky read failure. Fog and local-light state are unaffected; only
    /// the directional source is retained.
    fn directional_contributions(
        &mut self,
        frame: AtmosphereFrame,
        settings: AtmosphereSettings,
    ) -> AtmosphereContributions {
        let mut contributions = resolve_contributions(frame, settings);
        if !settings.lighting_enabled {
            self.retained_directional = None;
            return contributions;
        }
        self.retained_directional = contributions.retain_light(
            self.retained_directional,
            directional_source_transient(frame),
        );
        contributions
    }

    /// Resolve every on-screen source light for this frame.
    ///
    /// There is deliberately no admission budget, lease, hold margin, history,
    /// or fade. The screen-space shader is cheap and the scissor already bounds
    /// each draw to the projected light disc, so a source enters and leaves the
    /// image with its exact epoch instead of leaving a fading volume behind.
    fn resolve_local_lights(
        &self,
        epoch: &crate::fnv_local_lights::LocalLightEpoch,
        frame: AtmosphereFrame,
        width: u32,
        height: u32,
        settings: AtmosphereSettings,
    ) -> [Option<UsableLocalLight>; LOCAL_LIGHT_RENDER_CAPACITY] {
        let mut usable = [None; LOCAL_LIGHT_RENDER_CAPACITY];
        let mut usable_count = 0usize;
        let night = medium::night_weight(&frame);
        for light in epoch.lights() {
            if usable_count == LOCAL_LIGHT_RENDER_CAPACITY {
                break;
            }
            if local_light_scissor(
                frame.camera,
                width,
                height,
                light.values.position,
                light.values.radius,
                settings.max_distance,
            )
            .is_none()
            {
                continue;
            }
            // Warm only the neutral part of the airborne glow. Strongly
            // colored sources and the shared surface-light epoch keep their hue.
            let mut values = light.values;
            let [r, g, b] = values.color;
            let neutral = (3.0 * r.min(g).min(b) - 2.0 * r.max(g).max(b)).max(0.0);
            let warmth = night * neutral;
            values.color = [r + 0.6 * warmth, g - 0.12 * warmth, b - 0.6 * warmth];
            usable[usable_count] = Some(UsableLocalLight {
                values,
                // The volumetric pass is screen-space only. Surface shadows
                // keep their own resources; this path never samples them.
                #[cfg(test)]
                shadow: None,
            });
            usable_count += 1;
        }
        usable
    }

    pub(crate) fn draw(
        &mut self,
        device: &Device9Ref<'_>,
        world_target: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame: AtmosphereFrame,
        world_color: Option<&Texture9>,
        settings: AtmosphereSettings,
        taa_enabled: bool,
        taa_alpha_ready: bool,
        local_epoch: Option<&crate::fnv_local_lights::LocalLightEpoch>,
    ) -> Direct3DResult<AtmosphereDrawOutcome> {
        self.log_contract(
            desc,
            frame,
            world_color.is_some(),
            taa_enabled,
            taa_alpha_ready,
        );
        let mut usable_local_lights = [None; LOCAL_LIGHT_RENDER_CAPACITY];
        let mut captured_local_count = 0usize;
        let mut captured_local_age = 0u32;
        if settings.local_lights_enabled
            && settings.local_lights_intensity > 0.0
            && self.local_light_pipeline.is_some()
            && frame.material_state.exterior_known
            && frame.underwater_contract_ready()
            && !frame.underwater.underwater
            && let Some(epoch) = local_epoch
            && epoch.device_identity == device.as_raw() as usize
            && epoch.device_generation == crate::lifecycle::d3d_device_generation()
        {
            captured_local_count = epoch.light_count();
            captured_local_age = crate::lifecycle::render_epoch().wrapping_sub(epoch.render_epoch);
            usable_local_lights =
                self.resolve_local_lights(epoch, frame, desc.Width, desc.Height, settings);
        }
        let usable_local_count = usable_local_lights.iter().flatten().count();
        if captured_local_count != 0 && usable_local_count == 0 {
            if !LOCAL_LIGHT_CULL_WARNED.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "[ATMOSPHERE LOCAL] Source epoch had {captured_local_count} lights but the current camera culled all of them: camera={}, transform={}, near={}, far={}, frustum=({}, {}, {}, {})",
                    frame.camera.available,
                    frame.camera.world_transform.available,
                    frame.camera.near_z,
                    frame.camera.far_z,
                    frame.camera.frustum_left,
                    frame.camera.frustum_right,
                    frame.camera.frustum_bottom,
                    frame.camera.frustum_top,
                );
            }
        } else if usable_local_count != 0 {
            LOCAL_LIGHT_CULL_WARNED.store(false, Ordering::Relaxed);
        }
        let local_ready = usable_local_count != 0;
        let contributions = self.directional_contributions(frame, settings);
        let integration_gate =
            fog_integration_gate_with(frame, settings, contributions, local_ready);
        self.log_integration_gate(integration_gate, settings, local_ready);
        if settings.debug_view == 0
            && matches!(
                integration_gate,
                FogIntegrationGate::Disabled
                    | FogIntegrationGate::EmptyMedium
                    | FogIntegrationGate::Interior
                    | FogIntegrationGate::Underwater
                    | FogIntegrationGate::NoReadyContribution
            )
        {
            return Ok(AtmosphereDrawOutcome::NoVisibleContribution);
        }
        let Some(depth) = frame.depth.texture else {
            return Ok(AtmosphereDrawOutcome::Skipped);
        };
        if !frame.camera.available
            || frame.depth.world_projection.reversed_depth.is_none()
            || !frame.distance_bound.is_finite()
            || frame.distance_bound <= frame.camera.near_z
        {
            return Ok(AtmosphereDrawOutcome::Skipped);
        }

        self.ensure_targets(device, desc, settings.target_scale(local_ready))?;
        // The world-cascade occlusion source is an explicit opt-in. The shipped
        // screen-space source never touches the native four-cascade producer.
        let world_shadows = (settings.directional_occlusion
            == DirectionalOcclusionSource::Cascades)
            .then_some(contributions.light)
            .flatten()
            .and_then(|light| {
                if settings.shaft_strength <= 0.0 {
                    return None;
                }
                shadows::volumetric_directional_shadows(frame.camera.world_transform.translation)
                    .filter(|maps| {
                        maps.device_identity == device.as_raw() as usize
                            && maps.sun_direction == light.world_direction
                    })
            });
        let occlusion_enabled = settings.directional_occlusion != DirectionalOcclusionSource::Off;
        let shaft_light =
            contributions.projected_shaft(occlusion_enabled && world_shadows.is_none());
        let shaft_requested = shaft_light.is_some()
            && (settings.shaft_strength > 0.0 || matches!(settings.lighting_debug_view(), 1 | 2));
        if (shaft_requested || world_shadows.is_some()) && self.shaft_pipeline.is_some() {
            self.ensure_shaft_targets(device, desc);
        }
        let Some(targets) = self.targets.as_ref() else {
            return Ok(AtmosphereDrawOutcome::Skipped);
        };

        bind_pipeline_state(device)?;
        draw_depth_reduce(
            device,
            if targets.scale == 4 {
                &self.depth_reduce_quarter_shader
            } else {
                &self.depth_reduce_half_shader
            },
            targets,
            desc,
            frame,
            depth,
        )?;
        let shaft_ready = if shaft_requested {
            if let (Some(shaft_targets), Some(light), Some(pipeline)) = (
                self.shaft_targets.as_ref(),
                shaft_light,
                self.shaft_pipeline.as_ref(),
            ) {
                draw_shaft_mask(device, &pipeline.mask_shader, targets, shaft_targets, frame)?;
                draw_shaft_radial(
                    device,
                    &pipeline.radial_shaders[settings.shaft_shader_index()],
                    shaft_targets,
                    light,
                    settings,
                )?;
                self.shaft_draws = self.shaft_draws.saturating_add(2);
                true
            } else {
                false
            }
        } else {
            false
        };
        let integration_ready = if integration_gate == FogIntegrationGate::Ready {
            // One owned native source snapshot serves both depth layers.
            let sun_disk = (contributions.lighting_ready() && settings.sun_disk_boost > 0.0)
                .then(|| crate::backend::native_sun_disk(frame.camera))
                .flatten();
            let world_field = self
                .shaft_targets
                .as_ref()
                .filter(|_| world_shadows.is_some() && self.shaft_pipeline.is_some());
            if let (Some(field), Some(pipeline)) = (world_field, self.shaft_pipeline.as_ref()) {
                let reduced = draw_world_field_depth(
                    device,
                    &self.depth_reduce_quarter_shader,
                    targets,
                    field,
                    desc,
                    frame,
                    depth,
                )?;
                draw_integration(
                    device,
                    pipeline
                        .mask_shader
                        .secondary()
                        .filter(|_| world_field_uses_uniform_medium(settings, contributions))
                        .unwrap_or(&pipeline.mask_shader),
                    targets,
                    &self.density_noise,
                    &self.neutral_visibility,
                    None,
                    world_shadows.as_ref(),
                    frame,
                    settings,
                    contributions,
                    false,
                    Some(field),
                    IntegrationPass::WorldField,
                )?;
                self.shaft_draws = self.shaft_draws.saturating_add(1 + u64::from(reduced));
            }
            let shaft_visibility = world_field.map_or_else(
                || {
                    self.shaft_targets
                        .as_ref()
                        .filter(|_| shaft_ready)
                        .map_or(&self.neutral_visibility, |targets| &targets.radial.texture)
                },
                |field| &field.mask.texture,
            );
            let programs = &self.integrate_shaders[settings.shader_index()];
            let paired_program = programs
                .secondary()
                .filter(|_| self.render_target_count >= 2);
            let paired = paired_program.is_some();
            draw_integration(
                device,
                paired_program.unwrap_or(programs),
                targets,
                &self.density_noise,
                shaft_visibility,
                sun_disk.as_ref(),
                world_shadows.as_ref(),
                frame,
                settings,
                contributions,
                shaft_ready,
                world_field,
                if paired {
                    IntegrationPass::Paired
                } else {
                    IntegrationPass::Near
                },
            )?;
            if !paired {
                draw_integration(
                    device,
                    programs,
                    targets,
                    &self.density_noise,
                    shaft_visibility,
                    sun_disk.as_ref(),
                    world_shadows.as_ref(),
                    frame,
                    settings,
                    contributions,
                    shaft_ready,
                    world_field,
                    IntegrationPass::Far,
                )?;
            }
            let first_integration = self.integration_draws == 0;
            self.integration_draws =
                self.integration_draws
                    .saturating_add(if paired { 1 } else { 2 });
            if first_integration {
                log::debug!(
                    "[ATMOSPHERE] Layered integration active: fog={}, lighting={}, quality={:?}, scale={}, density_samples={}, shaft_samples={}, target={}x{} near/far=A16B16G16R16F",
                    contributions.fog,
                    contributions.lighting_ready(),
                    settings.quality,
                    targets.scale,
                    settings.sample_count(),
                    settings.shaft_sample_count(),
                    targets.width,
                    targets.height,
                );
            }
            if local_ready && let Some(local_pipeline) = self.local_light_pipeline.as_ref() {
                let local_stats = draw_local_lights(
                    device,
                    local_pipeline,
                    targets,
                    &self.density_noise,
                    frame,
                    settings,
                    &usable_local_lights,
                )?;
                bind_pipeline_state(device)?;
                self.local_light_draws = self
                    .local_light_draws
                    .saturating_add(local_stats.draws as u64);
                crate::fnv_local_lights::record_rendered_lights(local_stats.lights);
                if local_stats.draws != 0 && self.local_light_draws == local_stats.draws as u64 {
                    // The volumetric pass is screen-space only: no point-shadow
                    // cube or native projected map is sampled or retained here.
                    let draw_upper_bound = local_light_draw_count(usable_local_count, 0);
                    debug_assert!(local_stats.draws <= draw_upper_bound);
                    log::debug!(
                        "[ATMOSPHERE LOCAL] Screen-space integration active: quality={:?}, scale={}, captured={}, visible={}, capture_age={}, draws={}, upper_bound={}",
                        settings.local_lights_quality,
                        targets.scale,
                        captured_local_count,
                        usable_local_count,
                        captured_local_age,
                        local_stats.draws,
                        draw_upper_bound,
                    );
                }
            }
            true
        } else {
            false
        };
        let composition_gate = fog_composition_gate(
            integration_gate,
            integration_ready,
            world_color.is_some(),
            desc,
            settings,
            taa_enabled,
            taa_alpha_ready,
        );
        log_composition_gate(
            &mut self.last_composition_gate,
            &mut self.composition_gate_logs,
            composition_gate,
            self.integration_draws,
            self.composition_draws,
            self.debug_draws,
        );

        let local_debug = settings.lighting_debug_view() >= 6;
        if settings.debug_view == 0 || local_debug {
            if composition_gate != FogCompositionGate::Ready {
                return Ok(AtmosphereDrawOutcome::Skipped);
            }
            let Some(world_color) = world_color else {
                return Ok(AtmosphereDrawOutcome::Skipped);
            };
            // Only an active exterior medium owns this adjustment. Local
            // lights entering or leaving the view must never switch it on.
            let night_response = if contributions.fog && !local_debug {
                let t = (2.0 * medium::night_weight(&frame) - 1.0).max(0.0);
                t * t * (3.0 - 2.0 * t)
            } else {
                0.0
            };
            draw_composition(
                device,
                &self.compose_shader,
                world_target,
                desc,
                targets,
                world_color,
                depth,
                frame,
                night_response,
                false,
            )?;
            self.composition_draws = self.composition_draws.saturating_add(1);
            if self.composition_draws == 1 {
                log::debug!(
                    "[ATMOSPHERE] Production composition active: fog={}, lighting={}, quality={:?}, scale={}, target={}x{} format=0x{:08X}, transfer={}",
                    contributions.fog,
                    contributions.lighting_ready(),
                    settings.quality,
                    targets.scale,
                    desc.Width,
                    desc.Height,
                    desc.Format.0,
                    SOURCE_TRANSFER.label(),
                );
            }
            return Ok(if contributions.lighting_ready() || local_ready {
                AtmosphereDrawOutcome::ComposedWithLighting
            } else {
                AtmosphereDrawOutcome::Composed
            });
        }
        if (settings.fog_debug_view() >= 6 || settings.lighting_debug_view() >= 3)
            && !integration_ready
        {
            return Ok(AtmosphereDrawOutcome::Skipped);
        }
        let Some(world_color) = world_color else {
            return Ok(AtmosphereDrawOutcome::Skipped);
        };
        if settings.fog_debug_view() == 8 {
            draw_composition(
                device,
                &self.compose_shader,
                world_target,
                desc,
                targets,
                world_color,
                depth,
                frame,
                0.0,
                true,
            )?;
        } else {
            draw_debug(
                device,
                &self.debug_shader,
                world_target,
                desc,
                targets,
                world_color,
                frame,
                settings.debug_view,
                integration_ready,
                settings,
                contributions,
                shaft_ready,
                self.shaft_targets.as_ref(),
                &self.neutral_visibility,
            )?;
        }
        self.debug_draws = self.debug_draws.saturating_add(1);
        Ok(if settings.lighting_debug_view() != 0 {
            AtmosphereDrawOutcome::LightingDebugDrawn
        } else {
            AtmosphereDrawOutcome::DebugDrawn
        })
    }

    fn ensure_targets(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
        target_scale: u32,
    ) -> Direct3DResult<()> {
        let size = (desc.Width, desc.Height, target_scale);
        let needs_targets = self
            .targets
            .as_ref()
            .is_none_or(|targets| !targets.matches(desc.Width, desc.Height, target_scale));
        if !needs_targets || self.failed_target_size == Some(size) {
            return Ok(());
        }

        if self
            .local_light_profiles
            .as_ref()
            .is_some_and(|targets| targets.matches(desc.Width, desc.Height, target_scale))
        {
            std::mem::swap(&mut self.targets, &mut self.local_light_profiles);
            return Ok(());
        }
        // A viewport change invalidates both profiles; a device reset drops
        // the owning effect. No resource crosses either identity boundary.
        if self.targets.as_ref().is_some_and(|targets| {
            targets.full_width != desc.Width || targets.full_height != desc.Height
        }) {
            self.targets = None;
        }
        if self.local_light_profiles.as_ref().is_some_and(|targets| {
            targets.full_width != desc.Width || targets.full_height != desc.Height
        }) {
            self.local_light_profiles = None;
        }

        match AtmosphereTargets::create(device, desc.Width, desc.Height, target_scale) {
            Ok(targets) => {
                log::debug!(
                    "[ATMOSPHERE] Targets: full={}x{}, reduced={}x{}, scale={}, depth=G16R16F, near/far=A16B16G16R16F",
                    desc.Width,
                    desc.Height,
                    targets.width,
                    targets.height,
                    targets.scale,
                );
                self.local_light_profiles = self.targets.replace(targets);
                self.failed_target_size = None;
                Ok(())
            }
            Err(err) => {
                self.targets = None;
                self.failed_target_size = Some(size);
                Err(err)
            }
        }
    }

    fn ensure_shaft_targets(&mut self, device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) {
        let size = (
            desc.Width.div_ceil(SHAFT_TARGET_SCALE).max(1),
            desc.Height.div_ceil(SHAFT_TARGET_SCALE).max(1),
        );
        let needs_targets = self
            .shaft_targets
            .as_ref()
            .is_none_or(|targets| !targets.matches(size.0, size.1));
        if !needs_targets || self.failed_shaft_size == Some(size) {
            return;
        }
        match ShaftTargets::create(device, size.0, size.1) {
            Ok(targets) => {
                log::debug!(
                    "[ATMOSPHERE] Shaft targets: {}x{} FP16 world field / G16R16F projected visibility",
                    targets.width,
                    targets.height,
                );
                self.shaft_targets = Some(targets);
                self.failed_shaft_size = None;
            }
            Err(err) => {
                self.shaft_targets = None;
                self.failed_shaft_size = Some(size);
                log::warn!(
                    "[ATMOSPHERE] Optional shaft targets unavailable at {}x{}: {err}",
                    size.0,
                    size.1,
                );
            }
        }
    }

    fn log_contract(
        &mut self,
        desc: &D3DSURFACE_DESC,
        frame: AtmosphereFrame,
        world_color: bool,
        taa_enabled: bool,
        taa_alpha_ready: bool,
    ) {
        if !log::log_enabled!(log::Level::Debug) {
            return;
        }
        let underwater_epoch_matches = frame.underwater_contract_ready();
        let contract = (frame.depth.texture.is_some() as u16)
            | ((frame.camera.available as u16) << 1)
            | ((frame.depth.world_projection.reversed_depth.is_some() as u16) << 2)
            | ((frame.environment.fog_available as u16) << 3)
            | ((frame.sky.is_some() as u16) << 4)
            | ((frame.sun.available as u16) << 5)
            | ((frame.material_state.exterior_known as u16) << 6)
            | ((frame.material_state.is_exterior as u16) << 7)
            | ((world_color as u16) << 8)
            | ((frame.underwater.hook_available as u16) << 9)
            | ((underwater_epoch_matches as u16) << 10)
            | ((frame.underwater.underwater as u16) << 11)
            | ((frame.camera.world_transform.available as u16) << 12)
            | ((taa_enabled as u16) << 13)
            | ((taa_alpha_ready as u16) << 14);
        let fog = frame.environment;
        let fog_signature = [
            quantize(fog.fog_color[0], 64.0),
            quantize(fog.fog_color[1], 64.0),
            quantize(fog.fog_color[2], 64.0),
            quantize(fog.fog_start, 0.01),
            quantize(fog.fog_end, 0.01),
            quantize(fog.fog_power, 64.0),
        ];
        if (self.last_contract == Some(contract) && self.last_fog_signature == Some(fog_signature))
            || self.contract_logs >= MAX_CONTRACT_LOGS
        {
            return;
        }

        self.last_contract = Some(contract);
        self.last_fog_signature = Some(fog_signature);
        self.contract_logs += 1;
        log::debug!(
            "[ATMOSPHERE] Contract: target={}x{} format=0x{:08X} usage=0x{:08X} multisample={:?}/{}, transfer={}, epoch={}, depth={}, camera={} transform={}, reversed={:?}, world_color={}, TAA={}/alpha_history={}, fog={} rgb=({:.4},{:.4},{:.4}) range=({:.2},{:.2}) power={:.4}, sky={}, sun={}, exterior={:?}, underwater_hook={} underwater={:?} underwater_epoch={}, distance_bound={:.2}",
            desc.Width,
            desc.Height,
            desc.Format.0,
            desc.Usage,
            desc.MultiSampleType,
            desc.MultiSampleQuality,
            SOURCE_TRANSFER.label(),
            frame.frame_epoch,
            frame.depth.texture.is_some(),
            frame.camera.available,
            frame.camera.world_transform.available,
            frame.depth.world_projection.reversed_depth,
            world_color,
            taa_enabled,
            taa_alpha_ready,
            fog.fog_available,
            fog.fog_color[0],
            fog.fog_color[1],
            fog.fog_color[2],
            fog.fog_start,
            fog.fog_end,
            fog.fog_power,
            frame.sky.is_some(),
            frame.sun.available,
            frame
                .material_state
                .exterior_known
                .then_some(frame.material_state.is_exterior),
            frame.underwater.hook_available,
            underwater_epoch_matches.then_some(frame.underwater.underwater),
            frame.underwater.frame_epoch,
            frame.distance_bound,
        );
    }

    fn log_integration_gate(
        &mut self,
        gate: FogIntegrationGate,
        settings: AtmosphereSettings,
        local_ready: bool,
    ) {
        if !log::log_enabled!(log::Level::Debug) {
            return;
        }
        if self.last_integration_gate == Some(gate) || self.integration_gate_logs >= 32 {
            return;
        }
        self.last_integration_gate = Some(gate);
        self.integration_gate_logs += 1;
        log::debug!(
            "[ATMOSPHERE] Fog integration gate: {}, quality={:?}, scale={}, samples={}, density={:.8}, height_density={:.8}, noise={:.4}, inactive_noise_speed={:.4}, inactive_temporal_stability={:.4}",
            gate.label(),
            settings.quality,
            settings.target_scale(local_ready),
            settings.sample_count(),
            settings.density,
            settings.height_density,
            settings.noise_amount,
            settings.noise_speed,
            settings.temporal_stability,
        );
    }
}

fn option_component(
    constants: Option<&[[f32; 4]]>,
    register: usize,
    component: usize,
    fallback: f32,
) -> f32 {
    constants
        .and_then(|constants| constants.get(register))
        .map_or(fallback, |value| value[component])
}

fn depth_reduce_shader_source(scale: u32) -> Vec<u8> {
    let mut variant = format!("#define ATMOSPHERE_REDUCTION_SCALE {scale}\n").into_bytes();
    variant.extend_from_slice(DEPTH_REDUCE_SHADER);
    variant
}

fn interval_reduction_shader_source() -> Vec<u8> {
    let mut source = b"#define OMV_REDUCED_INTERVALS 1\n".to_vec();
    source.extend_from_slice(DEPTH_REDUCE_SHADER);
    source
}

fn paired_integration_shader_source(sample_count: u32) -> Vec<u8> {
    let mut source = b"#define OMV_PAIR_LAYERS 1\n".to_vec();
    source.extend(integration_shader_source(sample_count));
    source
}

// The primary mask program retains general world integration and projected
// fallback. Its optional uniform program shares the same bytecode-owner slot.
fn shaft_mask_shader_source() -> Vec<u8> {
    let mut source = b"#define OMV_WORLD_FIELD 1\n".to_vec();
    source.extend_from_slice(INTEGRATE_SHADER);
    source.extend_from_slice(SHAFT_MASK_SHADER);
    source
}

fn world_field_shader_source() -> Vec<u8> {
    let mut source = b"#define OMV_WORLD_FIELD 1\n#define OMV_UNIFORM_WORLD_MEDIUM 1\n".to_vec();
    source.extend_from_slice(INTEGRATE_SHADER);
    source.extend_from_slice(
        b"\nfloat4 Main(PixelInput input) : COLOR0 { return WorldFieldMain(input); }\n",
    );
    source
}

/// Match the actual c6.y/c7.z upload, keeping varying density on the general
/// field program. Zero coefficients permit one extinction evaluation per ray.
fn world_field_uses_uniform_medium(
    settings: AtmosphereSettings,
    contributions: AtmosphereContributions,
) -> bool {
    !settings.fog_enabled
        || !contributions.fog
        || (settings.height_density == 0.0 && settings.noise_amount == 0.0)
}

fn integration_shader_source(sample_count: u32) -> Vec<u8> {
    let mut variant = format!("#define ATMOSPHERE_SAMPLE_COUNT {sample_count}\n").into_bytes();
    variant.extend_from_slice(INTEGRATE_SHADER);
    variant
}

fn shaft_radial_shader_source(sample_count: u32) -> Vec<u8> {
    let mut variant =
        format!("#define ATMOSPHERE_SHAFT_SAMPLE_COUNT {sample_count}\n").into_bytes();
    variant.extend_from_slice(SHAFT_RADIAL_SHADER);
    variant
}

fn local_light_shader_source(
    sample_count: u32,
    batch_size: usize,
    use_noise: bool,
    use_native_shadow: bool,
) -> Vec<u8> {
    local_light_shader_source_mode(
        sample_count,
        batch_size,
        use_noise,
        u8::from(use_native_shadow),
    )
}

#[cfg(test)]
fn local_light_cube_shader_source(
    sample_count: u32,
    batch_size: usize,
    use_noise: bool,
) -> Vec<u8> {
    local_light_shader_source_mode(sample_count, batch_size, use_noise, 2)
}

fn local_light_shader_source_mode(
    sample_count: u32,
    batch_size: usize,
    use_noise: bool,
    shadow_mode: u8,
) -> Vec<u8> {
    debug_assert!((1..=4).contains(&batch_size));
    debug_assert!(shadow_mode <= 2);
    debug_assert!(shadow_mode != 1 || batch_size == 1);
    // Production selects only the shadowless variant, so it compiles the
    // screen-space analytic path. Native/cube variants remain the legacy
    // surface-contract oracle and keep their probe ladder.
    let screen_space = u8::from(shadow_mode == 0);
    let mut variant = format!(
        "#define LOCAL_LIGHT_SAMPLE_COUNT {sample_count}\n#define LOCAL_LIGHT_BATCH_SIZE {batch_size}\n#define LOCAL_LIGHT_USE_NOISE {}\n#define LOCAL_LIGHT_SHADOW_MODE {shadow_mode}\n#define LOCAL_LIGHT_SCREEN_SPACE {screen_space}\n",
        u8::from(use_noise),
    )
    .into_bytes();
    variant.extend_from_slice(LOCAL_LIGHT_SHADER);
    variant
}

fn create_density_noise(device: &Device9Ref<'_>) -> Direct3DResult<Texture9> {
    let texture = device.create_texture(
        DENSITY_NOISE_SIZE,
        DENSITY_NOISE_SIZE,
        1,
        0,
        D3DFMT_A8R8G8B8,
        D3DPOOL_MANAGED,
    )?;
    let pixels = density_noise_pixels();
    texture.write_level0_argb(DENSITY_NOISE_SIZE, DENSITY_NOISE_SIZE, &pixels)?;
    log::debug!(
        "[ATMOSPHERE] Density noise: {}x{} A8R8G8B8, seed=0x{:08X}",
        DENSITY_NOISE_SIZE,
        DENSITY_NOISE_SIZE,
        DENSITY_NOISE_SEED,
    );
    Ok(texture)
}

fn create_neutral_visibility(device: &Device9Ref<'_>) -> Direct3DResult<Texture9> {
    let texture = device.create_texture(1, 1, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)?;
    texture.write_level0_argb(1, 1, &[0xFFFF_FFFF])?;
    Ok(texture)
}

fn density_noise_pixels() -> Vec<u32> {
    let mut pixels = Vec::with_capacity((DENSITY_NOISE_SIZE * DENSITY_NOISE_SIZE) as usize);
    for y in 0..DENSITY_NOISE_SIZE {
        for x in 0..DENSITY_NOISE_SIZE {
            let coordinate = x | (y << 16);
            let red = hash_byte(coordinate ^ DENSITY_NOISE_SEED);
            let green = hash_byte(coordinate ^ DENSITY_NOISE_SEED.rotate_left(11));
            let blue = hash_byte(coordinate ^ DENSITY_NOISE_SEED.rotate_left(23));
            pixels.push(0xFF00_0000 | ((red as u32) << 16) | ((green as u32) << 8) | blue as u32);
        }
    }
    pixels
}

fn hash_byte(mut value: u32) -> u8 {
    value ^= value >> 16;
    value = value.wrapping_mul(0x7FEB_352D);
    value ^= value >> 15;
    value = value.wrapping_mul(0x846C_A68B);
    value ^= value >> 16;
    (value >> 24) as u8
}

fn bind_pipeline_state(device: &Device9Ref<'_>) -> Direct3DResult<()> {
    device.clear_vertex_shader()?;
    device.set_fvf(ScreenVertex::FVF)?;
    device.set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)?;
    device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
    device.set_render_state(D3DRS_ALPHATESTENABLE, 0)?;
    device.set_render_state(D3DRS_ZENABLE, 0)?;
    device.set_render_state(D3DRS_ZWRITEENABLE, 0)?;
    device.set_render_state(D3DRS_STENCILENABLE, 0)?;
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
    device.set_render_state(D3DRS_MULTISAMPLEANTIALIAS, 1)?;
    device.set_render_state(D3DRS_MULTISAMPLEMASK, u32::MAX)?;
    match crate::backend::fnv_alpha_coverage_mode() {
        crate::backend::AlphaCoverageMode::None => {}
        crate::backend::AlphaCoverageMode::Nvidia => {
            device.set_render_state(D3DRS_ADAPTIVETESS_Y, 0)?;
        }
        crate::backend::AlphaCoverageMode::Amd => {
            device.set_render_state(D3DRS_POINTSIZE, AMD_ALPHA_TO_COVERAGE_OFF)?;
        }
    }
    device.set_render_state(D3DRS_SRGBWRITEENABLE, 0)?;
    device.set_render_state(D3DRS_COLORWRITEENABLE, COLOR_WRITE_ALL)?;
    for sampler in 0..=4 {
        device.set_sampler_state(sampler, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_ADDRESSW, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_SRGBTEXTURE, 0)?;
    }
    device.set_texture_stage_state(0, D3DTSS_COLOROP, D3DTOP_SELECTARG1.0 as u32)?;
    device.set_texture_stage_state(0, D3DTSS_COLORARG1, D3DTA_TEXTURE)?;
    device.set_texture_stage_state(0, D3DTSS_ALPHAOP, D3DTOP_SELECTARG1.0 as u32)?;
    device.set_texture_stage_state(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE)
}

fn bind_target(
    device: &Device9Ref<'_>,
    surface: &Surface9,
    width: u32,
    height: u32,
) -> Direct3DResult<()> {
    crate::render_state::clear_sampler(device, 0)?;
    crate::render_state::clear_sampler(device, 1)?;
    crate::render_state::clear_sampler(device, 2)?;
    crate::render_state::clear_sampler(device, 3)?;
    crate::render_state::clear_sampler(device, 4)?;
    crate::render_state::clear_sampler(device, 5)?;
    device.set_depth_stencil_surface(None)?;
    for index in 1..=3 {
        device.clear_render_target(index)?;
    }
    bind_color_target(device, surface, width, height)
}

/// Switch between color targets that the current pass has kept out of its
/// input samplers. The caller owns attachment cleanup before the first draw.
fn bind_color_target(
    device: &Device9Ref<'_>,
    surface: &Surface9,
    width: u32,
    height: u32,
) -> Direct3DResult<()> {
    device.set_render_target(0, surface)?;
    device.set_viewport(&D3DVIEWPORT9 {
        X: 0,
        Y: 0,
        Width: width,
        Height: height,
        MinZ: 0.0,
        MaxZ: 1.0,
    })
}

fn set_sampler_filter(device: &Device9Ref<'_>, sampler: u32, filter: u32) -> Direct3DResult<()> {
    device.set_sampler_state(sampler, D3DSAMP_MINFILTER, filter)?;
    device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, filter)
}

fn draw_quad(device: &Device9Ref<'_>, width: u32, height: u32) -> Direct3DResult<()> {
    let width = width as f32;
    let height = height as f32;
    let quad = [
        ScreenVertex::new(-0.5, -0.5, 0.0, 0.0),
        ScreenVertex::new(width - 0.5, -0.5, 1.0, 0.0),
        ScreenVertex::new(-0.5, height - 0.5, 0.0, 1.0),
        ScreenVertex::new(width - 0.5, height - 0.5, 1.0, 1.0),
    ];
    unsafe { crate::render_state::draw_fullscreen_quad(device, &quad) }
}

#[cfg(test)]
pub(crate) mod local_light_shader_behavior;

#[cfg(test)]
pub(super) mod directional_shader_behavior;

fn finite(value: f32, fallback: f32) -> f32 {
    if value.is_finite() { value } else { fallback }
}

fn finite_i32(value: f32) -> i32 {
    if value.is_finite() {
        value.round().clamp(i32::MIN as f32, i32::MAX as f32) as i32
    } else {
        0
    }
}

fn quantize(value: f32, scale: f32) -> i32 {
    finite_i32(finite(value, 0.0) * scale)
}

struct AtmosphereTargets {
    full_width: u32,
    full_height: u32,
    scale: u32,
    width: u32,
    height: u32,
    inv_width: f32,
    inv_height: f32,
    depth: EffectTarget,
    near_atmosphere: EffectTarget,
    far_atmosphere: EffectTarget,
}

impl AtmosphereTargets {
    fn create(
        device: &Device9Ref<'_>,
        full_width: u32,
        full_height: u32,
        scale: u32,
    ) -> Direct3DResult<Self> {
        let scale = scale.clamp(2, 4);
        let width = full_width.div_ceil(scale).max(1);
        let height = full_height.div_ceil(scale).max(1);
        Ok(Self {
            full_width,
            full_height,
            scale,
            width,
            height,
            inv_width: 1.0 / width as f32,
            inv_height: 1.0 / height as f32,
            depth: EffectTarget::create(device, width, height, D3DFMT_G16R16F)?,
            near_atmosphere: EffectTarget::create(device, width, height, D3DFMT_A16B16G16R16F)?,
            far_atmosphere: EffectTarget::create(device, width, height, D3DFMT_A16B16G16R16F)?,
        })
    }

    fn matches(&self, full_width: u32, full_height: u32, scale: u32) -> bool {
        self.full_width == full_width && self.full_height == full_height && self.scale == scale
    }
}

struct EffectTarget {
    texture: Texture9,
    surface: Surface9,
}

struct LocalLightPipeline {
    shadowless_shaders: [[PixelShader9; 4]; 3],
    #[cfg(test)]
    native_shadowed_shaders: [PixelShader9; 3],
    #[cfg(test)]
    cube_shadowed_shaders: [[PixelShader9; 4]; 3],
}

impl LocalLightPipeline {
    fn create(device: &Device9Ref<'_>, bytecode: &LocalLightBytecode) -> Direct3DResult<Self> {
        device
            .direct3d()?
            .check_default_render_target_blending_support(D3DFMT_A16B16G16R16F)?;
        #[cfg(test)]
        let native_shadowed_shaders = [
            device.create_pixel_shader(&bytecode.native_shadowed[0])?,
            device.create_pixel_shader(&bytecode.native_shadowed[1])?,
            device.create_pixel_shader(&bytecode.native_shadowed[2])?,
        ];
        #[cfg(test)]
        let cube_shadowed_shaders = [
            create_local_light_batch(device, &bytecode.cube_shadowed[0])?,
            create_local_light_batch(device, &bytecode.cube_shadowed[1])?,
            create_local_light_batch(device, &bytecode.cube_shadowed[2])?,
        ];
        Ok(Self {
            shadowless_shaders: [
                create_local_light_batch(device, &bytecode.shadowless[0])?,
                create_local_light_batch(device, &bytecode.shadowless[1])?,
                create_local_light_batch(device, &bytecode.shadowless[2])?,
            ],
            #[cfg(test)]
            native_shadowed_shaders,
            #[cfg(test)]
            cube_shadowed_shaders,
        })
    }

    fn shader(
        &self,
        quality_index: usize,
        shadow_mode: LocalShadowMode,
        batch_size: usize,
    ) -> &PixelShader9 {
        match shadow_mode {
            LocalShadowMode::None => {
                &self.shadowless_shaders[quality_index][batch_size.saturating_sub(1).min(3)]
            }
            #[cfg(test)]
            LocalShadowMode::NativeProjected => {
                debug_assert_eq!(batch_size, 1);
                &self.native_shadowed_shaders[quality_index]
            }
            #[cfg(test)]
            LocalShadowMode::OmvCube => {
                &self.cube_shadowed_shaders[quality_index][batch_size.saturating_sub(1).min(3)]
            }
        }
    }
}

fn create_local_light_batch(
    device: &Device9Ref<'_>,
    bytecode: &[Vec<u32>; 4],
) -> Direct3DResult<[PixelShader9; 4]> {
    Ok([
        device.create_pixel_shader(&bytecode[0])?,
        device.create_pixel_shader(&bytecode[1])?,
        device.create_pixel_shader(&bytecode[2])?,
        device.create_pixel_shader(&bytecode[3])?,
    ])
}

fn compile_local_light_batch_bytecode(
    quality: &str,
    sample_count: u32,
    use_noise: bool,
) -> Result<[Vec<u32>; 4]> {
    Ok([
        shaders::compile_hlsl_source(
            &format!("atmosphere_local_light.hlsl:{quality}:shadowless:batch=1"),
            &local_light_shader_source(sample_count, 1, use_noise, false),
        )?,
        shaders::compile_hlsl_source(
            &format!("atmosphere_local_light.hlsl:{quality}:shadowless:batch=2"),
            &local_light_shader_source(sample_count, 2, use_noise, false),
        )?,
        shaders::compile_hlsl_source(
            &format!("atmosphere_local_light.hlsl:{quality}:shadowless:batch=3"),
            &local_light_shader_source(sample_count, 3, use_noise, false),
        )?,
        shaders::compile_hlsl_source(
            &format!("atmosphere_local_light.hlsl:{quality}:shadowless:batch=4"),
            &local_light_shader_source(sample_count, 4, use_noise, false),
        )?,
    ])
}

#[cfg(test)]
fn compile_local_light_cube_batch_bytecode(
    quality: &str,
    sample_count: u32,
    use_noise: bool,
) -> Result<[Vec<u32>; 4]> {
    let compile = |batch_size| {
        shaders::compile_hlsl_source(
            &format!("atmosphere_local_light.hlsl:{quality}:cube-shadowed:batch={batch_size}"),
            &local_light_cube_shader_source(sample_count, batch_size, use_noise),
        )
    };
    Ok([compile(1)?, compile(2)?, compile(3)?, compile(4)?])
}

struct ShaftPipeline {
    mask_shader: PixelPrograms,
    radial_shaders: [PixelShader9; 3],
}

impl ShaftPipeline {
    fn create(device: &Device9Ref<'_>, bytecode: &ShaftBytecode) -> Direct3DResult<Self> {
        Ok(Self {
            mask_shader: PixelPrograms::create(device, &bytecode.mask, true, "world field")?,
            radial_shaders: [
                device.create_pixel_shader(&bytecode.radial[0])?,
                device.create_pixel_shader(&bytecode.radial[1])?,
                device.create_pixel_shader(&bytecode.radial[2])?,
            ],
        })
    }
}

struct ShaftTargets {
    width: u32,
    height: u32,
    inv_width: f32,
    inv_height: f32,
    mask: EffectTarget,
    radial: EffectTarget,
}

impl ShaftTargets {
    fn create(device: &Device9Ref<'_>, width: u32, height: u32) -> Direct3DResult<Self> {
        Ok(Self {
            width,
            height,
            inv_width: 1.0 / width as f32,
            inv_height: 1.0 / height as f32,
            mask: EffectTarget::create(device, width, height, D3DFMT_A16B16G16R16F)?,
            radial: EffectTarget::create(device, width, height, D3DFMT_G16R16F)?,
        })
    }

    fn matches(&self, width: u32, height: u32) -> bool {
        self.width == width && self.height == height
    }
}

impl EffectTarget {
    fn create(
        device: &Device9Ref<'_>,
        width: u32,
        height: u32,
        format: D3DFORMAT,
    ) -> Direct3DResult<Self> {
        let texture = device.create_render_target_texture(width, height, format)?;
        let surface = texture.surface_level(0)?;
        Ok(Self { texture, surface })
    }
}

#[cfg(test)]
mod feature_tests;

#[cfg(test)]
mod shader_compile_tests;
