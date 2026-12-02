//! Engine-side Bloom, display adaptation, and final-color pipeline.
//!
//! Final-color HLSL preparation is process-owned and asynchronous. Device
//! creation consumes an immutable shared bytecode catalog, so neither startup
//! configuration nor render callbacks invoke the compiler. Automatic exposure
//! is deliberately display-referred: Fallout's native image-space work owns
//! HDR mapping before this phase, and OMV shapes only the remaining display
//! range. At no more than 60 Hz, a spatial meter and reduction feed a 512-entry
//! ping-pong FP16 response curve and replicated temporal state; the fused
//! compose uses one filtered peak lookup and a hue-preserving bounded RGB scale.
//! Fixed neutral mode uses the same peak curve in the compose
//! pass and avoids temporal resources. There is no CPU readback or extra
//! full-resolution pass.
//!
//! Built-in spatial AA precedes this owner. Its existing compose draw also
//! supplies masked first-person FXAA for world TAA, before grading. Output
//! noise is emitted by the last optical writer so CA cannot colour the grain.
//! The pre-grade input remains borrowed for deferred deband classification;
//! source alpha and existing target/preparation ownership stay unchanged.

mod pass_state;
use pass_state::bind_depth_inputs;
use pass_state::bind_pipeline_state;
use pass_state::bind_target;

mod display_textures;
#[cfg(test)]
use display_textures::{apply_lut_recipe, generate_builtin_lut};
use display_textures::{create_argb_texture, film_grain_pixels, identity_lut_pixels};

use std::{
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use libpsycho::os::windows::directx9::{
    D3DCULL_NONE, D3DFMT_A16B16G16R16F, D3DFORMAT, D3DRS_ADAPTIVETESS_Y, D3DRS_ALPHABLENDENABLE,
    D3DRS_ALPHATESTENABLE, D3DRS_COLORWRITEENABLE, D3DRS_CULLMODE, D3DRS_MULTISAMPLEANTIALIAS,
    D3DRS_MULTISAMPLEMASK, D3DRS_POINTSIZE, D3DRS_SCISSORTESTENABLE, D3DRS_SRGBWRITEENABLE,
    D3DRS_STENCILENABLE, D3DRS_ZENABLE, D3DRS_ZWRITEENABLE, D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV,
    D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER, D3DSAMP_MIPFILTER, D3DSAMP_SRGBTEXTURE, D3DSURFACE_DESC,
    D3DTA_TEXTURE, D3DTADDRESS_CLAMP, D3DTADDRESS_WRAP, D3DTEXF_LINEAR, D3DTEXF_NONE,
    D3DTEXF_POINT, D3DTOP_SELECTARG1, D3DTSS_ALPHAARG1, D3DTSS_ALPHAOP, D3DTSS_COLORARG1,
    D3DTSS_COLOROP, D3DVIEWPORT9, Device9Ref, Direct3DResult, PixelShader9, ScreenVertex, Surface9,
    Texture9,
};

use crate::{
    backend::{DepthTexture, FrameInputs},
    config::{AdaptiveToneConfig, ToneMapperMode},
    luts::LutAsset,
    render_state::RenderTargetSlots,
    shaders::{self, ScreenShaderSource, ShaderOptionValue},
};
use parking_lot::Mutex;

const COLOR_WRITE_ALL: u32 = 0x0F;
const EFFECT_CONSTANT_REGISTER: u32 = 9;
const BLOOM_SCALE: u32 = 4;
const COLOR_GRADE_CONSTANT_REGISTER: u32 = 10;
const FILM_GRAIN_TEXTURE_SIZE: u32 = 512;
const FILM_GRAIN_TEXTURE_SEED: u32 = 0xC0FF_EE11;
// A narrow low-strength shoulder exceeded the 0.002 output error bound with
// 128 entries in executed fixed-versus-filtered comparisons. 512 entries keep
// the full-resolution lookup unchanged while resolving that shoulder.
const ADAPTIVE_RESPONSE_WIDTH: u32 = 512;
const ADAPTIVE_UPDATE_INTERVAL_SECONDS: f32 = 1.0 / 60.0;
#[cfg(test)]
const LUT_SIZE: u32 = 32;
#[cfg(test)]
const LUT_COUNT: usize = 5;
const AMD_ALPHA_TO_COVERAGE_OFF: u32 = 0x4143_5446;

static COMPILE_STARTED: AtomicBool = AtomicBool::new(false);
static COMPILE_FAILED: AtomicBool = AtomicBool::new(false);
static COMPILE_READY: AtomicBool = AtomicBool::new(false);
static BYTECODE: LazyLock<Mutex<Option<Arc<FinalColorShaderBytecode>>>> =
    LazyLock::new(|| Mutex::new(None));

/// Render-local state for distributing response work across high-refresh frames.
///
/// Scheduling phase and elapsed integration time are intentionally separate.
/// Keeping only one accumulator would either discard fractional cadence at
/// refresh rates such as 75 Hz or integrate the same fraction twice.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct AdaptiveUpdateClock {
    phase_seconds: f32,
    elapsed_seconds: f32,
}

fn schedule_adaptive_update(
    mut clock: AdaptiveUpdateClock,
    history_continuous: bool,
    frame_seconds: f32,
) -> (AdaptiveUpdateClock, Option<f32>) {
    let frame_seconds = if frame_seconds.is_finite() {
        frame_seconds.clamp(1.0 / 240.0, 1.0 / 20.0)
    } else {
        1.0 / 60.0
    };
    if !history_continuous {
        return (AdaptiveUpdateClock::default(), Some(frame_seconds));
    }

    clock.elapsed_seconds = (clock.elapsed_seconds + frame_seconds).min(1.0 / 20.0);
    if frame_seconds >= ADAPTIVE_UPDATE_INTERVAL_SECONDS {
        let elapsed_seconds = clock.elapsed_seconds;
        return (AdaptiveUpdateClock::default(), Some(elapsed_seconds));
    }

    // Subtracting, rather than clearing, the cadence phase distributes 60
    // updates evenly at non-multiple refresh rates. `elapsed_seconds` still
    // measures real time since the last draw, so the shader's half-life math
    // never integrates the retained scheduling fraction twice.
    clock.phase_seconds += frame_seconds;
    if clock.phase_seconds + 1.0e-6 < ADAPTIVE_UPDATE_INTERVAL_SECONDS {
        return (clock, None);
    }
    clock.phase_seconds = (clock.phase_seconds - ADAPTIVE_UPDATE_INTERVAL_SECONDS).max(0.0);
    let elapsed_seconds = clock.elapsed_seconds;
    clock.elapsed_seconds = 0.0;
    (clock, Some(elapsed_seconds))
}

const EXTRACT_SHADER: &[u8] = include_bytes!("../../../../shaders/embedded/bloom_hdr_extract.hlsl");
const BLUR_SHADER: &[u8] = include_bytes!("../../../../shaders/embedded/bloom_hdr_blur.hlsl");
const COMPOSE_SHADER: &[u8] = concat!(
    include_str!("../../../../shaders/embedded/display_input.hlsl"),
    include_str!("../../../../shaders/embedded/display_noise.hlsl"),
    include_str!("../../../../shaders/embedded/fxaa_resolve.hlsl"),
    include_str!("../../../../shaders/embedded/bloom_hdr_compose.hlsl"),
)
.as_bytes();
const CHROMATIC_SHADER: &[u8] = concat!(
    include_str!("../../../../shaders/embedded/display_input.hlsl"),
    include_str!("../../../../shaders/embedded/display_noise.hlsl"),
    include_str!("../../../../shaders/embedded/chromatic_aberration.hlsl"),
)
.as_bytes();
const ADAPTIVE_TONE_SHADER: &[u8] =
    include_bytes!("../../../../shaders/embedded/adaptive_tone.hlsl");
const ADAPTIVE_METER_SHADER: &[u8] =
    include_bytes!("../../../../shaders/embedded/adaptive_meter.hlsl");
const DISPLAY_TONE_SHADER: &[u8] = include_bytes!("../../../../shaders/embedded/display_tone.hlsl");

#[cfg(test)]
#[path = "adaptive_display_tests.rs"]
mod adaptive_display_tests;

const COMPOSE_VARIANT_STATIC: u8 = 1;
const COMPOSE_VARIANT_ADAPTIVE: u8 = 2;

fn chromatic_aberration_active(source: &ScreenShaderSource) -> bool {
    source.enabled
        && source_option_float(source, "strength", 0.0) > 1.0e-5
        && source_option_bool(source, "chromatic_aberration_enabled", false)
        && source_option_float(source, "chromatic_aberration", 0.0) > 1.0e-5
}

#[cfg(test)]
pub(crate) fn color_grade_source_active(source: &ScreenShaderSource) -> bool {
    color_grade_source_active_with_lut(source, true)
}

fn color_grade_source_active_with_lut(source: &ScreenShaderSource, lut_available: bool) -> bool {
    if !source.enabled {
        return false;
    }
    let creative_master_active = source_option_float(source, "strength", 0.0) > 1.0e-5;
    let creative_work = creative_master_active
        && (source_option_bool(source, "color_grading_enabled", false)
            || (lut_available
                && source_option_bool(source, "lut_enabled", false)
                && source_option_float(source, "lut_strength", 0.0) > 1.0e-5)
            || (source_option_bool(source, "deband_enabled", false)
                && source_option_float(source, "deband", 0.0) > 1.0e-5)
            || (source_option_bool(source, "film_grain_enabled", false)
                && source_option_float(source, "film_grain", 0.0) > 1.0e-5)
            || (source_option_bool(source, "vignette_enabled", false)
                && source_option_float(source, "vignette", 0.0) > 1.0e-5)
            || (source_option_bool(source, "halation_enabled", false)
                && source_option_float(source, "halation", 0.0) > 1.0e-5));

    // Adaptive display is top-level Current Look state, not a creative-grade
    // sub-control. Sharing the fused source saves a draw, but the unrelated
    // creative master must neither attenuate nor disable exposure and tone.
    creative_work || adaptive_tone_source_active(source)
}

fn adaptive_tone_source_active(source: &ScreenShaderSource) -> bool {
    if !source.enabled {
        return false;
    }
    let mode = crate::config::ToneMapperMode::from_index(source_option_integer(
        source,
        "tone_mapper_mode",
        0,
    ));
    (source_option_bool(source, "auto_exposure_enabled", false)
        && source_option_float(source, "exposure_range_ev", 0.0) > 1.0e-5)
        || (mode != crate::config::ToneMapperMode::Off
            && source_option_float(source, "tone_mapper_strength", 0.0) > 1.0e-5)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FinalColorWorkPlan {
    bloom: bool,
    bloom_intermediate: bool,
    color_grade: bool,
    chromatic_aberration: bool,
    adaptive_history: bool,
}

impl FinalColorWorkPlan {
    #[cfg(test)]
    pub(crate) fn from_sources(
        bloom_source: Option<&ScreenShaderSource>,
        color_grade_source: Option<&ScreenShaderSource>,
    ) -> Self {
        Self::from_sources_with_lut_available(bloom_source, color_grade_source, true)
    }

    pub(crate) fn from_sources_with_lut_available(
        bloom_source: Option<&ScreenShaderSource>,
        color_grade_source: Option<&ScreenShaderSource>,
        lut_available: bool,
    ) -> Self {
        let bloom = bloom_source.is_some_and(|source| source.enabled);
        let halation = color_grade_source.is_some_and(|source| {
            source.enabled
                && source_option_float(source, "strength", 0.0) > 1.0e-5
                && source_option_bool(source, "halation_enabled", false)
                && source_option_float(source, "halation", 0.0) > 1.0e-5
        });
        Self {
            bloom,
            bloom_intermediate: bloom || halation,
            color_grade: color_grade_source
                .is_some_and(|source| color_grade_source_active_with_lut(source, lut_available)),
            chromatic_aberration: color_grade_source.is_some_and(chromatic_aberration_active),
            adaptive_history: color_grade_source.is_some_and(|source| {
                AdaptiveToneSettings::from_source(Some(source)).requires_history()
            }),
        }
    }

    pub(crate) const fn has_work(self) -> bool {
        self.bloom || self.color_grade || self.chromatic_aberration
    }

    #[cfg(test)]
    const fn effect_draw_count(self) -> u32 {
        let base = if self.bloom_intermediate {
            4
        } else if self.color_grade {
            1
        } else {
            0
        };
        base + self.chromatic_aberration as u32 + 3 * self.adaptive_history as u32
    }

    #[cfg(test)]
    const fn quarter_resolution_draw_count(self) -> u32 {
        if self.bloom_intermediate { 3 } else { 0 }
    }

    #[cfg(test)]
    const fn internal_full_resolution_copy_count(self) -> u32 {
        // The phase owner performs the sole initial scene copy. Composition
        // and chromatic aberration communicate through a renderable texture.
        0
    }
}

fn bloom_target_dimensions(width: u32, height: u32) -> (u32, u32) {
    ((width / BLOOM_SCALE).max(1), (height / BLOOM_SCALE).max(1))
}

pub(crate) struct FinalColorShaderBytecode {
    extract: Vec<u32>,
    blur: Vec<u32>,
    compose_legacy: Vec<u32>,
    compose_static: Vec<u32>,
    compose_adaptive: Vec<u32>,
    adaptive_tone: Vec<u32>,
    adaptive_meter: Vec<u32>,
    adaptive_reduce: Vec<u32>,
    chromatic: Vec<u32>,
}

impl FinalColorShaderBytecode {
    pub(crate) fn prepare() -> anyhow::Result<Self> {
        Ok(Self {
            extract: prepare_shader("bloom_hdr_extract.hlsl", EXTRACT_SHADER)?,
            blur: prepare_shader("bloom_hdr_blur.hlsl", BLUR_SHADER)?,
            compose_legacy: prepare_shader("bloom_hdr_compose.hlsl", COMPOSE_SHADER)?,
            compose_static: prepare_shader(
                "bloom_hdr_compose_static.hlsl",
                &compose_variant_source(COMPOSE_VARIANT_STATIC),
            )?,
            compose_adaptive: prepare_shader(
                "bloom_hdr_compose_adaptive.hlsl",
                &compose_variant_source(COMPOSE_VARIANT_ADAPTIVE),
            )?,
            adaptive_tone: prepare_shader("adaptive_tone.hlsl", &adaptive_response_source())?,
            adaptive_meter: prepare_shader("adaptive_meter.hlsl", ADAPTIVE_METER_SHADER)?,
            adaptive_reduce: prepare_shader("adaptive_reduce.hlsl", &adaptive_reduce_source())?,
            chromatic: prepare_shader("chromatic_aberration.hlsl", CHROMATIC_SHADER)?,
        })
    }
}

fn compose_variant_source(variant: u8) -> Vec<u8> {
    let mut source = format!("#define OMV_TONE_VARIANT {variant}\n").into_bytes();
    source.extend_from_slice(DISPLAY_TONE_SHADER);
    source.extend_from_slice(COMPOSE_SHADER);
    source
}

fn adaptive_response_source() -> Vec<u8> {
    let mut source = DISPLAY_TONE_SHADER.to_vec();
    source.extend_from_slice(ADAPTIVE_TONE_SHADER);
    source
}

fn adaptive_reduce_source() -> Vec<u8> {
    let mut source = b"#define OMV_METER_REDUCE 1\n".to_vec();
    source.extend_from_slice(ADAPTIVE_METER_SHADER);
    source
}

/// Start process-owned final-color shader preparation.
pub(crate) fn service_preparation() {
    if COMPILE_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Err(err) = thread::Builder::new()
        .name("omv-final-color-compile".to_owned())
        .spawn(|| {
            match super::shader_preparation::run_serialized(FinalColorShaderBytecode::prepare) {
                Ok(bytecode) => {
                    *BYTECODE.lock() = Some(Arc::new(bytecode));
                    COMPILE_READY.store(true, Ordering::Release);
                }
                Err(err) => {
                    COMPILE_FAILED.store(true, Ordering::Release);
                    log::warn!("[FINAL_COLOR] Shader preparation failed: {err:#}");
                }
            }
        })
    {
        COMPILE_FAILED.store(true, Ordering::Release);
        log::warn!("[FINAL_COLOR] Could not start shader preparation: {err}");
    }
}

/// Return whether final-color bytecode is ready for a nonblocking catalog poll.
pub(crate) fn preparation_ready() -> bool {
    COMPILE_READY.load(Ordering::Acquire) && !COMPILE_FAILED.load(Ordering::Acquire)
}

/// Clone the prepared process-owned final-color bytecode catalog without
/// blocking a render callback.
pub(crate) fn prepared_bytecode() -> Option<Arc<FinalColorShaderBytecode>> {
    if !COMPILE_READY.load(Ordering::Acquire) || COMPILE_FAILED.load(Ordering::Acquire) {
        return None;
    }
    BYTECODE.try_lock()?.as_ref().cloned()
}

fn prepare_shader(source_name: &str, source: &[u8]) -> anyhow::Result<Vec<u32>> {
    #[cfg(test)]
    {
        shaders::compile_hlsl_source_target(source_name, source, "ps_3_0")
    }
    #[cfg(not(test))]
    {
        shaders::compile_hlsl_source(source_name, source)
    }
}

#[cfg(test)]
mod shader_compile_tests;

pub(crate) struct BloomingHdrEffect {
    extract_shader: PixelShader9,
    blur_shader: PixelShader9,
    compose_legacy_shader: PixelShader9,
    compose_static_shader: PixelShader9,
    adaptive_pipeline: Option<AdaptiveTonePipeline>,
    chromatic_shader: PixelShader9,
    neutral_bloom: Texture9,
    lut_texture: Texture9,
    film_grain_texture: Texture9,
    lut_revision: Option<(u32, u64)>,
    targets: Option<BloomTargets>,
    composed_target: Option<FullResolutionTarget>,
    adaptive_history: Option<AdaptiveToneHistory>,
    adaptive_update_clock: AdaptiveUpdateClock,
    adaptive_target_creation_failed: bool,
    render_target_slots: RenderTargetSlots,
}

impl BloomingHdrEffect {
    /// Create device-owned final-color shaders and persistent managed assets.
    ///
    /// FP16 display adaptation is optional. The response texture must support
    /// both rendering and linear filtering; unsupported formats or adaptive
    /// shader creation failures preserve Bloom, legacy grading, and the fixed
    /// neutral tone mapper instead of rejecting the whole pipeline.
    pub(crate) fn create(
        device: &Device9Ref<'_>,
        shaders: &FinalColorShaderBytecode,
        render_target_slots: RenderTargetSlots,
    ) -> Direct3DResult<Self> {
        let adaptive_pipeline = match device
            .supports_linearly_filtered_render_target_texture(D3DFMT_A16B16G16R16F)
        {
            Ok(true) => {
                let pipeline: Direct3DResult<AdaptiveTonePipeline> = (|| {
                    Ok(AdaptiveTonePipeline {
                        response_shader: device.create_pixel_shader(&shaders.adaptive_tone)?,
                        resources: Box::new(AdaptiveMeterPipeline {
                            compose_shader: device
                                .create_pixel_shader(&shaders.compose_adaptive)?,
                            meter_shader: device.create_pixel_shader(&shaders.adaptive_meter)?,
                            reduce_shader: device.create_pixel_shader(&shaders.adaptive_reduce)?,
                            targets: None,
                        }),
                    })
                })();
                match pipeline {
                    Ok(pipeline) => Some(pipeline),
                    Err(err) => {
                        log::warn!(
                            "[FINAL_COLOR] Automatic exposure/tone shaders unavailable; fixed final color remains active: {err}"
                        );
                        None
                    }
                }
            }
            Ok(false) => {
                log::warn!(
                    "[FINAL_COLOR] Linearly filtered FP16 render targets unavailable; automatic exposure/tone falls back to fixed neutral mapping"
                );
                None
            }
            Err(err) => {
                log::warn!(
                    "[FINAL_COLOR] Could not query FP16 response-curve support; automatic exposure/tone will use fixed fallback: {err}"
                );
                None
            }
        };

        Ok(Self {
            extract_shader: device.create_pixel_shader(&shaders.extract)?,
            blur_shader: device.create_pixel_shader(&shaders.blur)?,
            compose_legacy_shader: device.create_pixel_shader(&shaders.compose_legacy)?,
            compose_static_shader: device.create_pixel_shader(&shaders.compose_static)?,
            adaptive_pipeline,
            chromatic_shader: device.create_pixel_shader(&shaders.chromatic)?,
            neutral_bloom: create_argb_texture(device, 1, 1, &[0xFF00_0000])?,
            lut_texture: create_argb_texture(device, 4, 2, &identity_lut_pixels(2))?,
            film_grain_texture: create_argb_texture(
                device,
                FILM_GRAIN_TEXTURE_SIZE,
                FILM_GRAIN_TEXTURE_SIZE,
                &film_grain_pixels(),
            )?,
            lut_revision: None,
            targets: None,
            composed_target: None,
            adaptive_history: None,
            adaptive_update_clock: AdaptiveUpdateClock::default(),
            adaptive_target_creation_failed: false,
            render_target_slots,
        })
    }

    /// Execute the bounded final-color transaction for one display frame.
    ///
    /// `frame_seconds` is the previous consecutive presentation-callback
    /// interval and `timing_continuous` identifies a consecutive render epoch.
    /// A gap invalidates exposure history; ordinary camera motion never does.
    /// The return value is true only when at least one effect draw wrote
    /// output, allowing the phase color graph to remain correct after
    /// fail-soft adaptive fallback.
    pub(crate) fn draw(
        &mut self,
        device: &Device9Ref<'_>,
        backbuffer: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &FrameInputs,
        bloom_source: Option<&ScreenShaderSource>,
        color_grade_source: Option<&ScreenShaderSource>,
        selected_lut: Option<&LutAsset>,
        scene_color: &Texture9,
        frame_index: u32,
        frame_seconds: f32,
        timing_continuous: bool,
        first_person_aa: bool,
    ) -> Direct3DResult<bool> {
        let bloom_source = bloom_source.filter(|source| source.enabled);
        let work = FinalColorWorkPlan::from_sources_with_lut_available(
            bloom_source,
            color_grade_source,
            selected_lut.is_some(),
        );
        let grade = ColorGradeSettings::from_source_with_lut(
            color_grade_source,
            frame_inputs,
            selected_lut,
        );
        let requested_adaptive = AdaptiveToneSettings::from_source(color_grade_source);
        let debug_bloom = work.bloom
            && bloom_source.is_some_and(|source| source_option_bool(source, "debug_bloom", false));
        let first_person_aa = first_person_aa
            && !debug_bloom
            && grade.enabled
            && grade.strength > 1.0e-5
            && frame_inputs.first_person_rendered
            && frame_inputs.depth.first_person_texture.is_some();
        if !work.has_work() && !first_person_aa {
            self.invalidate_adaptive_history();
            return Ok(false);
        }

        if grade.lut_enabled {
            self.ensure_lut(device, selected_lut)?;
        }
        bind_pipeline_state(device)?;
        bind_depth_inputs(device, &frame_inputs.depth.first_person_texture)?;

        if work.bloom_intermediate {
            self.ensure_targets(device, desc)?;
            let Some(targets) = self.targets.as_ref() else {
                return Ok(false);
            };
            self.draw_extract(
                device,
                targets,
                desc,
                frame_inputs,
                bloom_source,
                scene_color,
                frame_index,
            )?;
            self.draw_blur(
                device,
                targets,
                frame_inputs,
                bloom_source,
                frame_index,
                [targets.inv_width, 0.0],
            )?;
            self.draw_blur(
                device,
                targets,
                frame_inputs,
                bloom_source,
                frame_index,
                [0.0, targets.inv_height],
            )?;
        }

        let adaptive = if requested_adaptive.requires_history() {
            if self.draw_adaptation(
                device,
                desc,
                scene_color,
                bloom_source,
                requested_adaptive,
                work.bloom,
                frame_seconds,
                timing_continuous,
            )? {
                requested_adaptive
            } else {
                requested_adaptive.without_history()
            }
        } else {
            self.invalidate_adaptive_history();
            requested_adaptive
        };

        let composed = work.bloom || grade.is_active() || adaptive.is_active() || first_person_aa;
        if composed && work.chromatic_aberration {
            self.ensure_composed_target(device, desc)?;
            let Some(composed_target) = self.composed_target.as_ref() else {
                return Ok(false);
            };
            composed_target.draw_then_refract(
                self,
                device,
                backbuffer,
                desc,
                frame_inputs,
                bloom_source,
                &grade,
                adaptive,
                work,
                scene_color,
                frame_index,
                first_person_aa,
            )?;
        } else {
            if composed {
                self.draw_compose(
                    device,
                    backbuffer,
                    desc,
                    frame_inputs,
                    bloom_source,
                    &grade,
                    adaptive,
                    work.bloom_intermediate,
                    work.bloom,
                    scene_color,
                    frame_index,
                    false,
                    first_person_aa,
                )?;
            }
            if work.chromatic_aberration {
                self.draw_chromatic_aberration(
                    device,
                    backbuffer,
                    desc,
                    scene_color,
                    scene_color,
                    frame_inputs,
                    bloom_source,
                    &grade,
                    work.bloom,
                    frame_index,
                )?;
            }
        }
        Ok(composed || work.chromatic_aberration)
    }

    fn invalidate_adaptive_history(&mut self) {
        if let Some(history) = self.adaptive_history.as_mut() {
            history.invalidate();
        }
        self.adaptive_update_clock = AdaptiveUpdateClock::default();
    }

    /// Invalidate temporal display state when the fused final-color stage is
    /// not scheduled for this frame.
    ///
    /// DOF may keep the shared Present clock continuous while adaptive color
    /// is disabled. Explicit invalidation prevents a later re-enable from
    /// applying stale exposure captured before that disabled interval.
    pub(crate) fn note_skipped(&mut self) {
        self.invalidate_adaptive_history();
    }

    /// Meter the current image and, when due, publish the next response curve.
    ///
    /// The previous and output targets are always distinct. D3D9 retains
    /// texture bindings across draws and frames, so both history sampler slots
    /// are explicitly cleared before the alternating output becomes RT0.
    /// Updates are capped at 60 Hz and carry their accumulated elapsed time,
    /// preserving the configured temporal half-lives at higher display rates.
    /// The tone meter observes native highlights and the already prepared Bloom
    /// contribution through separate logic from exposure's outlier handling.
    fn draw_adaptation(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
        scene_color: &Texture9,
        bloom_source: Option<&ScreenShaderSource>,
        settings: AdaptiveToneSettings,
        bloom_enabled: bool,
        frame_seconds: f32,
        timing_continuous: bool,
    ) -> Direct3DResult<bool> {
        let Some(pipeline) = self.adaptive_pipeline.as_mut() else {
            return Ok(false);
        };
        if self.adaptive_target_creation_failed {
            return Ok(false);
        }
        if self.adaptive_history.is_none() {
            // Publish the complete meter/history set together. Failure drops
            // partial resources and leaves the fixed-tone fallback available.
            let resources: Direct3DResult<_> = (|| {
                Ok((
                    AdaptiveToneHistory::create(device)?,
                    AdaptiveMeterTargets {
                        tiles: EffectTarget::create(device, 16, 16, D3DFMT_A16B16G16R16F)?,
                        reduced: EffectTarget::create(device, 1, 1, D3DFMT_A16B16G16R16F)?,
                    },
                ))
            })();
            match resources {
                Ok((history, targets)) => {
                    pipeline.resources.targets = Some(targets);
                    self.adaptive_history = Some(history);
                    // This one-time device-lifetime event proves that the
                    // automatic route passed format checks, created all FP16
                    // targets, and reached a real render frame. The former
                    // generic pipeline log could not distinguish that state
                    // from fixed/legacy composition during field playtests.
                    log::info!(
                        "[FINAL_COLOR] Automatic exposure/tone response initialized ({}x1 FP16)",
                        ADAPTIVE_RESPONSE_WIDTH
                    );
                }
                Err(err) => {
                    self.adaptive_target_creation_failed = true;
                    log::warn!(
                        "[FINAL_COLOR] Automatic exposure/tone response targets unavailable; fixed neutral mapping remains active: {err}"
                    );
                    return Ok(false);
                }
            }
        }
        let Some(history) = self.adaptive_history.as_mut() else {
            return Ok(false);
        };
        let bloom_texture = if bloom_enabled {
            self.targets
                .as_ref()
                .map(BloomTargets::blurred_texture)
                .unwrap_or(&self.neutral_bloom)
        } else {
            &self.neutral_bloom
        };
        let history_valid = history.begin_frame(desc, timing_continuous);
        let (next_clock, update_seconds) =
            schedule_adaptive_update(self.adaptive_update_clock, history_valid, frame_seconds);
        self.adaptive_update_clock = next_clock;
        let Some(update_seconds) = update_seconds else {
            // A valid prior curve remains bound by compose. Skipping here saves
            // all three adaptation draws and their render-target transitions.
            return Ok(true);
        };
        let (previous, output) = history.write_pair();
        let Some(meter) = pipeline.resources.targets.as_ref() else {
            return Ok(false);
        };

        crate::render_state::clear_sampler(device, 1)?;
        crate::render_state::clear_sampler(device, 7)?;
        // bind_pipeline_state already establishes linear scene sampling on s0
        // and point history sampling on s1 for the complete transaction.
        bind_target(
            device,
            &meter.tiles.surface,
            16,
            16,
            self.render_target_slots,
        )?;
        device.set_texture(0, scene_color)?;
        device.set_texture(1, &previous.texture)?;
        device.set_texture(4, bloom_texture)?;
        device.set_pixel_shader_constant_f(
            0,
            &settings.response_constants(
                update_seconds,
                history_valid,
                bloom_source,
                bloom_enabled,
            ),
        )?;
        device.set_pixel_shader(&pipeline.resources.meter_shader)?;
        draw_quad(device, 16, 16)?;
        // bind_target clears sampled aliases before every target change.
        bind_target(
            device,
            &meter.reduced.surface,
            1,
            1,
            self.render_target_slots,
        )?;
        device.set_texture(0, &meter.tiles.texture)?;
        device.set_pixel_shader(&pipeline.resources.reduce_shader)?;
        draw_quad(device, 1, 1)?;
        bind_target(
            device,
            &output.surface,
            ADAPTIVE_RESPONSE_WIDTH,
            1,
            self.render_target_slots,
        )?;
        device.set_texture(0, &meter.reduced.texture)?;
        device.set_texture(1, &previous.texture)?;
        device.set_pixel_shader(&pipeline.response_shader)?;
        let draw_result = draw_quad(device, ADAPTIVE_RESPONSE_WIDTH, 1);
        crate::render_state::clear_sampler(device, 0)?;
        crate::render_state::clear_sampler(device, 1)?;
        crate::render_state::clear_sampler(device, 4)?;
        draw_result?;
        history.commit_write();
        Ok(true)
    }

    /// Ensure the full-resolution composition output used by chromatic
    /// aberration matches the engine target exactly.
    ///
    /// D3D9 forbids sampling a texture while one of its levels is bound for
    /// rendering. Writing composition into this separate target preserves the
    /// established two-pass equation while removing the old backbuffer copy
    /// and its driver synchronization point.
    fn ensure_composed_target(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
    ) -> Direct3DResult<()> {
        let needs_target = self
            .composed_target
            .as_ref()
            .is_none_or(|target| !target.matches(desc));
        if needs_target {
            self.composed_target = Some(FullResolutionTarget::create(device, desc)?);
        }
        Ok(())
    }

    fn ensure_lut(
        &mut self,
        device: &Device9Ref<'_>,
        selected_lut: Option<&LutAsset>,
    ) -> Direct3DResult<()> {
        let Some(asset) = selected_lut else {
            return Ok(());
        };
        let revision = (asset.id, asset.revision);
        if self.lut_revision == Some(revision) {
            return Ok(());
        }
        let texture =
            create_argb_texture(device, asset.size * asset.size, asset.size, &asset.pixels)?;
        self.lut_texture = texture;
        self.lut_revision = Some(revision);
        log::debug!("[LUT] Uploaded {} ({}^3)", asset.file_name, asset.size);
        Ok(())
    }

    fn ensure_targets(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
    ) -> Direct3DResult<()> {
        let (width, height) = bloom_target_dimensions(desc.Width, desc.Height);
        let format = desc.Format;

        let needs_targets = self
            .targets
            .as_ref()
            .is_none_or(|targets| !targets.matches(width, height, format));
        if needs_targets {
            self.targets = Some(BloomTargets::create(device, width, height, format)?);
            log::debug!("[BLOOM_HDR] Intermediate targets: {}x{}", width, height);
        }

        Ok(())
    }

    fn draw_extract(
        &self,
        device: &Device9Ref<'_>,
        targets: &BloomTargets,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &FrameInputs,
        source: Option<&ScreenShaderSource>,
        scene_color: &Texture9,
        frame_index: u32,
    ) -> Direct3DResult<()> {
        targets.bind_extract_output(device, self.render_target_slots)?;
        device.set_texture(0, scene_color)?;
        bind_common_constants(device, desc, frame_inputs, source, frame_index, 0.0)?;
        device.set_pixel_shader(&self.extract_shader)?;
        draw_quad(device, targets.width, targets.height)
    }

    fn draw_blur(
        &self,
        device: &Device9Ref<'_>,
        targets: &BloomTargets,
        frame_inputs: &FrameInputs,
        source: Option<&ScreenShaderSource>,
        frame_index: u32,
        direction: [f32; 2],
    ) -> Direct3DResult<()> {
        targets.bind_blur_pass(device, self.render_target_slots, direction[0] != 0.0)?;
        bind_lowres_constants(device, targets, frame_inputs, source, frame_index, 1.0)?;
        device.set_pixel_shader_constant_f(
            EFFECT_CONSTANT_REGISTER,
            &[[direction[0], direction[1], 0.0, 0.0]],
        )?;
        device.set_pixel_shader(&self.blur_shader)?;
        draw_quad(device, targets.width, targets.height)
    }

    fn draw_compose(
        &self,
        device: &Device9Ref<'_>,
        backbuffer: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &FrameInputs,
        bloom_source: Option<&ScreenShaderSource>,
        grade: &ColorGradeSettings,
        adaptive: AdaptiveToneSettings,
        bloom_texture_ready: bool,
        bloom_enabled: bool,
        scene_color: &Texture9,
        frame_index: u32,
        defer_noise: bool,
        first_person_aa: bool,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            backbuffer,
            desc.Width,
            desc.Height,
            self.render_target_slots,
        )?;
        device.set_texture(0, scene_color)?;
        bind_depth_inputs(device, &frame_inputs.depth.first_person_texture)?;
        let bloom_texture = if bloom_texture_ready {
            self.targets
                .as_ref()
                .map(BloomTargets::blurred_texture)
                .unwrap_or(&self.neutral_bloom)
        } else {
            &self.neutral_bloom
        };
        device.set_texture(4, bloom_texture)?;
        device.set_texture(5, &self.lut_texture)?;
        device.set_texture(6, &self.film_grain_texture)?;
        if adaptive.compose_variant() == ComposeVariant::Adaptive {
            let Some(pipeline) = self.adaptive_pipeline.as_ref() else {
                return Ok(());
            };
            let Some(history) = self.adaptive_history.as_ref() else {
                return Ok(());
            };
            configure_adaptive_sampler(device, 7, false)?;
            device.set_texture(7, history.current_texture())?;
            device.set_pixel_shader(&pipeline.resources.compose_shader)?;
        } else {
            // Never retain a history texture in a sampler slot when the next
            // draw may alternate that same texture into RT0.
            crate::render_state::clear_sampler(device, 7)?;
        }
        bind_compose_constants(
            device,
            desc,
            frame_inputs,
            bloom_source,
            grade,
            adaptive,
            bloom_enabled,
            frame_index,
        )?;
        // Uniform pass policy keeps the existing shader/resource owners and
        // preparation order. Missing coverage never admits a world-wide AA fallback.
        device.set_pixel_shader_constant_f(
            20,
            &[[
                defer_noise as u8 as f32,
                (first_person_aa
                    && frame_inputs.first_person_rendered
                    && frame_inputs.depth.first_person_texture.is_some()) as u8
                    as f32,
                0.0,
                0.0,
            ]],
        )?;
        // Compose does not consume the extraction/blur dimensions in c9. Reuse
        // that per-pass slot for the already-validated LUT domain rather than
        // adding an owner, persistent field, sampler, or shader constant slot.
        device.set_pixel_shader_constant_f(
            EFFECT_CONSTANT_REGISTER,
            &[grade.lut_domain_register()],
        )?;
        match adaptive.compose_variant() {
            ComposeVariant::Legacy => device.set_pixel_shader(&self.compose_legacy_shader)?,
            ComposeVariant::Static => device.set_pixel_shader(&self.compose_static_shader)?,
            ComposeVariant::Adaptive => {}
        }
        draw_quad(device, desc.Width, desc.Height)
    }

    fn draw_chromatic_aberration(
        &self,
        device: &Device9Ref<'_>,
        backbuffer: &Surface9,
        desc: &D3DSURFACE_DESC,
        scene_color: &Texture9,
        deband_source: &Texture9,
        frame_inputs: &FrameInputs,
        bloom_source: Option<&ScreenShaderSource>,
        grade: &ColorGradeSettings,
        bloom_enabled: bool,
        frame_index: u32,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            backbuffer,
            desc.Width,
            desc.Height,
            self.render_target_slots,
        )?;
        device.set_texture(0, scene_color)?;
        device.set_pixel_shader_constant_f(
            0,
            &[[
                desc.Width as f32,
                desc.Height as f32,
                1.0 / desc.Width as f32,
                1.0 / desc.Height as f32,
            ]],
        )?;
        bind_compose_constants(
            device,
            desc,
            frame_inputs,
            bloom_source,
            grade,
            AdaptiveToneSettings::from_source(None),
            bloom_enabled,
            frame_index,
        )?;
        let debug_bloom = bloom_enabled
            && bloom_source.is_some_and(|source| source_option_bool(source, "debug_bloom", false));
        if debug_bloom {
            // Compose's debug return bypasses all output noise. Preserve that
            // contract in the deferred writer without another shader branch.
            device.set_pixel_shader_constant_f(14, &[[0.0; 4]])?;
        }
        device.set_texture(6, &self.film_grain_texture)?;
        // Reevaluate only the scalar flatness gate from its actual pre-grade
        // input. This preserves alpha and works with every supported target format.
        if !debug_bloom && grade.enabled && grade.deband_enabled && grade.deband > 1.0e-5 {
            configure_adaptive_sampler(device, 8, false)?;
            device.set_texture(8, deband_source)?;
        }
        device.set_pixel_shader_constant_f(
            3,
            &[[grade.chromatic_aberration * grade.strength, 0.0, 0.0, 0.0]],
        )?;
        device.set_pixel_shader(&self.chromatic_shader)?;
        let result = draw_quad(device, desc.Width, desc.Height);
        // The pre-grade graph input can become a later loose pass's output.
        // Retire its s8 alias at the consumer boundary, including draw failure;
        // the outer journal restores the original native binding afterward.
        let clear_result = crate::render_state::clear_sampler(device, 8);
        result.and(clear_result)
    }
}

fn bind_common_constants(
    device: &Device9Ref<'_>,
    desc: &D3DSURFACE_DESC,
    frame_inputs: &FrameInputs,
    source: Option<&ScreenShaderSource>,
    frame_index: u32,
    pass_index: f32,
) -> Direct3DResult<()> {
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                desc.Width as f32,
                desc.Height as f32,
                1.0 / desc.Width as f32,
                1.0 / desc.Height as f32,
            ],
            [
                frame_index as f32,
                pass_index,
                4.0,
                frame_inputs.depth.first_person_texture.is_some() as u8 as f32,
            ],
            [
                frame_inputs.camera.near_z,
                frame_inputs.camera.far_z,
                frame_inputs.camera.aspect_ratio,
                frame_inputs.depth.provider_id(),
            ],
        ],
    )?;
    bind_bloom_effect_constants(device, frame_inputs, source)
}

fn bind_lowres_constants(
    device: &Device9Ref<'_>,
    targets: &BloomTargets,
    frame_inputs: &FrameInputs,
    source: Option<&ScreenShaderSource>,
    frame_index: u32,
    pass_index: f32,
) -> Direct3DResult<()> {
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                targets.width as f32,
                targets.height as f32,
                targets.inv_width,
                targets.inv_height,
            ],
            [
                frame_index as f32,
                pass_index,
                4.0,
                frame_inputs.depth.first_person_texture.is_some() as u8 as f32,
            ],
            [
                frame_inputs.camera.near_z,
                frame_inputs.camera.far_z,
                frame_inputs.camera.aspect_ratio,
                frame_inputs.depth.provider_id(),
            ],
        ],
    )?;
    bind_bloom_effect_constants(device, frame_inputs, source)
}

fn bind_compose_constants(
    device: &Device9Ref<'_>,
    desc: &D3DSURFACE_DESC,
    frame_inputs: &FrameInputs,
    bloom_source: Option<&ScreenShaderSource>,
    grade: &ColorGradeSettings,
    adaptive: AdaptiveToneSettings,
    bloom_enabled: bool,
    frame_index: u32,
) -> Direct3DResult<()> {
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                desc.Width as f32,
                desc.Height as f32,
                1.0 / desc.Width as f32,
                1.0 / desc.Height as f32,
            ],
            [
                frame_index as f32,
                3.0,
                4.0,
                frame_inputs.depth.first_person_texture.is_some() as u8 as f32,
            ],
            [
                frame_inputs.camera.near_z,
                frame_inputs.camera.far_z,
                frame_inputs.camera.aspect_ratio,
                frame_inputs.depth.provider_id(),
            ],
        ],
    )?;
    bind_bloom_effect_constants(device, frame_inputs, bloom_source)?;
    device.set_pixel_shader_constant_f(
        COLOR_GRADE_CONSTANT_REGISTER,
        &grade.constants(bloom_enabled),
    )?;
    device.set_pixel_shader_constant_f(19, &[adaptive.compose_constants()])
}

fn configure_adaptive_sampler(
    device: &Device9Ref<'_>,
    sampler: u32,
    point_sampled: bool,
) -> Direct3DResult<()> {
    let filter = if point_sampled {
        D3DTEXF_POINT
    } else {
        D3DTEXF_LINEAR
    };
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MINFILTER, filter.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, filter.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_SRGBTEXTURE, 0)
}

fn bind_bloom_effect_constants(
    device: &Device9Ref<'_>,
    frame_inputs: &FrameInputs,
    source: Option<&ScreenShaderSource>,
) -> Direct3DResult<()> {
    if let Some(source) = source {
        return bind_effect_constants(device, frame_inputs, source);
    }

    // Halation owns a highlight blur even when user-facing Bloom is disabled.
    // These restrained fallback values isolate bright material without adding
    // the atmosphere lift or visible Bloom composition.
    device.set_pixel_shader_constant_f(
        3,
        &[
            [0.0, 0.58, 3.2, 0.25],
            [0.0, 0.0, 0.82, 0.12],
            [0.0, 0.0, 0.0, 0.0],
        ],
    )
}

fn bind_effect_constants(
    device: &Device9Ref<'_>,
    frame_inputs: &FrameInputs,
    source: &ScreenShaderSource,
) -> Direct3DResult<()> {
    if !source.option_constants.is_empty() {
        device.set_pixel_shader_constant_f(3, &source.option_constants)?;
    }
    device.set_pixel_shader_constant_f(
        6,
        &[[
            frame_inputs.environment.fog_start,
            frame_inputs.environment.fog_end,
            frame_inputs.environment.fog_power,
            frame_inputs.environment.fog_available_f32(),
        ]],
    )?;
    device.set_pixel_shader_constant_f(
        8,
        &[[
            frame_inputs.sun.screen_x,
            frame_inputs.sun.screen_y,
            frame_inputs.sun.available_f32(),
            frame_inputs.sun.daylight,
        ]],
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ComposeVariant {
    Legacy,
    Static,
    Adaptive,
}

/// Sanitized adaptive-display values read from the live shader catalog.
///
/// The catalog is mutable menu input, so the render boundary independently
/// validates every numeric lane even though configuration loading also
/// sanitizes persisted values. Keeping this type `Copy` lets the draw path
/// choose a fallback without allocating or mutating the shared source.
#[derive(Clone, Copy, Debug, PartialEq)]
struct AdaptiveToneSettings {
    source_enabled: bool,
    auto_exposure_enabled: bool,
    exposure_range_ev: f32,
    adaptation_speed: f32,
    tone_mapper_mode: ToneMapperMode,
    tone_mapper_strength: f32,
}

impl AdaptiveToneSettings {
    fn from_source(source: Option<&ScreenShaderSource>) -> Self {
        let Some(source) = source else {
            return Self::disabled();
        };
        Self {
            source_enabled: source.enabled,
            auto_exposure_enabled: source_option_bool(source, "auto_exposure_enabled", false),
            exposure_range_ev: source_option_float(source, "exposure_range_ev", 0.75)
                .clamp(0.0, AdaptiveToneConfig::MAX_EXPOSURE_RANGE_EV),
            adaptation_speed: source_option_float(source, "adaptation_speed", 1.0).clamp(
                AdaptiveToneConfig::MIN_ADAPTATION_SPEED,
                AdaptiveToneConfig::MAX_ADAPTATION_SPEED,
            ),
            tone_mapper_mode: ToneMapperMode::from_index(source_option_integer(
                source,
                "tone_mapper_mode",
                0,
            )),
            tone_mapper_strength: source_option_float(source, "tone_mapper_strength", 0.65)
                .clamp(0.0, AdaptiveToneConfig::MAX_TONE_MAPPER_STRENGTH),
        }
    }

    const fn disabled() -> Self {
        Self {
            source_enabled: false,
            auto_exposure_enabled: false,
            exposure_range_ev: 0.75,
            adaptation_speed: 1.0,
            tone_mapper_mode: ToneMapperMode::Off,
            tone_mapper_strength: 0.65,
        }
    }

    fn is_active(self) -> bool {
        self.source_enabled
            && (self.auto_exposure_active()
                || (self.tone_mapper_mode != ToneMapperMode::Off
                    && self.tone_mapper_strength > 1.0e-5))
    }

    fn requires_history(self) -> bool {
        self.is_active()
            && (self.auto_exposure_active()
                || (self.tone_mapper_mode == ToneMapperMode::Automatic
                    && self.tone_mapper_strength > 1.0e-5))
    }

    fn compose_variant(self) -> ComposeVariant {
        if self.requires_history() {
            ComposeVariant::Adaptive
        } else if self.is_active() {
            ComposeVariant::Static
        } else {
            ComposeVariant::Legacy
        }
    }

    fn auto_exposure_active(self) -> bool {
        self.auto_exposure_enabled && self.exposure_range_ev > 1.0e-5
    }

    /// Preserve useful fixed tone mapping when FP16 adaptation is unavailable.
    ///
    /// Automatic tone mapping needs the filtered response texture. Falling
    /// back to the calibrated fixed-neutral curve preserves bounded highlight
    /// shaping without dropping the rest of final-color work.
    fn without_history(mut self) -> Self {
        self.auto_exposure_enabled = false;
        if self.tone_mapper_mode == ToneMapperMode::Automatic {
            self.tone_mapper_mode = ToneMapperMode::Neutral;
        }
        self
    }

    fn response_constants(
        self,
        frame_seconds: f32,
        history_valid: bool,
        bloom_source: Option<&ScreenShaderSource>,
        bloom_enabled: bool,
    ) -> [[f32; 4]; 4] {
        // Automatic tone measures compose's bounded Bloom equation before its
        // localized first-person attenuation. This conservative estimate
        // avoids adding a depth neighborhood to the tiny response generator.
        // Re-read and clamp the live menu lanes here because shader sources
        // are mutable runtime input; relying only on TOML sanitation would let
        // an in-session edit publish non-finite GPU constants.
        let bloom_enabled = bloom_enabled && bloom_source.is_some();
        let bloom = bloom_source.map_or([0.0; 6], |source| {
            [
                source_option_float(source, "bloom_intensity", 0.0).clamp(0.0, 1.5),
                source_option_float(source, "exposure_bias", 0.0).clamp(-0.5, 0.5),
                source_option_float(source, "highlight_shoulder", 0.0).clamp(0.0, 1.0),
                source_option_float(source, "saturation", 1.0).clamp(0.0, 1.5),
                source_option_float(source, "warmth", 0.0).clamp(-1.0, 1.0),
                source_option_float(source, "shadow_lift", 0.0).clamp(0.0, 1.0),
            ]
        });
        [
            [
                if frame_seconds.is_finite() {
                    frame_seconds.clamp(1.0 / 240.0, 1.0 / 20.0)
                } else {
                    1.0 / 60.0
                },
                self.exposure_range_ev,
                self.adaptation_speed,
                history_valid as u8 as f32,
            ],
            [
                self.auto_exposure_active() as u8 as f32,
                self.tone_mapper_mode.index() as f32,
                self.tone_mapper_strength,
                1.0 / ADAPTIVE_RESPONSE_WIDTH as f32,
            ],
            [0.0, bloom_enabled as u8 as f32, bloom[0], bloom[1]],
            [bloom[2], bloom[3], bloom[4], bloom[5]],
        ]
    }

    fn compose_constants(self) -> [f32; 4] {
        // Fixed mode has no temporal activity. Prepare its curve coefficients
        // once per draw; automatic mode prepares the same policy on the GPU.
        let amount = self.tone_mapper_strength / (1.0 + self.tone_mapper_strength);
        let inverse_width = 1.0 / ADAPTIVE_RESPONSE_WIDTH as f32;
        if self.compose_variant() == ComposeVariant::Adaptive {
            return [
                inverse_width - 1.0,
                1.0 - 0.5 * inverse_width,
                inverse_width,
                0.0,
            ];
        }
        [amount, amount * 0.5, inverse_width, amount * amount * 0.5]
    }
}

#[derive(Clone, Copy, Debug)]
struct ColorGradeSettings {
    enabled: bool,
    strength: f32,
    color_grading_enabled: bool,
    exposure: f32,
    contrast: f32,
    saturation: f32,
    vibrance: f32,
    temperature: f32,
    tint: f32,
    black_fade: f32,
    highlight_rolloff: f32,
    lut_enabled: bool,
    lut_strength: f32,
    deband_enabled: bool,
    deband: f32,
    film_grain_enabled: bool,
    film_grain: f32,
    film_grain_size: f32,
    vignette_enabled: bool,
    vignette: f32,
    halation_enabled: bool,
    halation: f32,
    chromatic_aberration_enabled: bool,
    chromatic_aberration: f32,
    debug_split: bool,
    environment_weight: f32,
    lut_size: f32,
    lut_domain_min: [f32; 3],
    lut_domain_max: [f32; 3],
}

impl ColorGradeSettings {
    fn lut_domain_register(&self) -> [f32; 4] {
        let [red, green, blue] = self.lut_domain_max;
        [red, green, blue, 0.0]
    }

    #[cfg(test)]
    fn from_source(source: Option<&ScreenShaderSource>, frame_inputs: &FrameInputs) -> Self {
        Self::from_source_with_metadata(source, frame_inputs, Some((32.0, [0.0; 3], [1.0; 3])))
    }

    fn from_source_with_lut(
        source: Option<&ScreenShaderSource>,
        frame_inputs: &FrameInputs,
        selected_lut: Option<&LutAsset>,
    ) -> Self {
        Self::from_source_with_metadata(
            source,
            frame_inputs,
            selected_lut.map(|lut| (lut.size as f32, lut.domain_min, lut.domain_max)),
        )
    }

    fn from_source_with_metadata(
        source: Option<&ScreenShaderSource>,
        frame_inputs: &FrameInputs,
        lut_metadata: Option<(f32, [f32; 3], [f32; 3])>,
    ) -> Self {
        let Some(source) = source else {
            return Self::disabled();
        };

        let environment_response =
            source_option_float(source, "environment_response", 0.0).clamp(0.0, 1.0);
        let environment_weight = native_environment_weight(frame_inputs);
        let configured_lut_strength =
            source_option_float(source, "lut_strength", 0.0).clamp(0.0, 1.0);
        let lut_enabled = source_option_bool(source, "lut_enabled", false)
            && lut_metadata.is_some()
            && configured_lut_strength > 1.0e-5;
        let lut_strength = if lut_enabled {
            configured_lut_strength * (1.0 + (environment_weight - 1.0) * environment_response)
        } else {
            0.0
        };
        let (lut_size, lut_domain_min, lut_domain_max) =
            lut_metadata.unwrap_or((2.0, [0.0; 3], [1.0; 3]));

        Self {
            enabled: source.enabled,
            strength: source_option_float(source, "strength", 0.0).clamp(0.0, 1.0),
            color_grading_enabled: source_option_bool(source, "color_grading_enabled", false),
            exposure: source_option_float(source, "exposure", 0.0).clamp(-1.5, 1.5),
            contrast: source_option_float(source, "contrast", 0.0).clamp(-0.5, 0.5),
            saturation: source_option_float(source, "saturation", 1.0).clamp(0.0, 2.0),
            vibrance: source_option_float(source, "vibrance", 0.0).clamp(-1.0, 1.0),
            temperature: source_option_float(source, "temperature", 0.0).clamp(-1.0, 1.0),
            tint: source_option_float(source, "tint", 0.0).clamp(-1.0, 1.0),
            black_fade: source_option_float(source, "black_fade", 0.0).clamp(0.0, 1.0),
            highlight_rolloff: source_option_float(source, "highlight_rolloff", 0.0)
                .clamp(0.0, 1.0),
            lut_enabled,
            lut_strength,
            deband_enabled: source_option_bool(source, "deband_enabled", false),
            deband: source_option_float(source, "deband", 0.0).clamp(0.0, 1.0),
            film_grain_enabled: source_option_bool(source, "film_grain_enabled", false),
            film_grain: source_option_float(source, "film_grain", 0.0).clamp(0.0, 2.0),
            film_grain_size: source_option_float(source, "film_grain_size", 1.743_985)
                .clamp(0.3, 3.0),
            vignette_enabled: source_option_bool(source, "vignette_enabled", false),
            vignette: source_option_float(source, "vignette", 0.0).clamp(0.0, 1.0),
            halation_enabled: source_option_bool(source, "halation_enabled", false),
            halation: source_option_float(source, "halation", 0.0).clamp(0.0, 1.0),
            chromatic_aberration_enabled: source_option_bool(
                source,
                "chromatic_aberration_enabled",
                false,
            ),
            chromatic_aberration: source_option_float(source, "chromatic_aberration", 0.0)
                .clamp(0.0, 12.0),
            debug_split: source_option_bool(source, "debug_split", false),
            environment_weight,
            lut_size,
            lut_domain_min,
            lut_domain_max,
        }
    }

    const fn disabled() -> Self {
        Self {
            enabled: false,
            strength: 0.0,
            color_grading_enabled: false,
            exposure: 0.0,
            contrast: 0.0,
            saturation: 1.0,
            vibrance: 0.0,
            temperature: 0.0,
            tint: 0.0,
            black_fade: 0.0,
            highlight_rolloff: 0.0,
            lut_enabled: false,
            lut_strength: 0.0,
            deband_enabled: false,
            deband: 0.0,
            film_grain_enabled: false,
            film_grain: 0.0,
            film_grain_size: 1.743_985,
            vignette_enabled: false,
            vignette: 0.0,
            halation_enabled: false,
            halation: 0.0,
            chromatic_aberration_enabled: false,
            chromatic_aberration: 0.0,
            debug_split: false,
            environment_weight: 1.0,
            lut_size: 2.0,
            lut_domain_min: [0.0; 3],
            lut_domain_max: [1.0; 3],
        }
    }

    fn is_active(self) -> bool {
        self.enabled
            && self.strength > 1.0e-5
            && (self.color_grading_enabled
                || self.lut_enabled
                || (self.deband_enabled && self.deband > 1.0e-5)
                || (self.film_grain_enabled && self.film_grain > 1.0e-5)
                || (self.vignette_enabled && self.vignette > 1.0e-5)
                || (self.halation_enabled && self.halation > 1.0e-5))
    }

    fn constants(self, bloom_enabled: bool) -> [[f32; 4]; 9] {
        [
            [self.strength, self.exposure, self.contrast, self.saturation],
            [self.vibrance, self.temperature, self.tint, self.black_fade],
            [
                self.highlight_rolloff,
                self.lut_strength,
                self.deband,
                self.film_grain,
            ],
            [
                self.vignette,
                self.halation,
                self.debug_split as u8 as f32,
                self.chromatic_aberration,
            ],
            [
                self.is_active() as u8 as f32,
                bloom_enabled as u8 as f32,
                self.environment_weight,
                0.0,
            ],
            [
                self.color_grading_enabled as u8 as f32,
                self.lut_enabled as u8 as f32,
                self.deband_enabled as u8 as f32,
                self.film_grain_enabled as u8 as f32,
            ],
            [
                self.vignette_enabled as u8 as f32,
                self.halation_enabled as u8 as f32,
                self.chromatic_aberration_enabled as u8 as f32,
                self.film_grain_size,
            ],
            [
                1.0 / (self.lut_domain_max[0] - self.lut_domain_min[0]),
                1.0 / (self.lut_domain_max[1] - self.lut_domain_min[1]),
                1.0 / (self.lut_domain_max[2] - self.lut_domain_min[2]),
                self.lut_size,
            ],
            [
                -self.lut_domain_min[0] / (self.lut_domain_max[0] - self.lut_domain_min[0]),
                -self.lut_domain_min[1] / (self.lut_domain_max[1] - self.lut_domain_min[1]),
                -self.lut_domain_min[2] / (self.lut_domain_max[2] - self.lut_domain_min[2]),
                0.0,
            ],
        ]
    }
}

fn source_option_float(source: &ScreenShaderSource, key: &str, fallback: f32) -> f32 {
    source
        .options
        .iter()
        .find(|option| option.key == key)
        .and_then(|option| match option.value {
            ShaderOptionValue::Float(value) if value.is_finite() => Some(value),
            _ => None,
        })
        .unwrap_or(fallback)
}

fn source_option_bool(source: &ScreenShaderSource, key: &str, fallback: bool) -> bool {
    source
        .options
        .iter()
        .find(|option| option.key == key)
        .and_then(|option| match option.value {
            ShaderOptionValue::Bool(value) => Some(value),
            _ => None,
        })
        .unwrap_or(fallback)
}

fn source_option_integer(source: &ScreenShaderSource, key: &str, fallback: i32) -> i32 {
    source
        .options
        .iter()
        .find(|option| option.key == key)
        .and_then(|option| match option.value {
            ShaderOptionValue::Integer(value) => Some(value),
            _ => None,
        })
        .unwrap_or(fallback)
}

fn native_environment_weight(frame_inputs: &FrameInputs) -> f32 {
    if !frame_inputs.material_state.exterior_known {
        return 1.0;
    }
    if !frame_inputs.material_state.is_exterior {
        return 0.70;
    }

    let daylight = frame_inputs
        .sky
        .map(|sky| sky.daylight)
        .filter(|daylight| daylight.is_finite())
        .unwrap_or(frame_inputs.sun.daylight)
        .clamp(0.0, 1.0);
    0.78 + 0.22 * daylight
}

fn draw_quad(device: &Device9Ref<'_>, width: u32, height: u32) -> Direct3DResult<()> {
    let quad = fullscreen_quad(width, height);
    unsafe { crate::render_state::draw_fullscreen_quad(device, &quad) }
}

fn fullscreen_quad(width: u32, height: u32) -> [ScreenVertex; 4] {
    let width = width as f32;
    let height = height as f32;
    [
        ScreenVertex::new(-0.5, -0.5, 0.0, 0.0),
        ScreenVertex::new(width - 0.5, -0.5, 1.0, 0.0),
        ScreenVertex::new(-0.5, height - 0.5, 0.0, 1.0),
        ScreenVertex::new(width - 0.5, height - 0.5, 1.0, 1.0),
    ]
}

struct BloomTargets {
    width: u32,
    height: u32,
    inv_width: f32,
    inv_height: f32,
    format: D3DFORMAT,
    extract: EffectTarget,
    blur: EffectTarget,
}

impl BloomTargets {
    fn blurred_texture(&self) -> &Texture9 {
        // The second blur pass writes back into the original extract target.
        &self.extract.texture
    }

    fn bind_extract_output(
        &self,
        device: &Device9Ref<'_>,
        slots: RenderTargetSlots,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            &self.extract.surface,
            self.width,
            self.height,
            slots,
        )
    }

    fn bind_blur_pass(
        &self,
        device: &Device9Ref<'_>,
        slots: RenderTargetSlots,
        horizontal: bool,
    ) -> Direct3DResult<()> {
        let (input, output) = if horizontal {
            (&self.extract, &self.blur)
        } else {
            (&self.blur, &self.extract)
        };
        bind_target(device, &output.surface, self.width, self.height, slots)?;
        device.set_texture(0, &input.texture)
    }

    fn create(
        device: &Device9Ref<'_>,
        width: u32,
        height: u32,
        format: D3DFORMAT,
    ) -> Direct3DResult<Self> {
        Ok(Self {
            width,
            height,
            inv_width: 1.0 / width as f32,
            inv_height: 1.0 / height as f32,
            format,
            extract: EffectTarget::create(device, width, height, format)?,
            blur: EffectTarget::create(device, width, height, format)?,
        })
    }

    fn matches(&self, width: u32, height: u32, format: D3DFORMAT) -> bool {
        self.width == width && self.height == height && self.format == format
    }
}

struct EffectTarget {
    texture: Texture9,
    surface: Surface9,
}

struct AdaptiveTonePipeline {
    response_shader: PixelShader9,
    // Keep the existing inline two-pointer footprint: ScreenShaderRuntime
    // contains this effect before DeferredInit. New owners are allocated only
    // by the existing device-time constructor, never by plugin configuration.
    resources: Box<AdaptiveMeterPipeline>,
}

const _: () =
    assert!(std::mem::size_of::<AdaptiveTonePipeline>() == 2 * std::mem::size_of::<PixelShader9>());

/// Device-owned metering shaders and lazily created, fixed-size FP16 targets.
/// The parent retains its original inline size; no new startup owner is added.
struct AdaptiveMeterPipeline {
    compose_shader: PixelShader9,
    meter_shader: PixelShader9,
    reduce_shader: PixelShader9,
    targets: Option<AdaptiveMeterTargets>,
}

struct AdaptiveMeterTargets {
    tiles: EffectTarget,
    reduced: EffectTarget,
}

/// Two FP16 response curves carrying white headroom and temporal state.
///
/// Ping-pong storage is required because D3D9 forbids a texture from being an
/// input and render target simultaneously. `current_is_first` identifies the
/// most recently committed target. Each R lane stores a luminance-indexed RGB scale;
/// G carries coarse adapted log luminance except in texel 1, which stores its
/// fine residual so slow FP16 adaptation cannot stall. B/A replicate transient
/// EV and shoulder activity. Positive coarse G is an unmetered-black sentinel;
/// `valid` separately describes CPU render-epoch continuity.
struct AdaptiveToneHistory {
    first: EffectTarget,
    second: EffectTarget,
    current_is_first: bool,
    valid: bool,
    source_dimensions: Option<[u32; 2]>,
}

impl AdaptiveToneHistory {
    fn create(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        Ok(Self {
            first: EffectTarget::create(device, ADAPTIVE_RESPONSE_WIDTH, 1, D3DFMT_A16B16G16R16F)?,
            second: EffectTarget::create(device, ADAPTIVE_RESPONSE_WIDTH, 1, D3DFMT_A16B16G16R16F)?,
            current_is_first: true,
            valid: false,
            source_dimensions: None,
        })
    }

    fn invalidate(&mut self) {
        self.valid = false;
    }

    fn begin_frame(&mut self, desc: &D3DSURFACE_DESC, timing_continuous: bool) -> bool {
        let dimensions = [desc.Width, desc.Height];
        if !timing_continuous || self.source_dimensions != Some(dimensions) {
            self.valid = false;
        }
        self.source_dimensions = Some(dimensions);
        self.valid
    }

    fn write_pair(&self) -> (&EffectTarget, &EffectTarget) {
        if self.current_is_first {
            (&self.first, &self.second)
        } else {
            (&self.second, &self.first)
        }
    }

    fn commit_write(&mut self) {
        self.current_is_first = !self.current_is_first;
        self.valid = true;
    }

    fn current_texture(&self) -> &Texture9 {
        if self.current_is_first {
            &self.first.texture
        } else {
            &self.second.texture
        }
    }
}

/// Full-resolution intermediate used only when one final-color pass feeds a
/// second pass in the same phase.
///
/// Storing the source description prevents reuse across Reset, resolution,
/// HDR-format, or swap-chain changes. The texture is persistent device-owned
/// memory; no allocation occurs in the steady-state draw path.
struct FullResolutionTarget {
    width: u32,
    height: u32,
    format: D3DFORMAT,
    texture: Texture9,
    surface: Surface9,
}

impl FullResolutionTarget {
    #[allow(clippy::too_many_arguments)]
    fn draw_then_refract(
        &self,
        effect: &BloomingHdrEffect,
        device: &Device9Ref<'_>,
        backbuffer: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &FrameInputs,
        bloom_source: Option<&ScreenShaderSource>,
        grade: &ColorGradeSettings,
        adaptive: AdaptiveToneSettings,
        work: FinalColorWorkPlan,
        scene_color: &Texture9,
        frame_index: u32,
        first_person_aa: bool,
    ) -> Direct3DResult<()> {
        effect.draw_compose(
            device,
            &self.surface,
            desc,
            frame_inputs,
            bloom_source,
            grade,
            adaptive,
            work.bloom_intermediate,
            work.bloom,
            scene_color,
            frame_index,
            true,
            first_person_aa,
        )?;
        effect.draw_chromatic_aberration(
            device,
            backbuffer,
            desc,
            &self.texture,
            scene_color,
            frame_inputs,
            bloom_source,
            grade,
            work.bloom,
            frame_index,
        )
    }

    fn create(device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> Direct3DResult<Self> {
        let texture = device.create_render_target_texture(desc.Width, desc.Height, desc.Format)?;
        let surface = texture.surface_level(0)?;
        Ok(Self {
            width: desc.Width,
            height: desc.Height,
            format: desc.Format,
            texture,
            surface,
        })
    }

    fn matches(&self, desc: &D3DSURFACE_DESC) -> bool {
        self.width == desc.Width && self.height == desc.Height && self.format == desc.Format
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
