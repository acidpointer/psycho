//! Engine-side depth-of-field pipeline.
//!
//! The effect derives a signed full-resolution circle of confusion (CoC),
//! downsamples color, builds a conservative near-field mask, gathers near/far
//! blur at half resolution, optionally softens those layers, and composites
//! them over the engine target. The two 1x1 focus targets carry the lens
//! position, locked and pending subjects, and transition time. History belongs
//! to consecutive successful auto-focus frames in the same camera context.
//!
//! One all-state transaction outside this module restores Fallout New Vegas
//! state. Inside the transaction this module binds only samplers s0-s4, uploads
//! frame/projection constants once, changes only target-dependent constants per
//! pass, and uses a three-vertex full-screen triangle. Render-target changes
//! unbind every sampler the pipeline can use so D3D9 never sees a texture bound
//! for reading and writing simultaneously.

use std::{
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use anyhow::Result;
use libpsycho::os::windows::directx9::{
    D3DCULL_NONE, D3DFMT_A16B16G16R16F, D3DFMT_G16R16F, D3DFMT_R16F, D3DFORMAT, D3DPT_TRIANGLELIST,
    D3DRS_ALPHABLENDENABLE, D3DRS_ALPHATESTENABLE, D3DRS_COLORWRITEENABLE, D3DRS_CULLMODE,
    D3DRS_SCISSORTESTENABLE, D3DRS_SRGBWRITEENABLE, D3DRS_STENCILENABLE, D3DRS_ZENABLE,
    D3DRS_ZWRITEENABLE, D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV, D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER,
    D3DSAMP_MIPFILTER, D3DSAMP_SRGBTEXTURE, D3DSURFACE_DESC, D3DTA_TEXTURE, D3DTADDRESS_CLAMP,
    D3DTEXF_LINEAR, D3DTEXF_NONE, D3DTEXF_POINT, D3DTOP_SELECTARG1, D3DTSS_ALPHAARG1,
    D3DTSS_ALPHAOP, D3DTSS_COLORARG1, D3DTSS_COLOROP, D3DVIEWPORT9, Device9Ref, Direct3DResult,
    PixelShader9, ScreenVertex, Surface9, Texture9, direct3d_failure,
};
use parking_lot::Mutex;

use crate::{
    backend::{CameraFrame, DepthProvider, DepthTexture, FrameInputs},
    config::{DepthOfFieldConfig, DofBlurStyle, DofFocusMode, DofQuality},
    shaders,
};

const COLOR_WRITE_ALL: u32 = 0x0F;
const HALF_SCALE: u32 = 2;
const NEAR_TILE_SIZE: u32 = 8;
const RESUME_SECONDS: f32 = 0.15;

const FOCUS_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_focus.hlsl");
const COC_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_coc.hlsl");
const PREFILTER_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_prefilter.hlsl");
const NEAR_TILE_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_near_tile.hlsl");
const DILATE_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_near_dilate.hlsl");
const NEAR_SMOOTH_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_near_smooth.hlsl");
const FAR_GATHER_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_far_gather.hlsl");
const NEAR_GATHER_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_near_gather.hlsl");
const SOFT_FILTER_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_soft_filter.hlsl");
const COMPOSE_SHADER: &[u8] = include_bytes!("../../../shaders/embedded/dof_compose.hlsl");

static COMPILE_STARTED: AtomicBool = AtomicBool::new(false);
static COMPILE_FAILED: AtomicBool = AtomicBool::new(false);
static COMPILE_READY: AtomicBool = AtomicBool::new(false);
static BYTECODE: LazyLock<Mutex<Option<DofBytecode>>> = LazyLock::new(|| Mutex::new(None));

struct DofBytecode {
    focus: Vec<u32>,
    coc: Vec<u32>,
    prefilter: Vec<u32>,
    near_tile: Vec<u32>,
    dilate: Vec<u32>,
    near_smooth: Vec<u32>,
    far_gather: GatherBytecode,
    near_gather: GatherBytecode,
    soft_filter: SoftFilterBytecode,
    compose: ComposeBytecode,
}

struct GatherBytecode {
    round: QualityBytecode,
    soft: QualityBytecode,
}

struct SoftFilterBytecode {
    far: QualityBytecode,
    near: QualityBytecode,
}

struct QualityBytecode {
    balanced: Vec<u32>,
    high: Vec<u32>,
    ultra: Vec<u32>,
}

struct ComposeBytecode {
    balanced: Vec<u32>,
    high: Vec<u32>,
}

impl DofBytecode {
    fn compile() -> Result<Self> {
        Ok(Self {
            focus: load_or_compile_shader("dof_focus.hlsl", FOCUS_SHADER)?,
            coc: load_or_compile_shader("dof_coc.hlsl", COC_SHADER)?,
            prefilter: load_or_compile_shader("dof_prefilter.hlsl", PREFILTER_SHADER)?,
            near_tile: load_or_compile_shader("dof_near_tile.hlsl", NEAR_TILE_SHADER)?,
            dilate: load_or_compile_shader("dof_near_dilate.hlsl", DILATE_SHADER)?,
            near_smooth: load_or_compile_shader("dof_near_smooth.hlsl", NEAR_SMOOTH_SHADER)?,
            far_gather: GatherBytecode::compile("dof_far_gather.hlsl", FAR_GATHER_SHADER)?,
            near_gather: GatherBytecode::compile("dof_near_gather.hlsl", NEAR_GATHER_SHADER)?,
            soft_filter: SoftFilterBytecode::compile()?,
            compose: ComposeBytecode::compile()?,
        })
    }
}

impl SoftFilterBytecode {
    fn compile() -> Result<Self> {
        Ok(Self {
            far: QualityBytecode::compile_soft_filter(false)?,
            near: QualityBytecode::compile_soft_filter(true)?,
        })
    }
}

impl ComposeBytecode {
    fn compile() -> Result<Self> {
        Ok(Self {
            balanced: compile_compose_bytecode("balanced", false)?,
            high: compile_compose_bytecode("high", true)?,
        })
    }
}

impl GatherBytecode {
    fn compile(source_name: &str, source: &[u8]) -> Result<Self> {
        Ok(Self {
            round: QualityBytecode::compile_gather(source_name, source, false)?,
            soft: QualityBytecode::compile_gather(source_name, source, true)?,
        })
    }
}

impl QualityBytecode {
    fn compile_gather(source_name: &str, source: &[u8], soft: bool) -> Result<Self> {
        Ok(Self {
            balanced: compile_gather_bytecode(source_name, source, 12, soft)?,
            high: compile_gather_bytecode(source_name, source, 24, soft)?,
            ultra: compile_gather_bytecode(source_name, source, 36, soft)?,
        })
    }

    fn compile_soft_filter(near: bool) -> Result<Self> {
        Ok(Self {
            balanced: compile_soft_filter_bytecode("balanced", 5, near)?,
            high: compile_soft_filter_bytecode("high", 9, near)?,
            ultra: compile_soft_filter_bytecode("ultra", 13, near)?,
        })
    }
}

/// Start process-owned shader preparation outside the effect draw.
pub(crate) fn service_present_frame() {
    start_compile_worker();
}

fn start_compile_worker() {
    if COMPILE_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Err(err) = thread::Builder::new()
        .name("omv-dof-compile".to_owned())
        .spawn(
            || match super::shader_preparation::run_serialized(DofBytecode::compile) {
                Ok(bytecode) => {
                    *BYTECODE.lock() = Some(bytecode);
                    COMPILE_READY.store(true, Ordering::Release);
                }
                Err(err) => {
                    COMPILE_FAILED.store(true, Ordering::Release);
                    log::warn!("[DOF] Shader preparation failed: {err:#}");
                }
            },
        )
    {
        COMPILE_FAILED.store(true, Ordering::Release);
        log::warn!("[DOF] Could not start shader preparation: {err}");
    }
}

/// Return whether every DOF shader variant has compiled successfully.
pub(crate) fn preparation_ready() -> bool {
    COMPILE_READY.load(Ordering::Acquire)
}

/// Device-owned DOF shaders, histories, and size-dependent intermediate targets.
pub(crate) struct DepthOfFieldEffect {
    focus_shader: PixelShader9,
    coc_shader: PixelShader9,
    prefilter_shader: PixelShader9,
    near_tile_shader: PixelShader9,
    dilate_shader: PixelShader9,
    near_smooth_shader: PixelShader9,
    far_gather_shaders: GatherShaders,
    near_gather_shaders: GatherShaders,
    soft_filter_shaders: SoftFilterShaders,
    compose_shaders: ComposeShaders,
    scalar_format: D3DFORMAT,
    targets: Option<DofTargets>,
    target_status: DofTargetStatus,
    focus_a_is_current: bool,
    focus_history_valid: bool,
    resume_mix: f32,
}

// Reuse the existing allocation-status slot. Successful resource creation
// allocates the camera history out of line to preserve the screen runtime layout.
enum DofTargetStatus {
    Unallocated,
    Failed((u32, u32)),
    Allocated(Box<FocusHistory>),
}

#[derive(Clone, Copy)]
struct FocusHistory {
    render_epoch: u32,
    provider: DepthProvider,
    view: Option<bool>,
    reversed_depth: Option<bool>,
    camera: CameraFrame,
}

impl FocusHistory {
    fn new(render_epoch: u32, inputs: &FrameInputs) -> Self {
        Self {
            render_epoch,
            provider: inputs.depth.provider,
            view: inputs.third_person_view,
            reversed_depth: inputs.depth.world_projection.reversed_depth,
            camera: inputs.depth.world_projection.camera,
        }
    }

    fn follows(self, previous: Self) -> bool {
        if self.render_epoch != previous.render_epoch.wrapping_add(1)
            || self.provider != previous.provider
            || self.view != previous.view
            || self.reversed_depth != previous.reversed_depth
        {
            return false;
        }
        let current = self.camera.world_transform;
        let prior = previous.camera.world_transform;
        if !current.available || !prior.available {
            return current.available == prior.available;
        }

        // Match the large rotation/translation cut limits in scene motion blur.
        let alignment = (0..3)
            .map(|axis| current.rotation[axis][0] * prior.rotation[axis][0])
            .sum::<f32>();
        let displacement_squared = (0..3)
            .map(|axis| (current.translation[axis] - prior.translation[axis]).powi(2))
            .sum::<f32>();
        let max_displacement =
            (self.camera.far_z.min(previous.camera.far_z) * 0.25).min(4096.0) * prior.scale;
        alignment >= 0.5 && displacement_squared <= max_displacement * max_displacement
    }
}

/// Return whether current inputs and settings admit a DOF transaction.
pub(crate) fn should_draw(
    frame_inputs: &FrameInputs,
    config: DepthOfFieldConfig,
    native_dof_active: bool,
) -> bool {
    let settings = DofSettings::from_config(config);
    !(settings.respect_vanilla_dof && native_dof_active)
        && frame_inputs.depth.texture.is_some()
        && frame_inputs.depth.world_projection.camera.available
        && frame_inputs.depth.world_projection.reversed_depth.is_some()
        && (settings.near_enabled() || settings.far_enabled())
}

impl DepthOfFieldEffect {
    /// Create device-owned shaders after asynchronous bytecode preparation.
    ///
    /// `Ok(None)` means preparation is still in progress; callers may retry on
    /// a later Present without treating it as a device failure.
    pub(crate) fn create(device: &Device9Ref<'_>) -> Direct3DResult<Option<Self>> {
        start_compile_worker();
        if COMPILE_FAILED.load(Ordering::Acquire) {
            return Err(direct3d_failure());
        }
        let bytecode = BYTECODE.lock();
        let Some(bytecode) = bytecode.as_ref() else {
            return Ok(None);
        };
        let direct3d = device.direct3d()?;
        direct3d.check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)?;
        let scalar_format = if direct3d
            .check_default_render_target_texture_support(D3DFMT_R16F)
            .is_ok()
        {
            D3DFMT_R16F
        } else {
            direct3d.check_default_render_target_texture_support(D3DFMT_G16R16F)?;
            D3DFMT_G16R16F
        };

        Ok(Some(Self {
            focus_shader: device.create_pixel_shader(&bytecode.focus)?,
            coc_shader: device.create_pixel_shader(&bytecode.coc)?,
            prefilter_shader: device.create_pixel_shader(&bytecode.prefilter)?,
            near_tile_shader: device.create_pixel_shader(&bytecode.near_tile)?,
            dilate_shader: device.create_pixel_shader(&bytecode.dilate)?,
            near_smooth_shader: device.create_pixel_shader(&bytecode.near_smooth)?,
            far_gather_shaders: GatherShaders::create(device, &bytecode.far_gather)?,
            near_gather_shaders: GatherShaders::create(device, &bytecode.near_gather)?,
            soft_filter_shaders: SoftFilterShaders::create(device, &bytecode.soft_filter)?,
            compose_shaders: ComposeShaders::create(device, &bytecode.compose)?,
            scalar_format,
            targets: None,
            target_status: DofTargetStatus::Unallocated,
            focus_a_is_current: true,
            focus_history_valid: false,
            resume_mix: 1.0,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    /// Execute the DOF pass graph. True means composition wrote the output.
    pub(crate) fn draw(
        &mut self,
        device: &Device9Ref<'_>,
        backbuffer: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &FrameInputs,
        config: DepthOfFieldConfig,
        scene_color: &Texture9,
        render_epoch: u32,
        frame_seconds: f32,
        timing_continuous: bool,
        native_dof_active: bool,
    ) -> Direct3DResult<bool> {
        let settings = DofSettings::from_config(config);
        if settings.respect_vanilla_dof && native_dof_active {
            self.note_skipped(config, native_dof_active);
            return Ok(false);
        }
        if frame_inputs.depth.texture.is_none()
            || !frame_inputs.depth.world_projection.camera.available
            || frame_inputs.depth.world_projection.reversed_depth.is_none()
        {
            self.focus_history_valid = false;
            return Ok(false);
        }

        let frame_seconds = finite(frame_seconds, 1.0 / 60.0).clamp(1.0 / 240.0, 0.1);
        if settings.respect_vanilla_dof {
            let alpha = 1.0 - (-frame_seconds / RESUME_SECONDS).exp();
            self.resume_mix += (1.0 - self.resume_mix) * alpha;
        } else {
            self.resume_mix = 1.0;
        }

        let near_enabled = settings.near_enabled();
        let far_enabled = settings.far_enabled();
        if !near_enabled && !far_enabled {
            self.focus_history_valid = false;
            return Ok(false);
        }
        let soft_filter = settings.blur_style == DofBlurStyle::Soft && settings.softness > 0.001;
        let current_focus = FocusHistory::new(render_epoch, frame_inputs);
        self.ensure_targets(device, desc, current_focus)?;
        let Some(targets) = self.targets.as_ref() else {
            return Ok(false);
        };
        let DofTargetStatus::Allocated(previous_camera) = &mut self.target_status else {
            return Ok(false);
        };

        let auto_focus = settings.focus_mode == DofFocusMode::Auto;
        let history_valid = std::mem::take(&mut self.focus_history_valid)
            && auto_focus
            && timing_continuous
            && current_focus.follows(**previous_camera);
        bind_pipeline_state(device)?;
        bind_frame_constants(
            device,
            desc,
            frame_inputs,
            settings,
            frame_seconds,
            self.resume_mix,
            history_valid,
        )?;

        let previous_focus_is_a = self.focus_a_is_current;
        let (previous_focus, next_focus) = targets.focus_pair(previous_focus_is_a);
        draw_focus(
            device,
            &self.focus_shader,
            &next_focus.surface,
            previous_focus,
            frame_inputs,
        )?;
        targets.draw_coc(device, &self.coc_shader, frame_inputs, &next_focus.texture)?;
        targets.draw_prefilter(device, &self.prefilter_shader, scene_color)?;
        if near_enabled {
            targets.draw_near_mask(
                device,
                &self.near_tile_shader,
                &self.dilate_shader,
                &self.near_smooth_shader,
                desc,
                settings,
            )?;
        }
        if far_enabled {
            targets.draw_far_gather(
                device,
                self.far_gather_shaders
                    .shader(settings.quality, settings.blur_style),
            )?;
        }
        if near_enabled {
            targets.draw_near_gather(
                device,
                self.near_gather_shaders
                    .shader(settings.quality, settings.blur_style),
            )?;
        }
        if soft_filter {
            targets.draw_soft_layers(
                device,
                &self.soft_filter_shaders,
                desc,
                settings,
                far_enabled,
                near_enabled,
            )?;
        }
        targets.draw_compose(
            device,
            self.compose_shaders.shader(settings.quality),
            backbuffer,
            desc,
            scene_color,
        )?;
        self.focus_a_is_current = !previous_focus_is_a;
        if auto_focus {
            **previous_camera = current_focus;
            self.focus_history_valid = true;
        }
        Ok(true)
    }

    /// Invalidate focus on a skipped frame and start the native handoff fade.
    pub(crate) fn note_skipped(&mut self, config: DepthOfFieldConfig, native_dof_active: bool) {
        self.focus_history_valid = false;
        if config.respect_vanilla_dof && native_dof_active {
            self.resume_mix = 0.0;
        }
    }

    fn ensure_targets(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
        current_focus: FocusHistory,
    ) -> Direct3DResult<()> {
        let size = (desc.Width, desc.Height);
        let needs_targets = self
            .targets
            .as_ref()
            .is_none_or(|targets| !targets.matches(desc.Width, desc.Height, self.scalar_format));

        if needs_targets {
            self.focus_history_valid = false;
            if matches!(self.target_status, DofTargetStatus::Failed(failed) if failed == size) {
                return Ok(());
            }
            match DofTargets::create(device, desc.Width, desc.Height, self.scalar_format) {
                Ok(targets) => {
                    self.targets = Some(targets);
                    self.target_status = DofTargetStatus::Allocated(Box::new(current_focus));
                    log::debug!(
                        "[DOF] Intermediate targets: full={}x{}, half={}x{}",
                        desc.Width,
                        desc.Height,
                        (desc.Width + 1) / HALF_SCALE,
                        (desc.Height + 1) / HALF_SCALE
                    );
                }
                Err(err) => {
                    self.targets = None;
                    self.target_status = DofTargetStatus::Failed(size);
                    return Err(err);
                }
            }
        }

        self.targets
            .as_ref()
            .map(|_| ())
            .ok_or_else(direct3d_failure)
    }
}

struct GatherShaders {
    round: QualityShaders,
    soft: QualityShaders,
}

struct QualityShaders {
    balanced: PixelShader9,
    high: PixelShader9,
    ultra: PixelShader9,
}

impl GatherShaders {
    fn create(device: &Device9Ref<'_>, bytecode: &GatherBytecode) -> Direct3DResult<Self> {
        Ok(Self {
            round: QualityShaders::create(device, &bytecode.round)?,
            soft: QualityShaders::create(device, &bytecode.soft)?,
        })
    }

    fn shader(&self, quality: DofQuality, style: DofBlurStyle) -> &PixelShader9 {
        match style {
            DofBlurStyle::Round => self.round.shader(quality),
            DofBlurStyle::Soft => self.soft.shader(quality),
        }
    }
}

struct SoftFilterShaders {
    far: QualityShaders,
    near: QualityShaders,
}

impl SoftFilterShaders {
    fn create(device: &Device9Ref<'_>, bytecode: &SoftFilterBytecode) -> Direct3DResult<Self> {
        Ok(Self {
            far: QualityShaders::create(device, &bytecode.far)?,
            near: QualityShaders::create(device, &bytecode.near)?,
        })
    }

    fn shader(&self, quality: DofQuality, near: bool) -> &PixelShader9 {
        if near {
            self.near.shader(quality)
        } else {
            self.far.shader(quality)
        }
    }
}

impl QualityShaders {
    fn create(device: &Device9Ref<'_>, bytecode: &QualityBytecode) -> Direct3DResult<Self> {
        Ok(Self {
            balanced: device.create_pixel_shader(&bytecode.balanced)?,
            high: device.create_pixel_shader(&bytecode.high)?,
            ultra: device.create_pixel_shader(&bytecode.ultra)?,
        })
    }

    fn shader(&self, quality: DofQuality) -> &PixelShader9 {
        match quality {
            DofQuality::Balanced => &self.balanced,
            DofQuality::High => &self.high,
            DofQuality::Ultra => &self.ultra,
        }
    }
}

struct ComposeShaders {
    balanced: PixelShader9,
    high: PixelShader9,
}

impl ComposeShaders {
    fn create(device: &Device9Ref<'_>, bytecode: &ComposeBytecode) -> Direct3DResult<Self> {
        Ok(Self {
            balanced: device.create_pixel_shader(&bytecode.balanced)?,
            high: device.create_pixel_shader(&bytecode.high)?,
        })
    }

    fn shader(&self, quality: DofQuality) -> &PixelShader9 {
        match quality {
            DofQuality::Balanced => &self.balanced,
            DofQuality::High | DofQuality::Ultra => &self.high,
        }
    }
}

#[derive(Clone, Copy)]
struct DofSettings {
    respect_vanilla_dof: bool,
    focus_mode: DofFocusMode,
    quality: DofQuality,
    blur_style: DofBlurStyle,
    manual_focus_distance: f32,
    focus_sample_radius: f32,
    focus_cluster_tolerance: f32,
    focus_deadband: f32,
    focus_near_seconds: f32,
    focus_far_seconds: f32,
    focus_range: f32,
    far_focus_range: f32,
    near_strength: f32,
    far_strength: f32,
    near_radius_pixels: f32,
    far_radius_pixels: f32,
    first_person_strength: f32,
    distant_blur_strength: f32,
    distant_blur_start: f32,
    distant_blur_end: f32,
    sky_blur_strength: f32,
    softness: f32,
}

impl DofSettings {
    fn from_config(config: DepthOfFieldConfig) -> Self {
        let distant_blur_start =
            finite(config.distant_blur_start, 21_551.82).clamp(0.1, 2_000_000.0);
        let distant_blur_end =
            finite(config.distant_blur_end, 55_172.29).clamp(distant_blur_start + 0.1, 4_000_000.0);
        Self {
            respect_vanilla_dof: config.respect_vanilla_dof,
            focus_mode: config.focus_mode,
            quality: config.quality,
            blur_style: config.blur_style,
            manual_focus_distance: finite(config.manual_focus_distance, 2_000.0)
                .clamp(0.1, 2_000_000.0),
            focus_sample_radius: finite(config.focus_sample_radius, 0.055).clamp(0.0, 0.5),
            focus_cluster_tolerance: finite(config.focus_cluster_tolerance, 0.18).clamp(0.001, 4.0),
            focus_deadband: finite(config.focus_deadband, 0.025).clamp(0.0, 1.0),
            focus_near_seconds: finite(config.focus_near_seconds, 0.12).clamp(0.001, 10.0),
            focus_far_seconds: finite(config.focus_far_seconds, 0.28).clamp(0.001, 10.0),
            focus_range: finite(config.focus_range, 0.55).clamp(0.001, 16.0),
            far_focus_range: finite(config.far_focus_range, 0.70).clamp(0.001, 16.0),
            near_strength: finite(config.near_strength, 0.35).clamp(0.0, 8.0),
            far_strength: finite(config.far_strength, 0.35).clamp(0.0, 8.0),
            near_radius_pixels: finite(config.near_radius_pixels, 10.0).clamp(0.0, 256.0),
            far_radius_pixels: finite(config.far_radius_pixels, 48.0).clamp(0.0, 512.0),
            first_person_strength: finite(config.first_person_strength, 0.2).clamp(0.0, 4.0),
            distant_blur_strength: finite(config.distant_blur_strength, 0.6413795).clamp(0.0, 8.0),
            distant_blur_start,
            distant_blur_end,
            sky_blur_strength: finite(config.sky_blur_strength, 0.125).clamp(0.0, 1.0),
            softness: finite(config.softness, 0.9517241).clamp(0.0, 1.0),
        }
    }

    fn near_enabled(self) -> bool {
        self.near_strength > 0.001 && self.near_radius_pixels > 0.001
    }

    fn far_enabled(self) -> bool {
        self.far_radius_pixels > 0.001
            && (self.far_strength > 0.001
                || self.distant_blur_strength > 0.001
                || self.sky_blur_strength > 0.001)
    }
}

fn finite(value: f32, fallback: f32) -> f32 {
    if value.is_finite() { value } else { fallback }
}

fn draw_focus(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    output: &Surface9,
    previous_focus: &Texture9,
    frame_inputs: &FrameInputs,
) -> Direct3DResult<()> {
    bind_target(device, output, 1, 1)?;
    device.set_texture(0, previous_focus)?;
    bind_depth_texture(device, 1, &frame_inputs.depth.texture)?;
    set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
    bind_target_constants(device, 1, 1)?;
    device.set_pixel_shader(shader)?;
    draw_quad(device, 1, 1)
}

fn load_or_compile_shader(source_name: &str, source: &[u8]) -> Result<Vec<u32>> {
    Ok(shaders::load_or_compile_hlsl_cached(
        shaders::HlslCacheSpec {
            namespace: "depth_of_field",
            family: None,
            cache_label: source_name,
            source_name,
            target: "ps_3_0",
            cache_tag: "pso",
            contract_revision: b"depth-of-field-v1",
        },
        source,
    )?
    .bytecode)
}

fn compile_gather_bytecode(
    source_name: &str,
    source: &[u8],
    tap_count: u32,
    soft: bool,
) -> Result<Vec<u32>> {
    let variant = gather_shader_source(source, tap_count, soft);
    load_or_compile_shader(
        &format!(
            "{source_name}:{tap_count}:{}",
            if soft { "soft" } else { "round" }
        ),
        &variant,
    )
}

fn compile_soft_filter_bytecode(label: &str, tap_count: u32, near: bool) -> Result<Vec<u32>> {
    let variant = soft_filter_shader_source(tap_count, near);
    load_or_compile_shader(
        &format!(
            "dof_soft_filter.hlsl:{label}:{}",
            if near { "near" } else { "far" }
        ),
        &variant,
    )
}

fn compile_compose_bytecode(label: &str, high_quality_upsample: bool) -> Result<Vec<u32>> {
    let variant = compose_shader_source(high_quality_upsample);
    load_or_compile_shader(&format!("dof_compose.hlsl:{label}"), &variant)
}

fn gather_shader_source(source: &[u8], tap_count: u32, soft: bool) -> Vec<u8> {
    let mut variant = format!(
        "#define DOF_TAP_COUNT {tap_count}\n#define DOF_SOFT_SHAPE {}\n",
        soft as u8
    )
    .into_bytes();
    variant.extend_from_slice(source);
    variant
}

fn soft_filter_shader_source(tap_count: u32, near: bool) -> Vec<u8> {
    let mut variant = format!(
        "#define DOF_SOFT_TAP_COUNT {tap_count}\n#define DOF_NEAR_LAYER {}\n",
        near as u8
    )
    .into_bytes();
    variant.extend_from_slice(SOFT_FILTER_SHADER);
    variant
}

fn compose_shader_source(high_quality_upsample: bool) -> Vec<u8> {
    let mut variant = format!(
        "#define DOF_HIGH_QUALITY_UPSAMPLE {}\n",
        high_quality_upsample as u8
    )
    .into_bytes();
    variant.extend_from_slice(COMPOSE_SHADER);
    variant
}

#[cfg(test)]
mod shader_compile_tests {
    use super::{
        COC_SHADER, DILATE_SHADER, FAR_GATHER_SHADER, FOCUS_SHADER, NEAR_GATHER_SHADER,
        NEAR_SMOOTH_SHADER, NEAR_TILE_SHADER, PREFILTER_SHADER, compose_shader_source,
        gather_shader_source, soft_filter_shader_source,
    };

    fn bilinear_sample(image: &[[f32; 5]; 4], x: f32, y: f32) -> f32 {
        let x = x.clamp(0.0, 4.0);
        let y = y.clamp(0.0, 3.0);
        let x0 = x.floor() as usize;
        let y0 = y.floor() as usize;
        let x1 = (x0 + 1).min(4);
        let y1 = (y0 + 1).min(3);
        let fx = x - x0 as f32;
        let fy = y - y0 as f32;
        let top = image[y0][x0] + (image[y0][x1] - image[y0][x0]) * fx;
        let bottom = image[y1][x0] + (image[y1][x1] - image[y1][x0]) * fx;
        top + (bottom - top) * fy
    }

    fn collapsed_axis(coordinate: f32) -> [(f32, f32); 2] {
        let base = coordinate.floor();
        let phase = (coordinate - base).clamp(0.0, 1.0);
        let low_weight = 0.75 - phase * 0.5;
        let high_weight = 0.25 + phase * 0.5;
        [
            (base - 1.0 + (0.5 - phase * 0.25) / low_weight, low_weight),
            (base + 1.0 + (phase * 0.25) / high_weight, high_weight),
        ]
    }

    fn original_near_kernel(image: &[[f32; 5]; 4], x: f32, y: f32) -> f32 {
        let weights = [0.25, 0.5, 0.25];
        let mut result = 0.0;
        for (row, y_weight) in weights.into_iter().enumerate() {
            for (column, x_weight) in weights.into_iter().enumerate() {
                result += bilinear_sample(image, x + column as f32 - 1.0, y + row as f32 - 1.0)
                    * x_weight
                    * y_weight;
            }
        }
        result
    }

    fn collapsed_near_kernel(image: &[[f32; 5]; 4], x: f32, y: f32) -> f32 {
        let mut result = 0.0;
        for (sample_y, y_weight) in collapsed_axis(y) {
            for (sample_x, x_weight) in collapsed_axis(x) {
                result += bilinear_sample(image, sample_x, sample_y) * x_weight * y_weight;
            }
        }
        result
    }

    fn shader_metrics(name: &str, source: &[u8]) -> (usize, usize) {
        const COMMENT: u16 = 0xfffe;
        const END: u16 = 0xffff;
        const TEXLD: u16 = 66;
        const TEXLDD: u16 = 93;
        const TEXLDL: u16 = 95;
        let bytecode = crate::shaders::compile_hlsl_source_target(name, source, "ps_3_0")
            .expect("DOF shader bytecode");
        assert_eq!(bytecode[0], 0xffff_0300);
        let mut instructions = 0;
        let mut textures = 0;
        let mut offset = 1usize;
        while offset < bytecode.len() {
            let token = bytecode[offset];
            let opcode = token as u16;
            if opcode == END {
                return (instructions, textures);
            }
            if opcode == COMMENT {
                offset += 1 + ((token >> 16) & 0x7fff) as usize;
                continue;
            }
            instructions += 1;
            textures += usize::from(matches!(opcode, TEXLD | TEXLDD | TEXLDL));
            offset += 1 + ((token >> 24) & 0x0f) as usize;
        }
        panic!("DOF shader bytecode has no END token");
    }

    #[test]
    fn all_depth_of_field_shader_variants_compile() {
        for (name, source) in [
            ("dof_focus.hlsl", FOCUS_SHADER),
            ("dof_coc.hlsl", COC_SHADER),
            ("dof_prefilter.hlsl", PREFILTER_SHADER),
            ("dof_near_tile.hlsl", NEAR_TILE_SHADER),
            ("dof_near_dilate.hlsl", DILATE_SHADER),
            ("dof_near_smooth.hlsl", NEAR_SMOOTH_SHADER),
        ] {
            crate::shaders::assert_hlsl_compiles(name, source, "ps_3_0");
        }

        for (name, source, work) in [
            (
                "dof_far_gather.hlsl",
                FAR_GATHER_SHADER,
                [(280, 227, 26), (500, 420, 50), (715, 612, 74)],
            ),
            (
                "dof_near_gather.hlsl",
                NEAR_GATHER_SHADER,
                [(250, 196, 27), (420, 341, 51), (600, 496, 75)],
            ),
        ] {
            for (tap_count, (round_budget, soft_budget, texture_budget)) in
                [12, 24, 36].into_iter().zip(work)
            {
                for (soft, budget) in [(false, round_budget), (true, soft_budget)] {
                    let variant = gather_shader_source(source, tap_count, soft);
                    let (instructions, textures) = shader_metrics(name, &variant);
                    assert!(
                        instructions <= budget,
                        "{name} ({tap_count}, soft={soft}): {instructions} instructions, limit {budget}"
                    );
                    assert_eq!(
                        textures, texture_budget,
                        "{name} ({tap_count}, soft={soft}) texture work"
                    );
                }
            }
        }

        for tap_count in [5, 9, 13] {
            for near in [false, true] {
                let variant = soft_filter_shader_source(tap_count, near);
                crate::shaders::assert_hlsl_compiles(
                    &format!(
                        "dof_soft_filter.hlsl:{tap_count}:{}",
                        if near { "near" } else { "far" }
                    ),
                    &variant,
                    "ps_3_0",
                );
            }
        }

        for high_quality in [false, true] {
            let variant = compose_shader_source(high_quality);
            crate::shaders::assert_hlsl_compiles(
                if high_quality {
                    "dof_compose.hlsl:high"
                } else {
                    "dof_compose.hlsl:balanced"
                },
                &variant,
                "ps_3_0",
            );
        }
    }

    #[test]
    fn four_sample_near_upsample_matches_the_original_nine_sample_kernel() {
        let image = [
            [0.0, 0.1, 0.8, 0.3, 1.0],
            [0.9, 0.2, 0.4, 0.7, 0.1],
            [0.3, 1.0, 0.0, 0.6, 0.5],
            [0.8, 0.4, 0.9, 0.2, 0.7],
        ];
        for y in [-0.25, 0.0, 0.25, 0.75, 1.5, 2.25, 3.0, 3.25] {
            for x in [-0.25, 0.0, 0.25, 0.75, 1.5, 2.25, 3.75, 4.0, 4.25] {
                let original = original_near_kernel(&image, x, y);
                let collapsed = collapsed_near_kernel(&image, x, y);
                assert!(
                    (original - collapsed).abs() <= 1.0e-5,
                    "kernel mismatch at ({x}, {y}): original={original}, collapsed={collapsed}"
                );
            }
        }
    }

    #[test]
    fn gathers_preserve_near_far_and_border_pixels_at_each_quality() {
        use super::*;
        use crate::backend::{CameraFrame, DepthFrame, DepthProjectionFrame};
        use libpsycho::os::windows::{
            directx9::{D3DDEVTYPE_HAL, create_direct3d9},
            winapi::get_desktop_window,
        };

        let width = 159;
        let height = 107;
        let owner = create_direct3d9()
            .unwrap()
            .create_windowed_device(get_desktop_window().unwrap(), width, height, D3DDEVTYPE_HAL)
            .unwrap();
        let device = owner.as_ref();
        let source = device
            .create_dynamic_rgba32f_texture(width, height)
            .unwrap();
        let depth = device
            .create_dynamic_rgba32f_texture(width, height)
            .unwrap();
        let mut color_pixels = Vec::new();
        let mut depth_pixels = Vec::new();
        let camera = CameraFrame {
            near_z: 5.0,
            far_z: 200_000.0,
            available: true,
            ..Default::default()
        };
        for y in 0..height {
            for x in 0..width {
                color_pixels.push([
                    (x % 9) as f32 / 8.0,
                    (y % 7) as f32 / 6.0,
                    ((x + 3 * y) % 11) as f32 / 10.0,
                    0.625,
                ]);
                let view_depth = match (x / 12 + y / 19) % 5 {
                    0 => 250.0,
                    1 => 420.0,
                    2 => 800.0,
                    3 => 1500.0,
                    _ => 20_000.0,
                };
                let raw = (camera.near_z * camera.far_z / view_depth - camera.near_z)
                    / (camera.far_z - camera.near_z);
                depth_pixels.push([raw; 4]);
            }
        }
        source.write_discard(&color_pixels).unwrap();
        depth.write_discard(&depth_pixels).unwrap();
        let inputs = FrameInputs {
            camera,
            depth: DepthFrame {
                texture: DepthTexture::new(depth.texture().as_raw_base_texture()),
                world_projection: DepthProjectionFrame {
                    camera,
                    reversed_depth: Some(true),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let output = EffectTarget::create(&device, width, height, D3DFMT_A16B16G16R16F).unwrap();
        let desc = output.surface.desc().unwrap();
        let staging = device
            .create_system_memory_surface(width, height, desc.Format)
            .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut effect = loop {
            if let Some(effect) = DepthOfFieldEffect::create(&device).unwrap() {
                break effect;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "DOF compilation timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };

        let mut config = DepthOfFieldConfig {
            focus_mode: DofFocusMode::Manual,
            respect_vanilla_dof: false,
            manual_focus_distance: 800.0,
            near_radius_pixels: 180.0,
            far_radius_pixels: 220.0,
            ..Default::default()
        };
        // Red-channel probes captured from the previous shipped gather shaders.
        // The four probes cover near blur, focus, far blur, and an odd-size border.
        for (quality, style, expected) in [
            (
                DofQuality::Balanced,
                DofBlurStyle::Round,
                [0.2020, 0.8628, 0.2539, 0.6201],
            ),
            (
                DofQuality::Balanced,
                DofBlurStyle::Soft,
                [0.2395, 0.8589, 0.2727, 0.6216],
            ),
            (
                DofQuality::High,
                DofBlurStyle::Round,
                [0.2207, 0.8623, 0.2634, 0.6182],
            ),
            (
                DofQuality::High,
                DofBlurStyle::Soft,
                [0.2566, 0.8594, 0.2854, 0.6201],
            ),
            (
                DofQuality::Ultra,
                DofBlurStyle::Round,
                [0.2268, 0.8623, 0.2639, 0.6177],
            ),
            (
                DofQuality::Ultra,
                DofBlurStyle::Soft,
                [0.2537, 0.8608, 0.2844, 0.6191],
            ),
        ] {
            config.quality = quality;
            config.blur_style = style;
            device.begin_scene().unwrap();
            let drew = effect
                .draw(
                    &device,
                    &output.surface,
                    &desc,
                    &inputs,
                    config,
                    source.texture(),
                    1,
                    1.0 / 60.0,
                    false,
                    false,
                )
                .unwrap();
            assert!(drew);
            device.end_scene().unwrap();
            device
                .copy_render_target_data(&output.surface, &staging)
                .unwrap();
            let pixels = staging.read_rgba16f().unwrap();
            assert!(
                pixels
                    .iter()
                    .all(|p| p[3] == 0.625 && p.iter().all(|v| v.is_finite()))
            );
            for ((x, y), reference) in [(1, 3), (25, 17), (38, 8), (158, 105)]
                .into_iter()
                .zip(expected)
            {
                let actual = pixels[y * width as usize + x][0];
                assert!(
                    (actual - reference).abs() <= 0.002,
                    "{quality:?} {style:?} {x},{y}: {actual} vs {reference}"
                );
            }
        }
    }

    #[test]
    fn optimized_dof_variants_stay_within_production_work_budgets() {
        for (name, source, instruction_budget, texture_budget) in [
            ("dof_focus.hlsl", FOCUS_SHADER.to_vec(), 420, 10),
            ("dof_coc.hlsl", COC_SHADER.to_vec(), 180, 3),
            (
                "dof_soft_filter:ultra:far",
                soft_filter_shader_source(13, false),
                2048,
                14,
            ),
            (
                "dof_soft_filter:ultra:near",
                soft_filter_shader_source(13, true),
                2048,
                14,
            ),
            ("dof_compose:high", compose_shader_source(true), 2048, 20),
        ] {
            let (instructions, textures) = shader_metrics(name, &source);
            assert!(
                instructions <= instruction_budget,
                "{name} grew to {instructions} instructions, limit {instruction_budget}"
            );
            assert!(
                textures <= texture_budget,
                "{name} grew to {textures} texture operations"
            );
        }
    }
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
    device.set_render_state(D3DRS_SRGBWRITEENABLE, 0)?;
    device.set_render_state(D3DRS_COLORWRITEENABLE, COLOR_WRITE_ALL)?;
    for sampler in 0..=4 {
        device.set_sampler_state(sampler, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_MINFILTER, D3DTEXF_LINEAR.0 as u32)?;
        device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR.0 as u32)?;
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
    // s0-s4 are the complete DOF sampler ABI. Clearing only this proven set
    // prevents read/write aliasing without ten redundant COM calls per pass.
    for sampler in 0..=4 {
        crate::render_state::clear_sampler(device, sampler)?;
    }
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

fn bind_depth_texture(
    device: &Device9Ref<'_>,
    sampler: u32,
    texture: &Option<DepthTexture>,
) -> Direct3DResult<()> {
    if let Some(texture) = texture {
        unsafe { device.set_raw_base_texture(sampler, texture.as_ptr()) }
    } else {
        device.clear_texture(sampler)
    }
}

fn set_sampler_filter(device: &Device9Ref<'_>, sampler: u32, filter: u32) -> Direct3DResult<()> {
    device.set_sampler_state(sampler, D3DSAMP_MINFILTER, filter)?;
    device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, filter)
}

#[allow(clippy::too_many_arguments)]
fn bind_frame_constants(
    device: &Device9Ref<'_>,
    desc: &D3DSURFACE_DESC,
    frame_inputs: &FrameInputs,
    settings: DofSettings,
    frame_seconds: f32,
    resume_mix: f32,
    focus_history_valid: bool,
) -> Direct3DResult<()> {
    let world = frame_inputs.depth.world_projection;
    let first_person = frame_inputs.depth.first_person_projection;
    let world_camera = world.camera;
    let first_person_camera = first_person.camera;
    let radius_scale = desc.Height as f32 / 1080.0;

    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                desc.Width as f32,
                desc.Height as f32,
                1.0 / desc.Width.max(1) as f32,
                1.0 / desc.Height.max(1) as f32,
            ],
            [
                0.0,
                frame_seconds,
                resume_mix,
                focus_history_valid as u8 as f32,
            ],
            [
                world_camera.near_z,
                world_camera.far_z,
                world_camera.aspect_ratio,
                frame_inputs.depth.is_available() as u8 as f32,
            ],
            [
                settings.manual_focus_distance,
                settings.focus_sample_radius,
                settings.focus_cluster_tolerance,
                settings.focus_deadband,
            ],
            [
                settings.focus_near_seconds,
                settings.focus_far_seconds,
                settings.focus_range,
                (settings.focus_mode == DofFocusMode::Manual) as u8 as f32,
            ],
            [
                settings.near_strength,
                settings.far_strength,
                settings.first_person_strength,
                settings.distant_blur_strength,
            ],
            [
                settings.near_radius_pixels * radius_scale,
                settings.far_radius_pixels * radius_scale,
                settings.softness,
                settings.sky_blur_strength,
            ],
            [
                settings.distant_blur_start,
                settings.distant_blur_end,
                (settings.blur_style == DofBlurStyle::Soft) as u8 as f32,
                settings.far_focus_range,
            ],
        ],
    )?;
    device.set_pixel_shader_constant_f(
        11,
        &[
            [
                world.reversed_depth_f32(),
                first_person.reversed_depth_f32(),
                world_camera.available_f32(),
                first_person_camera.available_f32(),
            ],
            [
                world_camera.frustum_left,
                world_camera.frustum_right,
                world_camera.frustum_bottom,
                world_camera.frustum_top,
            ],
            [
                first_person_camera.near_z,
                first_person_camera.far_z,
                first_person_camera.aspect_ratio,
                (frame_inputs.depth.first_person_texture.is_some()
                    && first_person.reversed_depth.is_some()) as u8 as f32,
            ],
            [
                first_person_camera.frustum_left,
                first_person_camera.frustum_right,
                first_person_camera.frustum_bottom,
                first_person_camera.frustum_top,
            ],
        ],
    )
}

fn bind_target_constants(device: &Device9Ref<'_>, width: u32, height: u32) -> Direct3DResult<()> {
    device.set_pixel_shader_constant_f(
        8,
        &[[
            width as f32,
            height as f32,
            1.0 / width.max(1) as f32,
            1.0 / height.max(1) as f32,
        ]],
    )
}

fn draw_quad(device: &Device9Ref<'_>, width: u32, height: u32) -> Direct3DResult<()> {
    let width = width as f32;
    let height = height as f32;
    // Preserve the D3D9 half-pixel convention while avoiding the strip's
    // fourth vertex and diagonal interpolation boundary.
    let triangle = [
        ScreenVertex::new(-0.5, -0.5, 0.0, 0.0),
        ScreenVertex::new(width * 2.0 - 0.5, -0.5, 2.0, 0.0),
        ScreenVertex::new(-0.5, height * 2.0 - 0.5, 0.0, 2.0),
    ];
    unsafe {
        crate::render_state::draw_fullscreen_vertices(device, &triangle, D3DPT_TRIANGLELIST, 1)
    }
}

struct DofTargets {
    full_width: u32,
    full_height: u32,
    half_width: u32,
    half_height: u32,
    half_inv_width: f32,
    half_inv_height: f32,
    scalar_format: D3DFORMAT,
    full_coc: EffectTarget,
    prefilter: EffectTarget,
    far: EffectTarget,
    near: EffectTarget,
    near_tile_rows: SizedTarget,
    near_tile: SizedTarget,
    near_tile_temp: SizedTarget,
    near_tile_expanded: SizedTarget,
    near_coc: EffectTarget,
    focus_a: EffectTarget,
    focus_b: EffectTarget,
}

impl DofTargets {
    fn create(
        device: &Device9Ref<'_>,
        full_width: u32,
        full_height: u32,
        scalar_format: D3DFORMAT,
    ) -> Direct3DResult<Self> {
        let half_width = full_width.div_ceil(HALF_SCALE).max(1);
        let half_height = full_height.div_ceil(HALF_SCALE).max(1);
        let tile_width = full_width.div_ceil(NEAR_TILE_SIZE).max(1);
        let tile_height = full_height.div_ceil(NEAR_TILE_SIZE).max(1);
        Ok(Self {
            full_width,
            full_height,
            half_width,
            half_height,
            half_inv_width: 1.0 / half_width as f32,
            half_inv_height: 1.0 / half_height as f32,
            scalar_format,
            full_coc: EffectTarget::create(device, full_width, full_height, scalar_format)?,
            prefilter: EffectTarget::create(device, half_width, half_height, D3DFMT_A16B16G16R16F)?,
            far: EffectTarget::create(device, half_width, half_height, D3DFMT_A16B16G16R16F)?,
            near: EffectTarget::create(device, half_width, half_height, D3DFMT_A16B16G16R16F)?,
            near_tile_rows: SizedTarget::create(device, tile_width, full_height, scalar_format)?,
            near_tile: SizedTarget::create(device, tile_width, tile_height, scalar_format)?,
            near_tile_temp: SizedTarget::create(device, tile_width, tile_height, scalar_format)?,
            near_tile_expanded: SizedTarget::create(
                device,
                tile_width,
                tile_height,
                scalar_format,
            )?,
            near_coc: EffectTarget::create(device, half_width, half_height, scalar_format)?,
            focus_a: EffectTarget::create(device, 1, 1, D3DFMT_A16B16G16R16F)?,
            focus_b: EffectTarget::create(device, 1, 1, D3DFMT_A16B16G16R16F)?,
        })
    }

    fn matches(&self, width: u32, height: u32, scalar_format: D3DFORMAT) -> bool {
        self.full_width == width
            && self.full_height == height
            && self.scalar_format == scalar_format
    }

    fn draw_coc(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        frame_inputs: &FrameInputs,
        focus_texture: &Texture9,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            &self.full_coc.surface,
            self.full_width,
            self.full_height,
        )?;
        bind_depth_texture(device, 0, &frame_inputs.depth.texture)?;
        bind_depth_texture(device, 1, &frame_inputs.depth.first_person_texture)?;
        device.set_texture(2, focus_texture)?;
        set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
        set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
        set_sampler_filter(device, 2, D3DTEXF_POINT.0 as u32)?;
        bind_target_constants(device, self.full_width, self.full_height)?;
        device.set_pixel_shader(shader)?;
        draw_quad(device, self.full_width, self.full_height)
    }

    fn draw_prefilter(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        scene_color: &Texture9,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            &self.prefilter.surface,
            self.half_width,
            self.half_height,
        )?;
        device.set_texture(0, scene_color)?;
        device.set_texture(1, &self.full_coc.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
        bind_target_constants(device, self.half_width, self.half_height)?;
        device.set_pixel_shader(shader)?;
        draw_quad(device, self.half_width, self.half_height)
    }

    fn draw_near_mask(
        &self,
        device: &Device9Ref<'_>,
        tile_shader: &PixelShader9,
        dilate_shader: &PixelShader9,
        smooth_shader: &PixelShader9,
        desc: &D3DSURFACE_DESC,
        settings: DofSettings,
    ) -> Direct3DResult<()> {
        let radius_scale = desc.Height as f32 / 1080.0;
        let radius = settings.near_radius_pixels * radius_scale;

        bind_target(
            device,
            &self.near_tile_rows.surface,
            self.near_tile_rows.width,
            self.near_tile_rows.height,
        )?;
        device.set_texture(0, &self.full_coc.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
        device.set_pixel_shader_constant_f(
            9,
            &[[
                1.0 / desc.Width.max(1) as f32,
                1.0 / desc.Height.max(1) as f32,
                self.near_tile_rows.width as f32,
                self.near_tile_rows.height as f32,
            ]],
        )?;
        device.set_pixel_shader_constant_f(10, &[[1.0, 0.0, 0.0, 0.0]])?;
        device.set_pixel_shader(tile_shader)?;
        draw_quad(
            device,
            self.near_tile_rows.width,
            self.near_tile_rows.height,
        )?;

        bind_target(
            device,
            &self.near_tile.surface,
            self.near_tile.width,
            self.near_tile.height,
        )?;
        device.set_texture(0, &self.near_tile_rows.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
        device.set_pixel_shader_constant_f(
            9,
            &[[
                self.near_tile_rows.inv_width,
                self.near_tile_rows.inv_height,
                self.near_tile.width as f32,
                self.near_tile.height as f32,
            ]],
        )?;
        device.set_pixel_shader_constant_f(10, &[[0.0, 0.0, 0.0, 0.0]])?;
        device.set_pixel_shader(tile_shader)?;
        draw_quad(device, self.near_tile.width, self.near_tile.height)?;

        bind_target(
            device,
            &self.near_tile_temp.surface,
            self.near_tile_temp.width,
            self.near_tile_temp.height,
        )?;
        device.set_texture(0, &self.near_tile.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        device.set_pixel_shader_constant_f(
            9,
            &[[radius / desc.Width.max(1) as f32, 0.0, 1.0, 0.0]],
        )?;
        device.set_pixel_shader_constant_f(10, &[[0.0, self.near_tile.inv_height, 0.0, 0.0]])?;
        device.set_pixel_shader(dilate_shader)?;
        draw_quad(
            device,
            self.near_tile_temp.width,
            self.near_tile_temp.height,
        )?;

        bind_target(
            device,
            &self.near_tile_expanded.surface,
            self.near_tile_expanded.width,
            self.near_tile_expanded.height,
        )?;
        device.set_texture(0, &self.near_tile_temp.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        device.set_pixel_shader_constant_f(
            9,
            &[[0.0, radius / desc.Height.max(1) as f32, 1.0, 0.0]],
        )?;
        device.set_pixel_shader_constant_f(10, &[[self.near_tile.inv_width, 0.0, 0.0, 0.0]])?;
        device.set_pixel_shader(dilate_shader)?;
        draw_quad(
            device,
            self.near_tile_expanded.width,
            self.near_tile_expanded.height,
        )?;

        bind_target(
            device,
            &self.near_coc.surface,
            self.half_width,
            self.half_height,
        )?;
        device.set_texture(0, &self.full_coc.texture)?;
        device.set_texture(1, &self.near_tile_expanded.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
        set_sampler_filter(device, 1, D3DTEXF_LINEAR.0 as u32)?;
        device.set_pixel_shader(smooth_shader)?;
        draw_quad(device, self.half_width, self.half_height)
    }

    fn draw_far_gather(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
    ) -> Direct3DResult<()> {
        bind_target(device, &self.far.surface, self.half_width, self.half_height)?;
        device.set_texture(0, &self.prefilter.texture)?;
        device.set_texture(1, &self.full_coc.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
        bind_target_constants(device, self.half_width, self.half_height)?;
        device.set_pixel_shader(shader)?;
        draw_quad(device, self.half_width, self.half_height)
    }

    fn draw_near_gather(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            &self.near.surface,
            self.half_width,
            self.half_height,
        )?;
        device.set_texture(0, &self.prefilter.texture)?;
        device.set_texture(1, &self.near_coc.texture)?;
        device.set_texture(2, &self.full_coc.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 1, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 2, D3DTEXF_POINT.0 as u32)?;
        bind_target_constants(device, self.half_width, self.half_height)?;
        device.set_pixel_shader(shader)?;
        draw_quad(device, self.half_width, self.half_height)
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_soft_layers(
        &self,
        device: &Device9Ref<'_>,
        filter_shaders: &SoftFilterShaders,
        desc: &D3DSURFACE_DESC,
        settings: DofSettings,
        far_enabled: bool,
        near_enabled: bool,
    ) -> Direct3DResult<()> {
        let radius_scale = desc.Height as f32 / 1080.0;
        let gather_taps: f32 = match settings.quality {
            DofQuality::Balanced => 12.0,
            DofQuality::High => 24.0,
            DofQuality::Ultra => 36.0,
        };
        if far_enabled {
            self.draw_soft_layer_pair(
                device,
                filter_shaders.shader(settings.quality, false),
                &self.far.texture,
                &self.far.surface,
                settings.softness,
                settings.far_radius_pixels * radius_scale,
                gather_taps,
                false,
            )?;
        }
        if near_enabled {
            self.draw_soft_layer_pair(
                device,
                filter_shaders.shader(settings.quality, true),
                &self.near.texture,
                &self.near.surface,
                settings.softness,
                settings.near_radius_pixels * radius_scale,
                gather_taps,
                true,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_soft_layer_pair(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        source: &Texture9,
        output: &Surface9,
        softness: f32,
        radius_pixels: f32,
        gather_taps: f32,
        near_layer: bool,
    ) -> Direct3DResult<()> {
        let sample_spacing = radius_pixels.max(0.0) * 0.5 / gather_taps.sqrt();
        let first_spread =
            (0.5 + softness * 0.5 + sample_spacing * (0.15 + softness * 0.25)).clamp(0.5, 64.0);
        let second_spread =
            (0.5 + softness * 0.9 + sample_spacing * (0.2 + softness * 0.4)).clamp(0.5, 64.0);

        self.draw_soft_layer_pass(
            device,
            shader,
            source,
            &self.prefilter.surface,
            first_spread,
            near_layer,
        )?;
        self.draw_soft_layer_pass(
            device,
            shader,
            &self.prefilter.texture,
            output,
            second_spread,
            near_layer,
        )
    }

    fn draw_soft_layer_pass(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        source: &Texture9,
        output: &Surface9,
        spread: f32,
        near_layer: bool,
    ) -> Direct3DResult<()> {
        bind_target(device, output, self.half_width, self.half_height)?;
        device.set_texture(0, source)?;
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        device.set_pixel_shader_constant_f(
            9,
            &[[
                self.half_inv_width * spread,
                self.half_inv_height * spread,
                near_layer as u8 as f32,
                0.0,
            ]],
        )?;
        device.set_pixel_shader(shader)?;
        draw_quad(device, self.half_width, self.half_height)
    }

    fn draw_compose(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        backbuffer: &Surface9,
        desc: &D3DSURFACE_DESC,
        scene_color: &Texture9,
    ) -> Direct3DResult<()> {
        bind_target(device, backbuffer, desc.Width, desc.Height)?;
        device.set_texture(0, scene_color)?;
        device.set_texture(1, &self.far.texture)?;
        device.set_texture(2, &self.near.texture)?;
        device.set_texture(3, &self.full_coc.texture)?;
        device.set_texture(4, &self.near_coc.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 1, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 2, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 3, D3DTEXF_POINT.0 as u32)?;
        set_sampler_filter(device, 4, D3DTEXF_LINEAR.0 as u32)?;
        bind_target_constants(device, desc.Width, desc.Height)?;
        device.set_pixel_shader_constant_f(
            9,
            &[[
                self.half_inv_width,
                self.half_inv_height,
                self.half_width as f32,
                self.half_height as f32,
            ]],
        )?;
        device.set_pixel_shader(shader)?;
        draw_quad(device, desc.Width, desc.Height)
    }

    fn focus_pair(&self, current_is_a: bool) -> (&Texture9, &EffectTarget) {
        if current_is_a {
            (&self.focus_a.texture, &self.focus_b)
        } else {
            (&self.focus_b.texture, &self.focus_a)
        }
    }
}

struct EffectTarget {
    texture: Texture9,
    surface: Surface9,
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

struct SizedTarget {
    width: u32,
    height: u32,
    inv_width: f32,
    inv_height: f32,
    texture: Texture9,
    surface: Surface9,
}

impl SizedTarget {
    fn create(
        device: &Device9Ref<'_>,
        width: u32,
        height: u32,
        format: D3DFORMAT,
    ) -> Direct3DResult<Self> {
        let target = EffectTarget::create(device, width, height, format)?;
        Ok(Self {
            width,
            height,
            inv_width: 1.0 / width as f32,
            inv_height: 1.0 / height as f32,
            texture: target.texture,
            surface: target.surface,
        })
    }
}
