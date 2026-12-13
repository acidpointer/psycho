//! Engine-side depth-of-field pipeline.
//!
//! The effect derives a signed full-resolution circle of confusion (CoC),
//! downsamples color, builds a conservative near-field mask, gathers near/far
//! blur at half resolution, optionally softens those layers, and composites
//! them over the engine target. Each 2x1 focus target carries lens position and
//! velocity in one texel and subject tracking in the other. History belongs
//! to consecutive successful auto-focus frames in the same camera context.
//!
//! One all-state transaction outside this module restores Fallout New Vegas
//! state. Inside the transaction this module binds only samplers s0-s4, uploads
//! frame/projection constants once, changes only target-dependent constants per
//! pass, and uses a three-vertex full-screen triangle. Entry clears inherited
//! sampler bindings. Soft ping-pong clears its source before reusing it as an
//! output.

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
    D3DRS_ALPHABLENDENABLE, D3DRS_ALPHATESTENABLE, D3DRS_CLIPPLANEENABLE, D3DRS_COLORWRITEENABLE,
    D3DRS_CULLMODE, D3DRS_FOGENABLE, D3DRS_MULTISAMPLEANTIALIAS, D3DRS_MULTISAMPLEMASK,
    D3DRS_SCISSORTESTENABLE, D3DRS_SRGBWRITEENABLE, D3DRS_STENCILENABLE, D3DRS_ZENABLE,
    D3DRS_ZWRITEENABLE, D3DRTYPE_TEXTURE, D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV, D3DSAMP_MAGFILTER,
    D3DSAMP_MINFILTER, D3DSAMP_MIPFILTER, D3DSAMP_SRGBTEXTURE, D3DSURFACE_DESC, D3DTA_TEXTURE,
    D3DTADDRESS_CLAMP, D3DTEXF_LINEAR, D3DTEXF_NONE, D3DTEXF_POINT, D3DTOP_SELECTARG1,
    D3DTSS_ALPHAARG1, D3DTSS_ALPHAOP, D3DTSS_COLORARG1, D3DTSS_COLOROP, D3DUSAGE_RENDERTARGET,
    D3DVIEWPORT9, Device9Ref, Direct3DError, Direct3DResult, PixelShader9, ScreenVertex, Surface9,
    Texture9, direct3d_failure,
};
use parking_lot::Mutex;

use crate::{
    backend::{CameraFrame, DepthImageFrame, DepthProvider, DepthTexture, FrameInputs},
    config::{DepthOfFieldConfig, DofBlurStyle, DofFocusMode, DofQuality},
    shaders,
};

const COLOR_WRITE_ALL: u32 = 0x0F;
const HALF_SCALE: u32 = 2;
const NEAR_TILE_SIZE: u32 = 8;
const FOCUS_WIDTH: u32 = 2;
const REFERENCE_HEIGHT: f32 = 1080.0;
const SUBJECT_CONFIRM_SECONDS: f32 = 0.12;
const RESUME_SECONDS: f32 = 0.15;
// Cap the radius contribution of the sky control at the reported usable
// setting. Higher strengths increase its opacity contribution only.
const SKY_RADIUS_LIMIT: f32 = 0.6;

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
    prefilter: LayerBytecode,
    near_tile: Vec<u32>,
    dilate: Vec<u32>,
    near_smooth: Vec<u32>,
    far_gather: GatherBytecode,
    near_gather: GatherBytecode,
    soft_filter: SoftFilterBytecode,
    compose: ComposeBytecode,
}

struct GatherBytecode {
    round: QualityVariants<LayerBytecode>,
    soft: QualityVariants<LayerBytecode>,
}

struct SoftFilterBytecode {
    far: QualityVariants<Vec<u32>>,
    near: QualityVariants<Vec<u32>>,
}

#[derive(Default)]
struct QualityVariants<T> {
    balanced: T,
    high: T,
    ultra: T,
}

// Keep the extra bytecode and shader objects out of the existing inline
// compile-worker and screen-runtime owners. Both variants are created together.
struct LayerBytecode(Vec<Vec<u32>>);
struct LayerShaders(Box<[Option<PixelShader9>; 2]>);

impl LayerBytecode {
    fn compile(label: &str, source: &[u8]) -> Result<Self> {
        let layer_aware = layer_aware_source(source);
        Ok(Self(vec![
            load_or_compile_shader(label, source)?,
            load_or_compile_shader(&format!("{label}:layers"), &layer_aware)?,
        ]))
    }
}

impl LayerShaders {
    fn create(device: &Device9Ref<'_>, bytecode: &LayerBytecode) -> Direct3DResult<Self> {
        Ok(Self(Box::new([
            Some(device.create_pixel_shader(&bytecode.0[0])?),
            Some(device.create_pixel_shader(&bytecode.0[1])?),
        ])))
    }

    fn shader(&self, layer_aware: bool) -> Option<&PixelShader9> {
        self.0[usize::from(layer_aware)].as_ref()
    }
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
            prefilter: LayerBytecode::compile("dof_prefilter.hlsl", PREFILTER_SHADER)?,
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
            far: QualityVariants::compile_soft_filter(false)?,
            near: QualityVariants::compile_soft_filter(true)?,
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
            round: QualityVariants::compile_gather(source_name, source, false)?,
            soft: QualityVariants::compile_gather(source_name, source, true)?,
        })
    }
}

impl QualityVariants<LayerBytecode> {
    fn compile_gather(source_name: &str, source: &[u8], soft: bool) -> Result<Self> {
        Ok(Self {
            balanced: compile_gather_bytecode(source_name, source, 12, soft)?,
            high: compile_gather_bytecode(source_name, source, 24, soft)?,
            ultra: compile_gather_bytecode(source_name, source, 36, soft)?,
        })
    }
}

impl QualityVariants<Vec<u32>> {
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
    prefilter_shaders: LayerShaders,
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

/// Viewmodel coverage policy and confirmed aiming state for the scene-post draw.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewmodelFocus {
    Unprotected,
    Protected,
    Aiming,
}

/// Image-local color rectangle within the native scene attachment.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct DofImage {
    pub(crate) origin: [u32; 2],
    pub(crate) extent: [u32; 2],
    pub(crate) attachment_extent: [u32; 2],
}

struct DofDepthMap {
    uv: [f32; 4],
    bounds: [f32; 4],
    lattice: [f32; 4],
    extent: [u32; 2],
}

impl DofDepthMap {
    fn from_image(image: DepthImageFrame) -> Option<Self> {
        let [x, y, width, height] = image.viewport.map(u32::from);
        let [texture_width, texture_height] = image.sampled_extent;
        if width == 0 || height == 0 || x + width > texture_width || y + height > texture_height {
            return None;
        }
        let [w, h] = image.sampled_extent.map(|size| size as f32);
        Some(Self {
            uv: [
                width as f32 / w,
                height as f32 / h,
                x as f32 / w,
                y as f32 / h,
            ],
            bounds: [
                (x as f32 + 0.5) / w,
                (y as f32 + 0.5) / h,
                ((x + width) as f32 - 0.5) / w,
                ((y + height) as f32 - 0.5) / h,
            ],
            lattice: [w, h, w.recip(), h.recip()],
            extent: [width, height],
        })
    }
}

#[derive(Clone, Copy)]
struct FocusHistory {
    render_epoch: u32,
    provider: DepthProvider,
    view: Option<bool>,
    reversed_depth: Option<bool>,
    camera: CameraFrame,
    pan_hold_seconds: f32,
    image: DofImage,
    source_viewport: [u16; 4],
    source_extent: [u32; 2],
    aiming: bool,
}

impl FocusHistory {
    fn new(render_epoch: u32, inputs: &FrameInputs, image: DofImage, aiming: bool) -> Self {
        Self {
            render_epoch,
            provider: inputs.depth.provider,
            view: inputs.third_person_view,
            reversed_depth: inputs.depth.world_projection.reversed_depth,
            camera: inputs.depth.world_projection.camera,
            pan_hold_seconds: 0.0,
            image,
            source_viewport: inputs.depth.world_projection.image.viewport,
            source_extent: inputs.depth.world_projection.image.sampled_extent,
            aiming,
        }
    }

    fn continuous_alignment(self, previous: Self) -> Option<f32> {
        if self.render_epoch != previous.render_epoch.wrapping_add(1)
            || self.provider != previous.provider
            || self.view != previous.view
            || self.reversed_depth != previous.reversed_depth
            || self.image != previous.image
            || self.source_viewport != previous.source_viewport
            || self.source_extent != previous.source_extent
        {
            return None;
        }
        let current = self.camera.world_transform;
        let prior = previous.camera.world_transform;
        if !current.available || !prior.available {
            return (current.available == prior.available).then_some(1.0);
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
        (alignment >= 0.5 && displacement_squared <= max_displacement * max_displacement)
            .then_some(alignment.min(1.0))
    }

    fn finder_changed(self, previous: Self) -> bool {
        let spans = |camera: CameraFrame| {
            [
                camera.frustum_right - camera.frustum_left,
                camera.frustum_top - camera.frustum_bottom,
            ]
        };
        self.aiming != previous.aiming
            || spans(self.camera)
                .into_iter()
                .zip(spans(previous.camera))
                .any(|(a, b)| (a - b).abs() > a.abs().max(b.abs()) * (8.0 * f32::EPSILON))
    }

    fn hold_during_pan(&mut self, previous: Self, alignment: f32, seconds: f32, radius: f32) {
        let frustum_height = self.camera.frustum_top - self.camera.frustum_bottom;
        if radius <= 0.0 || !frustum_height.is_finite() || frustum_height <= 0.0 {
            return;
        }
        // Convert the angle between the captured camera forwards to image
        // height units. Hold when a subject can cross the entire finder faster
        // than it can be confirmed. Use the same interval to settle after a pan.
        let tangent = (1.0 - alignment * alignment).sqrt() / alignment;
        // Very small finders should keep tracking through ordinary camera sway.
        // Use at least the established central region of the default finder.
        let finder_width = 2.0 * radius.max(0.055 * 0.10);
        self.pan_hold_seconds =
            if tangent * SUBJECT_CONFIRM_SECONDS > frustum_height * finder_width * seconds {
                SUBJECT_CONFIRM_SECONDS
            } else {
                (previous.pan_hold_seconds - seconds).max(0.0)
            };
    }
}

/// Whether at least one configured blur layer can consume scene depth.
pub(crate) fn requires_depth(config: DepthOfFieldConfig) -> bool {
    let settings = DofSettings::from_config(config);
    settings.near_enabled() || settings.far_enabled()
}

/// Return whether current inputs and settings admit a DOF transaction.
pub(crate) fn should_draw(
    frame_inputs: &FrameInputs,
    config: DepthOfFieldConfig,
    native_dof_active: bool,
) -> bool {
    let [_, _, source_width, source_height] = frame_inputs.depth.world_projection.image.viewport;
    !(config.respect_vanilla_dof && native_dof_active)
        && frame_inputs.depth.texture.is_some()
        && frame_inputs.depth.world_projection.camera.available
        && frame_inputs.depth.world_projection.reversed_depth.is_some()
        && source_width != 0
        && source_height != 0
        && requires_depth(config)
}

#[derive(Debug)]
pub(crate) enum DofCreationError {
    Unsupported,
    Device(Direct3DError),
}

impl From<Direct3DError> for DofCreationError {
    fn from(error: Direct3DError) -> Self {
        Self::Device(error)
    }
}

impl DepthOfFieldEffect {
    /// Create device-owned shaders after asynchronous bytecode preparation.
    ///
    /// `Ok(None)` means preparation is still in progress; callers may retry on
    /// a later Present without treating it as a device failure.
    pub(crate) fn create(device: &Device9Ref<'_>) -> Result<Option<Self>, DofCreationError> {
        start_compile_worker();
        if COMPILE_FAILED.load(Ordering::Acquire) {
            return Err(DofCreationError::Unsupported);
        }
        let Some(bytecode) = BYTECODE.try_lock() else {
            return Ok(None);
        };
        let Some(bytecode) = bytecode.as_ref() else {
            return Ok(None);
        };
        if !device.supports_linearly_filtered_render_target_texture(D3DFMT_A16B16G16R16F)? {
            return Err(DofCreationError::Unsupported);
        }
        let scalar_format =
            if device.supports_linearly_filtered_render_target_texture(D3DFMT_R16F)? {
                D3DFMT_R16F
            } else if device.supports_linearly_filtered_render_target_texture(D3DFMT_G16R16F)? {
                D3DFMT_G16R16F
            } else {
                D3DFMT_A16B16G16R16F
            };

        Ok(Some(Self {
            focus_shader: device.create_pixel_shader(&bytecode.focus)?,
            coc_shader: device.create_pixel_shader(&bytecode.coc)?,
            prefilter_shaders: LayerShaders::create(device, &bytecode.prefilter)?,
            near_tile_shader: device.create_pixel_shader(&bytecode.near_tile)?,
            dilate_shader: device.create_pixel_shader(&bytecode.dilate)?,
            near_smooth_shader: device.create_pixel_shader(&bytecode.near_smooth)?,
            far_gather_shaders: GatherShaders::default(),
            near_gather_shaders: GatherShaders::default(),
            soft_filter_shaders: SoftFilterShaders::default(),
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
        viewmodel_focus: ViewmodelFocus,
        image: DofImage,
    ) -> Direct3DResult<bool> {
        let settings = DofSettings::from_config(config);
        let protect_viewmodel = viewmodel_focus != ViewmodelFocus::Unprotected;
        if settings.respect_vanilla_dof && native_dof_active {
            self.note_skipped(config, native_dof_active);
            return Ok(false);
        }
        let depth = frame_inputs.depth;
        let viewmodel = depth.first_person_projection;
        let Some(mut world_map) = DofDepthMap::from_image(depth.world_projection.image) else {
            self.focus_history_valid = false;
            return Ok(false);
        };
        let jitter = if crate::fnv_world_pipeline::needs_temporal_aa() {
            crate::fnv_world_pipeline::resolved_world_depth_jitter(&depth)
        } else {
            [0.0; 2]
        };
        world_map.uv[2] -= jitter[0];
        world_map.uv[3] -= jitter[1];
        let viewmodel_uv = if depth.first_person_texture.is_some()
            && viewmodel.reversed_depth.is_some()
            && frame_inputs.first_person_rendered
        {
            DofDepthMap::from_image(viewmodel.image).map(|mapping| mapping.uv)
        } else {
            None
        };
        // Once the viewmodel is in scene color, world depth alone cannot
        // identify its pixels. Reject this frame if the protection input missed.
        if depth.texture.is_none()
            || !depth.world_projection.camera.available
            || depth.world_projection.reversed_depth.is_none()
            || (protect_viewmodel && viewmodel_uv.is_none())
        {
            self.focus_history_valid = false;
            return Ok(false);
        }

        let frame_seconds = finite(frame_seconds, 1.0 / 60.0).clamp(1.0 / 240.0, 0.1);
        let near_enabled = settings.near_enabled();
        let far_enabled = settings.far_enabled();
        if !near_enabled && !far_enabled {
            self.focus_history_valid = false;
            return Ok(false);
        }
        let soft_filter = settings.blur_style == DofBlurStyle::Soft && settings.softness > 0.001;
        let radius_scale = desc.Height as f32 / REFERENCE_HEIGHT;
        let soft_near =
            near_enabled && soft_filter && settings.maximum_near_radius(radius_scale) > 2.0;
        let soft_far =
            far_enabled && soft_filter && settings.maximum_far_radius(radius_scale) > 2.0;
        let aiming = viewmodel_focus == ViewmodelFocus::Aiming;
        let mut current_focus = FocusHistory::new(render_epoch, frame_inputs, image, aiming);
        let layer_aware = settings.focus_mode == DofFocusMode::Auto;
        // A captured viewmodel uses paired prefiltering in both hip-fire and
        // ADS, so toggling its exclusion cannot switch the world filter.
        let paired_prefilter = layer_aware || viewmodel_uv.is_some();
        let profile = near_enabled as u32
            | ((far_enabled as u32) << 1)
            | ((layer_aware as u32) << 2)
            | ((settings.quality.index() as u32) << 3)
            | ((settings.blur_style.index() as u32) << 5)
            | ((soft_near as u32) << 6)
            | ((soft_far as u32) << 7);
        if matches!(self.target_status, DofTargetStatus::Failed((failed, retry_at))
            if failed == profile && (render_epoch.wrapping_sub(retry_at) as i32) < 0)
        {
            return Ok(false);
        }
        match self.prepare_profile(
            device,
            settings,
            layer_aware,
            near_enabled,
            far_enabled,
            soft_near,
            soft_far,
        ) {
            Ok(true) => {}
            Ok(false) => {
                self.focus_history_valid = false;
                return Ok(false);
            }
            Err(error) => {
                self.focus_history_valid = false;
                self.target_status =
                    DofTargetStatus::Failed((profile, render_epoch.wrapping_add(60)));
                log::warn!("[DOF] Selected shader profile is unavailable: {error}");
                return Ok(false);
            }
        }

        self.ensure_targets(
            device,
            desc,
            current_focus,
            near_enabled,
            far_enabled,
            layer_aware,
            profile,
        )?;
        let Some(targets) = self.targets.as_ref() else {
            return Ok(false);
        };
        let DofTargetStatus::Allocated(previous_camera) = &mut self.target_status else {
            return Ok(false);
        };

        let auto_focus = settings.focus_mode == DofFocusMode::Auto;
        let alignment =
            if std::mem::take(&mut self.focus_history_valid) && auto_focus && timing_continuous {
                current_focus.continuous_alignment(**previous_camera)
            } else {
                None
            };
        let history_valid = alignment.is_some();
        if current_focus.view == Some(false)
            && !aiming
            && let Some(alignment) = alignment
        {
            current_focus.hold_during_pan(
                **previous_camera,
                alignment,
                frame_seconds,
                settings.focus_sample_radius,
            );
        }
        // Use the established wider inner radius horizontally in third person
        // and limit aimed sampling to that radius around the viewport center.
        let focus_view = [
            if current_focus.view == Some(true) {
                0.45
            } else {
                0.10
            },
            if aiming { 0.45 } else { 1.0 },
            SUBJECT_CONFIRM_SECONDS,
            (current_focus.pan_hold_seconds > 0.0) as u8 as f32,
        ];
        if auto_focus && !history_valid {
            self.resume_mix = 0.0;
        }
        if auto_focus || settings.respect_vanilla_dof {
            let alpha = 1.0 - (-frame_seconds / RESUME_SECONDS).exp();
            self.resume_mix += (1.0 - self.resume_mix) * alpha;
        } else {
            self.resume_mix = 1.0;
        }
        bind_pipeline_state(device)?;
        bind_frame_constants(
            device,
            desc,
            frame_inputs,
            settings,
            frame_seconds,
            self.resume_mix,
            history_valid,
            protect_viewmodel,
            focus_view,
            &world_map,
            viewmodel_uv,
            jitter != [0.0; 2] || world_map.extent != image.extent,
            history_valid && current_focus.finder_changed(**previous_camera),
        )?;

        let previous_focus_is_a = self.focus_a_is_current;
        let next_focus = if auto_focus {
            let (previous, next) = targets
                .focus_pair(previous_focus_is_a)
                .ok_or_else(direct3d_failure)?;
            draw_focus(
                device,
                &self.focus_shader,
                &next.surface,
                previous,
                frame_inputs,
            )?;
            Some(&next.texture)
        } else {
            None
        };
        targets.draw_coc(device, &self.coc_shader, frame_inputs, next_focus)?;
        targets.draw_prefilter(
            device,
            self.prefilter_shaders
                .shader(paired_prefilter)
                .ok_or_else(direct3d_failure)?,
            scene_color,
            paired_prefilter,
        )?;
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
                    .shader(settings.quality, settings.blur_style, layer_aware)
                    .ok_or_else(direct3d_failure)?,
                layer_aware,
            )?;
        }
        if near_enabled {
            targets.draw_near_gather(
                device,
                self.near_gather_shaders
                    .shader(settings.quality, settings.blur_style, layer_aware)
                    .ok_or_else(direct3d_failure)?,
                scene_color,
            )?;
        }
        if soft_near || soft_far {
            targets.draw_soft_layers(
                device,
                &self.soft_filter_shaders,
                desc,
                settings,
                soft_far,
                soft_near,
                layer_aware,
            )?;
        }
        targets.draw_compose(
            device,
            self.compose_shaders.shader(settings.quality),
            backbuffer,
            desc,
            scene_color,
            layer_aware,
        )?;
        if auto_focus {
            self.focus_a_is_current = !previous_focus_is_a;
            **previous_camera = current_focus;
            self.focus_history_valid = true;
        }
        Ok(true)
    }

    fn prepare_profile(
        &mut self,
        device: &Device9Ref<'_>,
        settings: DofSettings,
        layer_aware: bool,
        near: bool,
        far: bool,
        soft_near: bool,
        soft_far: bool,
    ) -> Direct3DResult<bool> {
        let quality = settings.quality;
        let style = settings.blur_style;
        let needs_near = near
            && self
                .near_gather_shaders
                .shader(quality, style, layer_aware)
                .is_none();
        let needs_far = far
            && self
                .far_gather_shaders
                .shader(quality, style, layer_aware)
                .is_none();
        let needs_soft_near = soft_near && self.soft_filter_shaders.shader(quality, true).is_none();
        let needs_soft_far = soft_far && self.soft_filter_shaders.shader(quality, false).is_none();
        if !(needs_near || needs_far || needs_soft_near || needs_soft_far) {
            return Ok(true);
        }
        let Some(code) = BYTECODE.try_lock() else {
            return Ok(false);
        };
        let Some(code) = code.as_ref() else {
            return Ok(false);
        };
        if needs_near {
            self.near_gather_shaders
                .prepare(device, &code.near_gather, settings, layer_aware)?;
        }
        if needs_far {
            self.far_gather_shaders
                .prepare(device, &code.far_gather, settings, layer_aware)?;
        }
        if needs_soft_near {
            *self.soft_filter_shaders.near.for_quality_mut(quality) =
                Some(device.create_pixel_shader(code.soft_filter.near.for_quality(quality))?);
        }
        if needs_soft_far {
            *self.soft_filter_shaders.far.for_quality_mut(quality) =
                Some(device.create_pixel_shader(code.soft_filter.far.for_quality(quality))?);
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
        near: bool,
        far: bool,
        auto: bool,
        profile: u32,
    ) -> Direct3DResult<()> {
        let needs_targets = self
            .targets
            .as_ref()
            .is_none_or(|targets| !targets.matches(desc.Width, desc.Height, near, far, auto));

        if needs_targets {
            self.focus_history_valid = false;
            self.targets = None;
            match DofTargets::create(
                device,
                desc.Width,
                desc.Height,
                self.scalar_format,
                near,
                far,
                auto,
            ) {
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
                    self.target_status = DofTargetStatus::Failed((
                        profile,
                        current_focus.render_epoch.wrapping_add(60),
                    ));
                    log::warn!("[DOF] Intermediate targets unavailable: {err}");
                    return Ok(());
                }
            }
        } else if !matches!(self.target_status, DofTargetStatus::Allocated(_)) {
            self.target_status = DofTargetStatus::Allocated(Box::new(current_focus));
        }

        self.targets
            .as_ref()
            .map(|_| ())
            .ok_or_else(direct3d_failure)
    }
}

#[derive(Default)]
struct GatherShaders {
    round: QualityVariants<Option<LayerShaders>>,
    soft: QualityVariants<Option<LayerShaders>>,
}

impl GatherShaders {
    fn prepare(
        &mut self,
        device: &Device9Ref<'_>,
        bytecode: &GatherBytecode,
        settings: DofSettings,
        layer_aware: bool,
    ) -> Direct3DResult<()> {
        let (shaders, variants) = match settings.blur_style {
            DofBlurStyle::Round => (&mut self.round, &bytecode.round),
            DofBlurStyle::Soft => (&mut self.soft, &bytecode.soft),
        };
        let slot = shaders
            .for_quality_mut(settings.quality)
            .get_or_insert_with(|| LayerShaders(Box::new([None, None])));
        let index = usize::from(layer_aware);
        if slot.0[index].is_none() {
            slot.0[index] =
                Some(device.create_pixel_shader(&variants.for_quality(settings.quality).0[index])?);
        }
        Ok(())
    }

    fn shader(
        &self,
        quality: DofQuality,
        style: DofBlurStyle,
        layer_aware: bool,
    ) -> Option<&PixelShader9> {
        match style {
            DofBlurStyle::Round => self.round.for_quality(quality),
            DofBlurStyle::Soft => self.soft.for_quality(quality),
        }
        .as_ref()?
        .shader(layer_aware)
    }
}

#[derive(Default)]
struct SoftFilterShaders {
    far: QualityVariants<Option<PixelShader9>>,
    near: QualityVariants<Option<PixelShader9>>,
}

impl SoftFilterShaders {
    fn shader(&self, quality: DofQuality, near: bool) -> Option<&PixelShader9> {
        if near { &self.near } else { &self.far }
            .for_quality(quality)
            .as_ref()
    }
}

impl<T> QualityVariants<T> {
    fn for_quality(&self, quality: DofQuality) -> &T {
        match quality {
            DofQuality::Balanced => &self.balanced,
            DofQuality::High => &self.high,
            DofQuality::Ultra => &self.ultra,
        }
    }

    fn for_quality_mut(&mut self, quality: DofQuality) -> &mut T {
        match quality {
            DofQuality::Balanced => &mut self.balanced,
            DofQuality::High => &mut self.high,
            DofQuality::Ultra => &mut self.ultra,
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
        let defaults = DepthOfFieldConfig::default();
        let distant_blur_start =
            finite(config.distant_blur_start, defaults.distant_blur_start).clamp(0.1, 2_000_000.0);
        let distant_blur_end = finite(config.distant_blur_end, defaults.distant_blur_end)
            .clamp(distant_blur_start + 0.1, 4_000_000.0);
        Self {
            respect_vanilla_dof: config.respect_vanilla_dof,
            focus_mode: config.focus_mode,
            quality: config.quality,
            blur_style: config.blur_style,
            manual_focus_distance: finite(
                config.manual_focus_distance,
                defaults.manual_focus_distance,
            )
            .clamp(0.1, 2_000_000.0),
            focus_sample_radius: finite(config.focus_sample_radius, defaults.focus_sample_radius)
                .clamp(0.0, 0.5),
            focus_cluster_tolerance: finite(
                config.focus_cluster_tolerance,
                defaults.focus_cluster_tolerance,
            )
            .clamp(0.001, 4.0),
            focus_deadband: finite(config.focus_deadband, defaults.focus_deadband).clamp(0.0, 1.0),
            focus_near_seconds: finite(config.focus_near_seconds, defaults.focus_near_seconds)
                .clamp(0.001, 10.0),
            focus_far_seconds: finite(config.focus_far_seconds, defaults.focus_far_seconds)
                .clamp(0.001, 10.0),
            focus_range: finite(config.focus_range, defaults.focus_range).clamp(0.001, 16.0),
            far_focus_range: finite(config.far_focus_range, defaults.far_focus_range)
                .clamp(0.001, 16.0),
            near_strength: finite(config.near_strength, defaults.near_strength).clamp(0.0, 8.0),
            far_strength: finite(config.far_strength, defaults.far_strength).clamp(0.0, 8.0),
            near_radius_pixels: finite(config.near_radius_pixels, defaults.near_radius_pixels)
                .clamp(0.0, 256.0),
            far_radius_pixels: finite(config.far_radius_pixels, defaults.far_radius_pixels)
                .clamp(0.0, 512.0),
            first_person_strength: finite(
                config.first_person_strength,
                defaults.first_person_strength,
            )
            .clamp(0.0, 4.0),
            distant_blur_strength: finite(
                config.distant_blur_strength,
                defaults.distant_blur_strength,
            )
            .clamp(0.0, 8.0),
            distant_blur_start,
            distant_blur_end,
            sky_blur_strength: finite(config.sky_blur_strength, defaults.sky_blur_strength)
                .clamp(0.0, 1.0),
            softness: finite(config.softness, defaults.softness).clamp(0.0, 1.0),
        }
    }

    fn maximum_near_radius(self, scale: f32) -> f32 {
        self.near_radius_pixels
            * scale
            * (self.near_strength * self.first_person_strength.max(1.0)).min(1.0)
    }

    fn maximum_far_radius(self, scale: f32) -> f32 {
        self.far_radius_pixels
            * scale
            * (self.far_strength * self.first_person_strength.max(1.0))
                .max(self.distant_blur_strength)
                .max(self.sky_blur_strength.min(SKY_RADIUS_LIMIT))
                .min(1.0)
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
    bind_target(device, output, FOCUS_WIDTH, 1)?;
    device.set_texture(0, previous_focus)?;
    bind_depth_texture(device, 1, &frame_inputs.depth.texture)?;
    set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
    set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
    device.set_pixel_shader(shader)?;
    draw_quad(device, FOCUS_WIDTH, 1)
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
) -> Result<LayerBytecode> {
    let variant = gather_shader_source(source, tap_count, soft);
    LayerBytecode::compile(
        &format!(
            "{source_name}:{tap_count}:{}",
            if soft { "soft" } else { "round" }
        ),
        &variant,
    )
}

fn layer_aware_source(source: &[u8]) -> Vec<u8> {
    let mut variant = b"#define DOF_LAYER_AWARE 1\n".to_vec();
    variant.extend_from_slice(source);
    variant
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
#[path = "depth_of_field/shader_compile_tests.rs"]
mod shader_compile_tests;

fn bind_pipeline_state(device: &Device9Ref<'_>) -> Direct3DResult<()> {
    for sampler in 0..=4 {
        crate::render_state::clear_sampler(device, sampler)?;
    }
    device.clear_vertex_shader()?;
    device.set_fvf(ScreenVertex::FVF)?;
    device.set_stream_source_frequency(0, 1)?;
    device.set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)?;
    device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
    device.set_render_state(D3DRS_ALPHATESTENABLE, 0)?;
    device.set_render_state(D3DRS_ZENABLE, 0)?;
    device.set_render_state(D3DRS_ZWRITEENABLE, 0)?;
    device.set_render_state(D3DRS_STENCILENABLE, 0)?;
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
    device.set_render_state(D3DRS_SRGBWRITEENABLE, 0)?;
    device.set_render_state(D3DRS_COLORWRITEENABLE, COLOR_WRITE_ALL)?;
    device.set_render_state(D3DRS_FOGENABLE, 0)?;
    device.set_render_state(D3DRS_CLIPPLANEENABLE, 0)?;
    device.set_render_state(D3DRS_MULTISAMPLEANTIALIAS, 0)?;
    device.set_render_state(D3DRS_MULTISAMPLEMASK, u32::MAX)?;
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
    // The initial bind clears inherited samplers. Only the soft-filter
    // ping-pong reuses a target previously bound for sampling in this draw.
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

fn layer_filter(layer_aware: bool) -> u32 {
    if layer_aware {
        D3DTEXF_POINT
    } else {
        D3DTEXF_LINEAR
    }
    .0 as u32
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
    protect_viewmodel: bool,
    focus_view: [f32; 4],
    world_map: &DofDepthMap,
    viewmodel_uv: Option<[f32; 4]>,
    world_color_footprint: bool,
    reset_candidate: bool,
) -> Direct3DResult<()> {
    let world = frame_inputs.depth.world_projection;
    let first_person = frame_inputs.depth.first_person_projection;
    let world_camera = world.camera;
    let first_person_camera = first_person.camera;
    let radius_scale = desc.Height as f32 / REFERENCE_HEIGHT;
    let layer_aware = settings.focus_mode == DofFocusMode::Auto;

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
                layer_aware as u8 as f32,
                frame_seconds,
                resume_mix,
                focus_history_valid as u8 as f32,
            ],
            [
                world_camera.near_z,
                world_camera.far_z,
                // CoC opacity is authored at the same reference resolution
                // as the configured radii. c6 holds the actual filter radii.
                settings.near_radius_pixels,
                settings.far_radius_pixels,
            ],
            [
                settings
                    .manual_focus_distance
                    .clamp(world_camera.near_z.max(0.01), world_camera.far_z.max(1.0)),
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
                if settings.near_enabled() {
                    settings.near_radius_pixels * radius_scale
                } else {
                    0.0
                },
                if settings.far_enabled() {
                    settings.far_radius_pixels * radius_scale
                } else {
                    0.0
                },
                settings.softness,
                settings.sky_blur_strength,
            ],
            [
                settings.distant_blur_start,
                settings.distant_blur_end,
                settings.sky_blur_strength.min(SKY_RADIUS_LIMIT),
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
                0.5 / world.sampled_depth_levels(),
                first_person_camera.available_f32(),
            ],
            focus_view,
            [
                first_person_camera.near_z,
                first_person_camera.far_z,
                protect_viewmodel as u8 as f32,
                viewmodel_uv.is_some() as u8 as f32,
            ],
            viewmodel_uv.unwrap_or_default(),
            world_map.uv,
            [
                reset_candidate as u8 as f32,
                0.5 / first_person.sampled_depth_levels(),
                world_color_footprint as u8 as f32,
                0.0,
            ],
            world_map.bounds,
            world_map.lattice,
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
    layers: u32,
    full_coc: EffectTarget,
    prefilter: EffectTarget,
    far: Option<EffectTarget>,
    near: Option<EffectTarget>,
    near_tile_rows: Option<SizedTarget>,
    near_tile: Option<SizedTarget>,
    near_tile_temp: Option<SizedTarget>,
    near_tile_expanded: Option<SizedTarget>,
    near_coc: Option<EffectTarget>,
    focus_a: Option<EffectTarget>,
    focus_b: Option<EffectTarget>,
}

impl DofTargets {
    fn create(
        device: &Device9Ref<'_>,
        full_width: u32,
        full_height: u32,
        scalar_format: D3DFORMAT,
        near: bool,
        far: bool,
        auto: bool,
    ) -> Direct3DResult<Self> {
        let half_width = full_width.div_ceil(HALF_SCALE).max(1);
        let half_height = full_height.div_ceil(HALF_SCALE).max(1);
        let tile_width = full_width.div_ceil(NEAR_TILE_SIZE).max(1);
        let tile_height = full_height.div_ceil(NEAR_TILE_SIZE).max(1);
        // Red preserves the signed radius read by the gathers. Green carries
        // far opacity, so distant blur and optical coverage can compose separately.
        let creation = device.creation_parameters()?;
        let direct3d = device.direct3d()?;
        let mode = direct3d.adapter_display_mode(creation.adapter_ordinal)?;
        let full_coc_format = if direct3d.supports_device_format(
            creation.adapter_ordinal,
            creation.device_type,
            mode.Format,
            D3DUSAGE_RENDERTARGET as u32,
            D3DRTYPE_TEXTURE,
            D3DFMT_G16R16F,
        )? {
            D3DFMT_G16R16F
        } else {
            D3DFMT_A16B16G16R16F
        };
        Ok(Self {
            full_width,
            full_height,
            half_width,
            half_height,
            half_inv_width: 1.0 / half_width as f32,
            half_inv_height: 1.0 / half_height as f32,
            layers: near as u32 | ((far as u32) << 1) | ((auto as u32) << 2),
            full_coc: EffectTarget::create(device, full_width, full_height, full_coc_format)?,
            prefilter: EffectTarget::create(device, half_width, half_height, D3DFMT_A16B16G16R16F)?,
            far: far
                .then(|| {
                    EffectTarget::create(device, half_width, half_height, D3DFMT_A16B16G16R16F)
                })
                .transpose()?,
            near: near
                .then(|| {
                    EffectTarget::create(device, half_width, half_height, D3DFMT_A16B16G16R16F)
                })
                .transpose()?,
            near_tile_rows: near
                .then(|| SizedTarget::create(device, tile_width, full_height, scalar_format))
                .transpose()?,
            near_tile: near
                .then(|| SizedTarget::create(device, tile_width, tile_height, scalar_format))
                .transpose()?,
            near_tile_temp: near
                .then(|| SizedTarget::create(device, tile_width, tile_height, scalar_format))
                .transpose()?,
            near_tile_expanded: near
                .then(|| SizedTarget::create(device, tile_width, tile_height, scalar_format))
                .transpose()?,
            near_coc: near
                .then(|| EffectTarget::create(device, half_width, half_height, scalar_format))
                .transpose()?,
            focus_a: auto
                .then(|| EffectTarget::create(device, FOCUS_WIDTH, 1, D3DFMT_A16B16G16R16F))
                .transpose()?,
            focus_b: auto
                .then(|| EffectTarget::create(device, FOCUS_WIDTH, 1, D3DFMT_A16B16G16R16F))
                .transpose()?,
        })
    }

    fn matches(&self, width: u32, height: u32, near: bool, far: bool, auto: bool) -> bool {
        let layers = near as u32 | ((far as u32) << 1) | ((auto as u32) << 2);
        self.full_width == width && self.full_height == height && self.layers == layers
    }

    fn draw_coc(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        frame_inputs: &FrameInputs,
        focus_texture: Option<&Texture9>,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            &self.full_coc.surface,
            self.full_width,
            self.full_height,
        )?;
        bind_depth_texture(device, 0, &frame_inputs.depth.texture)?;
        bind_depth_texture(device, 1, &frame_inputs.depth.first_person_texture)?;
        if let Some(focus_texture) = focus_texture {
            device.set_texture(2, focus_texture)?;
        }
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
        layer_aware: bool,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            &self.prefilter.surface,
            self.half_width,
            self.half_height,
        )?;
        device.set_texture(0, scene_color)?;
        device.set_texture(1, &self.full_coc.texture)?;
        set_sampler_filter(device, 0, layer_filter(layer_aware))?;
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
        let near_tile_rows = self.near_tile_rows.as_ref().ok_or_else(direct3d_failure)?;
        let near_tile = self.near_tile.as_ref().ok_or_else(direct3d_failure)?;
        let near_tile_temp = self.near_tile_temp.as_ref().ok_or_else(direct3d_failure)?;
        let near_tile_expanded = self
            .near_tile_expanded
            .as_ref()
            .ok_or_else(direct3d_failure)?;
        let near_coc = self.near_coc.as_ref().ok_or_else(direct3d_failure)?;
        let radius_scale = desc.Height as f32 / REFERENCE_HEIGHT;
        let radius = settings.near_radius_pixels * radius_scale;

        let maximum = settings.maximum_near_radius(radius_scale);
        let dilate = settings.focus_mode == DofFocusMode::Manual || maximum > 2.0;
        let reach = (maximum / NEAR_TILE_SIZE as f32).ceil() + 1.0;
        if dilate {
            bind_target(
                device,
                &near_tile_rows.surface,
                near_tile_rows.width,
                near_tile_rows.height,
            )?;
            device.set_texture(0, &self.full_coc.texture)?;
            set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
            device.set_pixel_shader_constant_f(
                9,
                &[[
                    1.0 / desc.Width.max(1) as f32,
                    1.0 / desc.Height.max(1) as f32,
                    near_tile_rows.width as f32,
                    near_tile_rows.height as f32,
                ]],
            )?;
            device.set_pixel_shader_constant_f(10, &[[1.0, 0.0, 0.0, 0.0]])?;
            device.set_pixel_shader(tile_shader)?;
            draw_quad(device, near_tile_rows.width, near_tile_rows.height)?;

            bind_target(
                device,
                &near_tile.surface,
                near_tile.width,
                near_tile.height,
            )?;
            device.set_texture(0, &near_tile_rows.texture)?;
            set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
            device.set_pixel_shader_constant_f(
                9,
                &[[
                    near_tile_rows.inv_width,
                    near_tile_rows.inv_height,
                    near_tile.width as f32,
                    near_tile.height as f32,
                ]],
            )?;
            device.set_pixel_shader_constant_f(10, &[[0.0, 0.0, 0.0, 0.0]])?;
            device.set_pixel_shader(tile_shader)?;
            draw_quad(device, near_tile.width, near_tile.height)?;

            bind_target(
                device,
                &near_tile_temp.surface,
                near_tile_temp.width,
                near_tile_temp.height,
            )?;
            device.set_texture(0, &near_tile.texture)?;
            set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
            device.set_pixel_shader_constant_f(9, &[[near_tile.inv_width, 0.0, radius, reach]])?;
            device.set_pixel_shader(dilate_shader)?;
            draw_quad(device, near_tile_temp.width, near_tile_temp.height)?;

            bind_target(
                device,
                &near_tile_expanded.surface,
                near_tile_expanded.width,
                near_tile_expanded.height,
            )?;
            device.set_texture(0, &near_tile_temp.texture)?;
            set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
            device.set_pixel_shader_constant_f(9, &[[0.0, near_tile.inv_height, radius, reach]])?;
            device.set_pixel_shader(dilate_shader)?;
            draw_quad(device, near_tile_expanded.width, near_tile_expanded.height)?;
        }
        bind_target(device, &near_coc.surface, self.half_width, self.half_height)?;
        device.set_texture(0, &self.full_coc.texture)?;
        if dilate {
            device.set_texture(1, &near_tile_expanded.texture)?;
        }
        set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
        set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
        device.set_pixel_shader_constant_f(
            9,
            &[[
                near_tile.inv_width,
                near_tile.inv_height,
                dilate as u8 as f32,
                0.0,
            ]],
        )?;
        device.set_pixel_shader(smooth_shader)?;
        draw_quad(device, self.half_width, self.half_height)
    }

    fn draw_far_gather(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        layer_aware: bool,
    ) -> Direct3DResult<()> {
        let far = self.far.as_ref().ok_or_else(direct3d_failure)?;
        bind_target(device, &far.surface, self.half_width, self.half_height)?;
        device.set_texture(0, &self.prefilter.texture)?;
        set_sampler_filter(device, 0, layer_filter(layer_aware))?;
        if !layer_aware {
            device.set_texture(1, &self.full_coc.texture)?;
            set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
        }
        bind_target_constants(device, self.half_width, self.half_height)?;
        device.set_pixel_shader(shader)?;
        draw_quad(device, self.half_width, self.half_height)
    }

    fn draw_near_gather(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        scene_color: &Texture9,
    ) -> Direct3DResult<()> {
        let near = self.near.as_ref().ok_or_else(direct3d_failure)?;
        let near_coc = self.near_coc.as_ref().ok_or_else(direct3d_failure)?;
        bind_target(device, &near.surface, self.half_width, self.half_height)?;
        device.set_texture(0, &self.prefilter.texture)?;
        device.set_texture(1, &near_coc.texture)?;
        device.set_texture(2, &self.full_coc.texture)?;
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 1, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 2, D3DTEXF_POINT.0 as u32)?;
        device.set_texture(3, scene_color)?;
        set_sampler_filter(device, 3, D3DTEXF_POINT.0 as u32)?;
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
        layer_aware: bool,
    ) -> Direct3DResult<()> {
        let radius_scale = desc.Height as f32 / REFERENCE_HEIGHT;
        let gather_taps: f32 = match settings.quality {
            DofQuality::Balanced => 12.0,
            DofQuality::High => 24.0,
            DofQuality::Ultra => 36.0,
        };
        if let Some(far) = self.far.as_ref().filter(|_| far_enabled) {
            self.draw_soft_layer_pair(
                device,
                filter_shaders
                    .shader(settings.quality, false)
                    .ok_or_else(direct3d_failure)?,
                &far.texture,
                &far.surface,
                settings.softness,
                settings.far_radius_pixels * radius_scale,
                gather_taps,
                layer_aware,
                None,
            )?;
        }
        if let Some(near) = self.near.as_ref().filter(|_| near_enabled) {
            self.draw_soft_layer_pair(
                device,
                filter_shaders
                    .shader(settings.quality, true)
                    .ok_or_else(direct3d_failure)?,
                &near.texture,
                &near.surface,
                settings.softness,
                settings.near_radius_pixels * radius_scale,
                gather_taps,
                false,
                self.near_coc.as_ref().map(|mask| &mask.texture),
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
        reject_invalid_far: bool,
        near_mask: Option<&Texture9>,
    ) -> Direct3DResult<()> {
        let sample_spacing = radius_pixels.max(0.0) * 0.5 / gather_taps.sqrt();
        let first_spread =
            (0.5 + softness * 0.5 + sample_spacing * (0.15 + softness * 0.25)).clamp(0.5, 64.0);
        let second_spread =
            (0.5 + softness * 0.9 + sample_spacing * (0.2 + softness * 0.4)).clamp(0.5, 64.0);
        let minimum_coc = if reject_invalid_far { 0.0001 } else { -1.0 };
        let filter_data = [radius_pixels, minimum_coc];

        self.draw_soft_layer_pass(
            device,
            shader,
            source,
            &self.prefilter.surface,
            first_spread,
            filter_data,
            near_mask,
        )?;
        self.draw_soft_layer_pass(
            device,
            shader,
            &self.prefilter.texture,
            output,
            second_spread,
            filter_data,
            near_mask,
        )
    }

    fn draw_soft_layer_pass(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        source: &Texture9,
        output: &Surface9,
        spread: f32,
        filter_data: [f32; 2],
        near_mask: Option<&Texture9>,
    ) -> Direct3DResult<()> {
        crate::render_state::clear_sampler(device, 0)?;
        bind_target(device, output, self.half_width, self.half_height)?;
        device.set_texture(0, source)?;
        if let Some(mask) = near_mask {
            device.set_texture(1, mask)?;
            set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
        }
        set_sampler_filter(device, 0, layer_filter(filter_data[1] > 0.0))?;
        device.set_pixel_shader_constant_f(
            9,
            &[[
                self.half_inv_width * spread,
                self.half_inv_height * spread,
                filter_data[0],
                filter_data[1],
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
        layer_aware: bool,
    ) -> Direct3DResult<()> {
        bind_target(device, backbuffer, desc.Width, desc.Height)?;
        device.set_texture(0, scene_color)?;
        if let Some(far) = &self.far {
            device.set_texture(1, &far.texture)?;
        }
        if let Some(near) = &self.near {
            device.set_texture(2, &near.texture)?;
        }
        device.set_texture(3, &self.full_coc.texture)?;
        if let Some(mask) = &self.near_coc {
            device.set_texture(4, &mask.texture)?;
        }
        set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
        set_sampler_filter(device, 1, layer_filter(layer_aware))?;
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

    fn focus_pair(&self, current_is_a: bool) -> Option<(&Texture9, &EffectTarget)> {
        let a = self.focus_a.as_ref()?;
        let b = self.focus_b.as_ref()?;
        Some(if current_is_a {
            (&a.texture, b)
        } else {
            (&b.texture, a)
        })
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
