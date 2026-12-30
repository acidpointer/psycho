//! Coherent nonblocking owner for Fallout New Vegas world-only effects.
//!
//! A render epoch is a transaction spanning pre-alpha depth capture,
//! post-world color capture, atmosphere, and temporal AA. Configuration is
//! consumed through a best-effort mailbox, but physical provider identity is
//! synchronized from the backend atomic on every refresh. This distinction is
//! required for a true live provider handoff: a busy config mailbox may delay
//! visual settings, but it must never run the previous depth producer for one
//! extra epoch. Provider changes invalidate temporal history because snapshots
//! from different producers are not interchangeable.

use core::ffi::c_void;
use std::sync::{
    LazyLock,
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};

use crate::lifecycle::{REQUIRE_DIRECTIONAL_SHADOWS, WORLD_REQUIREMENTS};
use libpsycho::os::windows::directx9::{
    D3DFORMAT, D3DSBT_ALL, D3DSURFACE_DESC, Device9Ref, Direct3DResult, StateBlock9, Surface9,
    Texture9, direct3d_failure,
};
use parking_lot::Mutex;

use crate::{
    backend::{self, DepthAccess, DepthProvider, DepthResolveOutcome, DepthResolveSlot},
    config::{
        DirectionalOcclusionSource, GraphicsMenuConfig, TemporalAaConfig as MenuTemporalAaConfig,
        VolumetricFogConfig, VolumetricLightingConfig,
    },
    effects::{
        atmosphere::{
            AtmosphereAdmission, AtmosphereDrawOutcome, AtmosphereEffect, AtmosphereSettings,
            atmosphere_admission,
        },
        temporal_aa::{TargetDescription, TemporalAaConfig, TemporalAaEffect},
    },
    fnv_local_lights::PublishedEpochAccess,
};

const REQUIRE_WORLD_DEPTH: u32 = 1 << 0;
const REQUIRE_WORLD_COLOR: u32 = 1 << 1;
const REQUIRE_TEMPORAL_AA: u32 = 1 << 2;

const MAX_RUNTIME_LOGS: u32 = 32;
/// Render increments a cached local-light epoch may be reused while the producer
/// or publication owner is busy.
///
/// The documented contract preserves the last complete epoch across a busy
/// mailbox. Rank and mutation are camera-independent, so reusing it for a few
/// increments keeps the visible set stable instead of popping every local
/// volumetric light on a single contention, while the window stays small
/// enough that a moving emitter cannot visibly lag.
const LOCAL_LIGHT_EPOCH_BUSY_GRACE: u32 = 4;
/// Render increments the last complete local-light epoch may be reused while
/// the producer observation is missing or stale.
///
/// This is a gap hold, not a fade: the next complete observation replaces it
/// immediately, and a cell/scene/device change or authoritative empty source
/// still clears it. The window covers a missed common-shadow transaction or a
/// producer lock collision without leaving moving emitters stale for long.
const LOCAL_LIGHT_EPOCH_UNAVAILABLE_GRACE: u32 = 8;

static CONFIG_MAILBOX: LazyLock<Mutex<PublishedConfig>> =
    LazyLock::new(|| Mutex::new(PublishedConfig::default()));
static CONFIG_GENERATION: AtomicU32 = AtomicU32::new(1);
static CONFIG_PUBLISH_PENDING: AtomicBool = AtomicBool::new(false);
static VISUAL_RELEASE_PENDING: AtomicBool = AtomicBool::new(false);

static WORLD_PIPELINE: LazyLock<Mutex<FnvWorldPipelineRuntime>> =
    LazyLock::new(|| Mutex::new(FnvWorldPipelineRuntime::default()));
static PENDING_EPOCH: AtomicU32 = AtomicU32::new(0);
static PENDING_TARGET: AtomicUsize = AtomicUsize::new(0);
static APPLIED_EPOCH: AtomicU32 = AtomicU32::new(0);
static APPLIED_TARGET: AtomicUsize = AtomicUsize::new(0);
static LAST_TRANSMITTANCE: AtomicU32 = AtomicU32::new(0);
static LAST_ESTIMATE_EPOCH: AtomicU32 = AtomicU32::new(0);
static LOCAL_LIGHT_GAP_WARNED: AtomicBool = AtomicBool::new(false);
static PRESENTS: AtomicU32 = AtomicU32::new(0);
static CONFIG_PUBLISH_BUSY: AtomicU32 = AtomicU32::new(0);
static CONFIG_READ_BUSY: AtomicU32 = AtomicU32::new(0);
static JITTER_LOCK_BUSY: AtomicU32 = AtomicU32::new(0);
static PRIMARY_ATTEMPTS: AtomicU32 = AtomicU32::new(0);
static PRE_ALPHA_ATTEMPTS: AtomicU32 = AtomicU32::new(0);
static PRE_ALPHA_ADMISSION_SKIPS: AtomicU32 = AtomicU32::new(0);
static COHERENT_ADMISSION_SKIPS: AtomicU32 = AtomicU32::new(0);
static PRE_ALPHA_LOCK_BUSY: AtomicU32 = AtomicU32::new(0);
static PRIMARY_LOCK_BUSY: AtomicU32 = AtomicU32::new(0);
static DEPTH_LOCK_BUSY: AtomicU32 = AtomicU32::new(0);
static RETRY_ATTEMPTS: AtomicU32 = AtomicU32::new(0);
static RETRY_LOCK_BUSY: AtomicU32 = AtomicU32::new(0);
static RETRY_COMPLETED: AtomicU32 = AtomicU32::new(0);
static APPLIED_FRAMES: AtomicU32 = AtomicU32::new(0);
static COMPLETED_WITHOUT_DRAW: AtomicU32 = AtomicU32::new(0);
static TARGET_REJECTIONS: AtomicU32 = AtomicU32::new(0);
static OUTER_TARGET_MISMATCHES: AtomicU32 = AtomicU32::new(0);
static DEADLINE_MISSES: AtomicU32 = AtomicU32::new(0);
static TRANSACTION_FAILURES: AtomicU32 = AtomicU32::new(0);
static LOCAL_LIGHTS_CLEAR_PENDING: AtomicBool = AtomicBool::new(true);

#[derive(Clone, Copy)]
struct WorldEffectsConfig {
    screen_space_shaders: bool,
    depth_provider: DepthProvider,
    temporal_aa: MenuTemporalAaConfig,
    fog: VolumetricFogConfig,
    lighting: VolumetricLightingConfig,
}

impl Default for WorldEffectsConfig {
    fn default() -> Self {
        Self::from_menu(GraphicsMenuConfig::default())
    }
}

impl WorldEffectsConfig {
    fn from_menu(config: GraphicsMenuConfig) -> Self {
        Self {
            screen_space_shaders: config.screen_space_shaders,
            depth_provider: DepthProvider::from_config(config.depth_provider),
            temporal_aa: config.embedded_effects.temporal_aa,
            fog: config.embedded_effects.volumetric_fog,
            lighting: config.embedded_effects.volumetric_lighting,
        }
    }

    fn update_depth_provider(&mut self, provider: DepthProvider) -> bool {
        if self.depth_provider == provider {
            return false;
        }
        self.depth_provider = provider;
        true
    }

    fn local_lights_enabled(self) -> bool {
        self.screen_space_shaders
            && self.depth_provider.supplies_world_depth()
            && self.atmosphere_settings().requires_local_lights()
    }

    fn atmosphere_settings(self) -> AtmosphereSettings {
        AtmosphereSettings::from_config(self.fog, self.lighting)
    }

    fn temporal_aa_enabled(self) -> bool {
        self.screen_space_shaders
            && self.depth_provider.supplies_world_depth()
            && self.temporal_aa.enabled
    }

    fn requirements(self) -> u32 {
        if !self.screen_space_shaders || !self.depth_provider.supplies_world_depth() {
            return 0;
        }

        let settings = self.atmosphere_settings();
        let mut requirements = 0;
        if self.temporal_aa.enabled || settings.requires_depth() {
            requirements |= REQUIRE_WORLD_DEPTH;
        }
        if settings.requires_world_color() {
            requirements |= REQUIRE_WORLD_COLOR;
        }
        if self.temporal_aa.enabled {
            requirements |= REQUIRE_TEMPORAL_AA;
        }
        if self.lighting.enabled
            && settings.requires_integration()
            && self.lighting.intensity > 0.0
            && self.lighting.shaft_strength > 0.0
            && self.lighting.directional_occlusion == DirectionalOcclusionSource::Cascades
        {
            requirements |= REQUIRE_DIRECTIONAL_SHADOWS;
        }
        requirements
    }

    fn requested(self) -> bool {
        self.requirements() != 0
    }

    #[cfg(test)]
    fn requires_world_depth(self) -> bool {
        self.requirements() & REQUIRE_WORLD_DEPTH != 0
    }

    #[cfg(test)]
    fn requires_world_color(self) -> bool {
        self.requirements() & REQUIRE_WORLD_COLOR != 0
    }
}

#[derive(Clone, Copy)]
struct PublishedConfig {
    generation: u32,
    config: WorldEffectsConfig,
}

impl Default for PublishedConfig {
    fn default() -> Self {
        Self {
            generation: 1,
            config: WorldEffectsConfig::default(),
        }
    }
}

pub(crate) fn publish_config(config: GraphicsMenuConfig) -> bool {
    let Some(mut mailbox) = CONFIG_MAILBOX.try_lock() else {
        CONFIG_PUBLISH_BUSY.fetch_add(1, Ordering::Relaxed);
        CONFIG_PUBLISH_PENDING.store(true, Ordering::Release);
        return false;
    };

    let generation = CONFIG_GENERATION
        .load(Ordering::Relaxed)
        .wrapping_add(1)
        .max(1);
    let world_config = WorldEffectsConfig::from_menu(config);
    *mailbox = PublishedConfig {
        generation,
        config: world_config,
    };
    let requirements = world_config.requirements();
    let previous_requirements = WORLD_REQUIREMENTS.swap(requirements, Ordering::Release);
    if previous_requirements != requirements {
        log::debug!(
            "[FNV WORLD] Requirements updated: world_depth={}, world_color={}, temporal_aa={}, directional_shadows={}",
            requirements & REQUIRE_WORLD_DEPTH != 0,
            requirements & REQUIRE_WORLD_COLOR != 0,
            requirements & REQUIRE_TEMPORAL_AA != 0,
            requirements & REQUIRE_DIRECTIONAL_SHADOWS != 0,
        );
    }
    // No later scene callback is guaranteed once the last requirement
    // disappears. Let the unconditional Present tail release histories,
    // atmosphere targets, and the state block. A later non-empty publication
    // cancels a not-yet-serviced request.
    VISUAL_RELEASE_PENDING.store(requirements == 0, Ordering::Release);
    crate::fnv_local_lights::configure_atmosphere(world_config.local_lights_enabled());
    LOCAL_LIGHTS_CLEAR_PENDING.store(true, Ordering::Release);
    LAST_ESTIMATE_EPOCH.store(0, Ordering::Release);
    CONFIG_GENERATION.store(generation, Ordering::Release);
    CONFIG_PUBLISH_PENDING.store(false, Ordering::Release);
    true
}

pub(crate) fn config_publish_pending() -> bool {
    CONFIG_PUBLISH_PENDING.load(Ordering::Acquire)
}

pub(crate) fn needs_depth(slot: DepthResolveSlot) -> bool {
    match slot {
        DepthResolveSlot::World => {
            WORLD_REQUIREMENTS.load(Ordering::Acquire) & REQUIRE_WORLD_DEPTH != 0
        }
        DepthResolveSlot::FirstPerson => false,
    }
}

pub(crate) fn needs_temporal_aa() -> bool {
    WORLD_REQUIREMENTS.load(Ordering::Acquire) & REQUIRE_TEMPORAL_AA != 0
}

pub(crate) fn needs_atmosphere() -> bool {
    WORLD_REQUIREMENTS.load(Ordering::Acquire) & REQUIRE_WORLD_COLOR != 0
}

/// Return whether an enabled world-owned effect needs native scene boundaries.
///
/// The requirements word covers TAA jitter and the depth/color inputs owned
/// by atmosphere. Reading it avoids treating an enabled global master with no
/// enabled world effects as render-stage work.
pub(crate) fn needs_scene_hooks() -> bool {
    WORLD_REQUIREMENTS.load(Ordering::Acquire) != 0
}

/// Return estimated haze opacity (1 - transmittance) only for the current epoch.
/// This is a frame-wide estimate, not sampled per-pixel atmosphere extinction.
pub(crate) fn atmosphere_visibility() -> Option<f32> {
    (LAST_ESTIMATE_EPOCH.load(Ordering::Acquire) == crate::lifecycle::render_epoch())
        .then(|| 1.0 - f32::from_bits(LAST_TRANSMITTANCE.load(Ordering::Acquire)).clamp(0.0, 1.0))
}

/// Return the current world camera with this epoch's TAA lens shift removed.
///
/// The common shadow hook runs inside the native world renderer, after TAA has
/// temporarily shifted the live projection. Cascades must remove only that
/// shift: restoring the complete pre-world snapshot also restores a stale pose,
/// FOV, and clipping state. The nonblocking read is render-thread safe and
/// introduces no new startup owner; callers fall back to the native camera when
/// TAA is inactive.
pub(crate) fn shadow_generation_camera(
    live_camera: backend::CameraFrame,
) -> Option<backend::CameraFrame> {
    let runtime = WORLD_PIPELINE.try_lock()?;
    runtime.temporal_projection_override.and_then(|projection| {
        projection.shadow_generation_camera(crate::lifecycle::render_epoch(), live_camera)
    })
}

/// Return the exact camera projection which rasterized current world depth.
///
/// TAA restores the live `NiCamera` after world submission, while the depth
/// texture still contains the off-centre rendered projection. A consumer that
/// reads the restored camera reconstructs a different world point and makes a
/// static shadow appear to follow fast camera motion. Target and epoch matching
/// prevent an override from leaking into screenshots or another render target.
pub(crate) fn shadow_depth_camera(
    target_surface: usize,
    target: TargetDescription,
    live_camera: backend::CameraFrame,
) -> Option<backend::CameraFrame> {
    let runtime = WORLD_PIPELINE.try_lock()?;
    runtime.temporal_projection_override.and_then(|projection| {
        projection.shadow_depth_camera(
            crate::lifecycle::render_epoch(),
            target_surface,
            target,
            live_camera,
        )
    })
}

/// Return the depth offset for a world image that actually reached TAA output.
/// The capture identity and epoch keep failed resolves and other views out.
pub(crate) fn resolved_world_depth_jitter(depth: &backend::DepthFrame) -> [f32; 2] {
    let Some(runtime) = WORLD_PIPELINE.try_lock() else {
        return [0.0; 2];
    };
    let Some(camera) = runtime.temporal_projection_override else {
        return [0.0; 2];
    };
    if !runtime.epoch.taa_resolved
        || runtime.epoch.epoch != camera.epoch
        || u64::from(camera.epoch) != depth.capture_epoch
        || camera.target_surface != depth.world_projection.image.color_surface
        || [camera.target.width, camera.target.height]
            != depth.world_projection.image.sampled_extent
    {
        return [0.0; 2];
    }
    let [x, y, ..] =
        crate::effects::temporal_aa::raster_jitter_uv(camera.rendered_camera, camera.output_camera);
    [x, y]
}

pub(crate) unsafe fn begin_temporal_aa_jitter(
    device_ptr: *mut c_void,
    target_surface: usize,
    target: TargetDescription,
) -> Option<backend::WorldCameraJitter> {
    if !needs_temporal_aa() {
        return None;
    }
    let Some(mut runtime) = WORLD_PIPELINE.try_lock() else {
        JITTER_LOCK_BUSY.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    unsafe { runtime.temporal_aa_jitter(device_ptr, target_surface, target) }
}

pub(crate) unsafe fn apply_primary(device_ptr: *mut c_void) {
    if WORLD_REQUIREMENTS.load(Ordering::Acquire) == 0 {
        return;
    }

    let epoch = crate::lifecycle::render_epoch();
    let attempts = PRIMARY_ATTEMPTS.fetch_add(1, Ordering::Relaxed) + 1;
    if attempts == 1 {
        log::debug!(
            "[FNV WORLD] Nonblocking epoch/target transaction active: primary world boundary with one pre-first-person retry"
        );
    }
    let target = current_device_target(device_ptr).unwrap_or(0);
    let Some(mut runtime) = WORLD_PIPELINE.try_lock() else {
        PRIMARY_LOCK_BUSY.fetch_add(1, Ordering::Relaxed);
        if target != 0 {
            publish_pending(epoch, target);
        }
        return;
    };

    if let Err(err) = unsafe { runtime.apply(device_ptr, epoch, target, ApplyOrigin::Primary) } {
        runtime.log_error("primary", &err);
    }
}

/// Lend an already allocated exact-format atmosphere texture to a complete
/// single-sample shadow composite. The lease is local to this render callback.
pub(crate) fn borrow_shadow_color(
    device_ptr: *mut c_void,
    desc: &D3DSURFACE_DESC,
) -> Option<WorldColorCopy> {
    if !needs_atmosphere() {
        return None;
    }
    let runtime = WORLD_PIPELINE.try_lock()?;
    let epoch = crate::lifecycle::render_epoch();
    if runtime.device_ptr != device_ptr as usize
        || (runtime.epoch.epoch == epoch && runtime.epoch.atmosphere_complete)
    {
        return None;
    }
    runtime
        .world_color
        .as_ref()
        .filter(|color| color.matches(desc))
        .cloned()
}

pub(crate) unsafe fn apply_before_alpha(
    device_ptr: *mut c_void,
    target: usize,
    shadowed: Option<&WorldColorCopy>,
) {
    let composed = unsafe { compose_pre_alpha_atmosphere(device_ptr, target, shadowed) };
    if let Some(shadowed) = shadowed
        && !composed
        && let Some(device) = unsafe { Device9Ref::from_raw_void(device_ptr) }
        && let Err(error) = shadowed.commit_if_bound(&device, target)
        && let Some(mut runtime) = WORLD_PIPELINE.try_lock()
    {
        runtime.log_error("shadow_color_commit", &error);
    }
}

unsafe fn compose_pre_alpha_atmosphere(
    device_ptr: *mut c_void,
    target: usize,
    shadowed: Option<&WorldColorCopy>,
) -> bool {
    if !needs_atmosphere() {
        return false;
    }

    let epoch = crate::lifecycle::render_epoch();
    PRE_ALPHA_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    let Some(mut runtime) = WORLD_PIPELINE.try_lock() else {
        PRE_ALPHA_LOCK_BUSY.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    match unsafe { runtime.apply_atmosphere_before_alpha(device_ptr, epoch, target, shadowed) } {
        Ok(composed) => composed,
        Err(error) => {
            runtime.log_error("before_alpha", &error);
            false
        }
    }
}

pub(crate) unsafe fn retry_before_first_person(
    device_ptr: *mut c_void,
    rendered_texture: *mut c_void,
) {
    let epoch = crate::lifecycle::render_epoch();
    if PENDING_EPOCH.load(Ordering::Acquire) != epoch {
        return;
    }
    let pending_target = PENDING_TARGET.load(Ordering::Acquire);
    let Some(rendered_surface) =
        backend::rendered_texture_draw_surface(backend::active_depth_provider(), rendered_texture)
    else {
        return;
    };
    if rendered_surface as usize != pending_target {
        return;
    }
    let Some(current_target) = current_device_target(device_ptr) else {
        return;
    };
    if !retry_target_matches(
        epoch,
        PENDING_EPOCH.load(Ordering::Acquire),
        pending_target,
        rendered_surface as usize,
        current_target,
    ) {
        return;
    }

    RETRY_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    let Some(mut runtime) = WORLD_PIPELINE.try_lock() else {
        RETRY_LOCK_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if let Err(err) = unsafe {
        runtime.apply(
            device_ptr,
            epoch,
            pending_target,
            ApplyOrigin::BeforeFirstPerson,
        )
    } {
        runtime.log_error("before_first_person", &err);
    }
}

fn retry_target_matches(
    epoch: u32,
    pending_epoch: u32,
    pending_target: usize,
    rendered_target: usize,
    current_target: usize,
) -> bool {
    pending_epoch == epoch
        && pending_target != 0
        && rendered_target == pending_target
        && current_target == pending_target
}

pub(crate) fn close_deadline(source_rendered_texture: *mut c_void) {
    let epoch = crate::lifecycle::render_epoch();
    if PENDING_EPOCH.load(Ordering::Acquire) != epoch {
        return;
    }

    let pending_target = PENDING_TARGET.load(Ordering::Acquire);
    let source_target = backend::rendered_texture_draw_surface(
        backend::active_depth_provider(),
        source_rendered_texture,
    )
    .map_or(0, |surface| surface as usize);
    let boundary = if source_target == pending_target {
        "image_space"
    } else {
        OUTER_TARGET_MISMATCHES.fetch_add(1, Ordering::Relaxed);
        "image_space_target_mismatch"
    };
    PENDING_EPOCH.store(0, Ordering::Release);
    PENDING_TARGET.store(0, Ordering::Release);
    record_deadline_miss(epoch, boundary);
}

pub(crate) fn finish_present(epoch: u32) {
    if VISUAL_RELEASE_PENDING.load(Ordering::Acquire)
        && let Some(mut runtime) = WORLD_PIPELINE.try_lock()
    {
        runtime.release_visual_resources();
        VISUAL_RELEASE_PENDING.store(false, Ordering::Release);
    }
    if !crate::fnv_local_lights::atmosphere_capture_enabled()
        && LOCAL_LIGHTS_CLEAR_PENDING.load(Ordering::Acquire)
        && let Some(mut runtime) = WORLD_PIPELINE.try_lock()
    {
        runtime.local_lights = None;
        LOCAL_LIGHTS_CLEAR_PENDING.store(false, Ordering::Release);
    }
    if PENDING_EPOCH.load(Ordering::Acquire) == epoch {
        PENDING_EPOCH.store(0, Ordering::Release);
        PENDING_TARGET.store(0, Ordering::Release);
        record_deadline_miss(epoch, "present");
    }
    let presents = PRESENTS.fetch_add(1, Ordering::Relaxed) + 1;
    if presents % 600 == 0 && log::log_enabled!(log::Level::Debug) {
        // Marker fields are legacy zeros now that OMV never interposes the
        // driver method; external snapshots and physical-copy counters carry
        // the current ownership evidence. Read them only at the existing
        // 600-frame diagnostic cadence when verbose logging is requested.
        let markers = backend::provider_marker_counters();
        let depth_copies = backend::depth_copy_counters();
        let color_copies = crate::graphics_diagnostics::phase_color_copy_counters();
        let primary_attempts = PRIMARY_ATTEMPTS.load(Ordering::Relaxed);
        if !reliability_activity_present(primary_attempts, markers) {
            return;
        }
        log::debug!(
            "[FNV WORLD] Reliability: presents={}, provider={}, depth_hooks={}, d3d_device_vtable={}, draw_hooks={}, legacy_resz_omv={}, legacy_resz_external={}, legacy_resz_suppressed={}, external_snapshots={}, depth_copies=pre_alpha:{}/coherent:{}/first_person:{}/cache_hits:{}, nvapi=register:{}/aliases:{}/alias_fallbacks:{}/stretch_calls:{}/stretch_retries:{}, color_copies=phase_initial:{}/fallback_commit:{}, pre_alpha={}/busy={}/admission_skip={}, coherent_admission_skip={}, primary={}, applied={}, completed_no_draw={}, config_publish_busy={}, config_read_busy={}, jitter_busy={}, primary_busy={}, depth_busy={}, retries={}, retry_busy={}, retry_completed={}, target_rejected={}, outer_target_mismatch={}, deadline_missed={}, failures={}",
            presents,
            backend::active_depth_provider().label(),
            crate::lifecycle::depth_stage_hooks_status_label(),
            "not-installed",
            crate::geometry_dispatch::draw_interposition_status_label(),
            markers.omv_allowed,
            markers.external_allowed,
            markers.external_suppressed,
            markers.external_publications,
            depth_copies.pre_alpha_physical,
            depth_copies.coherent_world_physical,
            depth_copies.first_person_physical,
            depth_copies.exact_cache_hits,
            depth_copies.nvapi_register_calls,
            depth_copies.nvapi_alias_creations,
            depth_copies.nvapi_alias_fallbacks,
            depth_copies.nvapi_stretch_calls,
            depth_copies.nvapi_stretch_retries,
            color_copies.initial,
            color_copies.fallback_commits,
            PRE_ALPHA_ATTEMPTS.load(Ordering::Relaxed),
            PRE_ALPHA_LOCK_BUSY.load(Ordering::Relaxed),
            PRE_ALPHA_ADMISSION_SKIPS.load(Ordering::Relaxed),
            COHERENT_ADMISSION_SKIPS.load(Ordering::Relaxed),
            primary_attempts,
            APPLIED_FRAMES.load(Ordering::Relaxed),
            COMPLETED_WITHOUT_DRAW.load(Ordering::Relaxed),
            CONFIG_PUBLISH_BUSY.load(Ordering::Relaxed),
            CONFIG_READ_BUSY.load(Ordering::Relaxed),
            JITTER_LOCK_BUSY.load(Ordering::Relaxed),
            PRIMARY_LOCK_BUSY.load(Ordering::Relaxed),
            DEPTH_LOCK_BUSY.load(Ordering::Relaxed),
            RETRY_ATTEMPTS.load(Ordering::Relaxed),
            RETRY_LOCK_BUSY.load(Ordering::Relaxed),
            RETRY_COMPLETED.load(Ordering::Relaxed),
            TARGET_REJECTIONS.load(Ordering::Relaxed),
            OUTER_TARGET_MISMATCHES.load(Ordering::Relaxed),
            DEADLINE_MISSES.load(Ordering::Relaxed),
            TRANSACTION_FAILURES.load(Ordering::Relaxed),
        );
    }
}

/// Request release of world-pipeline visual resources at a safe render boundary.
///
/// Menu publication already runs at `Present`, but the world owner is
/// deliberately `try_lock`-only on render callbacks. A busy owner therefore
/// defers teardown to [`finish_present`] instead of blocking the game thread.
pub(crate) fn request_visual_resource_release() {
    VISUAL_RELEASE_PENDING.store(true, Ordering::Release);
    if let Some(mut runtime) = WORLD_PIPELINE.try_lock() {
        runtime.release_visual_resources();
        VISUAL_RELEASE_PENDING.store(false, Ordering::Release);
    }
}

fn reliability_activity_present(
    primary_attempts: u32,
    markers: backend::ProviderMarkerCounters,
) -> bool {
    primary_attempts != 0
        || markers.omv_allowed != 0
        || markers.external_allowed != 0
        || markers.external_suppressed != 0
        || markers.external_publications != 0
}

fn record_deadline_miss(epoch: u32, boundary: &'static str) {
    let misses = DEADLINE_MISSES.fetch_add(1, Ordering::Relaxed) + 1;
    if APPLIED_EPOCH.load(Ordering::Acquire) != epoch && misses <= 8 {
        log::warn!("[FNV WORLD] Effects deadline missed: epoch={epoch}, boundary={boundary}");
    }
}

pub(crate) fn try_release_device_resources_after<F>(device_ptr: *mut c_void, after: F) -> bool
where
    F: FnOnce() -> bool,
{
    let Some(mut runtime) = WORLD_PIPELINE.try_lock() else {
        return false;
    };
    if !after() {
        return false;
    }
    runtime.release_if_device(device_ptr);
    true
}

fn publish_pending(epoch: u32, target: usize) {
    if target == 0 || APPLIED_EPOCH.load(Ordering::Acquire) == epoch {
        return;
    }
    PENDING_TARGET.store(target, Ordering::Release);
    PENDING_EPOCH.store(epoch, Ordering::Release);
}

fn clear_pending(epoch: u32, target: usize) {
    if PENDING_EPOCH.load(Ordering::Acquire) == epoch
        && PENDING_TARGET.load(Ordering::Acquire) == target
    {
        PENDING_EPOCH.store(0, Ordering::Release);
        PENDING_TARGET.store(0, Ordering::Release);
    }
}

fn current_device_target(device_ptr: *mut c_void) -> Option<usize> {
    let device = unsafe { Device9Ref::from_raw_void(device_ptr) }?;
    device
        .render_target(0)
        .ok()
        .map(|surface| surface.as_raw() as usize)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplyOrigin {
    Primary,
    BeforeFirstPerson,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EpochOutcome {
    Pending,
    Applied,
    CompletedWithoutDraw,
    Rejected,
    Failed,
}

struct EpochState {
    epoch: u32,
    target: usize,
    outcome: EpochOutcome,
    atmosphere_complete: bool,
    atmosphere_drew: bool,
    taa_resolved: bool,
}

#[derive(Clone, Copy)]
struct TemporalProjectionOverride {
    epoch: u32,
    target_surface: usize,
    target: TargetDescription,
    rendered_camera: backend::CameraFrame,
    output_camera: backend::CameraFrame,
}

impl TemporalProjectionOverride {
    fn shadow_generation_camera(
        self,
        epoch: u32,
        live_camera: backend::CameraFrame,
    ) -> Option<backend::CameraFrame> {
        if self.epoch != epoch || !live_shadow_camera_is_valid(live_camera) {
            return None;
        }
        // The transaction snapshot owns the exact output lens. A nested
        // effect may change the live camera's lens after world rasterization,
        // while the native transform remains the freshest pose available.
        let mut camera = self.output_camera;
        camera.world_transform = live_camera.world_transform;
        Some(camera)
    }

    fn shadow_depth_camera(
        self,
        epoch: u32,
        target_surface: usize,
        target: TargetDescription,
        live_camera: backend::CameraFrame,
    ) -> Option<backend::CameraFrame> {
        let cameras = self.cameras_for(epoch, target_surface, target)?;
        if !live_shadow_camera_is_valid(live_camera) {
            return None;
        }
        // Depth reconstruction must retain the exact jittered lens which
        // rasterized this surface. Pairing it with the current native pose
        // avoids both a stale pre-world transform and a later effect's lens.
        let mut camera = cameras.rendered;
        camera.world_transform = live_camera.world_transform;
        Some(camera)
    }

    fn cameras_for(
        self,
        epoch: u32,
        target_surface: usize,
        target: TargetDescription,
    ) -> Option<TemporalProjectionCameras> {
        (self.epoch == epoch
            && self.target_surface != 0
            && self.target_surface == target_surface
            && self.target == target)
            .then_some(TemporalProjectionCameras {
                rendered: self.rendered_camera,
                output: self.output_camera,
            })
    }
}

fn live_shadow_camera_is_valid(live_camera: backend::CameraFrame) -> bool {
    live_camera.available
        && live_camera.world_transform.available
        && [
            live_camera.near_z,
            live_camera.far_z,
            live_camera.frustum_left,
            live_camera.frustum_right,
            live_camera.frustum_bottom,
            live_camera.frustum_top,
            live_camera.world_transform.scale,
        ]
        .into_iter()
        .all(f32::is_finite)
        && live_camera
            .world_transform
            .translation
            .into_iter()
            .all(f32::is_finite)
        && live_camera
            .world_transform
            .rotation
            .into_iter()
            .flatten()
            .all(f32::is_finite)
}

#[derive(Clone, Copy)]
struct TemporalProjectionCameras {
    rendered: backend::CameraFrame,
    output: backend::CameraFrame,
}

fn record_pre_alpha_outcome(epoch: &mut EpochState, outcome: AtmosphereDrawOutcome) {
    let drew = outcome.drew();
    epoch.atmosphere_complete = outcome.completes_pre_alpha();
    epoch.atmosphere_drew = drew;
}

impl Default for EpochState {
    fn default() -> Self {
        Self {
            epoch: 0,
            target: 0,
            outcome: EpochOutcome::CompletedWithoutDraw,
            atmosphere_complete: false,
            atmosphere_drew: false,
            taa_resolved: false,
        }
    }
}

#[derive(Default)]
struct FnvWorldPipelineRuntime {
    device_ptr: usize,
    config_generation: u32,
    samples: crate::config::Msaa,
    config: WorldEffectsConfig,
    epoch: EpochState,
    frame_index: u64,
    temporal_aa: Option<TemporalAaEffect>,
    temporal_aa_creation_failed: bool,
    temporal_projection_override: Option<TemporalProjectionOverride>,
    atmosphere: Option<AtmosphereEffect>,
    atmosphere_creation_failed: bool,
    local_lights: Option<crate::fnv_local_lights::LocalLightEpoch>,
    world_color: Option<WorldColorCopy>,
    state_block: Option<StateBlock9>,
    runtime_logs: u32,
}

impl FnvWorldPipelineRuntime {
    unsafe fn apply_atmosphere_before_alpha(
        &mut self,
        device_ptr: *mut c_void,
        epoch: u32,
        target: usize,
        shadowed: Option<&WorldColorCopy>,
    ) -> Direct3DResult<bool> {
        self.refresh_config();
        self.begin_epoch(epoch);
        let settings = self.config.atmosphere_settings();
        if !settings.requires_world_color() || self.epoch.atmosphere_complete {
            return Ok(false);
        }
        if target == 0 || current_device_target(device_ptr) != Some(target) {
            return Ok(false);
        }
        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Ok(false);
        };
        self.ensure_device(device_ptr);
        let world_target = device.render_target(0)?;
        if world_target.as_raw() as usize != target {
            return Ok(false);
        }
        let desc = world_target.desc()?;
        if desc.Width == 0 || desc.Height == 0 {
            return Ok(false);
        }
        let admission_frame = backend::atmosphere_frame_before_depth(
            self.config.depth_provider,
            &desc,
            settings.max_distance,
            epoch,
        );
        let (local_ready, local_unknown) = self.refresh_local_lights(
            settings,
            admission_frame.camera,
            device.as_raw() as usize,
            epoch,
        );
        if atmosphere_admission(admission_frame, settings, local_ready, local_unknown)
            == AtmosphereAdmission::NoVisibleContribution
        {
            PRE_ALPHA_ADMISSION_SKIPS.fetch_add(1, Ordering::Relaxed);
            record_pre_alpha_outcome(
                &mut self.epoch,
                AtmosphereDrawOutcome::NoVisibleContribution,
            );
            return Ok(false);
        }
        // Shader preparation is process-owned and may still be queued behind
        // another effect family. Create device objects before resolving depth;
        // an unavailable consumer must not generate hidden provider traffic.
        if !self.ensure_atmosphere(&device)? {
            return Ok(false);
        }
        let projection_override = self
            .temporal_projection_override
            .and_then(|projection| {
                projection.cameras_for(epoch, target, TargetDescription::from(&desc))
            })
            .map(|projection| projection.rendered);
        let depth = match unsafe {
            backend::resolve_scene_depth(
                self.config.depth_provider,
                device_ptr,
                None,
                DepthResolveSlot::World,
                backend::DepthResolveStage::PreAlphaWorld,
                projection_override,
                "FNV atmosphere before alpha coverage",
                epoch,
            )
        } {
            DepthResolveOutcome::Busy => {
                DEPTH_LOCK_BUSY.fetch_add(1, Ordering::Relaxed);
                return Ok(false);
            }
            DepthResolveOutcome::Rejected => return Ok(false),
            DepthResolveOutcome::Resolved { depth, underwater } => (depth, underwater),
        };

        let outcome = self.draw_atmosphere(
            &device,
            &world_target,
            &desc,
            depth,
            settings,
            true,
            epoch,
            shadowed,
        )?;
        record_pre_alpha_outcome(&mut self.epoch, outcome);
        Ok(outcome.drew())
    }

    unsafe fn temporal_aa_jitter(
        &mut self,
        device_ptr: *mut c_void,
        target_surface: usize,
        target: TargetDescription,
    ) -> Option<backend::WorldCameraJitter> {
        self.temporal_projection_override = None;
        self.refresh_config();
        if target_surface == 0
            || !self.config.temporal_aa_enabled()
            || self.temporal_aa_creation_failed
        {
            return None;
        }
        let device = unsafe { Device9Ref::from_raw_void(device_ptr) }?;
        self.ensure_device(device_ptr);
        if self.temporal_aa.is_none() {
            match TemporalAaEffect::create(&device) {
                Ok(Some(effect)) => {
                    self.temporal_aa = Some(effect);
                    log::info!("[TAA] World temporal resolve initialized");
                }
                Ok(None) => return None,
                Err(err) => {
                    self.temporal_aa_creation_failed = true;
                    self.log_error("jitter_init", &err);
                    return None;
                }
            }
        }

        let epoch = crate::lifecycle::render_epoch();
        let depth_epoch = match backend::try_temporal_depth_epoch(
            self.config.depth_provider,
            device_ptr,
            target.width,
            target.height,
            epoch,
        ) {
            DepthAccess::Ready(Some(epoch)) => epoch,
            DepthAccess::Ready(None) | DepthAccess::Busy => return None,
        };
        let camera = backend::fnv_world_camera_frame(target.width, target.height)?;
        if !self
            .temporal_aa
            .as_ref()
            .is_some_and(|effect| effect.can_jitter(camera, depth_epoch, target))
        {
            return None;
        }

        let config = TemporalAaConfig::from_config(self.config.temporal_aa);
        let jitter_pixels =
            temporal_jitter_pixels(self.frame_index.wrapping_add(1), config.jitter_scale());
        let camera_jitter = unsafe {
            backend::jitter_fnv_world_camera(jitter_pixels, target.width, target.height)?
        };
        // The live camera is restored before a nonblocking retry. Retain both
        // the projection that sampled depth and the fixed output projection:
        // reconstruction needs the former, while temporal motion must exclude
        // Halton jitter so a still camera remains a null motion vector.
        self.temporal_projection_override = Some(TemporalProjectionOverride {
            epoch,
            target_surface,
            target,
            rendered_camera: camera_jitter.projection(),
            output_camera: camera_jitter.unjittered_projection(),
        });
        Some(camera_jitter)
    }

    unsafe fn apply(
        &mut self,
        device_ptr: *mut c_void,
        epoch: u32,
        target: usize,
        origin: ApplyOrigin,
    ) -> Direct3DResult<()> {
        self.refresh_config();
        self.begin_epoch(epoch);
        if !self.config.requested() {
            self.epoch.outcome = EpochOutcome::CompletedWithoutDraw;
            clear_pending(epoch, target);
            return Ok(());
        }
        if target == 0 || current_device_target(device_ptr) != Some(target) {
            self.epoch.outcome = EpochOutcome::Rejected;
            TARGET_REJECTIONS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if APPLIED_EPOCH.load(Ordering::Acquire) == epoch
            && APPLIED_TARGET.load(Ordering::Acquire) == target
        {
            self.epoch.outcome = EpochOutcome::Applied;
            clear_pending(epoch, target);
            return Ok(());
        }

        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            self.epoch.outcome = EpochOutcome::Rejected;
            return Ok(());
        };
        self.ensure_device(device_ptr);
        let world_target = device.render_target(0)?;
        if world_target.as_raw() as usize != target {
            self.epoch.outcome = EpochOutcome::Rejected;
            TARGET_REJECTIONS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let desc = world_target.desc()?;
        if desc.Width == 0 || desc.Height == 0 {
            self.epoch.outcome = EpochOutcome::Rejected;
            return Ok(());
        }
        let temporal_projection = self.temporal_projection_override.and_then(|projection| {
            projection.cameras_for(epoch, target, TargetDescription::from(&desc))
        });
        let projection_override = temporal_projection.map(|projection| projection.rendered);

        let settings = self.config.atmosphere_settings();
        let mut atmosphere_remaining =
            settings.requires_world_color() && !self.epoch.atmosphere_complete;
        if atmosphere_remaining {
            let admission_frame = backend::atmosphere_frame_before_depth(
                self.config.depth_provider,
                &desc,
                settings.max_distance,
                epoch,
            );
            let (local_ready, local_unknown) = self.refresh_local_lights(
                settings,
                admission_frame.camera,
                device.as_raw() as usize,
                epoch,
            );
            if atmosphere_admission(admission_frame, settings, local_ready, local_unknown)
                == AtmosphereAdmission::NoVisibleContribution
            {
                COHERENT_ADMISSION_SKIPS.fetch_add(1, Ordering::Relaxed);
                self.epoch.atmosphere_complete = true;
                self.epoch.atmosphere_drew = false;
                atmosphere_remaining = false;
            }
        }
        if atmosphere_remaining && !self.ensure_atmosphere(&device)? {
            atmosphere_remaining = false;
        }
        let temporal_aa_remaining = if self.config.temporal_aa_enabled() {
            self.ensure_temporal_aa(&device)?;
            self.temporal_aa.is_some()
        } else {
            false
        };
        if !temporal_aa_remaining && !atmosphere_remaining {
            return self.finish_epoch(epoch, target, origin, self.epoch.atmosphere_drew);
        }

        let depth = match unsafe {
            backend::resolve_scene_depth(
                self.config.depth_provider,
                device_ptr,
                None,
                DepthResolveSlot::World,
                backend::DepthResolveStage::CoherentWorld,
                projection_override,
                match origin {
                    ApplyOrigin::Primary => "FNV coherent world transaction",
                    ApplyOrigin::BeforeFirstPerson => "FNV world transaction retry",
                },
                epoch,
            )
        } {
            DepthResolveOutcome::Busy => {
                self.epoch.outcome = EpochOutcome::Pending;
                DEPTH_LOCK_BUSY.fetch_add(1, Ordering::Relaxed);
                publish_pending(epoch, target);
                return Ok(());
            }
            DepthResolveOutcome::Rejected => {
                self.epoch.outcome = EpochOutcome::Rejected;
                clear_pending(epoch, target);
                return Ok(());
            }
            DepthResolveOutcome::Resolved { depth, underwater } => (depth, underwater),
        };

        let mut drew = self.epoch.atmosphere_drew;
        if temporal_aa_remaining {
            self.ensure_state_block(&device)?;
            let attachments = RenderAttachments::capture(&device, world_target.clone())?;
            let state_block = self
                .state_block
                .as_ref()
                .ok_or_else(|| runtime_error("missing TAA state block"))?;
            crate::render_state::capture_state_block(state_block)?;
            let mut taa_resolved = false;
            let mut result = self.temporal_aa.as_mut().map_or(Ok(()), |effect| {
                let output_camera = temporal_projection
                    .map_or(depth.0.world_projection.camera, |projection| {
                        projection.output
                    });
                let _gpu = crate::graphics_diagnostics::gpu_span(
                    &device,
                    crate::graphics_diagnostics::GpuPass::TemporalAa,
                );
                taa_resolved = effect.draw(
                    &device,
                    &world_target,
                    &desc,
                    depth.0,
                    output_camera,
                    TemporalAaConfig::from_config(self.config.temporal_aa),
                )?;
                Ok(())
            });
            keep_first_error(&mut result, attachments.restore(&device));
            keep_first_error(
                &mut result,
                crate::render_state::apply_state_block(state_block),
            );
            result?;
            self.epoch.taa_resolved = taa_resolved;
            drew |= taa_resolved;
        }

        if atmosphere_remaining {
            let taa_alpha_ready = !self.config.temporal_aa_enabled()
                || self.temporal_aa.as_ref().is_some_and(|effect| {
                    effect.alpha_preserving_history_ready(TargetDescription::from(&desc))
                });
            let outcome = self.draw_atmosphere(
                &device,
                &world_target,
                &desc,
                depth,
                settings,
                taa_alpha_ready,
                epoch,
                None,
            )?;
            self.epoch.atmosphere_complete = true;
            self.epoch.atmosphere_drew = outcome.drew();
            drew |= outcome.drew();
        }

        self.finish_epoch(epoch, target, origin, drew)
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_atmosphere(
        &mut self,
        device: &Device9Ref<'_>,
        world_target: &Surface9,
        desc: &D3DSURFACE_DESC,
        depth: (backend::DepthFrame, backend::UnderwaterFrame),
        settings: AtmosphereSettings,
        taa_alpha_ready: bool,
        epoch: u32,
        shadowed: Option<&WorldColorCopy>,
    ) -> Direct3DResult<AtmosphereDrawOutcome> {
        // Bytecode readiness must precede the color copy. During first-run
        // background preparation there is no shader that can consume the
        // copy, so paying its full-resolution bandwidth would be hidden work.
        if !self.ensure_atmosphere(device)? {
            return Ok(AtmosphereDrawOutcome::Skipped);
        }
        let _gpu = crate::graphics_diagnostics::gpu_span(
            device,
            crate::graphics_diagnostics::GpuPass::Atmosphere,
        );
        self.ensure_atmosphere_color(device, world_target, desc, shadowed)?;
        self.ensure_state_block(device)?;
        let frame = backend::atmosphere_frame_from_depth(
            self.config.depth_provider,
            desc,
            settings.max_distance,
            depth.0,
            depth.1,
        );
        let attachments = RenderAttachments::capture(device, world_target.clone())?;
        let state_block = self
            .state_block
            .as_ref()
            .ok_or_else(|| runtime_error("missing atmosphere state block"))?;
        crate::render_state::capture_state_block(state_block)?;
        let world_color = shadowed
            .or(self.world_color.as_ref())
            .map(WorldColorCopy::texture);
        let mut result =
            self.atmosphere
                .as_mut()
                .map_or(Ok(AtmosphereDrawOutcome::Skipped), |effect| {
                    effect.draw(
                        device,
                        world_target,
                        desc,
                        frame,
                        world_color,
                        settings,
                        self.config.temporal_aa_enabled(),
                        taa_alpha_ready,
                        self.local_lights.as_ref(),
                    )
                });
        let mut restore = attachments.restore(device);
        keep_first_error(
            &mut restore,
            crate::render_state::apply_state_block(state_block),
        );
        if result.is_ok() && restore.is_err() {
            result = restore.map(|_| AtmosphereDrawOutcome::Skipped);
        }
        let outcome = result?;
        if outcome.drew() {
            LAST_TRANSMITTANCE.store(
                settings.estimated_horizontal_transmittance(frame).to_bits(),
                Ordering::Release,
            );
            LAST_ESTIMATE_EPOCH.store(epoch, Ordering::Release);
        }
        Ok(outcome)
    }

    /// Refresh the local-light inventory for atmosphere admission.
    ///
    /// The scalar scene-light producer is authoritative. Optional shadow maps
    /// are identity-matched enrichment inside that publication and therefore
    /// cannot replace its inventory, range, or menu ownership. A busy mailbox
    /// reports `unknown=true` so admission conservatively keeps the transaction.
    fn refresh_local_lights(
        &mut self,
        settings: AtmosphereSettings,
        camera: crate::backend::CameraFrame,
        device_identity: usize,
        render_epoch: u32,
    ) -> (bool, bool) {
        if !settings.requires_local_lights() {
            self.local_lights = None;
            return (false, false);
        }

        let previous_count = self
            .local_lights
            .as_ref()
            .map_or(0, crate::fnv_local_lights::LocalLightEpoch::light_count);
        let device_generation = crate::lifecycle::d3d_device_generation();
        let access = unsafe {
            crate::fnv_local_lights::try_build_atmosphere_epoch(
                &mut self.local_lights,
                camera,
                device_identity,
                device_generation,
                render_epoch,
                crate::effects::shadows::local_light_scene_identity,
                crate::effects::shadows::volumetric_point_lights,
            )
        };
        let current = self.local_lights.as_ref().is_some_and(|epoch| {
            local_epoch_retained(
                epoch.device_identity == device_identity
                    && epoch.device_generation == device_generation,
                render_epoch.wrapping_sub(epoch.render_epoch),
                access,
            )
        });
        if !current {
            self.local_lights = None;
        }
        let ready = self
            .local_lights
            .as_ref()
            .is_some_and(|epoch| epoch.light_count() != 0);
        if !ready && previous_count != 0 && !LOCAL_LIGHT_GAP_WARNED.swap(true, Ordering::Relaxed) {
            log::warn!(
                "[ATMOSPHERE LOCAL] Local-light visibility dropped: access={access:?}, previous_lights={previous_count}, epoch={render_epoch}; a transient source gap is held for up to {LOCAL_LIGHT_EPOCH_UNAVAILABLE_GRACE} render increments"
            );
        } else if ready {
            LOCAL_LIGHT_GAP_WARNED.store(false, Ordering::Relaxed);
        }
        let unknown = matches!(
            access,
            PublishedEpochAccess::Busy | PublishedEpochAccess::Unavailable
        ) && !current;
        (ready, unknown)
    }

    fn finish_epoch(
        &mut self,
        epoch: u32,
        target: usize,
        origin: ApplyOrigin,
        drew: bool,
    ) -> Direct3DResult<()> {
        self.epoch.target = target;
        self.epoch.outcome = if drew {
            APPLIED_FRAMES.fetch_add(1, Ordering::Relaxed);
            EpochOutcome::Applied
        } else {
            COMPLETED_WITHOUT_DRAW.fetch_add(1, Ordering::Relaxed);
            EpochOutcome::CompletedWithoutDraw
        };
        if origin == ApplyOrigin::BeforeFirstPerson {
            RETRY_COMPLETED.fetch_add(1, Ordering::Relaxed);
        }
        APPLIED_TARGET.store(target, Ordering::Release);
        APPLIED_EPOCH.store(epoch, Ordering::Release);
        clear_pending(epoch, target);
        Ok(())
    }

    fn begin_epoch(&mut self, epoch: u32) {
        if self.epoch.epoch == epoch {
            return;
        }
        self.epoch = EpochState {
            epoch,
            target: 0,
            outcome: EpochOutcome::Pending,
            atmosphere_complete: false,
            atmosphere_drew: false,
            taa_resolved: false,
        };
        self.frame_index = self.frame_index.wrapping_add(1);
    }

    fn refresh_config(&mut self) {
        let generation = CONFIG_GENERATION.load(Ordering::Acquire);
        if self.config_generation != generation {
            if let Some(published) = CONFIG_MAILBOX.try_lock() {
                if published.generation == generation {
                    self.config = published.config;
                    self.config_generation = generation;
                }
            } else {
                CONFIG_READ_BUSY.fetch_add(1, Ordering::Relaxed);
            }
        }

        // Physical provider ownership is published independently from the
        // best-effort config mailbox. Synchronize it even if a menu-time
        // mailbox publication was busy, otherwise one render epoch could
        // execute the old producer after a successful live switch.
        let active_provider = backend::active_depth_provider();
        self.synchronize_depth_provider(active_provider);

        // Once TAA leaves the requirement set there may be no later world
        // callback on which to discover the change. Release both full-size
        // histories while consuming the config generation so "TAA off" is a
        // resource transition, not merely a dispatch branch.
        if !self.config.temporal_aa_enabled() {
            self.temporal_aa = None;
            self.temporal_aa_creation_failed = false;
            self.temporal_projection_override = None;
        }
    }

    fn synchronize_depth_provider(&mut self, active_provider: DepthProvider) {
        let samples = backend::active_msaa();
        if !self.config.update_depth_provider(active_provider) && self.samples == samples {
            return;
        }
        // A new provider or coverage pattern invalidates the previous
        // world reconstruction before the next jitter decision.
        self.samples = samples;
        self.temporal_projection_override = None;
        if let Some(temporal_aa) = self.temporal_aa.as_mut() {
            temporal_aa.invalidate_history();
        }
        self.epoch = EpochState::default();
    }

    fn ensure_device(&mut self, device_ptr: *mut c_void) {
        if self.device_ptr != 0 && self.device_ptr != device_ptr as usize {
            self.release();
        }
        self.device_ptr = device_ptr as usize;
    }

    fn ensure_temporal_aa(&mut self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        if self.temporal_aa.is_some() || self.temporal_aa_creation_failed {
            return Ok(());
        }
        match TemporalAaEffect::create(device) {
            Ok(Some(effect)) => {
                self.temporal_aa = Some(effect);
                log::info!("[TAA] World temporal resolve initialized");
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(err) => {
                self.temporal_aa_creation_failed = true;
                Err(err)
            }
        }
    }

    fn ensure_atmosphere(&mut self, device: &Device9Ref<'_>) -> Direct3DResult<bool> {
        if self.atmosphere.is_some() || self.atmosphere_creation_failed {
            return Ok(self.atmosphere.is_some());
        }
        match AtmosphereEffect::create(device) {
            Ok(Some(effect)) => {
                self.atmosphere = Some(effect);
                log::info!("[ATMOSPHERE] Strict-FP16 world pipeline initialized");
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(err) => {
                self.atmosphere_creation_failed = true;
                Err(err)
            }
        }
    }

    fn ensure_state_block(&mut self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        if self.state_block.is_none() {
            self.state_block = Some(device.create_state_block(D3DSBT_ALL)?);
        }
        Ok(())
    }

    fn ensure_atmosphere_color(
        &mut self,
        device: &Device9Ref<'_>,
        world_target: &Surface9,
        desc: &D3DSURFACE_DESC,
        shadowed: Option<&WorldColorCopy>,
    ) -> Direct3DResult<()> {
        if shadowed.is_some() {
            return Ok(());
        }
        let needs_copy = self
            .world_color
            .as_ref()
            .is_none_or(|copy| !copy.matches(desc));
        if needs_copy {
            self.world_color = Some(WorldColorCopy::create(device, desc)?);
        }
        let copy = self
            .world_color
            .as_ref()
            .ok_or_else(|| runtime_error("missing world-color copy"))?;
        copy.capture(device, world_target)
    }

    fn release_if_device(&mut self, device_ptr: *mut c_void) {
        if self.device_ptr == 0 || self.device_ptr == device_ptr as usize {
            self.release();
        }
    }

    fn release(&mut self) {
        self.device_ptr = 0;
        self.release_visual_resources();
    }

    fn release_visual_resources(&mut self) {
        self.temporal_aa = None;
        self.temporal_aa_creation_failed = false;
        self.temporal_projection_override = None;
        self.atmosphere = None;
        self.atmosphere_creation_failed = false;
        self.local_lights = None;
        self.world_color = None;
        self.state_block = None;
        self.epoch = EpochState::default();
    }

    fn log_error(&mut self, phase: &'static str, err: &impl core::fmt::Display) {
        self.epoch.outcome = EpochOutcome::Failed;
        TRANSACTION_FAILURES.fetch_add(1, Ordering::Relaxed);
        if self.runtime_logs < MAX_RUNTIME_LOGS {
            log::warn!("[FNV WORLD] {phase} transaction failed: {err}");
            self.runtime_logs += 1;
        }
    }
}

/// Exact-format scene texture reused by atmosphere and complete shadow draws.
#[derive(Clone)]
pub(crate) struct WorldColorCopy {
    width: u32,
    height: u32,
    format: D3DFORMAT,
    texture: Texture9,
    surface: Surface9,
}

impl WorldColorCopy {
    /// Surface written by the shadow compositor before atmosphere samples it.
    pub(crate) fn surface(&self) -> &Surface9 {
        &self.surface
    }

    fn commit_if_bound(&self, device: &Device9Ref<'_>, target: usize) -> Direct3DResult<()> {
        let native = device.render_target(0)?;
        if native.as_raw() as usize == target {
            let _gpu = crate::graphics_diagnostics::gpu_span(
                device,
                crate::graphics_diagnostics::GpuPass::ShadowComposite,
            );
            crate::render_state::copy_exact_color_surface(device, &self.surface, &native)?;
        }
        Ok(())
    }

    fn capture(&self, device: &Device9Ref<'_>, source: &Surface9) -> Direct3DResult<()> {
        crate::render_state::copy_exact_color_surface(device, source, &self.surface)
    }

    fn texture(&self) -> &Texture9 {
        &self.texture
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

struct RenderAttachments {
    target0: Surface9,
    target1: Option<Surface9>,
    target2: Option<Surface9>,
    target3: Option<Surface9>,
    depth: Option<Surface9>,
}

impl RenderAttachments {
    fn capture(device: &Device9Ref<'_>, target0: Surface9) -> Direct3DResult<Self> {
        Ok(Self {
            target0,
            target1: device.optional_render_target(1)?,
            target2: device.optional_render_target(2)?,
            target3: device.optional_render_target(3)?,
            depth: device.depth_stencil_surface()?,
        })
    }

    fn restore(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let mut result = device.set_depth_stencil_surface(None);
        for index in 1..=3 {
            keep_first_error(&mut result, device.clear_render_target(index));
        }
        keep_first_error(&mut result, device.set_render_target(0, &self.target0));
        keep_first_error(
            &mut result,
            restore_target(device, 1, self.target1.as_ref()),
        );
        keep_first_error(
            &mut result,
            restore_target(device, 2, self.target2.as_ref()),
        );
        keep_first_error(
            &mut result,
            restore_target(device, 3, self.target3.as_ref()),
        );
        keep_first_error(
            &mut result,
            device.set_depth_stencil_surface(self.depth.as_ref()),
        );
        result
    }
}

fn restore_target(
    device: &Device9Ref<'_>,
    index: u32,
    target: Option<&Surface9>,
) -> Direct3DResult<()> {
    match target {
        Some(target) => device.set_render_target(index, target),
        None => device.clear_render_target(index),
    }
}

fn keep_first_error(result: &mut Direct3DResult<()>, next: Direct3DResult<()>) {
    if result.is_ok() && next.is_err() {
        *result = next;
    }
}

/// Whether the cached local-light epoch may still be used for this frame.
///
/// `epoch_age` is the render-increment distance from the cached publication.
/// A normal read accepts only the producer epoch or its immediate successor;
/// a busy producer/publication owner preserves the last complete epoch for a
/// bounded window so a single contention does not pop every visible light.
fn local_epoch_retained(
    device_matches: bool,
    epoch_age: u32,
    access: PublishedEpochAccess,
) -> bool {
    if !device_matches {
        return false;
    }
    if epoch_age <= 1 {
        return true;
    }
    // A busy producer or publication owner preserves the last complete epoch
    // for a bounded window. A missing/stale producer observation gets a slightly
    // wider hold so one missed transaction cannot blank every volume. A
    // genuinely empty or identity-rejected epoch still clears immediately.
    match access {
        PublishedEpochAccess::Busy => epoch_age <= LOCAL_LIGHT_EPOCH_BUSY_GRACE,
        PublishedEpochAccess::Unavailable => epoch_age <= LOCAL_LIGHT_EPOCH_UNAVAILABLE_GRACE,
        PublishedEpochAccess::Ready | PublishedEpochAccess::Empty => false,
    }
}

fn runtime_error(message: &'static str) -> libpsycho::os::windows::directx9::Direct3DError {
    log::warn!("[FNV WORLD] {message}");
    direct3d_failure()
}

/// Projection-jitter offset in pixel units for one temporal sample index.
///
/// The `R2` low-discrepancy sequence (the two-dimensional generalized golden
/// ratio) gives near-uniform subpixel coverage at every prefix length, unlike
/// the early clumping of an unscrambled `Halton(2,3)`, so a short retained
/// history still decorrelates far-field aliasing. The index is a `u64` frame
/// counter, so the multiply runs in `f64` to keep the fractional part exact.
pub(crate) fn temporal_jitter_pixels(sample_index: u64, scale: f32) -> [f32; 2] {
    const R2_X: f64 = 0.754_877_666_246_692_7;
    const R2_Y: f64 = 0.569_840_290_998_053_2;
    let index = sample_index as f64;
    let scale = if scale.is_finite() {
        scale.clamp(0.0, 1.5)
    } else {
        0.0
    };
    [
        ((index * R2_X).fract() as f32 - 0.5) * scale,
        ((index * R2_Y).fract() as f32 - 0.5) * scale,
    ]
}

#[cfg(test)]
mod tests;
