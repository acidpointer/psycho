//! Coherent capture of Fallout New Vegas scene-wide local lights.
//!
//! The engine's native shadow prefix at `0x00871290` is a receiver-bearing
//! thiscall reached by three proven direct callers. OMV chains each caller's
//! current predecessor independently, so another plugin can own one route
//! without being overwritten. Small x86 ABI bridges preserve `ECX` and the
//! caller frame while encoding the main/special/screenshot branch statically.
//! Exclusive native replacement remains available only while the shared
//! implementation retains its exact vanilla prologue; cooperative scalar
//! observation still surrounds a changed predecessor.
//!
//! One bounded manager traversal copies an immutable source-light frame. Native
//! shadows, volumetric atmosphere, and terrain PBR select independently from
//! that frame; no consumer inherits another consumer's switch, distance, rank,
//! or budget. Directional sun remains outside this local-light producer.
//!
//! Completed native and OMV shadow textures are optional identity-matched
//! enrichment. Published consumers borrow retained COM identity directly. No
//! later sampler bind walks `BSRenderedTexture -> NiTexture -> NiDX9TextureData`,
//! performs `VirtualQuery`, or asks D3D9 for the resource description again.
//!
//! Terrain consumes scalar data through a post-Deferred render snapshot. The
//! first geometry for a publication version copies the coherent atomic epoch;
//! later geometries borrow ordinary POD from a nonblocking fixed-capacity
//! owner. This prevents up to 64 records from being reconstructed atomically
//! for every terrain draw while preserving the producer's lock-free mailbox.

mod capture;
pub(crate) use capture::capture_scene_light_frame;
#[cfg(test)]
use capture::{
    build_epoch, capture_scene_light_chain, capture_terrain_scene_light, insert_ranked_light,
    insert_ranked_terrain_light, read_matrix4_unchecked, scene_scan_capacity,
    terrain_light_is_eligible, valid_light_scalars,
};
use capture::{
    build_scene_epoch, build_shadow_resource_epoch, capture_requested, capture_shadow,
    clear_terrain_publication, diagnostics_active, load_terrain_publication_light,
    log_capture_error, publish_terrain_lights, record_diagnostic, select_atmosphere_lights,
    select_terrain_lights, shadow_capture_requested, terrain_epoch_is_current,
};
#[cfg(test)]
pub(crate) use capture::{
    common_source_epoch_for_shader_behavior, scene_light_score, shadow_point_epoch_for_consumer,
    source_epoch_for_shader_behavior, source_lights_epoch_for_shader_behavior,
};

use core::{
    ffi::c_void,
    mem::{align_of, size_of, transmute},
};
use std::sync::{
    LazyLock,
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};

use libpsycho::os::windows::{
    directx9::{
        BaseTexture9, D3DFMT_A8R8G8B8, D3DFMT_R32F, D3DFORMAT, D3DPOOL_DEFAULT, D3DRTYPE_TEXTURE,
        Texture9, USAGE_RENDER_TARGET, raw_texture_2d_description,
    },
    hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
    memory::{validate_memory_range, validate_memory_range_for_epoch},
};
use parking_lot::Mutex;

const WORLD_LIGHT_EPOCH_ADDR: usize = 0x0087_1290;
const WORLD_LIGHT_VARIANT_A_CALL_ADDR: usize = 0x0087_0851;
const WORLD_LIGHT_VARIANT_B_CALL_ADDR: usize = 0x0087_0A74;
const WORLD_LIGHT_VARIANT_C_CALL_ADDR: usize = 0x0087_0C3C;
const WORLD_LIGHT_TAIL_ADDR: usize = 0x0087_1A50;
const SHADOW_SCENE_MANAGER_GETTER_ADDR: usize = 0x0045_0B80;
const RENDER_LOCAL_SHADOW_CALL_ADDR: usize = 0x00B5_B9DC;
const WORLD_LIGHT_EPOCH_PROLOGUE: &[u8] = &[0x55, 0x8B, 0xEC, 0x81, 0xEC, 0x9C, 0x00, 0x00, 0x00];
/// `MTRenderingSystem` singleton, as returned by its getter at `0x004EA970`.
const MT_RENDERING_SYSTEM_ADDR: usize = 0x0120_0088;
const MT_RENDERING_GETTER_ADDR: usize = 0x004E_A970;
const MT_RENDERING_GETTER: &[u8] = &[0x55, 0x8B, 0xEC, 0xB8, 0x88, 0x00, 0x20, 0x01, 0x5D, 0xC3];
/// `MTRenderingSystem::SetThreadStage`, thiscall(system, thread, stage), RET 8.
const MT_SET_THREAD_STAGE_ADDR: usize = 0x00BA_30F0;
const MT_SET_THREAD_STAGE: &[u8] = &[
    0x80, 0x3D, 0xB4, 0x94, 0x1F, 0x01, 0x00, 0x74, 0x27, 0x8B, 0x44, 0x24, 0x04, 0x83, 0xF8, 0x02,
    0x7D, 0x1E, 0x56, 0x8D, 0x44, 0x40, 0x06, 0x8D, 0x34, 0x81, 0x8B, 0x4E, 0x04, 0x6A, 0x00, 0x6A,
    0x01, 0x51, 0xFF, 0x15, 0xB4, 0xF1, 0xFD, 0x00, 0x56, 0xFF, 0x15, 0xC0, 0xF1, 0xFD, 0x00, 0x5E,
    0xC2, 0x08, 0x00,
];
/// `MTRenderingSystem::WaitOnThreadStage`, thiscall(system, thread, stage), RET 8.
const MT_WAIT_ON_THREAD_STAGE_ADDR: usize = 0x00BA_3130;
const MT_WAIT_ON_THREAD_STAGE: &[u8] = &[
    0x80, 0x3D, 0xB4, 0x94, 0x1F, 0x01, 0x00, 0x57, 0x8B, 0xF9, 0x74, 0x44, 0x56, 0x8B, 0x74, 0x24,
    0x0C, 0x8B, 0x44, 0xB7, 0x0C, 0x3B, 0x44, 0x24, 0x10, 0x7D, 0x34, 0x53, 0x8D, 0x4C, 0x76, 0x06,
    0x55, 0x8B, 0x2D, 0xC8, 0xF1, 0xFD, 0x00, 0x8D, 0x1C, 0x8F, 0x8D, 0x9B, 0x00, 0x00, 0x00, 0x00,
    0x8B, 0x53, 0x04, 0x6A, 0xFF, 0x52, 0xFF, 0xD5, 0x53, 0xFF, 0x15, 0xC4, 0xF1, 0xFD, 0x00, 0xFF,
    0x44, 0xB7, 0x0C, 0x8B, 0x44, 0xB7, 0x0C, 0x3B, 0x44, 0x24, 0x18, 0x7C, 0xE3, 0x5D, 0x5B, 0x5E,
    0x5F, 0xC2, 0x08, 0x00,
];
/// Length of the shared first instruction of both stage functions,
/// `cmp byte [0x011F94B4], 0`. Psycho's stage ledger owns that entry with an
/// inline hook and keeps the native semantics, so admission proves identity
/// from the unchanged bodies that follow it.
const MT_STAGE_ENTRY_LEN: usize = 7;
/// Worker stages the native prefix issues on every path (`0x00871951`,
/// `0x008719B4`). The render-task worker counts signals, so a bypass that
/// omits them would deadlock the frame when `bMTRendering` is on.
const NATIVE_SHADOW_STAGES: std::ops::Range<i32> = 0x11..0x15;
/// Maximum ranked scalar-light candidates available to Atmosphere.
pub(crate) const LOCAL_LIGHT_CAPACITY: usize = 32;
const TERRAIN_LIGHT_CAPACITY: usize = 64;
const NATIVE_SHADOW_CAPACITY: usize = 4;
/// Hard safety bound for one manager-chain traversal.
///
/// The chain is engine-owned and grows with the loaded cell's light set. The
/// previous 512-record bound could be exceeded by a dense interior, which
/// discarded the whole frame and removed every volumetric light. The frame is
/// heap-owned after DeferredInit, so a wider bound costs only fixed pool memory.
/// If a pathological chain exceeds it, the bounded prefix is still published for
/// atmosphere/terrain; point-shadow selection continues to require completeness.
const MAX_SCENE_LIGHT_SCAN: usize = 4096;
const TERRAIN_LIGHT_COMPONENTS_PER_ENTRY: usize = 10;
const TERRAIN_LIGHT_COMPONENT_COUNT: usize =
    TERRAIN_LIGHT_CAPACITY * TERRAIN_LIGHT_COMPONENTS_PER_ENTRY;

const SCENE_LIGHT_LIST_OFFSET: usize = 0xB4;
const SCENE_LIGHT_COUNT_OFFSET: usize = 0xBC;
const LIST_NODE_NEXT_OFFSET: usize = 0x00;
const LIST_NODE_VALUE_OFFSET: usize = 0x08;

const SHADOW_SCENE_LIGHT_SIZE: usize = 0x112;
const SHADOW_MATRIX_OFFSET: usize = 0x10;
const SHADOW_VIEW_MATRIX_OFFSET: usize = 0x50;
const SHADOW_PROJECTION_MATRIX_OFFSET: usize = 0x90;
const SHADOW_TRANSITION_OFFSET: usize = 0xD0;
const SHADOW_FADE_OFFSET: usize = 0xD4;
const SHADOW_POSITIONAL_OFFSET: usize = 0xF4;
const SHADOW_AMBIENT_OFFSET: usize = 0xF5;
const SHADOW_NATIVE_LIGHT_OFFSET: usize = 0xF8;
const SHADOW_RENDERED_TEXTURE_OFFSET: usize = 0x10C;
#[cfg(test)]
const SHADOW_ACTIVE_STATE_OFFSET: usize = 0x110;
#[cfg(test)]
const SHADOW_INACTIVE_STATE: u16 = 0x00FF;

const NATIVE_LIGHT_SIZE: usize = 0xE4;
/// `NiAVObject::m_flags` at `+0x30`. Bit 0 is `APP_CULLED`, a per-frame
/// scene-graph culling result. It is not source enablement and must not gate a
/// scene-wide light inventory: the culling process can set it while the
/// light's influence sphere still covers the view (and clear it again as LOD or
/// camera distance changes). Retained only for behavior fixtures.
#[cfg(test)]
const NATIVE_AV_FLAGS_OFFSET: usize = 0x30;
const NATIVE_LIGHT_POSITION_OFFSET: usize = 0x8C;
const NATIVE_LIGHT_EFFECT_TYPE_OFFSET: usize = 0x9D;
const NATIVE_POINT_LIGHT_TYPE: u8 = 2;
const NATIVE_LIGHT_DIMMER_OFFSET: usize = 0xC4;
const NATIVE_LIGHT_COLOR_OFFSET: usize = 0xD4;
const NATIVE_LIGHT_RADIUS_OFFSET: usize = 0xE0;
const LIGHT_COMPONENT_MIN: f32 = 1.0 / 255.0;

const RENDERED_TEXTURE_SIZE: usize = 0x34;
const RENDERED_TEXTURE_TEXTURE_ZERO_OFFSET: usize = 0x30;
const NI_TEXTURE_SIZE: usize = 0x28;
const NI_TEXTURE_RENDERER_DATA_OFFSET: usize = 0x24;
const DX9_TEXTURE_DATA_SIZE: usize = 0x68;
const DX9_TEXTURE_DATA_BASE_TEXTURE_OFFSET: usize = 0x64;
const COM_TEXTURE_VTABLE_BYTES: usize = 0x50;

const MAIN_RENDER_FIRST_RETURN: usize = 0x0087_0249;
const MAIN_RENDER_SECOND_RETURN: usize = 0x0087_02AE;
const WRAPPED_RENDER_RETURN: usize = 0x0087_21A9;
const SCREENSHOT_RENDER_RETURN: usize = 0x0087_9179;
const MAIN_RENDER_ROOT_RETURN: usize = 0x0086_EDED;
#[cfg(test)]
const MAIN_WRAPPER_DIRECT_RETURN: usize = 0x0086_ED8B;
#[cfg(test)]
const MAIN_WRAPPER_HELPER_RETURN: usize = 0x0086_F4E8;
const MAIN_WRAPPER_NESTED_RETURN: usize = 0x0087_0014;

const MAX_CAPTURE_LOGS: u32 = 16;

type WorldLightEpochFn = unsafe extern "thiscall" fn(*mut c_void);
type ShadowSceneManagerGetterFn = unsafe extern "cdecl" fn(i32) -> *mut u8;
type RenderLocalShadowFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, i32);

static WORLD_LIGHT_VARIANT_A_HOOK: LazyLock<Rel32CallHookContainer<WorldLightEpochFn>> =
    LazyLock::new(Rel32CallHookContainer::new);
static WORLD_LIGHT_VARIANT_B_HOOK: LazyLock<Rel32CallHookContainer<WorldLightEpochFn>> =
    LazyLock::new(Rel32CallHookContainer::new);
static WORLD_LIGHT_VARIANT_C_HOOK: LazyLock<Rel32CallHookContainer<WorldLightEpochFn>> =
    LazyLock::new(Rel32CallHookContainer::new);
static RENDER_LOCAL_SHADOW_HOOK: LazyLock<Rel32CallHookContainer<RenderLocalShadowFn>> =
    LazyLock::new(Rel32CallHookContainer::new);

// The last load-to-gameplay-tested artifact exported this LazyLock as 0x368
// bytes. Runtime scene inventory is allocated at DeferredInit behind the same
// loader-visible owner; growing the inline mutex payload would reintroduce the
// pre-Deferred compatibility failure documented for the shadow pipeline.
const PLAYTESTED_STAGING_OWNER_BYTES: usize = 0x368;
const STAGING_SLOT_PADDING_BYTES: usize = 0x350;

struct DeferredLightStaging {
    staging: Box<StagingEpoch>,
    scene_frame: Option<Box<SceneLightFrame>>,
    spare_scene_frame: Option<Box<SceneLightFrame>>,
    published_scene_frame: Option<Box<SceneLightFrame>>,
    _startup_compatibility_padding: [u8; STAGING_SLOT_PADDING_BYTES],
}

impl Default for DeferredLightStaging {
    fn default() -> Self {
        Self {
            staging: Box::new(StagingEpoch::default()),
            scene_frame: Some(Box::new(SceneLightFrame::default())),
            spare_scene_frame: Some(Box::new(SceneLightFrame::default())),
            published_scene_frame: None,
            _startup_compatibility_padding: [0; STAGING_SLOT_PADDING_BYTES],
        }
    }
}

impl DeferredLightStaging {
    fn store_available_scene_frame(&mut self, frame: Box<SceneLightFrame>) {
        if self.scene_frame.is_none() {
            self.scene_frame = Some(frame);
        } else if self.spare_scene_frame.is_none() {
            self.spare_scene_frame = Some(frame);
        }
    }

    fn clear_scene_light_publication(&mut self) {
        if let Some(published) = self.published_scene_frame.take() {
            self.store_available_scene_frame(published);
        }
    }

    fn publish_scene_frame(&mut self, candidate: Box<SceneLightFrame>) -> bool {
        let replace = self.published_scene_frame.as_ref().is_none_or(|published| {
            published.render_epoch != candidate.render_epoch
                || published.device_generation != candidate.device_generation
                || published.device_identity != candidate.device_identity
                || published.cell_identity != candidate.cell_identity
                || published.scene_kind != candidate.scene_kind
        });
        if !replace {
            self.store_available_scene_frame(candidate);
            return false;
        }
        let previous = self.published_scene_frame.replace(candidate);
        if let Some(previous) = previous {
            self.store_available_scene_frame(previous);
        }
        true
    }
}

impl core::ops::Deref for DeferredLightStaging {
    type Target = StagingEpoch;

    fn deref(&self) -> &Self::Target {
        &self.staging
    }
}

impl core::ops::DerefMut for DeferredLightStaging {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.staging
    }
}

static STAGING: LazyLock<Mutex<DeferredLightStaging>> =
    LazyLock::new(|| Mutex::new(DeferredLightStaging::default()));
#[cfg(test)]
static MAILBOX_TEST: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[cfg(target_pointer_width = "32")]
const _: () = assert!(
    core::mem::size_of::<LazyLock<Mutex<DeferredLightStaging>>>() == PLAYTESTED_STAGING_OWNER_BYTES
);
static PUBLISHED: LazyLock<Mutex<Option<LocalLightEpoch>>> = LazyLock::new(|| Mutex::new(None));
// Terrain consumers need scalar POD only. An even/odd atomic publication lets
// every geometry copy a stable current epoch without taking the atmosphere
// resource mailbox lock. Odd means a writer owns the payload; an unchanged
// even version before and after copying proves a coherent snapshot.
static TERRAIN_PUBLICATION_VERSION: AtomicU32 = AtomicU32::new(0);
static TERRAIN_PUBLICATION_RENDER_EPOCH: AtomicU32 = AtomicU32::new(0);
static TERRAIN_PUBLICATION_DEVICE: AtomicUsize = AtomicUsize::new(0);
static TERRAIN_PUBLICATION_DEVICE_GENERATION: AtomicU32 = AtomicU32::new(0);
static TERRAIN_PUBLICATION_COUNT: AtomicU32 = AtomicU32::new(0);
static TERRAIN_PUBLICATION_IDENTITIES: [AtomicUsize; TERRAIN_LIGHT_CAPACITY] =
    [const { AtomicUsize::new(0) }; TERRAIN_LIGHT_CAPACITY];
static TERRAIN_PUBLICATION_FLAGS: [AtomicU32; TERRAIN_LIGHT_CAPACITY] =
    [const { AtomicU32::new(0) }; TERRAIN_LIGHT_CAPACITY];
static TERRAIN_PUBLICATION_COMPONENTS: [AtomicU32; TERRAIN_LIGHT_COMPONENT_COUNT] =
    [const { AtomicU32::new(0) }; TERRAIN_LIGHT_COMPONENT_COUNT];
static TERRAIN_RENDER_SNAPSHOT: LazyLock<Mutex<TerrainRenderSnapshot>> =
    LazyLock::new(|| Mutex::new(TerrainRenderSnapshot::default()));

static HOOKS_READY: AtomicBool = AtomicBool::new(false);
static SHADOW_HOOK_READY: AtomicBool = AtomicBool::new(false);
static NATIVE_SHADOW_REPLACEMENT_READY: AtomicBool = AtomicBool::new(false);
static ATMOSPHERE_CAPTURE_ENABLED: AtomicBool = AtomicBool::new(false);
static TERRAIN_CAPTURE_ENABLED: AtomicBool = AtomicBool::new(false);
static CAPTURE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PUBLICATION_DRAIN_PENDING: AtomicBool = AtomicBool::new(true);
static DIAGNOSTICS_ACTIVE: AtomicBool = AtomicBool::new(false);

static CAPTURED_LIGHTS: AtomicU32 = AtomicU32::new(0);
static ACCEPTED_LIGHTS: AtomicU32 = AtomicU32::new(0);
static REJECTED_LIGHTS: AtomicU32 = AtomicU32::new(0);
static R32F_LIGHTS: AtomicU32 = AtomicU32::new(0);
static A8_LIGHTS: AtomicU32 = AtomicU32::new(0);
static REJECTED_FORMATS: AtomicU32 = AtomicU32::new(0);
static RENDERED_LIGHTS: AtomicU32 = AtomicU32::new(0);
static STAGING_BUSY: AtomicU32 = AtomicU32::new(0);
static PUBLISH_BUSY: AtomicU32 = AtomicU32::new(0);
static CONSUME_BUSY: AtomicU32 = AtomicU32::new(0);
static RESET_BUSY: AtomicU32 = AtomicU32::new(0);
static CAPTURE_LOGS: AtomicU32 = AtomicU32::new(0);
static CAPTURE_TRAVERSALS: AtomicU32 = AtomicU32::new(0);
static OVERFLOW_LIGHTS: AtomicU32 = AtomicU32::new(0);
static OVERFLOW_WARNED: AtomicBool = AtomicBool::new(false);
static SCENE_LIGHTS: AtomicU32 = AtomicU32::new(0);
static SHADOWED_LIGHTS: AtomicU32 = AtomicU32::new(0);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShadowDispatcherVariant {
    A,
    B,
    C,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShadowRenderContext {
    Main,
    Special,
    Screenshot,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ShadowInvocation {
    variant: ShadowDispatcherVariant,
    context: ShadowRenderContext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Native local-shadow texture encoding accepted by atmosphere sampling.
pub(crate) enum ShadowTextureFormat {
    /// Single-channel floating-point native shadow target.
    R32F,
    /// Four-channel quantized native shadow target used by the ATI path.
    A8R8G8B8,
    /// OMV radial-depth point cube.
    OmvCube,
}

impl ShadowTextureFormat {
    /// Return the receiver bias required by the native texture encoding.
    #[cfg(test)]
    pub(crate) fn bias(self) -> f32 {
        match self {
            Self::R32F => 0.001_171_875,
            Self::A8R8G8B8 => 1.0 / 255.0,
            Self::OmvCube => 0.0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
/// Immutable scalar values for one atmosphere local light.
pub(crate) struct LocalLightValues {
    /// World-space light position.
    pub(crate) position: [f32; 3],
    /// Native diffuse color after native-light dimmer weighting.
    pub(crate) color: [f32; 3],
    /// Native world-space light radius.
    pub(crate) radius: f32,
}

#[derive(Clone, Copy, Debug, Default)]
/// One engine-owned local light copied into the canonical render-epoch frame.
///
/// Only the capturing common-shadow call may borrow the live light before
/// its native tail. Published identities are opaque scalar keys.
/// Every consumer applies its own range, budget, ranking, and resource policy
/// to this source-owned scalar record.
pub(crate) struct SceneLight {
    /// Native-light identity for deduplication and scene ownership joins.
    pub(crate) native_light_identity: usize,
    /// Source-owned `NiDynamicEffect` classification.
    pub(crate) effect_type: u8,
    /// Shadow-scene ambient classification copied for the PBR consumer only.
    pub(crate) ambient: bool,
    /// Absolute engine world-space position.
    pub(crate) position: [f32; 3],
    /// Unscaled native diffuse color.
    pub(crate) diffuse: [f32; 3],
    /// Native light dimmer.
    pub(crate) dimmer: f32,
    /// Native light radius.
    pub(crate) radius: f32,
    /// Shadow-scene LOD transition copied for the PBR consumer only.
    pub(crate) lod_dimmer: f32,
    /// Native shadow fade copied for the PBR consumer only.
    pub(crate) fade: f32,
}

impl SceneLight {
    /// Return whether the source object is a point light.
    pub(crate) const fn is_point(self) -> bool {
        self.effect_type == NATIVE_POINT_LIGHT_TYPE
    }
}

/// Immutable, bounded scene-light producer frame for one native transaction.
pub(crate) struct SceneLightFrame {
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
    cell_identity: usize,
    scene_kind: u8,
    count: usize,
    complete: bool,
    lights: [SceneLight; MAX_SCENE_LIGHT_SCAN],
}

impl Default for SceneLightFrame {
    fn default() -> Self {
        Self {
            render_epoch: 0,
            device_identity: 0,
            device_generation: 0,
            cell_identity: 0,
            scene_kind: u8::MAX,
            count: 0,
            complete: false,
            lights: [SceneLight::default(); MAX_SCENE_LIGHT_SCAN],
        }
    }
}

impl SceneLightFrame {
    /// Borrow every copied source record in manager order.
    pub(crate) fn lights(&self) -> &[SceneLight] {
        &self.lights[..self.count]
    }

    /// Return whether the manager chain terminated inside the fixed budget.
    pub(crate) const fn is_complete(&self) -> bool {
        self.complete
    }

    fn clear(&mut self) {
        self.count = 0;
        self.complete = false;
    }
}

/// Reusable ownership of the canonical frame outside the staging lock.
///
/// Dropping the lease returns its allocation to the DeferredInit-owned pool.
/// A reset-time lock collision may discard it; reset recovery recreates the
/// fixed buffers outside steady rendering.
pub(crate) struct SceneLightFrameLease {
    frame: Option<Box<SceneLightFrame>>,
}

impl core::ops::Deref for SceneLightFrameLease {
    type Target = SceneLightFrame;

    fn deref(&self) -> &Self::Target {
        // Construction always stores `Some`; only `Drop`, which runs after the
        // final borrow, takes the frame. There is no recoverable empty state.
        self.frame
            .as_deref()
            .expect("a live scene-light lease always owns its frame")
    }
}

impl Drop for SceneLightFrameLease {
    fn drop(&mut self) {
        let Some(frame) = self.frame.take() else {
            return;
        };
        return_scene_frame(frame);
    }
}

fn return_scene_frame(frame: Box<SceneLightFrame>) {
    let Some(mut staging) = STAGING.try_lock() else {
        STAGING_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    staging.store_available_scene_frame(frame);
}

/// Publish a complete camera-independent source frame without waiting.
///
/// The manager inventory is global, camera-independent source data. The first
/// complete observation for an exact epoch/cell/device identity is immutable;
/// later callbacks reuse it instead of traversing and republishing the same
/// manager chain.
fn publish_scene_light_frame(mut lease: SceneLightFrameLease) -> bool {
    let Some(candidate) = lease.frame.take() else {
        return false;
    };
    // A bounded prefix is useful to the screen-space and terrain consumers even
    // when the chain hit the safety cap. Only an incomplete frame that captured
    // no usable prefix is discarded so it cannot erase a good publication.
    if candidate.count == 0 && !candidate.complete {
        return_scene_frame(candidate);
        return false;
    }

    let Some(mut staging) = STAGING.try_lock() else {
        PUBLISH_BUSY.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    staging.publish_scene_frame(candidate)
}

fn scene_light_publication_is_current(
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
    cell_identity: usize,
    scene_kind: u8,
) -> bool {
    STAGING.try_lock().is_some_and(|staging| {
        staging
            .published_scene_frame
            .as_deref()
            .is_some_and(|published| {
                published.render_epoch == render_epoch
                    && published.device_identity == device_identity
                    && published.device_generation == device_generation
                    && published.cell_identity == cell_identity
                    && published.scene_kind == scene_kind
            })
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
/// Scalar manager-light snapshot consumed by close-terrain PBR.
pub(crate) struct TerrainSceneLight {
    /// Stable native-light pointer used only as an identity and deduplication key.
    pub(crate) native_light_identity: usize,
    /// Whether the native shadow-scene entry represents a point light.
    pub(crate) point: bool,
    /// Whether the native entry is ambient and therefore ineligible.
    pub(crate) ambient: bool,
    /// Engine-relative light position copied during the producer epoch.
    pub(crate) relative_position: [f32; 3],
    /// Native light radius.
    pub(crate) radius: f32,
    /// Unscaled native diffuse color.
    pub(crate) diffuse: [f32; 3],
    /// Native light dimmer.
    pub(crate) dimmer: f32,
    /// Shadow-scene LOD transition dimmer.
    pub(crate) lod_dimmer: f32,
    /// Native shadow fade, retained for diagnostics and future consumers.
    pub(crate) fade: f32,
}

/// Fixed render-thread copy of one coherent atomic terrain publication.
///
/// This owner is separate from the atmosphere mailbox because terrain needs
/// scalar POD only and must never retain an engine or COM pointer.
struct TerrainRenderSnapshot {
    valid: bool,
    version: u32,
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
    count: usize,
    lights: [TerrainSceneLight; TERRAIN_LIGHT_CAPACITY],
}

impl Default for TerrainRenderSnapshot {
    fn default() -> Self {
        Self {
            valid: false,
            version: 0,
            render_epoch: 0,
            device_identity: 0,
            device_generation: 0,
            count: 0,
            lights: [TerrainSceneLight::default(); TERRAIN_LIGHT_CAPACITY],
        }
    }
}

impl TerrainRenderSnapshot {
    /// Test whether all owners of the copied payload are still exact.
    fn matches(
        &self,
        version: u32,
        render_epoch: u32,
        device_identity: usize,
        device_generation: u32,
    ) -> bool {
        self.valid
            && self.version == version
            && self.render_epoch == render_epoch
            && self.device_identity == device_identity
            && self.device_generation == device_generation
    }
}

#[derive(Clone, Copy, Debug)]
/// Copied sampling contract for one retained local-light shadow.
pub(crate) struct LocalShadowValues {
    /// Native combined projection matrix. For an OMV cube, `[0][0..3]` stores
    /// cube radius, receiver bias and occlusion weight so the fixed-size owner does not
    /// grow a second tagged payload.
    pub(crate) _shadow_matrix: [[f32; 4]; 4],
    #[allow(dead_code)]
    /// Native shadow view matrix retained as part of the complete contract.
    pub(crate) shadow_view_matrix: [[f32; 4]; 4],
    #[allow(dead_code)]
    /// Native shadow projection matrix retained as part of the complete contract.
    pub(crate) shadow_projection_matrix: [[f32; 4]; 4],
    /// Encoding and sampling topology of the retained texture.
    pub(crate) format: ShadowTextureFormat,
}

impl LocalShadowValues {
    fn omv_cube(cube_radius: f32, receiver_bias: f32, shadow_weight: f32) -> Self {
        let mut shadow_matrix = [[0.0; 4]; 4];
        shadow_matrix[0] = [cube_radius, receiver_bias, shadow_weight, 0.0];
        Self {
            _shadow_matrix: shadow_matrix,
            shadow_view_matrix: [[0.0; 4]; 4],
            shadow_projection_matrix: [[0.0; 4]; 4],
            format: ShadowTextureFormat::OmvCube,
        }
    }

    /// Return cube radius, comparison bias and current occlusion-only weight.
    #[cfg(test)]
    pub(crate) fn omv_cube_contract(self) -> Option<(f32, f32, f32)> {
        (self.format == ShadowTextureFormat::OmvCube).then_some((
            self._shadow_matrix[0][0],
            self._shadow_matrix[0][1],
            self._shadow_matrix[0][2],
        ))
    }
}

/// One published atmosphere light with optional owned shadow enrichment.
pub(crate) struct LocalVolumetricLight {
    /// Opaque source identity used only to join optional consumer resources.
    native_light_identity: usize,
    /// Scalar light values copied from engine state.
    pub(crate) values: LocalLightValues,
    shadow: Option<LocalShadow>,
}

impl LocalVolumetricLight {
    /// Borrow the retained native shadow texture for the current D3D device.
    ///
    /// A device mismatch rejects stale reset-era resources without consulting
    /// engine objects or issuing a D3D getter.
    #[cfg(test)]
    pub(crate) fn shadow_binding(&self, device_identity: usize) -> Option<LocalShadowBinding> {
        let shadow = self.shadow.as_ref()?;
        if shadow._device_identity != device_identity {
            return None;
        }
        Some(LocalShadowBinding {
            texture: shadow._texture.as_raw(),
            values: shadow.values,
        })
    }

    #[cfg(test)]
    fn has_shadow(&self) -> bool {
        self.shadow.is_some()
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
/// Borrowed shadow binding valid for one matching device generation.
pub(crate) struct LocalShadowBinding {
    /// Borrowed `IDirect3DBaseTexture9*` kept live by the owning epoch.
    pub(crate) texture: *mut c_void,
    /// Copied shadow sampling contract used by the shadowed shader tests.
    pub(crate) values: LocalShadowValues,
}

struct LocalShadow {
    values: LocalShadowValues,
    // Retain the native references through the lifetime of the epoch.
    _texture: LocalShadowTexture,
    _device_identity: usize,
}

/// Two base-interface references preserve the released two-pointer resource
/// owner layout while accepting either a 2D native map or an OMV cube.
struct LocalShadowTexture {
    _sampled: BaseTexture9,
    _retained: BaseTexture9,
}

impl LocalShadowTexture {
    fn from_native(texture: &Texture9) -> Self {
        Self::from_base(texture.retain_base_texture())
    }

    fn from_base(sampled: BaseTexture9) -> Self {
        Self {
            _retained: sampled.clone(),
            _sampled: sampled,
        }
    }

    #[cfg(test)]
    fn as_raw(&self) -> *mut c_void {
        self._sampled.as_raw()
    }
}

/// Immutable gameplay light publication for one render/device epoch.
pub(crate) struct LocalLightEpoch {
    /// Presentation render epoch that produced the publication.
    pub(crate) render_epoch: u32,
    /// Raw device identity whose resources are retained by the publication.
    pub(crate) device_identity: usize,
    /// Device lifecycle generation that owns every retained shadow resource.
    pub(crate) device_generation: u32,
    slots: [Option<LocalVolumetricLight>; LOCAL_LIGHT_CAPACITY],
}

impl LocalLightEpoch {
    /// Return whether this publication belongs to the consumer boundary.
    ///
    /// The common-shadow producer and pre-alpha consumer are adjacent engine
    /// transactions which can straddle one presentation increment. A second
    /// increment is stale. Device identity and reset generation remain exact
    /// because an epoch may retain default-pool shadow resources.
    pub(crate) fn is_current(
        &self,
        device_identity: usize,
        device_generation: u32,
        render_epoch: u32,
    ) -> bool {
        let epoch_usable =
            render_epoch == self.render_epoch || render_epoch == self.render_epoch.wrapping_add(1);
        self.device_identity == device_identity
            && self.device_generation == device_generation
            && epoch_usable
    }

    /// Iterate the bounded published light set in deterministic rank order.
    pub(crate) fn lights(&self) -> impl Iterator<Item = &LocalVolumetricLight> {
        self.slots.iter().filter_map(Option::as_ref)
    }

    /// Return the number of published atmosphere lights.
    pub(crate) fn light_count(&self) -> usize {
        self.lights().count()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Nonblocking atmosphere-mailbox access result.
pub(crate) enum PublishedEpochAccess {
    /// The producer or reset path currently owns the mailbox.
    Busy,
    /// No usable producer observation exists for the current scene/device.
    ///
    /// This is distinct from [`Self::Empty`]: the source frame is missing or
    /// stale rather than authoritatively empty. Consumers may retain their last
    /// complete epoch for a short bounded window so a producer gap cannot blank
    /// every volumetric light.
    Unavailable,
    /// A matching complete publication was moved into the consumer.
    Ready,
    /// The source or selection is authoritatively empty for this scene.
    Empty,
}

/// Local-light hook readiness for the DeferredInit log.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LocalLightInteropStatus {
    pub(crate) epoch_ready: bool,
    pub(crate) completed_shadow_ready: bool,
    pub(crate) native_shadow_replacement_ready: bool,
}

#[derive(Default)]
struct StagingEpoch {
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
    seen_slots: u8,
    shadows: [Option<CapturedShadow>; NATIVE_SHADOW_CAPACITY],
}

struct CapturedShadow {
    native_light_identity: usize,
    shadow: LocalShadow,
}

#[derive(Clone, Copy, Debug)]
struct RankedSceneLight {
    native_light_identity: usize,
    values: LocalLightValues,
    score: f32,
}

#[derive(Clone, Copy, Debug)]
struct RankedTerrainSceneLight {
    light: TerrainSceneLight,
    normalized_distance_squared: Option<f32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CaptureSlot {
    Retained(usize),
    Overflow,
    Invalid,
}

impl StagingEpoch {
    fn begin(&mut self, render_epoch: u32, device_identity: usize, device_generation: u32) {
        self.shadows = std::array::from_fn(|_| None);
        self.render_epoch = render_epoch;
        self.device_identity = device_identity;
        self.device_generation = device_generation;
        self.seen_slots = 0;
    }

    fn take_shadows(&mut self) -> [Option<CapturedShadow>; NATIVE_SHADOW_CAPACITY] {
        std::array::from_fn(|index| self.shadows[index].take())
    }

    fn clear(&mut self) {
        self.shadows = std::array::from_fn(|_| None);
        self.render_epoch = 0;
        self.device_identity = 0;
        self.device_generation = 0;
        self.seen_slots = 0;
    }
}

#[derive(Clone, Copy)]
struct ResolvedTexture {
    raw_texture: *mut c_void,
    device_identity: usize,
    format: ShadowTextureFormat,
}

/// Install the authoritative scalar-light hook and optional shadow enrichment.
pub(crate) fn install_hooks() {
    HOOKS_READY.store(false, Ordering::Release);
    SHADOW_HOOK_READY.store(false, Ordering::Release);
    NATIVE_SHADOW_REPLACEMENT_READY.store(false, Ordering::Release);
    LazyLock::force(&STAGING);
    LazyLock::force(&PUBLISHED);
    // Pay the fixed POD snapshot initialization at the established
    // DeferredInit hook-install boundary. First terrain submission must not
    // absorb LazyLock initialization while the player is already rendering.
    LazyLock::force(&TERRAIN_RENDER_SNAPSHOT);

    if !prepare_world_light_callsites() {
        return;
    }
    if !(WORLD_LIGHT_VARIANT_A_HOOK.is_enabled()
        && WORLD_LIGHT_VARIANT_B_HOOK.is_enabled()
        && WORLD_LIGHT_VARIANT_C_HOOK.is_enabled())
    {
        let mut world_transaction = ModificationTransaction::new();
        for (hook, label) in [
            (&*WORLD_LIGHT_VARIANT_A_HOOK, "main"),
            (&*WORLD_LIGHT_VARIANT_B_HOOK, "special"),
            (&*WORLD_LIGHT_VARIANT_C_HOOK, "screenshot"),
        ] {
            if let Err(error) = world_transaction.enable_callsite(hook) {
                log::warn!("[ATMOSPHERE LOCAL] {label} scene-epoch callsite unavailable: {error}");
                return;
            }
        }
        world_transaction.commit();
    }
    HOOKS_READY.store(true, Ordering::Release);

    // Observation is cooperative because each caller invokes its captured
    // predecessor. Skipping the common native prefix is exclusive, so it is
    // admitted only while the implementation still matches the proven bytes.
    // The bypass must also reissue the prefix's worker stages; the stage
    // functions are checked past their entry instruction (MT_STAGE_ENTRY_LEN).
    let replacement_ready = validate_exact_hook_entry(
        WORLD_LIGHT_EPOCH_ADDR,
        WORLD_LIGHT_EPOCH_PROLOGUE,
        "native shadow replacement prefix",
    ) && [
        (
            MT_RENDERING_GETTER_ADDR,
            MT_RENDERING_GETTER,
            "render-task system",
        ),
        (
            MT_SET_THREAD_STAGE_ADDR + MT_STAGE_ENTRY_LEN,
            &MT_SET_THREAD_STAGE[MT_STAGE_ENTRY_LEN..],
            "render-task stage signal body",
        ),
        (
            MT_WAIT_ON_THREAD_STAGE_ADDR + MT_STAGE_ENTRY_LEN,
            &MT_WAIT_ON_THREAD_STAGE[MT_STAGE_ENTRY_LEN..],
            "render-task stage wait body",
        ),
    ]
    .into_iter()
    .all(|(address, expected, label)| validate_exact_hook_entry(address, expected, label));
    NATIVE_SHADOW_REPLACEMENT_READY.store(replacement_ready, Ordering::Release);
    if !replacement_ready {
        log::warn!(
            "[ATMOSPHERE LOCAL] Common shadow implementation is externally owned; scalar observation remains active and OMV native replacement is disabled"
        );
    }

    if !RENDER_LOCAL_SHADOW_HOOK.is_initialized() {
        if let Err(err) = unsafe {
            RENDER_LOCAL_SHADOW_HOOK.init(
                "FNV completed local shadow caller",
                RENDER_LOCAL_SHADOW_CALL_ADDR as *mut c_void,
                hook_render_local_shadow,
            )
        } {
            log::warn!(
                "[ATMOSPHERE LOCAL] Optional completed-shadow caller unavailable at 0x{RENDER_LOCAL_SHADOW_CALL_ADDR:08X}; shadowless local volumes remain active: {err}"
            );
            log::debug!(
                "[ATMOSPHERE LOCAL] Scene-wide shadowless capture installed through three direct callers"
            );
            return;
        }
    }
    if !RENDER_LOCAL_SHADOW_HOOK.is_enabled()
        && let Err(err) = RENDER_LOCAL_SHADOW_HOOK.enable()
    {
        log::warn!(
            "[ATMOSPHERE LOCAL] Optional shadow-slot hook enable failed; shadowless local volumes remain active: {err}"
        );
        return;
    }

    SHADOW_HOOK_READY.store(true, Ordering::Release);
    log::debug!(
        "[ATMOSPHERE LOCAL] Three scene-epoch callers and the completed-shadow caller chained"
    );
}

fn prepare_world_light_callsites() -> bool {
    let routes = [
        (
            &*WORLD_LIGHT_VARIANT_A_HOOK,
            WORLD_LIGHT_VARIANT_A_CALL_ADDR,
            hook_world_light_variant_a as WorldLightEpochFn,
            "main",
        ),
        (
            &*WORLD_LIGHT_VARIANT_B_HOOK,
            WORLD_LIGHT_VARIANT_B_CALL_ADDR,
            hook_world_light_variant_b as WorldLightEpochFn,
            "special",
        ),
        (
            &*WORLD_LIGHT_VARIANT_C_HOOK,
            WORLD_LIGHT_VARIANT_C_CALL_ADDR,
            hook_world_light_variant_c as WorldLightEpochFn,
            "screenshot",
        ),
    ];
    for (hook, callsite, wrapper, label) in routes {
        if hook.is_initialized() {
            continue;
        }
        if let Err(error) = unsafe {
            hook.init(
                format!("FNV {label} scene-wide local-light caller"),
                callsite as *mut c_void,
                wrapper,
            )
        } {
            log::warn!(
                "[ATMOSPHERE LOCAL] {label} scene-epoch callsite unavailable at 0x{callsite:08X}: {error}"
            );
            return false;
        }
    }
    true
}

/// Apply the atmosphere consumer's passive capture demand.
pub(crate) fn configure_atmosphere(enabled: bool) {
    let previous = ATMOSPHERE_CAPTURE_ENABLED.swap(enabled, Ordering::AcqRel);
    if previous != enabled {
        log::debug!(
            "[ATMOSPHERE LOCAL] Volumetric capture {} by the world-effects contract",
            if enabled { "enabled" } else { "disabled" },
        );
    }
    if !capture_enabled() {
        PUBLICATION_DRAIN_PENDING.store(true, Ordering::Release);
    }
}

/// Apply close-terrain's passive scalar-light capture demand.
pub(crate) fn configure_terrain(enabled: bool) {
    let previous = TERRAIN_CAPTURE_ENABLED.swap(enabled, Ordering::AcqRel);
    if previous != enabled {
        log::debug!(
            "[PBR TERRAIN LIGHT] Scene-light capture {} by the native-PBR contract",
            if enabled { "enabled" } else { "disabled" },
        );
    }
    if !capture_enabled() {
        PUBLICATION_DRAIN_PENDING.store(true, Ordering::Release);
    }
}

/// Return whether any ready consumer requests a scalar manager epoch.
pub(crate) fn capture_enabled() -> bool {
    capture_requested(
        ATMOSPHERE_CAPTURE_ENABLED.load(Ordering::Acquire),
        TERRAIN_CAPTURE_ENABLED.load(Ordering::Acquire),
    )
}

/// Return whether atmosphere requests shadow-enriched light capture.
pub(crate) fn atmosphere_capture_enabled() -> bool {
    ATMOSPHERE_CAPTURE_ENABLED.load(Ordering::Acquire)
}

/// Enable or disable optional menu-facing cumulative telemetry.
pub(crate) fn set_diagnostics_active(active: bool) {
    if DIAGNOSTICS_ACTIVE.swap(active, Ordering::AcqRel) == active || !active {
        return;
    }
    for counter in [
        &CAPTURED_LIGHTS,
        &ACCEPTED_LIGHTS,
        &R32F_LIGHTS,
        &A8_LIGHTS,
        &RENDERED_LIGHTS,
        &CAPTURE_TRAVERSALS,
        &SCENE_LIGHTS,
        &SHADOWED_LIGHTS,
    ] {
        counter.store(0, Ordering::Release);
    }
}

pub(crate) fn interoperability_status() -> LocalLightInteropStatus {
    LocalLightInteropStatus {
        epoch_ready: HOOKS_READY.load(Ordering::Acquire),
        completed_shadow_ready: SHADOW_HOOK_READY.load(Ordering::Acquire),
        native_shadow_replacement_ready: NATIVE_SHADOW_REPLACEMENT_READY.load(Ordering::Acquire),
    }
}

/// Invoke `callback` with a coherent current scalar-light snapshot.
///
/// Returns `None` rather than blocking when publication is changing or when
/// the render/device generation is stale.
pub(crate) fn try_with_current_terrain_lights<T>(
    callback: impl FnOnce(&[TerrainSceneLight]) -> T,
) -> Option<T> {
    let version = TERRAIN_PUBLICATION_VERSION.load(Ordering::Acquire);
    if version & 1 != 0 {
        return None;
    }
    let device_identity = crate::backend::d3d_device_ptr()? as usize;
    let render_epoch = crate::lifecycle::render_epoch();
    let device_generation = crate::lifecycle::d3d_device_generation();
    if !terrain_epoch_is_current(
        TERRAIN_PUBLICATION_RENDER_EPOCH.load(Ordering::Relaxed),
        TERRAIN_PUBLICATION_DEVICE.load(Ordering::Relaxed),
        TERRAIN_PUBLICATION_DEVICE_GENERATION.load(Ordering::Relaxed),
        render_epoch,
        device_identity,
        device_generation,
    ) {
        return None;
    }

    let Some(mut snapshot) = TERRAIN_RENDER_SNAPSHOT.try_lock() else {
        return None;
    };
    if snapshot.matches(version, render_epoch, device_identity, device_generation) {
        return Some(callback(&snapshot.lights[..snapshot.count]));
    }

    // Mark the prior snapshot unusable before copying. If the producer changes
    // version during the copy, this draw fails closed and a later draw retries;
    // partially refreshed POD is never exposed to a callback.
    snapshot.valid = false;
    let count =
        (TERRAIN_PUBLICATION_COUNT.load(Ordering::Relaxed) as usize).min(TERRAIN_LIGHT_CAPACITY);
    for (index, light) in snapshot.lights[..count].iter_mut().enumerate() {
        *light = load_terrain_publication_light(index);
    }
    if TERRAIN_PUBLICATION_VERSION.load(Ordering::Acquire) != version {
        return None;
    }
    snapshot.version = version;
    snapshot.render_epoch = render_epoch;
    snapshot.device_identity = device_identity;
    snapshot.device_generation = device_generation;
    snapshot.count = count;
    snapshot.valid = true;
    Some(callback(&snapshot.lights[..count]))
}

/// Return the immutable scalar-light publication generation.
///
/// The value changes only when a complete world-light epoch is published or
/// cleared. It is a cache key, not an invocation counter.
pub(crate) fn terrain_light_generation() -> u32 {
    TERRAIN_PUBLICATION_VERSION.load(Ordering::Acquire)
}

/// Record atmosphere volumes rendered while optional telemetry is active.
pub(crate) fn record_rendered_lights(count: u32) {
    record_diagnostic(&RENDERED_LIGHTS, count, diagnostics_active());
}

/// Move a complete matching atmosphere epoch into `destination` without waiting.
#[cfg(test)]
pub(crate) fn try_take_published(
    destination: &mut Option<LocalLightEpoch>,
    device_identity: usize,
) -> PublishedEpochAccess {
    let Some(mut published) = PUBLISHED.try_lock() else {
        CONSUME_BUSY.fetch_add(1, Ordering::Relaxed);
        return PublishedEpochAccess::Busy;
    };
    let Some(epoch) = published.take() else {
        return PublishedEpochAccess::Empty;
    };
    if epoch.device_identity == device_identity {
        *destination = Some(epoch);
        PublishedEpochAccess::Ready
    } else {
        *destination = None;
        PublishedEpochAccess::Empty
    }
}

/// Build Atmosphere's bounded inventory from the shared scalar source.
///
/// Selection uses the exact presentation camera supplied by Atmosphere.
/// Shadow publications are optional identity-matched enrichment; contention,
/// expiry, or disabled shadows never removes a source-owned light.
///
/// # Safety
///
/// Must execute on Fallout's serialized render thread while the player and
/// current cell used to validate the publication remain live.
pub(crate) unsafe fn try_build_atmosphere_epoch(
    destination: &mut Option<LocalLightEpoch>,
    camera: crate::backend::CameraFrame,
    device_identity: usize,
    device_generation: u32,
    render_epoch: u32,
    scene_identity: unsafe fn() -> Option<(usize, u8)>,
    point_shadows: impl FnOnce(crate::backend::CameraFrame) -> Option<VolumetricPointLightFrame>,
) -> PublishedEpochAccess {
    let Some((cell_identity, scene_kind)) = (unsafe { scene_identity() }) else {
        return PublishedEpochAccess::Unavailable;
    };
    try_build_atmosphere_epoch_for_scene(
        destination,
        camera,
        device_identity,
        device_generation,
        render_epoch,
        cell_identity,
        scene_kind,
        point_shadows,
    )
}

#[allow(clippy::too_many_arguments)]
fn try_build_atmosphere_epoch_for_scene(
    destination: &mut Option<LocalLightEpoch>,
    camera: crate::backend::CameraFrame,
    device_identity: usize,
    device_generation: u32,
    render_epoch: u32,
    cell_identity: usize,
    scene_kind: u8,
    point_shadows: impl FnOnce(crate::backend::CameraFrame) -> Option<VolumetricPointLightFrame>,
) -> PublishedEpochAccess {
    let (source_render_epoch, ranked) = {
        let Some(staging) = STAGING.try_lock() else {
            CONSUME_BUSY.fetch_add(1, Ordering::Relaxed);
            return PublishedEpochAccess::Busy;
        };
        let Some(source) = staging.published_scene_frame.as_deref() else {
            return PublishedEpochAccess::Unavailable;
        };
        let epoch_usable = render_epoch == source.render_epoch
            || render_epoch == source.render_epoch.wrapping_add(1);
        if source.device_identity != device_identity
            || source.device_generation != device_generation
            || source.cell_identity != cell_identity
            || source.scene_kind != scene_kind
        {
            *destination = None;
            return PublishedEpochAccess::Empty;
        }
        if !epoch_usable {
            // A producer/consumer increment gap is transient. Keep the previous
            // complete consumer epoch for the bounded grace instead of blanking
            // every local light.
            return PublishedEpochAccess::Unavailable;
        }
        (
            source.render_epoch,
            select_atmosphere_lights(source, camera, diagnostics_active()),
        )
    };

    let resource_epoch = PUBLISHED
        .try_lock()
        .and_then(|mut published| published.take())
        .filter(|epoch| epoch.is_current(device_identity, device_generation, render_epoch));
    let shadows = resource_shadows(resource_epoch);
    let point_frame = point_shadows(camera).filter(|frame| {
        let epoch_usable = render_epoch == frame.render_epoch
            || render_epoch == frame.render_epoch.wrapping_add(1);
        frame.device_identity == device_identity
            && frame.device_generation == device_generation
            && epoch_usable
    });
    *destination = Some(build_scene_epoch(
        source_render_epoch,
        device_identity,
        device_generation,
        ranked,
        shadows,
        point_frame,
        diagnostics_active(),
    ));
    PublishedEpochAccess::Ready
}

fn resource_shadows(
    mut epoch: Option<LocalLightEpoch>,
) -> [Option<CapturedShadow>; NATIVE_SHADOW_CAPACITY] {
    let mut shadows: [Option<CapturedShadow>; NATIVE_SHADOW_CAPACITY] =
        std::array::from_fn(|_| None);
    let Some(epoch) = epoch.as_mut() else {
        return shadows;
    };
    let mut output = 0usize;
    for light in epoch.slots.iter_mut().flatten() {
        let Some(shadow) = light.shadow.take() else {
            continue;
        };
        if output == NATIVE_SHADOW_CAPACITY {
            break;
        }
        shadows[output] = Some(CapturedShadow {
            native_light_identity: light.native_light_identity,
            shadow,
        });
        output += 1;
    }
    shadows
}

/// Release device-owned light resources after an adjacent owner succeeds.
///
/// The callback runs while both nonblocking light mailboxes are exclusively
/// held, making device reset an all-or-nothing resource transition.
pub(crate) fn try_release_device_resources_after<F>(device_identity: usize, after: F) -> bool
where
    F: FnOnce() -> bool,
{
    let Some(mut staging) = STAGING.try_lock() else {
        RESET_BUSY.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    let Some(mut published) = PUBLISHED.try_lock() else {
        RESET_BUSY.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    if !after() {
        return false;
    }
    if staging.device_identity == 0 || staging.device_identity == device_identity {
        staging.clear();
    }
    if staging
        .published_scene_frame
        .as_ref()
        .is_some_and(|frame| frame.device_identity == device_identity)
    {
        staging.clear_scene_light_publication();
    }
    if staging.scene_frame.is_none() {
        staging.scene_frame = Some(Box::new(SceneLightFrame::default()));
    }
    if staging.spare_scene_frame.is_none() && staging.published_scene_frame.is_none() {
        staging.spare_scene_frame = Some(Box::new(SceneLightFrame::default()));
    }
    if published
        .as_ref()
        .is_some_and(|epoch| epoch.device_identity == device_identity)
    {
        *published = None;
    }
    clear_terrain_publication();
    true
}

// The target has no stack arguments: ECX is the native receiver and EBP still
// belongs to the dispatcher branch at each direct callsite. Each bridge passes
// a static variant code instead of rediscovering identity from the return
// address. The original stack remains exactly intact across the cdecl body.
#[unsafe(naked)]
unsafe extern "thiscall" fn hook_world_light_variant_a(_receiver: *mut c_void) {
    core::arch::naked_asm!(
        "push 0",
        "push ebp",
        "push ecx",
        "call {}",
        "add esp, 12",
        "ret",
        sym crate::world_light_callback,
    );
}

#[unsafe(naked)]
unsafe extern "thiscall" fn hook_world_light_variant_b(_receiver: *mut c_void) {
    core::arch::naked_asm!(
        "push 1",
        "push ebp",
        "push ecx",
        "call {}",
        "add esp, 12",
        "ret",
        sym crate::world_light_callback,
    );
}

#[unsafe(naked)]
unsafe extern "thiscall" fn hook_world_light_variant_c(_receiver: *mut c_void) {
    core::arch::naked_asm!(
        "push 2",
        "push ebp",
        "push ecx",
        "call {}",
        "add esp, 12",
        "ret",
        sym crate::world_light_callback,
    );
}

pub(crate) unsafe fn run_world_light_epoch(
    receiver: *mut c_void,
    caller_ebp: usize,
    variant_code: u32,
    scene_identity: unsafe fn() -> Option<(usize, u8)>,
    shadow_entry: impl FnOnce(
        ShadowInvocationContext,
        fn() -> bool,
    ) -> (CommonEntryOutcome, Option<SceneLightFrameLease>),
) {
    let variant = match variant_code {
        0 => ShadowDispatcherVariant::A,
        1 => ShadowDispatcherVariant::B,
        2 => ShadowDispatcherVariant::C,
        _ => ShadowDispatcherVariant::Unknown,
    };
    let Some(hook) = world_light_hook(variant) else {
        log_capture_error("unknown world local-light caller variant");
        return;
    };
    let Ok(original) = hook.original() else {
        log_capture_error("missing original world local-light transaction");
        return;
    };
    let pre_span = crate::graphics_diagnostics::span(
        crate::graphics_diagnostics::Interval::NativeShadowPreWork,
    );
    let invocation = unsafe { classify_shadow_invocation(variant, caller_ebp) };
    record_shadow_invocation(invocation);
    let shadow_context = match invocation.context {
        ShadowRenderContext::Main => ShadowInvocationContext::Main,
        ShadowRenderContext::Special => ShadowInvocationContext::Special,
        ShadowRenderContext::Screenshot => ShadowInvocationContext::Screenshot,
        ShadowRenderContext::Unknown => ShadowInvocationContext::Unknown,
    };
    // Ancestry is retained as publication metadata, but never gates the map
    // producer: every native branch reaches this entry before the later outer
    // world destination exists.
    let (shadow_outcome, mut scene_frame) =
        if NATIVE_SHADOW_REPLACEMENT_READY.load(Ordering::Acquire) {
            shadow_entry(shadow_context, diagnostics_active)
        } else {
            (CommonEntryOutcome::NativePrefix, None)
        };
    // A failed replacement resumes the native prefix, which can update PBR's
    // source staging fields. Discard the pre-prefix copy and take the one
    // canonical consumer frame after native ownership completes.
    if shadow_outcome == CommonEntryOutcome::NativePrefix {
        scene_frame = None;
    }
    if !capture_ready() {
        drop(pre_span);
        unsafe { call_shadow_path(original, receiver, shadow_outcome) };
        try_drain_disabled_publication();
        return;
    }
    let render_epoch = crate::lifecycle::render_epoch();
    let device_generation = crate::lifecycle::d3d_device_generation();
    let device_identity = crate::backend::d3d_device_ptr().map_or(0, |device| device as usize);
    if device_identity == 0 {
        drop(pre_span);
        unsafe { call_shadow_path(original, receiver, shadow_outcome) };
        return;
    }
    let atmosphere_capture = ATMOSPHERE_CAPTURE_ENABLED.load(Ordering::Acquire);
    let terrain_capture = TERRAIN_CAPTURE_ENABLED.load(Ordering::Acquire);
    let diagnostics_active = diagnostics_active();
    let source_capture_requested = capture_requested(atmosphere_capture, terrain_capture);
    let source_identity = scene_frame
        .as_deref()
        .map(|frame| (frame.cell_identity, frame.scene_kind))
        .or_else(|| unsafe { scene_identity() });
    let source_already_published = source_capture_requested
        && source_identity.is_some_and(|(cell_identity, scene_kind)| {
            scene_light_publication_is_current(
                render_epoch,
                device_identity,
                device_generation,
                cell_identity,
                scene_kind,
            )
        });
    let native_prefix_selected = shadow_outcome == CommonEntryOutcome::NativePrefix;
    let camera = terrain_capture
        .then(|| unsafe { crate::backend::fnv_world_camera_frame_fast(1, 1) })
        .flatten();
    // Tail-only ownership skips the native prefix. Copy source scalars before
    // the tail if shadow production did not already request this exact frame.
    if !native_prefix_selected
        && source_capture_requested
        && !source_already_published
        && scene_frame.is_none()
    {
        scene_frame =
            unsafe { capture_scene_light_frame(diagnostics_active, false, scene_identity) };
    }
    let shadow_capture_started = if native_prefix_selected
        && !source_already_published
        && shadow_capture_requested(
            atmosphere_capture,
            SHADOW_HOOK_READY.load(Ordering::Acquire),
        ) {
        if let Some(mut staging) = STAGING.try_lock() {
            staging.begin(render_epoch, device_identity, device_generation);
            CAPTURE_ACTIVE.store(true, Ordering::Release);
            true
        } else {
            STAGING_BUSY.fetch_add(1, Ordering::Relaxed);
            CAPTURE_ACTIVE.store(false, Ordering::Release);
            false
        }
    } else {
        CAPTURE_ACTIVE.store(false, Ordering::Release);
        false
    };

    drop(pre_span);
    unsafe { call_shadow_path(original, receiver, shadow_outcome) };
    CAPTURE_ACTIVE.store(false, Ordering::Release);

    // Native ownership can update transition/fade staging used only by PBR.
    // Capture afterward so all consumers observe one post-prefix scalar frame.
    if native_prefix_selected && source_capture_requested && !source_already_published {
        scene_frame =
            unsafe { capture_scene_light_frame(diagnostics_active, true, scene_identity) };
    }

    if !source_capture_requested
        || source_already_published
        || !capture_ready()
        || crate::backend::d3d_device_ptr().map_or(0, |device| device as usize) != device_identity
    {
        return;
    }
    let _post_span = crate::graphics_diagnostics::span(
        crate::graphics_diagnostics::Interval::NativeShadowPostWork,
    );
    let shadows = if atmosphere_capture && shadow_capture_started {
        if let Some(mut staging) = STAGING.try_lock() {
            if staging.render_epoch == render_epoch
                && staging.device_identity == device_identity
                && staging.device_generation == device_generation
            {
                staging.take_shadows()
            } else {
                std::array::from_fn(|_| None)
            }
        } else {
            STAGING_BUSY.fetch_add(1, Ordering::Relaxed);
            std::array::from_fn(|_| None)
        }
    } else {
        std::array::from_fn(|_| None)
    };
    let Some(scene_frame) = scene_frame else {
        return;
    };
    let scene_source = &*scene_frame;
    let terrain_lights = terrain_capture
        .then(|| select_terrain_lights(scene_source, camera))
        .unwrap_or([None; TERRAIN_LIGHT_CAPACITY]);
    let mut publication_complete = true;
    if atmosphere_capture {
        let epoch =
            build_shadow_resource_epoch(render_epoch, device_identity, device_generation, shadows);
        if let Some(mut published) = PUBLISHED.try_lock() {
            *published = Some(epoch);
        } else {
            PUBLISH_BUSY.fetch_add(1, Ordering::Relaxed);
            publication_complete = false;
        }
    }
    if terrain_capture {
        let terrain_count = terrain_lights.iter().flatten().count();
        let lights: [TerrainSceneLight; TERRAIN_LIGHT_CAPACITY] = std::array::from_fn(|index| {
            terrain_lights[index].map_or_else(TerrainSceneLight::default, |ranked| ranked.light)
        });
        if !publish_terrain_lights(
            render_epoch,
            device_identity,
            device_generation,
            &lights[..terrain_count],
        ) {
            publication_complete = false;
        }
    }
    let source_published = publish_scene_light_frame(scene_frame);
    if !source_published && publication_complete {
        crate::graphics_diagnostics::add(
            crate::graphics_diagnostics::Counter::RepeatedLightPublication,
            1,
        );
    }
}

unsafe fn call_native_shadow_prefix(original: WorldLightEpochFn, receiver: *mut c_void) {
    let _span = crate::graphics_diagnostics::span(
        crate::graphics_diagnostics::Interval::NativeShadowPrefix,
    );
    unsafe { original(receiver) };
}

unsafe fn call_shadow_path(
    original: WorldLightEpochFn,
    receiver: *mut c_void,
    outcome: CommonEntryOutcome,
) {
    match outcome {
        CommonEntryOutcome::NativePrefix => {
            unsafe { call_native_shadow_prefix(original, receiver) };
        }
        CommonEntryOutcome::ReplacementThenTail | CommonEntryOutcome::TailOnly => {
            unsafe { issue_native_shadow_stages() };
            let tail: WorldLightEpochFn = unsafe { transmute(WORLD_LIGHT_TAIL_ADDR) };
            unsafe { tail(receiver) };
        }
    }
}

/// Issue the bypassed prefix's worker stages exactly as its shadowless branch
/// at `0x008719B4` does: signal, then wait for, each stage in order. Both
/// native functions return immediately while `bMTRendering` is off.
///
/// # Safety
/// Main render thread only, inside the native prefix's position in the frame;
/// replacement admission verified both functions' bytes.
unsafe fn issue_native_shadow_stages() {
    type StageFn = unsafe extern "thiscall" fn(*mut c_void, i32, i32);
    let signal: StageFn = unsafe { transmute(MT_SET_THREAD_STAGE_ADDR) };
    let wait: StageFn = unsafe { transmute(MT_WAIT_ON_THREAD_STAGE_ADDR) };
    let system = MT_RENDERING_SYSTEM_ADDR as *mut c_void;
    for stage in NATIVE_SHADOW_STAGES {
        unsafe {
            signal(system, 0, stage);
            wait(system, 1, stage);
        }
    }
}

fn world_light_hook(
    variant: ShadowDispatcherVariant,
) -> Option<&'static Rel32CallHookContainer<WorldLightEpochFn>> {
    match variant {
        ShadowDispatcherVariant::A => Some(&WORLD_LIGHT_VARIANT_A_HOOK),
        ShadowDispatcherVariant::B => Some(&WORLD_LIGHT_VARIANT_B_HOOK),
        ShadowDispatcherVariant::C => Some(&WORLD_LIGHT_VARIANT_C_HOOK),
        ShadowDispatcherVariant::Unknown => None,
    }
}

unsafe fn classify_shadow_invocation(
    variant: ShadowDispatcherVariant,
    caller_ebp: usize,
) -> ShadowInvocation {
    // The common entry is reached through a branch and the shared dispatcher.
    // The dispatcher's return alone is not an ownership boundary. Admit only
    // the exact direct or wrapped 0x0086FF70 chains that are rooted in the main
    // renderer; the other 0x00871DC0 callers are menu/offscreen transactions.
    let context = if variant == ShadowDispatcherVariant::Unknown {
        ShadowRenderContext::Unknown
    } else {
        unsafe { classify_shadow_context(caller_ebp) }
    };
    ShadowInvocation { variant, context }
}

/// Classify a proven branch caller by its bounded dispatcher/owner chain.
unsafe fn classify_shadow_context(caller_ebp: usize) -> ShadowRenderContext {
    let Some((dispatcher_ebp, _)) = (unsafe { read_shadow_frame(caller_ebp) }) else {
        return ShadowRenderContext::Unknown;
    };
    let Some((owner_ebp, dispatcher_return)) = (unsafe { read_shadow_frame(dispatcher_ebp) })
    else {
        return ShadowRenderContext::Unknown;
    };
    match dispatcher_return {
        SCREENSHOT_RENDER_RETURN => ShadowRenderContext::Screenshot,
        MAIN_RENDER_FIRST_RETURN | MAIN_RENDER_SECOND_RETURN => {
            let owner_return =
                unsafe { read_shadow_frame(owner_ebp) }.map(|(_, return_address)| return_address);
            if owner_return == Some(MAIN_RENDER_ROOT_RETURN) {
                ShadowRenderContext::Main
            } else {
                ShadowRenderContext::Special
            }
        }
        WRAPPED_RENDER_RETURN => {
            // 0x0086FF70 can call the wrapper at 0x0087000F before its direct
            // dispatcher routes. Although the wrapper does not own the outer
            // image-space destination, OMV generation reads the global world
            // camera, player cell, and sun rather than the wrapper camera. It
            // is therefore a valid scalar-light publication owner only when
            // both the wrapper return and its 0x0086FF70 owner are exact. The
            // direct Sleep/Wait and rendered-menu wrapper callers cannot
            // replace gameplay light POD.
            let Some((wrapped_owner_ebp, wrapper_return)) =
                (unsafe { read_shadow_frame(owner_ebp) })
            else {
                return ShadowRenderContext::Unknown;
            };
            if wrapper_return != MAIN_WRAPPER_NESTED_RETURN {
                return ShadowRenderContext::Special;
            }
            let wrapped_owner_return = unsafe { read_shadow_frame(wrapped_owner_ebp) }
                .map(|(_, return_address)| return_address);
            if wrapped_owner_return == Some(MAIN_RENDER_ROOT_RETURN) {
                ShadowRenderContext::Main
            } else {
                ShadowRenderContext::Special
            }
        }
        _ => ShadowRenderContext::Unknown,
    }
}

/// Read one executable-proven EBP frame without walking an unknown chain.
///
/// Every frame consumed by [`classify_shadow_invocation`] has a static
/// frame-pointer prologue in FalloutNV.exe 1.4.0.525. Alignment and the low
/// address guard reject malformed observations before either word is read.
unsafe fn read_shadow_frame(frame_ebp: usize) -> Option<(usize, usize)> {
    const MIN_LIVE_POINTER: usize = 0x1_0000;

    if frame_ebp < MIN_LIVE_POINTER || frame_ebp & (align_of::<usize>() - 1) != 0 {
        return None;
    }
    let return_slot = frame_ebp.checked_add(size_of::<usize>())?;
    let parent = unsafe { (frame_ebp as *const usize).read() };
    let return_address = unsafe { (return_slot as *const usize).read() };
    Some((parent, return_address))
}

#[cfg(test)]
fn authoritative_light_invocation(invocation: ShadowInvocation) -> bool {
    invocation.context == ShadowRenderContext::Main
        && invocation.variant != ShadowDispatcherVariant::Unknown
}

/// Current render epoch for the light-capture validation cache, shared with
/// the backend engine-read cache domain: a shadow or texture record validated
/// earlier in the same epoch needs no repeated `VirtualQuery` syscall.
#[inline]
fn capture_validation_epoch() -> u32 {
    crate::lifecycle::render_epoch()
}

fn validate_exact_hook_entry(address: usize, expected: &[u8], label: &'static str) -> bool {
    if validate_memory_range(address as *const c_void, expected.len()).is_err() {
        log::warn!("[ATMOSPHERE LOCAL] Cannot read {label} entry at 0x{address:08X}");
        return false;
    }
    let observed = unsafe { std::slice::from_raw_parts(address as *const u8, expected.len()) };
    if observed != expected {
        log::warn!(
            "[ATMOSPHERE LOCAL] {label} entry at 0x{address:08X} has unsupported ownership or executable bytes"
        );
        return false;
    }
    true
}

fn record_shadow_invocation(invocation: ShadowInvocation) {
    use crate::graphics_diagnostics::Counter;

    crate::graphics_diagnostics::add(Counter::NativeShadowEntry, 1);
    let variant = match invocation.variant {
        ShadowDispatcherVariant::A => Some(Counter::NativeShadowVariantA),
        ShadowDispatcherVariant::B => Some(Counter::NativeShadowVariantB),
        ShadowDispatcherVariant::C => Some(Counter::NativeShadowVariantC),
        ShadowDispatcherVariant::Unknown => None,
    };
    if let Some(variant) = variant {
        crate::graphics_diagnostics::add(variant, 1);
    }
    let context = match invocation.context {
        ShadowRenderContext::Main => Counter::NativeShadowMain,
        ShadowRenderContext::Special => Counter::NativeShadowSpecial,
        ShadowRenderContext::Screenshot => Counter::NativeShadowScreenshot,
        ShadowRenderContext::Unknown => Counter::NativeShadowUnknownContext,
    };
    crate::graphics_diagnostics::add(context, 1);
}

unsafe extern "thiscall" fn hook_render_local_shadow(
    shadow_scene_light: *mut c_void,
    accumulator: *mut c_void,
    slot: i32,
) {
    let Ok(original) = RENDER_LOCAL_SHADOW_HOOK.original() else {
        log_capture_error("missing original completed shadow-slot function");
        return;
    };
    unsafe { original(shadow_scene_light, accumulator, slot) };
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::NativeShadowSlot, 1);
    if !CAPTURE_ACTIVE.load(Ordering::Acquire) || !capture_ready() {
        return;
    }
    let diagnostics_active = diagnostics_active();
    record_diagnostic(&CAPTURED_LIGHTS, 1, diagnostics_active);
    let slot_index = match classify_capture_slot(slot) {
        CaptureSlot::Retained(index) => index,
        CaptureSlot::Overflow => {
            OVERFLOW_LIGHTS.fetch_add(1, Ordering::Relaxed);
            return;
        }
        CaptureSlot::Invalid => {
            return;
        }
    };
    let device_identity = crate::backend::d3d_device_ptr().map_or(0, |device| device as usize);
    let record = unsafe { capture_shadow(shadow_scene_light.cast(), device_identity) };
    let Some(mut staging) = STAGING.try_lock() else {
        STAGING_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let slot_bit = 1u8 << slot_index;
    if staging.seen_slots & slot_bit != 0 || staging.device_identity != device_identity {
        return;
    }
    staging.seen_slots |= slot_bit;
    match record {
        Some(record) => {
            crate::graphics_diagnostics::add(
                crate::graphics_diagnostics::Counter::RetainedNativeShadow,
                1,
            );
            match record.shadow.values.format {
                ShadowTextureFormat::R32F => record_diagnostic(&R32F_LIGHTS, 1, diagnostics_active),
                ShadowTextureFormat::A8R8G8B8 => {
                    record_diagnostic(&A8_LIGHTS, 1, diagnostics_active)
                }
                ShadowTextureFormat::OmvCube => return,
            };
            record_diagnostic(&ACCEPTED_LIGHTS, 1, diagnostics_active);
            staging.shadows[slot_index] = Some(record);
        }
        None => {
            REJECTED_LIGHTS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn classify_capture_slot(slot: i32) -> CaptureSlot {
    if slot < 0 {
        CaptureSlot::Invalid
    } else if slot as usize >= NATIVE_SHADOW_CAPACITY {
        CaptureSlot::Overflow
    } else {
        CaptureSlot::Retained(slot as usize)
    }
}

fn capture_ready() -> bool {
    capture_enabled() && HOOKS_READY.load(Ordering::Acquire)
}

fn try_drain_disabled_publication() {
    if capture_enabled() || !PUBLICATION_DRAIN_PENDING.load(Ordering::Acquire) {
        return;
    }
    if let Some(mut staging) = STAGING.try_lock() {
        staging.clear();
        staging.clear_scene_light_publication();
    } else {
        STAGING_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if let Some(mut published) = PUBLISHED.try_lock() {
        *published = None;
    } else {
        PUBLISH_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    }
    clear_terrain_publication();
    PUBLICATION_DRAIN_PENDING.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum ShadowInvocationContext {
    Main = 0,
    Special = 1,
    Screenshot = 2,
    Unknown = 3,
}

/// Exclusive next action returned to the common-hook owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CommonEntryOutcome {
    /// Invoke the original native prefix; it includes the native tail.
    NativePrefix,
    /// OMV generated maps; invoke only the native tail exactly once.
    ReplacementThenTail,
    /// Production is disabled or already complete; invoke only the native tail.
    TailOnly,
}

/// Total point lights which may own cubes across one or more consumer draws.
///
/// Keep this separate from the twelve-sampler shader specialization: D3D9 can
/// consume a larger selected set through additive batches without placing all
/// cubes in one pixel-shader invocation.
pub(crate) const POINT_LIGHT_CAPACITY: usize = 16;
/// One shadow-selected point light and the exact cube published for it.
pub(crate) struct VolumetricPointLight {
    /// Native light identity shared by selection, cube ownership, and atmosphere.
    pub(crate) identity: usize,
    #[cfg(test)]
    /// Absolute world-space position copied by the shadow producer.
    pub(crate) position: [f32; 3],
    #[cfg(test)]
    /// Effective native RGB after the light dimmer.
    pub(crate) color: [f32; 3],
    #[cfg(test)]
    /// Native attenuation radius used by receivers and volumetric integration.
    pub(crate) receiver_radius: f32,
    /// Radial-depth normalization radius used to generate the cube.
    pub(crate) cube_radius: f32,
    /// Receiver comparison bias used by the point-shadow compositor.
    pub(crate) receiver_bias: f32,
    /// Current consumer's occlusion-only admission and distance fade.
    pub(crate) shadow_weight: f32,
    /// Type-erased sampler reference to the exact published point cube.
    pub(crate) texture: libpsycho::os::windows::directx9::BaseTexture9,
}

/// Same-epoch point-light publication shared with atmosphere.
pub(crate) struct VolumetricPointLightFrame {
    /// Presentation epoch that selected the lights and published their cubes.
    pub(crate) render_epoch: u32,
    /// D3D device that owns every retained sampler reference.
    pub(crate) device_identity: usize,
    /// Reset generation that owns the publication.
    pub(crate) device_generation: u32,
    /// Fixed, nearest-order point inventory published by shadows.
    pub(crate) lights: [Option<VolumetricPointLight>; POINT_LIGHT_CAPACITY],
}
