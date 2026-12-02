//! Transactional D3D9 producer and pre-alpha shadow consumer.
//!
//! All default-pool resources are owned here and are released as one device
//! generation. The common engine hook only publishes a frame after every map,
//! scene boundary, and state restoration succeeds. The pre-alpha consumer is
//! nonblocking and accepts the current or immediately preceding presentation.
//! An exact world context binds the later color/depth receiver, but map
//! production can precede that context in the native engine transaction.
//! Point publications retain transition origins and the last completed sample;
//! stationary cube maps therefore advance presentation fades at consumer
//! cadence without allowing that consumer to restart below producer-proven
//! progress or manufacture producer/D3D work.
//! Captured consumer cameras may defer invisible cubes without changing slot
//! ownership; invalid pixels cannot reach either consumer. Animated point
//! updates restore old/current enclosing regions. Compatible actor cascades
//! share generation only with equal complete caster sets and adequate density.
//! Directional validity accumulates independent map invalidations before
//! cadence selection; streamed roots cannot suppress receiver coverage work.

use core::{cell::Cell, ffi::c_void};
use std::time::Instant;

use libpsycho::os::windows::directx9::{
    BaseTexture9, CubeTexture9, D3DBLEND_ONE, D3DBLENDOP_ADD, D3DCLEAR_STENCIL, D3DCLEAR_TARGET,
    D3DCLEAR_ZBUFFER, D3DCMP_ALWAYS, D3DCUBEMAP_FACE_NEGATIVE_X, D3DCUBEMAP_FACE_NEGATIVE_Y,
    D3DCUBEMAP_FACE_NEGATIVE_Z, D3DCUBEMAP_FACE_POSITIVE_X, D3DCUBEMAP_FACE_POSITIVE_Y,
    D3DCUBEMAP_FACE_POSITIVE_Z, D3DCUBEMAP_FACES, D3DCULL_NONE, D3DFMT_A16B16G16R16F, D3DFMT_D24S8,
    D3DFMT_G16R16F, D3DFMT_R32F, D3DMULTISAMPLE_4_SAMPLES, D3DMULTISAMPLE_NONE,
    D3DRS_ADAPTIVETESS_Y, D3DRS_ALPHABLENDENABLE, D3DRS_ALPHAFUNC, D3DRS_ALPHAREF,
    D3DRS_ALPHATESTENABLE, D3DRS_BLENDOP, D3DRS_COLORWRITEENABLE, D3DRS_COLORWRITEENABLE1,
    D3DRS_CULLMODE, D3DRS_DESTBLEND, D3DRS_MULTISAMPLEANTIALIAS, D3DRS_MULTISAMPLEMASK,
    D3DRS_POINTSIZE, D3DRS_SCISSORTESTENABLE, D3DRS_SRCBLEND, D3DRS_SRGBWRITEENABLE,
    D3DRS_STENCILENABLE, D3DRS_ZENABLE, D3DRS_ZWRITEENABLE, D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV,
    D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER, D3DSAMP_MIPFILTER, D3DSAMP_SRGBTEXTURE, D3DSURFACE_DESC,
    D3DTADDRESS_CLAMP, D3DTEXF_LINEAR, D3DTEXF_NONE, D3DTEXF_POINT, D3DVIEWPORT9, Device9Ref,
    Direct3DResult, PixelShader9, RECT, ScreenVertex, ShadowConsumerState9, ShadowProducerState9,
    Surface9, Texture9, direct3d_failure,
};

use crate::{
    backend::{
        self, CameraFrame, DepthFrame, DepthResolveOutcome, DepthResolveSlot, DepthResolveStage,
    },
    render_state::{
        RenderAttachments, RenderTargetSlots, capture_exact_render_state,
        finish_exact_render_transaction,
    },
};

use super::{
    NativeShadowsSettings,
    contract::{
        CASCADE_COUNT, CascadeDirty, CascadeScheduler, CascadeSplit, ClipmapRect, ClipmapScroll,
        DirectionalRootSetSignature, LightScissorRect, MAX_CLIPMAP_STRIP_WIDTH,
        NVR_CASCADE_RESOLUTION, POINT_CONSUMER_BATCH_SIZE, POINT_LIGHT_CAPACITY, PointConsumerPlan,
        PointFaceOperation, PointMapCache, PointMapPlan, PointMapSignature, PointStaticFaceCache,
        SceneKind, ShadowConsumerWorkPlan, ShadowMapUpdate, ShadowPublicationIdentity,
        SunCompetition, cascade_minimum_caster_radius, clipmap_texel_delta,
        consumer_has_shadow_work, directional_caster_work, directional_root_set_dirty,
        effective_contact_distance, evsm4_moments, nvr_contact_sample_offsets,
        point_caster_inventory_is_complete, point_consumer_plan, point_light_scissor,
        point_shadow_presentation_weight, point_shadow_transition, practical_cascade_splits,
        publication_epoch_is_usable, publication_identity_is_usable, retained_cascade_refresh,
        sphere_intersects_cube_face, sphere_intersects_point_light,
    },
    math::{
        CascadeProjection, ShadowCamera, cascade_projection, directional_generation_sun,
        point_cube_views,
    },
    native::{
        self, DIRECTIONAL_ROOT_CACHE_CAPACITY, DirectionalRoot, NativeScene,
        POINT_ACTOR_BOUND_CACHE_CAPACITY, PointLightSet,
    },
    render::{self, CasterSubset, GenerationPrograms, TraversalScratch},
    shaders::ShadowBytecode,
};

const ATLAS_RESOLUTION: u32 = NVR_CASCADE_RESOLUTION * 2;
const ACTOR_MAP_RESOLUTION: u32 = NVR_CASCADE_RESOLUTION / 2;
const MAX_ERROR_LOGS: u32 = 8;
/// Fixed upper bound for the actor pose-fingerprint traversal stack.
const MAX_NODE_FINGERPRINT_STACK: usize = 32_768;
/// Upper bound on changed-static-root spheres tracked per transaction; beyond
/// it the static face falls back to a full rebuild.
const MAX_CHANGED_STATIC_BOUNDS: usize = 4_096;
const AMD_ALPHA_TO_COVERAGE_OFF: u32 = u32::from_le_bytes(*b"A2M0");

const CUBE_FACES: [D3DCUBEMAP_FACES; 6] = [
    D3DCUBEMAP_FACE_POSITIVE_X,
    D3DCUBEMAP_FACE_NEGATIVE_X,
    D3DCUBEMAP_FACE_POSITIVE_Y,
    D3DCUBEMAP_FACE_NEGATIVE_Y,
    D3DCUBEMAP_FACE_POSITIVE_Z,
    D3DCUBEMAP_FACE_NEGATIVE_Z,
];

/// Result returned to the common-hook owner after one replacement attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReplacementResult {
    /// OMV produced every requested map and restored the native D3D state.
    Produced,
    /// The replacement could not run; the complete native prefix remains safe.
    FallbackNative,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShadowProductionStage {
    Idle,
    CaptureState,
    BeginScene,
    BeginNativeJournal,
    DirectionalInputs,
    StaticCascade(u8),
    ActorBounds(u8),
    ActorOverlay(u8),
    PointLightInputs,
    PointCasterInputs,
    PointDirect(u8, u8),
    PointStatic(u8, u8),
    PointPublish(u8, u8),
    PointAnimated(u8, u8),
    RestoreNativeJournal,
    EndScene,
    RestoreD3dState,
}

fn remember_first_production_failure(
    first: &mut Option<ShadowProductionStage>,
    stage: ShadowProductionStage,
) {
    if first.is_none() {
        *first = Some(stage);
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ActiveWorldContext {
    transaction: u64,
    render_epoch: u32,
    color_surface: usize,
    depth_surface: usize,
    rendered_texture: usize,
    device_generation: u32,
    generation_camera: CameraFrame,
    depth_camera: CameraFrame,
}

impl ActiveWorldContext {
    fn identity(self, scene: SceneKind, invocation: u8) -> ShadowPublicationIdentity {
        ShadowPublicationIdentity {
            render_epoch: self.render_epoch,
            transaction: self.transaction,
            scene,
            invocation,
            color_surface: self.color_surface,
            depth_surface: self.depth_surface,
            device_generation: self.device_generation,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct WorldContextGuard {
    transaction: u64,
    previous: Option<ActiveWorldContext>,
}

/// Scalar publication for one sampled point shadow.
#[derive(Clone, Copy, Debug, Default)]
struct PublishedPointLight {
    map_valid: bool,
    identity: usize,
    position: [f32; 3],
    color: [f32; 3],
    receiver_radius: f32,
    cube_radius: f32,
    receiver_bias: f32,
    /// Last transition weight accepted by a complete producer transaction.
    producer_transition_fade: f32,
    /// Start of the physical cube's current identity transition.
    transition_start_millis: u64,
}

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
    pub(crate) texture: BaseTexture9,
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

/// Retained directional maps from one complete publication, consumed only in
/// the current pre-alpha transaction. Matrices use the consumer camera origin;
/// COM references bound texture lifetime without retaining native objects.
pub(crate) struct VolumetricDirectionalFrame {
    pub(crate) device_identity: usize,
    pub(crate) sun_direction: [f32; 3],
    pub(crate) textures: [BaseTexture9; 3],
    pub(crate) matrices: [[[f32; 4]; 4]; CASCADE_COUNT],
    pub(crate) splits: [f32; 4],
    pub(crate) actor_crops: [[f32; 4]; 3],
    pub(crate) actor_mask: u8,
}

impl PublishedPointLight {
    /// Evaluate the occlusion-only weight for the current consumer frame.
    ///
    /// `relative_position` must use the same current-camera origin uploaded to
    /// the point accumulator. Keeping this calculation beside that upload
    /// prevents a retained map from reusing producer-camera discovery data.
    fn presentation_weight(
        self,
        relative_position: [f32; 3],
        camera_forward: [f32; 3],
        max_distance: f32,
        now_millis: u64,
        duration_millis: u64,
    ) -> Option<f32> {
        point_shadow_presentation_weight(
            relative_position,
            self.receiver_radius,
            camera_forward,
            max_distance,
            self.producer_transition_fade,
            self.transition_start_millis,
            now_millis,
            duration_millis,
        )
    }
}

/// Immutable metadata paired with persistent texture resources.
#[derive(Clone, Copy, Debug)]
struct PublishedFrame {
    identity: ShadowPublicationIdentity,
    scene: SceneKind,
    directional: bool,
    sun_direction: [f32; 3],
    matrices: [[[f32; 4]; 4]; CASCADE_COUNT],
    matrix_origins: [[f32; 3]; CASCADE_COUNT],
    /// Actor-map XY scale/offset in each parent cascade's clip domain.
    actor_crops: [[f32; 4]; 3],
    /// Actor-only moments available for near, middle, and far cascades.
    actor_overlay_mask: u8,
    splits: [CascadeSplit; CASCADE_COUNT],
    points: [PublishedPointLight; POINT_LIGHT_CAPACITY],
    point_count: usize,
    /// Same-epoch native sunlight used only by dynamic-only exterior composition.
    sun_competition: SunCompetition,
}

/// Capture weather/time sunlight only for the dynamic-only exterior branch.
///
/// The snapshot is copied into the immutable publication beside the point maps;
/// the later pre-alpha consumer must not dereference a newer Sky object or mix
/// different weather epochs. Missing native data is deliberately neutral rather
/// than a reason to discard valid point maps: zero competition is the accepted
/// nighttime/interior equation.
fn capture_sun_competition(
    scene: SceneKind,
    _directional: bool,
    point_lights: bool,
) -> SunCompetition {
    // A directional atlas can belong only to atmosphere while the surface
    // consumer remains point-only; retain sunlight competition for that case.
    if scene == SceneKind::Interior || !point_lights {
        return SunCompetition::default();
    }
    let Some(sky) = backend::native_sky_frame().filter(|sky| sky.is_exterior) else {
        return SunCompetition::default();
    };
    SunCompetition::from_native(sky.sun_direction, sky.sun_light, sky.daylight).unwrap_or_default()
}

/// Complete device-generation state retained across producer and consumer calls.
pub(super) struct ShadowPipeline {
    resources: Option<ShadowResources>,
    scheduler: CascadeScheduler,
    published: Option<PublishedFrame>,
    last_scene: Option<SceneKind>,
    last_sun: Option<[f32; 3]>,
    last_frustum: Option<[f32; 6]>,
    last_directional_profile: Option<[f32; 2]>,
    /// Actor cascade footprint stored in the last completed map transaction.
    last_dynamic_cascade_mask: u8,
    /// Complete scene-root identity paired with the retained directional maps.
    last_directional_roots: Option<[DirectionalRootSetSignature; CASCADE_COUNT]>,
    point_cache: PointMapCache,
    point_cell_identity: usize,
    point_transition_identities: [usize; POINT_LIGHT_CAPACITY],
    point_transition_starts: [u64; POINT_LIGHT_CAPACITY],
    point_selection_cell_identity: usize,
    point_selection_identities: [usize; POINT_LIGHT_CAPACITY],
    /// Configured selection limit which owns the retained identity snapshot.
    ///
    /// Retaining this field width preserves the loader-visible owner layout
    /// while a live limit change performs one fresh nearest-light selection.
    point_selection_limit: u64,
    resource_failure_generation: Option<u32>,
    error_logs: u32,
    production_logged: [bool; 2],
    composition_logged: [bool; 2],
    clock_origin: Instant,
    next_world_transaction: u64,
    active_world_context: Option<ActiveWorldContext>,
}

/// Interval-accumulated, opt-in shadow-producer summary counters.
#[derive(Default)]
struct ShadowDebugLog {
    last_millis: u64,
    transactions: u32,
    rebuilt_faces: u32,
    refresh_faces: u32,
    publish_faces: u32,
    merge_faces: u32,
    dirty_lights: u32,
    moving_lights: u32,
    /// Transactions whose all-roots static root-set signature changed.
    root_all_changed: u32,
    /// Transactions whose non-LOD static root-set signature changed.
    root_nolod_changed: u32,
    /// Moving-light projection changes classified by field.
    moving_position: u32,
    moving_radius: u32,
    moving_both: u32,
}

/// One actor root's retained pose identity and per-light cube-face coverage.
#[derive(Clone, Copy, Default)]
struct RetainedActorPose {
    root: usize,
    fingerprint: u64,
    masks: [u8; POINT_LIGHT_CAPACITY],
}

/// One static root's retained world state and bound for region-scoped static
/// refresh. Scalar-only; it never holds a native pointer across a transaction.
#[derive(Clone, Copy, Default)]
struct RetainedStaticRoot {
    root: usize,
    world_state: u32,
    bound: Option<[f32; 4]>,
}

impl Default for ShadowPipeline {
    fn default() -> Self {
        Self {
            resources: None,
            scheduler: CascadeScheduler::default(),
            published: None,
            last_scene: None,
            last_sun: None,
            last_frustum: None,
            last_directional_profile: None,
            last_dynamic_cascade_mask: 0,
            last_directional_roots: None,
            point_cache: PointMapCache::default(),
            point_cell_identity: 0,
            point_transition_identities: [0; POINT_LIGHT_CAPACITY],
            point_transition_starts: [0; POINT_LIGHT_CAPACITY],
            point_selection_cell_identity: 0,
            point_selection_identities: [0; POINT_LIGHT_CAPACITY],
            point_selection_limit: 0,
            resource_failure_generation: None,
            error_logs: 0,
            production_logged: [false; 2],
            composition_logged: [false; 2],
            clock_origin: Instant::now(),
            next_world_transaction: 0,
            active_world_context: None,
        }
    }
}

impl ShadowPipeline {
    /// Drop all default-pool resources before the engine resets its device.
    pub(super) fn release(&mut self) {
        self.resources = None;
        self.published = None;
        self.scheduler = CascadeScheduler::default();
        self.last_scene = None;
        self.last_sun = None;
        self.last_frustum = None;
        self.last_directional_profile = None;
        self.last_dynamic_cascade_mask = 0;
        self.last_directional_roots = None;
        self.point_cache = PointMapCache::default();
        self.point_cell_identity = 0;
        self.point_transition_identities = [0; POINT_LIGHT_CAPACITY];
        self.point_transition_starts = [0; POINT_LIGHT_CAPACITY];
        self.point_selection_cell_identity = 0;
        self.point_selection_identities = [0; POINT_LIGHT_CAPACITY];
        self.point_selection_limit = 0;
        self.resource_failure_generation = None;
        self.production_logged = [false; 2];
        self.composition_logged = [false; 2];
    }

    /// Count one completed producer transaction and emit the opt-in summary.
    ///
    /// Called for both the zero-D3D republish route and the full D3D
    /// transaction so an idle scene's republish-only frames are visible in the
    /// aggregate. The emission itself is rate-limited inside the resource
    /// owner and is a single boolean test when the toggle is off.
    fn finish_debug_interval(&mut self, settings: NativeShadowsSettings) {
        let now_millis = self
            .clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        if let Some(resources) = self.resources.as_mut() {
            resources.debug_log.transactions = resources.debug_log.transactions.saturating_add(1);
            resources.emit_debug_log(settings, now_millis);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn begin_world_context(
        &mut self,
        color_surface: usize,
        depth_surface: usize,
        rendered_texture: usize,
        generation_camera: CameraFrame,
        depth_camera: CameraFrame,
    ) -> WorldContextGuard {
        self.next_world_transaction = self.next_world_transaction.wrapping_add(1).max(1);
        let transaction = self.next_world_transaction;
        let previous = self.active_world_context;
        self.active_world_context = Some(ActiveWorldContext {
            transaction,
            render_epoch: crate::hooks::render_epoch(),
            color_surface,
            depth_surface,
            rendered_texture,
            device_generation: backend::d3d_device_generation(),
            generation_camera,
            depth_camera,
        });
        WorldContextGuard {
            transaction,
            previous,
        }
    }

    pub(super) fn end_world_context(&mut self, guard: WorldContextGuard) {
        if self
            .active_world_context
            .is_some_and(|context| context.transaction == guard.transaction)
        {
            self.active_world_context = guard.previous;
        }
    }

    /// Build producer metadata without requiring the later world destination.
    pub(super) fn current_publication_identity(
        &self,
        scene: SceneKind,
        invocation: u8,
    ) -> Option<ShadowPublicationIdentity> {
        Some(self.active_world_context.map_or(
            ShadowPublicationIdentity {
                render_epoch: crate::hooks::render_epoch(),
                transaction: 0,
                scene,
                invocation,
                color_surface: 0,
                depth_surface: 0,
                device_generation: backend::d3d_device_generation(),
            },
            |context| context.identity(scene, invocation),
        ))
    }

    /// Invalidate consumer publication without discarding expensive resources.
    pub(super) fn invalidate_publication(&mut self) {
        self.published = None;
    }

    /// Return whether this render epoch already owns a complete publication.
    pub(super) fn has_current_publication(&self, identity: ShadowPublicationIdentity) -> bool {
        self.published.is_some_and(|publication| {
            publication.identity.render_epoch == identity.render_epoch
                && publication.scene == identity.scene
                && publication.identity.device_generation == identity.device_generation
        })
    }

    /// Return the stabilized directional vector paired with the live atlas.
    pub(super) fn directional_sun_direction(&self) -> Option<[f32; 3]> {
        let publication = self.published?;
        (publication.directional
            && publication_epoch_is_usable(
                publication.identity.render_epoch,
                crate::hooks::render_epoch(),
            ))
        .then_some(publication.sun_direction)
    }

    /// Clone the exact point-light/cube pairs owned by the current publication.
    ///
    /// The returned COM references keep the cubes alive until atmosphere has
    /// consumed this render epoch. The consumer camera determines the surface
    /// compositor's current presentation weight; it fades only cube occlusion.
    /// Scalar-light enumeration remains independently owned by the manager
    /// epoch. Stale publications, invalid cameras and missing resources return
    /// `None`; unavailable point slots remain optional joins.
    pub(crate) fn volumetric_point_lights(
        &self,
        camera: CameraFrame,
    ) -> Option<VolumetricPointLightFrame> {
        let publication = self.published?;
        if !publication_epoch_is_usable(
            publication.identity.render_epoch,
            crate::hooks::render_epoch(),
        ) {
            return None;
        }
        let resources = self.resources.as_ref()?;
        let point_resources = resources.points.as_ref();
        let view = shadow_camera(camera)?;
        let settings = super::current_settings();
        let now_millis = self
            .clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let lights = std::array::from_fn(|index| {
            if index >= publication.point_count {
                return None;
            }
            let point = publication.points[index];
            if !point.map_valid {
                return None;
            }
            let relative = std::array::from_fn(|axis| {
                point.position[axis] - camera.world_transform.translation[axis]
            });
            // Match the surface consumer at the same pre-alpha boundary. The
            // emitter remains owned by the scalar inventory; this fade applies
            // only to the optional cube's visibility, never its radiance.
            let shadow_weight = point.presentation_weight(
                relative,
                view.forward,
                settings.interior_light_draw_distance,
                now_millis,
                settings.dynamic_shadow_fade_millis(),
            )?;
            let texture = point_resources?
                .point_cubes
                .get(index)?
                .retain_base_texture();
            Some(VolumetricPointLight {
                identity: point.identity,
                #[cfg(test)]
                position: point.position,
                #[cfg(test)]
                color: point.color,
                #[cfg(test)]
                receiver_radius: point.receiver_radius,
                cube_radius: point.cube_radius,
                receiver_bias: point.receiver_bias,
                shadow_weight,
                texture,
            })
        });
        Some(VolumetricPointLightFrame {
            render_epoch: publication.identity.render_epoch,
            device_identity: resources.device_identity,
            device_generation: publication.identity.device_generation,
            lights,
        })
    }

    /// Borrow exact static/actor map resources after a complete producer epoch.
    /// Reject reset generations and nonfinite origins before retaining any COM owner.
    pub(crate) fn volumetric_directional_shadows(
        &self,
        origin: [f32; 3],
    ) -> Option<VolumetricDirectionalFrame> {
        let publication = self.published?;
        if !publication.directional
            || !origin.into_iter().all(f32::is_finite)
            || !publication_epoch_is_usable(
                publication.identity.render_epoch,
                crate::hooks::render_epoch(),
            )
            || publication.identity.device_generation != backend::d3d_device_generation()
        {
            return None;
        }
        let resources = self.resources.as_ref()?;
        let directional = resources.directional.as_ref()?;
        Some(VolumetricDirectionalFrame {
            device_identity: resources.device_identity,
            sun_direction: publication.sun_direction,
            textures: [
                directional.atlas.retain_base_texture(),
                directional.actor_near_middle_moments.retain_base_texture(),
                directional.actor_far_moments.retain_base_texture(),
            ],
            matrices: std::array::from_fn(|index| {
                translate_shadow_matrix(
                    publication.matrices[index],
                    origin,
                    publication.matrix_origins[index],
                )
            }),
            splits: publication.cascade_splits(),
            actor_crops: publication.actor_crops,
            actor_mask: publication.actor_overlay_mask,
        })
    }

    /// Produce directional or point maps for one proven common-hook context.
    ///
    /// # Safety
    ///
    /// `scene` and every object reachable from it must remain owned by the
    /// serialized engine common-shadow call until this method returns.
    pub(super) unsafe fn produce(
        &mut self,
        identity: ShadowPublicationIdentity,
        scene: NativeScene,
        bytecode: &ShadowBytecode,
        settings: NativeShadowsSettings,
        scene_lights: Option<&crate::fnv_local_lights::SceneLightFrame>,
    ) -> ReplacementResult {
        let Some(device_ptr) = backend::d3d_device_ptr() else {
            return ReplacementResult::FallbackNative;
        };
        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return ReplacementResult::FallbackNative;
        };

        // Copy the coherent camera POD before a default-pool allocation can
        // reenter or stall in the driver. The engine does not guarantee a
        // second equivalent common-shadow invocation, so first-use resource
        // creation and map generation must complete in this transaction.
        let live_camera = unsafe { backend::fnv_world_camera_frame_fast(1, 1) };
        let context_camera = self
            .active_world_context
            .map(|context| context.generation_camera);
        let temporal_camera =
            live_camera.and_then(crate::fnv_world_pipeline::shadow_generation_camera);
        // A receiver context already carries the exact posed, unjittered
        // camera captured for its world context. It must outrank both a
        // process-global live read and the earlier TAA-only producer view;
        // otherwise the jittered camera can replace provenance that the
        // receiver boundary already captured successfully.
        let Some(camera) = context_camera
            .or(temporal_camera)
            .or(live_camera)
            .filter(|camera| camera.available && camera.world_transform.available)
        else {
            return ReplacementResult::FallbackNative;
        };
        let Some(shadow_camera) = shadow_camera(camera) else {
            return ReplacementResult::FallbackNative;
        };

        let generation = backend::d3d_device_generation();
        if self.resource_failure_generation == Some(generation) {
            return ReplacementResult::FallbackNative;
        }
        let shared_ready = self
            .resources
            .as_ref()
            .is_some_and(|resources| resources.device_identity == device_ptr as usize);
        if !shared_ready {
            self.release();
            match ShadowResources::create(&device, bytecode) {
                Ok(resources) => {
                    self.resources = Some(resources);
                }
                Err(error) => {
                    self.resource_failure_generation = Some(generation);
                    self.log_error("could not create shared shadow shader resources", &error);
                    return ReplacementResult::FallbackNative;
                }
            }
        }

        let directional = settings.directional_enabled_for(scene.kind);
        let point_lights = settings.point_enabled_for(scene.kind);
        // Select once before provisioning cube maps. The selection is a fixed
        // scalar snapshot; passing it through planning and generation avoids
        // both a second native-light walk and allocating the configured
        // maximum when this location currently exposes fewer eligible lights.
        let points = if point_lights {
            let Some(scene_lights) = scene_lights else {
                return ReplacementResult::FallbackNative;
            };
            let selection_limit = settings.interior_shadowed_lights as u64;
            let retained_identities = if self.point_selection_cell_identity == scene.cell as usize
                && self.point_selection_limit == selection_limit
            {
                self.point_selection_identities
            } else if self.point_cell_identity == scene.cell as usize {
                self.point_cache.identities()
            } else {
                [0; POINT_LIGHT_CAPACITY]
            };
            let Some(points) = native::select_point_lights(
                scene_lights,
                camera.world_transform.translation,
                shadow_camera.forward,
                retained_identities,
                settings.interior_shadowed_lights,
                settings.interior_light_radius_multiplier,
                settings.interior_light_draw_distance,
            ) else {
                return ReplacementResult::FallbackNative;
            };
            let mut selected_identities = [0; POINT_LIGHT_CAPACITY];
            for (index, point) in points.shadowed().iter().enumerate() {
                selected_identities[index] = point.identity;
            }
            self.point_selection_identities = selected_identities;
            self.point_selection_cell_identity = scene.cell as usize;
            self.point_selection_limit = selection_limit;
            points
        } else {
            native::PointLightSelection::default()
        };
        let point_capacity = requested_point_resource_capacity(
            point_lights,
            settings.interior_shadowed_lights,
            points.shadowed().len(),
        );
        let Some(resources) = self.resources.as_mut() else {
            let error = direct3d_failure();
            self.log_error("shared shadow resources disappeared", &error);
            return ReplacementResult::FallbackNative;
        };
        let branch_result =
            resources.ensure_branch(&device, directional, point_capacity, generation, settings);
        let transition = match branch_result {
            Ok(transition) => transition,
            Err(_) => return ReplacementResult::FallbackNative,
        };
        if transition.point_resources_replaced {
            // Map metadata is meaningful only for the cube family that
            // produced it. Force every admitted face to rebuild before a new
            // publication can sample the replacement resolution.
            self.published = None;
            self.point_cache = PointMapCache::default();
            self.point_cell_identity = 0;
            self.point_transition_identities = [0; POINT_LIGHT_CAPACITY];
            self.point_transition_starts = [0; POINT_LIGHT_CAPACITY];
        }
        let same_point_cell = self.point_cell_identity == scene.cell as usize;
        let demand_cameras = self
            .active_world_context
            .filter(|context| {
                context.render_epoch == identity.render_epoch
                    && context.device_generation == generation
            })
            .map(|context| [context.generation_camera, context.depth_camera]);
        // Branch provisioning above returned only with a live resource owner.
        let resources = self
            .resources
            .as_mut()
            .expect("shared resources exist after branch provisioning");
        // SAFETY: preparation and both consumers run before this serialized
        // common-shadow invocation resumes its native tail. No pointer escapes.
        let prepared = unsafe {
            resources.prepare_shadow_inputs(
                scene,
                points,
                directional,
                demand_cameras,
                if same_point_cell {
                    self.point_cache
                } else {
                    PointMapCache::default()
                },
                if same_point_cell {
                    resources.point_static_faces
                } else {
                    PointStaticFaceCache::default()
                },
                same_point_cell
                    .then_some(resources.point_static_root_signature)
                    .flatten(),
            )
        };
        // Build the no-work transcript before capturing a render target,
        // state block, scene pair, or native renderer journal. Re-publishing
        // immutable maps for a new epoch is a CPU metadata operation; making
        // it enter D3D was a measurable fixed cost even in an empty room.
        if self.last_dynamic_cascade_mask == 0
            && let Some(publication) = unsafe {
                self.try_republish_without_d3d(
                    identity,
                    scene,
                    camera,
                    shadow_camera,
                    points,
                    settings,
                    &prepared,
                )
            }
        {
            prepared.restore(
                self.resources
                    .as_mut()
                    .expect("preparation retains shared resources"),
            );
            self.published = Some(publication);
            self.finish_debug_interval(settings);
            return ReplacementResult::Produced;
        }
        // Texture writes become visible immediately. Remove the publication
        // before touching them so a later failure cannot expose a partly
        // updated atlas or cube family to pre-alpha composition.
        self.published = None;
        let result = self.produce_transaction(
            &device,
            identity,
            scene,
            camera,
            shadow_camera,
            points,
            settings,
            &prepared,
        );
        prepared.restore(
            self.resources
                .as_mut()
                .expect("generation retains shared resources"),
        );
        self.finish_debug_interval(settings);
        match result {
            Ok(publication) => {
                if let Some(publication) = publication {
                    let branch = scene_branch_index(publication.scene);
                    if !self.production_logged[branch] {
                        log::debug!(
                            "[SHADOWS] {} maps produced for the common epoch ({} shadowed point lights)",
                            scene_branch_label(publication.scene),
                            publication.point_count
                        );
                        self.production_logged[branch] = true;
                    }
                    self.published = Some(publication);
                }
                ReplacementResult::Produced
            }
            Err(error) => {
                if self
                    .resources
                    .as_ref()
                    .is_some_and(|resources| resources.point_texture_writes_started)
                {
                    // Persistent D3D textures are not rolled back with the
                    // staged CPU metadata. A failed transaction may therefore
                    // have changed only a prefix of one cube. Discard every
                    // point-map validity claim so no later source return can
                    // republish that partial texture.
                    self.point_cache = PointMapCache::default();
                    self.point_cell_identity = 0;
                    if let Some(resources) = self.resources.as_mut() {
                        resources.point_static_faces = PointStaticFaceCache::default();
                        resources.point_static_root_signature = None;
                        resources.point_texture_writes_started = false;
                    }
                }
                let stage = self
                    .resources
                    .as_ref()
                    .map_or(ShadowProductionStage::Idle, |resources| {
                        resources.production_stage
                    });
                self.log_error_at_stage(
                    "shadow production failed and fell back to native shadows",
                    stage,
                    &error,
                );
                ReplacementResult::FallbackNative
            }
        }
    }

    /// Publish a proven unchanged map family without entering D3D.
    ///
    /// This intentionally repeats the bounded native input snapshot used by
    /// the rendering planner. Returning `None` is conservative and delegates
    /// to the ordinary transactional path. Returning `Some` requires exact
    /// equality of every static signature, no current or abandoned animated
    /// footprint, no cascade refresh, and a point plan containing zero faces.
    ///
    /// # Safety
    ///
    /// `scene` and all pointers discovered from it must remain live through
    /// this serialized common-shadow invocation.
    unsafe fn try_republish_without_d3d(
        &mut self,
        identity: ShadowPublicationIdentity,
        scene: NativeScene,
        camera: CameraFrame,
        shadow_camera: ShadowCamera,
        points: native::PointLightSelection,
        settings: NativeShadowsSettings,
        prepared: &PreparedShadowInputs,
    ) -> Option<PublishedFrame> {
        let now_millis = self
            .clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let directional = settings.directional_enabled_for(scene.kind);
        let point_lights = settings.point_enabled_for(scene.kind);
        if self.last_scene != Some(scene.kind) {
            return None;
        }
        let (
            cascade_projections,
            cascade_spheres,
            cascade_origins,
            cascade_suns,
            cascade_sun,
            cascade_matrices,
            actor_crops,
            cascade_splits,
        ) = {
            let resources = self.resources.as_ref()?;
            (
                resources.cascade_projections,
                resources.cascade_spheres,
                resources.cascade_origins,
                resources.cascade_suns,
                resources.cascade_sun,
                resources.cascade_matrices,
                resources.actor_crops,
                resources.cascade_splits,
            )
        };

        let directional_inputs = if directional {
            let sky = backend::native_sky_frame()?;
            let sun = directional_generation_sun(
                self.last_sun,
                cascade_suns,
                sky.sun_direction,
                crate::fnv_world_pipeline::needs_directional_shadows(),
            )?;
            let frustum = camera_signature(camera);
            if self
                .last_frustum
                .is_none_or(|previous| projection_materially_changed(previous, frustum))
                || self.last_directional_profile
                    != Some([settings.exterior_distance, settings.cascade_split_lambda])
                || cascade_projections.iter().any(Option::is_none)
            {
                return None;
            }
            let splits = practical_cascade_splits(
                camera.near_z,
                camera.far_z,
                settings.exterior_distance,
                settings.cascade_split_lambda,
            )?;
            for (index, split) in splits.into_iter().enumerate() {
                let current =
                    cascade_projection(shadow_camera, split, sun, NVR_CASCADE_RESOLUTION)?;
                let stored = cascade_spheres[index];
                let stored_absolute =
                    std::array::from_fn(|axis| cascade_origins[index][axis] + stored[axis]);
                let current_absolute = std::array::from_fn(|axis| {
                    camera.world_transform.translation[axis] + current.center[axis]
                });
                let refresh = retained_cascade_refresh(
                    stored_absolute,
                    stored[3],
                    current_absolute,
                    current.receiver_radius,
                    cascade_suns[index],
                    sun,
                    NVR_CASCADE_RESOLUTION,
                );
                if refresh.mandatory || refresh.quality {
                    return None;
                }
            }
            Some((sun, splits))
        } else {
            None
        };

        let roots_complete = prepared.roots_complete;
        let actor_bounds_complete = prepared.actor_bounds_complete;
        let directional_signatures = prepared.directional_signatures;
        let dynamic_mask = directional_inputs.map(|(_, splits)| {
            if !prepared.actor_bounds_complete {
                return 0b0111;
            }
            let world_maps = crate::fnv_world_pipeline::needs_directional_shadows()
                .then(|| {
                    actor_world_maps(
                        cascade_projections,
                        cascade_origins,
                        camera.world_transform.translation,
                    )
                })
                .flatten();
            native::directional_dynamic_cascade_mask(
                prepared.actor_roots.as_slice(),
                splits,
                shadow_camera.forward,
                camera.world_transform.translation,
                world_maps.as_ref(),
            )
        });
        let directional_changed = directional_no_work_state_changed(
            directional,
            directional_root_set_dirty(self.last_directional_roots, directional_signatures),
            self.last_dynamic_cascade_mask,
            dynamic_mask,
        );
        if !roots_complete || !actor_bounds_complete || directional_changed {
            return None;
        }
        let point_plan = prepared.points;
        if point_plan.render_faces.into_iter().any(|faces| faces != 0) {
            return None;
        }

        let mut published_points = [PublishedPointLight::default(); POINT_LIGHT_CAPACITY];
        for (slot, published) in published_points
            .iter_mut()
            .enumerate()
            .take(points.shadowed().len())
        {
            let source = point_plan.source_index(slot)?;
            let point = points.shadowed().get(source)?;
            let map = point_plan.published[slot];
            let (transition_identity, transition_start, transition_weight) =
                point_shadow_transition(
                    self.point_transition_identities[slot],
                    self.point_transition_starts[slot],
                    map.identity,
                    now_millis,
                    settings.dynamic_shadow_fade_millis(),
                )?;
            self.point_transition_identities[slot] = transition_identity;
            self.point_transition_starts[slot] = transition_start;
            *published = PublishedPointLight {
                map_valid: point_plan.map_is_valid(slot),
                identity: point.identity,
                position: map.position,
                color: point.color,
                receiver_radius: point.receiver_radius,
                cube_radius: map.radius,
                receiver_bias: settings.interior_receiver_bias,
                producer_transition_fade: transition_weight,
                transition_start_millis: transition_start,
            };
        }
        for slot in points.shadowed().len()..POINT_LIGHT_CAPACITY {
            self.point_transition_identities[slot] = 0;
            self.point_transition_starts[slot] = now_millis;
        }
        self.point_cache = point_plan.next;
        // The resource owner remains present throughout this common call.
        let resources = self.resources.as_mut()?;
        resources.point_static_faces = point_plan.next_static_faces;
        resources.point_static_root_signature = prepared.static_root_signature;
        self.point_cell_identity = scene.cell as usize;
        self.last_scene = Some(scene.kind);
        if let Some((sun, _)) = directional_inputs {
            self.last_sun = Some(sun);
            self.last_dynamic_cascade_mask = 0;
            self.last_directional_roots = directional_signatures;
        }
        let sun_competition = capture_sun_competition(scene.kind, directional, point_lights);
        Some(PublishedFrame {
            identity,
            scene: scene.kind,
            directional,
            sun_direction: cascade_sun,
            matrices: cascade_matrices,
            matrix_origins: cascade_origins,
            actor_crops,
            actor_overlay_mask: 0,
            splits: cascade_splits,
            points: published_points,
            point_count: points.shadowed().len(),
            sun_competition,
        })
    }

    fn produce_transaction(
        &mut self,
        device: &Device9Ref<'_>,
        identity: ShadowPublicationIdentity,
        scene: NativeScene,
        camera: CameraFrame,
        shadow_camera: ShadowCamera,
        points: native::PointLightSelection,
        settings: NativeShadowsSettings,
        prepared: &PreparedShadowInputs,
    ) -> Direct3DResult<Option<PublishedFrame>> {
        let slots = RenderTargetSlots::from_reported_count(
            self.resources
                .as_ref()
                .ok_or_else(direct3d_failure)?
                .render_target_count,
        );
        let attachments = RenderAttachments::capture(device, slots)?;
        // Stage every CPU-side cache mutation beside the D3D transaction.
        // `draw_maps` may finish its texture writes and still lose `EndScene`
        // or state restoration. In that case the next invocation must repeat
        // the same cadence rather than treating an unpublished map family as
        // current.
        let mut scheduler = self.scheduler;
        let mut last_scene = self.last_scene;
        let mut last_sun = self.last_sun;
        let mut last_frustum = self.last_frustum;
        let mut last_directional_profile = self.last_directional_profile;
        let mut last_dynamic_cascade_mask = self.last_dynamic_cascade_mask;
        let mut last_directional_roots = self.last_directional_roots;
        let mut point_cache = self.point_cache;
        let mut point_cell_identity = self.point_cell_identity;
        let mut point_static_faces = self
            .resources
            .as_ref()
            .ok_or_else(direct3d_failure)?
            .point_static_faces;
        let mut point_static_root_signature = self
            .resources
            .as_ref()
            .ok_or_else(direct3d_failure)?
            .point_static_root_signature;
        let mut point_transition_identities = self.point_transition_identities;
        let mut point_transition_starts = self.point_transition_starts;
        let now_millis = self
            .clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let resources = self.resources.as_mut().ok_or_else(direct3d_failure)?;
        resources.point_texture_writes_started = false;
        resources.production_stage = ShadowProductionStage::CaptureState;
        let d3d_state = capture_exact_render_state(|| ShadowProducerState9::capture(device))?;

        resources.production_stage = ShadowProductionStage::BeginScene;
        let begin_result = device.begin_scene();
        if let Err(error) = begin_result {
            return finish_exact_render_transaction(device, &attachments, Err(error), || {
                d3d_state.restore(device)
            })
            .map(|()| None);
        }

        resources.production_stage = ShadowProductionStage::BeginNativeJournal;
        if let Err(error) = unsafe { resources.scratch.begin_native_state_journal(scene.renderer) }
        {
            let mut result = Err(error);
            if let Err(end_error) = device.end_scene()
                && result.is_ok()
            {
                result = Err(end_error);
            }
            return finish_exact_render_transaction(device, &attachments, result, || {
                d3d_state.restore(device)
            })
            .map(|()| None);
        }

        let draw_result = unsafe {
            resources.draw_maps(
                device,
                identity,
                scene,
                camera,
                shadow_camera,
                points,
                &mut scheduler,
                &mut last_scene,
                &mut last_sun,
                &mut last_frustum,
                &mut last_directional_profile,
                &mut last_dynamic_cascade_mask,
                &mut last_directional_roots,
                &mut point_cache,
                &mut point_cell_identity,
                &mut point_static_faces,
                &mut point_static_root_signature,
                &mut point_transition_identities,
                &mut point_transition_starts,
                now_millis,
                settings,
                prepared,
            )
        };
        let mut failure_stage = draw_result
            .as_ref()
            .err()
            .map(|_| resources.production_stage);
        let mut result = draw_result;
        resources.production_stage = ShadowProductionStage::RestoreNativeJournal;
        if let Err(error) = unsafe { resources.scratch.restore_native_state_journal() }
            && result.is_ok()
        {
            result = Err(error);
            remember_first_production_failure(
                &mut failure_stage,
                ShadowProductionStage::RestoreNativeJournal,
            );
        }
        resources.production_stage = ShadowProductionStage::EndScene;
        if let Err(error) = device.end_scene()
            && result.is_ok()
        {
            result = Err(error);
            remember_first_production_failure(&mut failure_stage, ShadowProductionStage::EndScene);
        }
        let publication = result.as_ref().ok().copied().flatten();
        resources.production_stage = ShadowProductionStage::RestoreD3dState;
        let finish_result =
            finish_exact_render_transaction(device, &attachments, result.map(|_| ()), || {
                d3d_state.restore(device)
            });
        if let Err(error) = finish_result {
            // Cleanup stages execute even after an earlier draw failure. Keep
            // the first failing owner in the log instead of overwriting it
            // with the final restoration stage.
            resources.production_stage =
                failure_stage.unwrap_or(ShadowProductionStage::RestoreD3dState);
            return Err(error);
        }
        self.scheduler = scheduler;
        self.last_scene = last_scene;
        self.last_sun = last_sun;
        self.last_frustum = last_frustum;
        self.last_directional_profile = last_directional_profile;
        self.last_dynamic_cascade_mask = last_dynamic_cascade_mask;
        self.last_directional_roots = last_directional_roots;
        self.point_cache = point_cache;
        self.point_cell_identity = point_cell_identity;
        self.point_transition_identities = point_transition_identities;
        self.point_transition_starts = point_transition_starts;
        if let Some(resources) = self.resources.as_mut() {
            resources.point_static_faces = point_static_faces;
            resources.point_static_root_signature = point_static_root_signature;
            resources.production_stage = ShadowProductionStage::Idle;
            resources.point_texture_writes_started = false;
        }
        Ok(publication)
    }

    /// Composite the current main-view publication into opaque scene color.
    ///
    /// # Safety
    ///
    /// RT0 must be the live main-world surface at the pre-alpha boundary.
    pub(super) unsafe fn consume_before_alpha(
        &mut self,
        device_ptr: *mut c_void,
        settings: NativeShadowsSettings,
    ) -> Direct3DResult<bool> {
        let Some(context) = self.active_world_context else {
            return Ok(false);
        };
        let Some(publication) = self.published else {
            return Ok(false);
        };
        if !publication_epoch_is_usable(
            publication.identity.render_epoch,
            crate::hooks::render_epoch(),
        ) {
            self.published = None;
            return Ok(false);
        }
        if publication.identity.transaction != 0 {
            let expected = context.identity(publication.scene, publication.identity.invocation);
            if !publication_identity_is_usable(publication.identity, expected) {
                self.published = None;
                return Ok(false);
            }
        }
        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Err(direct3d_failure());
        };
        let Some(resources) = self.resources.as_mut() else {
            return Ok(false);
        };
        if resources.device_identity != device_ptr as usize {
            self.release();
            return Ok(false);
        }
        let now_millis = self
            .clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let composed =
            unsafe { resources.consume(device, context, publication, now_millis, settings)? };
        if composed {
            let branch = scene_branch_index(publication.scene);
            if !self.composition_logged[branch] {
                log::debug!(
                    "[SHADOWS] {} publication composed into scene color",
                    scene_branch_label(publication.scene)
                );
                self.composition_logged[branch] = true;
            }
        }
        Ok(composed)
    }

    fn log_error(&mut self, message: &'static str, error: &impl core::fmt::Display) {
        if self.error_logs < MAX_ERROR_LOGS {
            log::warn!("[SHADOWS] {message}: {error}");
            self.error_logs += 1;
        }
    }

    fn log_error_at_stage(
        &mut self,
        message: &'static str,
        stage: ShadowProductionStage,
        error: &impl core::fmt::Display,
    ) {
        if self.error_logs < MAX_ERROR_LOGS {
            log::warn!("[SHADOWS] {message} at {stage:?}: {error}");
            self.error_logs += 1;
        }
    }
}

fn scene_branch_index(scene: SceneKind) -> usize {
    (scene == SceneKind::Interior) as usize
}

fn scene_branch_label(scene: SceneKind) -> &'static str {
    if scene == SceneKind::Interior {
        "interior"
    } else {
        "exterior"
    }
}

/// Density domination includes depth precision as well as both raster axes.
fn actor_map_is_at_least_as_dense(first: CascadeProjection, second: CascadeProjection) -> bool {
    (0..3).all(|column| {
        let norm = |projection: CascadeProjection| {
            (0..3)
                .map(|row| {
                    let value = f64::from(projection.world_to_shadow[row][column]);
                    value * value
                })
                .sum::<f64>()
        };
        norm(first) >= norm(second)
    })
}

/// Convert parent UV/depth into one compatible shared actor map.
/// Only identical published sun directions and unclipped equal caster sets
/// reach this helper. Matrix coefficients include normal float rounding from
/// cascade construction; reject residuals beyond that construction precision.
fn actor_map_binding(
    parent: CascadeProjection,
    parent_origin: [f32; 3],
    shared: CascadeProjection,
    shared_origin: [f32; 3],
) -> Option<([f32; 4], [f32; 2])> {
    let source = translate_shadow_matrix(shared.world_to_shadow, parent_origin, shared_origin);
    let mut scale = [0.0; 3];
    let mut offset = [0.0; 3];
    for column in 0..3 {
        let denominator = (0..3)
            .map(|row| f64::from(parent.world_to_shadow[row][column]).powi(2))
            .sum::<f64>();
        let numerator = (0..3)
            .map(|row| {
                f64::from(parent.world_to_shadow[row][column]) * f64::from(source[row][column])
            })
            .sum::<f64>();
        let ratio = numerator / denominator;
        if !ratio.is_finite() || ratio <= 0.0 {
            return None;
        }
        let maximum = (0..3)
            .map(|row| f64::from(source[row][column]).abs())
            .fold(0.0, f64::max);
        if (0..3).any(|row| {
            (f64::from(source[row][column])
                - f64::from(parent.world_to_shadow[row][column]) * ratio)
                .abs()
                > maximum * f64::from(f32::EPSILON) * 8.0
        }) {
            return None;
        }
        scale[column] = ratio as f32;
        offset[column] = source[3][column] - parent.world_to_shadow[3][column] * scale[column];
    }
    let crop = [
        scale[0],
        scale[1],
        (offset[0] + 1.0 - scale[0]) * 0.5,
        (1.0 - scale[1] - offset[1]) * 0.5,
    ];
    let depth = [1.0 / scale[2], -offset[2] / scale[2]];
    scale.into_iter().all(|value| value > 0.0).then_some(())?;
    crop.into_iter()
        .chain(depth)
        .all(f32::is_finite)
        .then_some((crop, depth))
}

/// Conservative demand for both surface and volumetric consumers.
/// Only captured consumer cameras reach this function. Unknown or overflowing
/// camera/projection arithmetic retains complete work. Cube radius encloses
/// the native receiver radius and the medium's complete light volume.
fn point_volume_is_observable(camera: CameraFrame, point: &native::PointLight) -> bool {
    let Some(view) = shadow_camera(camera) else {
        return true;
    };
    let relative: [f64; 3] = std::array::from_fn(|axis| {
        f64::from(point.position[axis]) - f64::from(camera.world_transform.translation[axis])
    });
    let radius = f64::from(point.cube_radius.max(point.receiver_radius));
    if !relative.into_iter().all(f64::is_finite) || !radius.is_finite() || radius <= 0.0 {
        return true;
    }
    let right = view.right.map(f64::from);
    let up = view.up.map(f64::from);
    let forward = view.forward.map(f64::from);
    let planes: [[f64; 3]; 5] = [
        forward,
        std::array::from_fn(|axis| right[axis] - f64::from(camera.frustum_left) * forward[axis]),
        std::array::from_fn(|axis| f64::from(camera.frustum_right) * forward[axis] - right[axis]),
        std::array::from_fn(|axis| up[axis] - f64::from(camera.frustum_bottom) * forward[axis]),
        std::array::from_fn(|axis| f64::from(camera.frustum_top) * forward[axis] - up[axis]),
    ];
    // Evaluate world-space sphere/plane separation without a perspective
    // division. A 32-epsilon outward allowance covers the float products,
    // sums and normalization in either captured consumer reconstruction.
    let error =
        (relative.into_iter().map(f64::abs).sum::<f64>() + radius) * f64::from(f32::EPSILON) * 32.0;
    for plane in planes {
        let length = plane
            .into_iter()
            .map(|value| value * value)
            .sum::<f64>()
            .sqrt();
        let distance = (0..3).map(|axis| relative[axis] * plane[axis]).sum::<f64>();
        if !length.is_finite() || length <= 0.0 || !distance.is_finite() {
            return true;
        }
        if distance < -(radius + error) * length {
            return false;
        }
    }
    true
}

/// Project selected point-light spheres into the current receiver target.
///
/// Selection remains view-invariant for stable cube ownership. This separate
/// presentation plan is allowed to reject offscreen spheres because it never
/// changes producer ownership and is recomputed from the current camera before
/// every consumer transaction.
fn point_consumer_plan_for_frame(
    publication: PublishedFrame,
    camera: CameraFrame,
    width: u32,
    height: u32,
) -> Option<super::contract::PointConsumerPlan> {
    let mut scissors = [None; POINT_LIGHT_CAPACITY];
    if publication.point_count == 0 {
        return Some(point_consumer_plan(scissors, 0));
    }
    let view = shadow_camera(camera)?;
    for (index, scissor) in scissors
        .iter_mut()
        .enumerate()
        .take(publication.point_count.min(POINT_LIGHT_CAPACITY))
    {
        let light = publication.points[index];
        if !light.map_valid {
            continue;
        }
        let relative: [f32; 3] = std::array::from_fn(|axis| {
            light.position[axis] - camera.world_transform.translation[axis]
        });
        let view_position = [
            dot3(relative, view.right),
            dot3(relative, view.up),
            dot3(relative, view.forward),
        ];
        *scissor = point_light_scissor(
            view_position,
            light.receiver_radius,
            [
                camera.frustum_left,
                camera.frustum_right,
                camera.frustum_top,
                camera.frustum_bottom,
            ],
            width,
            height,
        );
    }
    Some(point_consumer_plan(scissors, publication.point_count))
}

/// Pair retained actor-capable projections with offsets from the current camera.
/// All maps must exist before world-space admission can be precise. A missing
/// map delegates to the caller's conservative bootstrap mask.
fn actor_world_maps(
    projections: [Option<CascadeProjection>; CASCADE_COUNT],
    origins: [[f32; 3]; CASCADE_COUNT],
    camera_origin: [f32; 3],
) -> Option<[(CascadeProjection, [f32; 3]); CASCADE_COUNT]> {
    let [Some(a), Some(b), Some(c), Some(d)] = projections else {
        return None;
    };
    Some(std::array::from_fn(|index| {
        (
            [a, b, c, d][index],
            std::array::from_fn(|axis| origins[index][axis] - camera_origin[axis]),
        )
    }))
}

/// Reject retained directional publication only when the current branch owns
/// directional maps. Interior point-only frames deliberately keep exterior
/// signatures dormant; comparing `Some(exterior)` with `None(interior)` would
/// otherwise force a complete D3D transaction in every static interior.
fn directional_no_work_state_changed(
    directional: bool,
    root_dirty: CascadeDirty,
    previous_dynamic_mask: u8,
    current_dynamic_mask: Option<u8>,
) -> bool {
    directional
        && (root_dirty != CascadeDirty::none()
            || previous_dynamic_mask != 0
            || current_dynamic_mask.is_none_or(|mask| mask != 0))
}

/// Accumulate independent mandatory invalidations before cadence selection.
/// `spheres`, `origins` and `suns` describe pixels retained in the atlas;
/// `requested` and `camera_origin` describe current receiver coverage. Return
/// mandatory rebuilds and disjoint still-valid quality refreshes. A scene or
/// frustum discontinuity invalidates the complete family.
#[allow(clippy::too_many_arguments)]
fn directional_refresh_work(
    invalidating_change: bool,
    root_dirty: CascadeDirty,
    profile_dirty: Option<CascadeDirty>,
    static_actor_mask: u8,
    spheres: [[f32; 4]; CASCADE_COUNT],
    origins: [[f32; 3]; CASCADE_COUNT],
    suns: [[f32; 3]; CASCADE_COUNT],
    requested: [CascadeProjection; CASCADE_COUNT],
    camera_origin: [f32; 3],
    sun: [f32; 3],
) -> (CascadeDirty, CascadeDirty) {
    if invalidating_change {
        return (CascadeDirty::all(), CascadeDirty::none());
    }
    // Streaming, changed settings, animation cleanup, and camera coverage
    // invalidate maps independently. Giving any one reason priority hides
    // expired maps from the scheduler during travel, especially a vertical
    // drop concurrent with root changes confined to an outer cascade.
    let mut mandatory_mask = static_actor_mask;
    for index in 0..CASCADE_COUNT {
        if root_dirty.contains(index) || profile_dirty.is_some_and(|dirty| dirty.contains(index)) {
            mandatory_mask |= 1 << index;
        }
    }
    let mut quality_mask = 0_u8;
    for index in 0..CASCADE_COUNT {
        let stored = spheres[index];
        let stored_absolute = std::array::from_fn(|axis| origins[index][axis] + stored[axis]);
        let current_absolute =
            std::array::from_fn(|axis| camera_origin[axis] + requested[index].center[axis]);
        let refresh = retained_cascade_refresh(
            stored_absolute,
            stored[3],
            current_absolute,
            requested[index].receiver_radius,
            suns[index],
            sun,
            NVR_CASCADE_RESOLUTION,
        );
        if refresh.mandatory {
            mandatory_mask |= 1 << index;
        } else if refresh.quality {
            quality_mask |= 1 << index;
        }
    }
    (
        CascadeDirty::from_mask(mandatory_mask),
        CascadeDirty::from_mask(quality_mask & !mandatory_mask),
    )
}

struct ShadowResources {
    device_identity: usize,
    render_target_count: u32,
    programs: GenerationPrograms,
    far_clear_pixel: PixelShader9,
    actor_reproject_pixel: Option<PixelShader9>,
    point_pixel_one: PixelShader9,
    point_pixel_six: PixelShader9,
    point_pixel_twelve: PixelShader9,
    contact_pixel: PixelShader9,
    composite_pixel: PixelShader9,
    point_only_composite_pixel: PixelShader9,
    exterior_point_only_composite_pixel: PixelShader9,
    directional_composite_pixel: PixelShader9,
    directional: Option<DirectionalResources>,
    points: Option<PointResources>,
    directional_failure_generation: Option<u32>,
    point_failure: Option<PointResourceFailure>,
    consumer: Option<ConsumerTargets>,
    scratch: TraversalScratch,
    /// Retained actor subtree pose fingerprints from the last transaction,
    /// sorted by actor root for a linear merge with the current actor set.
    ///
    /// Device-scoped and rebuilt from the borrowed, per-transaction actor list;
    /// it never retains a native pointer across a common-shadow call.
    retained_actor_pose: Vec<RetainedActorPose>,
    /// Reused build buffer for the current actor pose set; swapped with
    /// `retained_actor_pose` each transaction so no per-frame allocation occurs.
    actor_pose_scratch: Vec<RetainedActorPose>,
    /// Scratch traversal stack for the actor pose fingerprint.
    actor_fingerprint_stack: Vec<usize>,
    /// Whether each selected light was demanded (camera-observable) last
    /// transaction, used to force one actor redraw after a deferral.
    point_demanded_last: [bool; POINT_LIGHT_CAPACITY],
    directional_roots: Vec<DirectionalRoot>,
    point_actor_bounds: Vec<[f32; 4]>,
    point_actor_roots: Vec<DirectionalRoot>,
    point_actor_face_masks: Vec<[u8; POINT_LIGHT_CAPACITY]>,
    /// Root-aligned static face coverage for selected point lights.
    point_static_face_masks: Vec<[u8; POINT_LIGHT_CAPACITY]>,
    /// Bounded root-index hierarchy rebuilt only when a selected light needs
    /// regional static ownership. It never retains native scene pointers.
    point_static_spatial: native::PointStaticSpatialIndex,
    /// Face-local static identities allocated only with post-Deferred device
    /// resources, outside the frozen loader-visible pipeline owner.
    point_static_faces: PointStaticFaceCache,
    /// Complete immutable root identity paired with `point_static_faces`.
    ///
    /// Matching this once lets stable lights avoid one complete root scan per
    /// selected cube. A root, cell, or projection change falls back to the
    /// existing regional signature path.
    point_static_root_signature: Option<u64>,
    /// Last all-roots and non-object-LOD static root-set signatures, retained
    /// only for the opt-in `root_all_changed`/`root_nolod_changed` diagnostics.
    root_signature_all: Option<u64>,
    root_signature_non_lod: Option<u64>,
    /// Retained per-root static world state and bound for region-scoped static
    /// refresh, sorted by root, plus a reused build buffer.
    retained_static_roots: Vec<RetainedStaticRoot>,
    static_root_scratch: Vec<RetainedStaticRoot>,
    /// World spheres of static roots that changed since the last transaction.
    changed_static_bounds: Vec<[f32; 4]>,
    /// Set when a static change cannot be scissored (added/removed roots,
    /// missing bounds, overflow, or the first observation) and the face must be
    /// rebuilt in full.
    changed_static_full: bool,
    /// Per-light cross-face caster records, collected once and submitted per
    /// face. Device-scoped and cleared each collection; they never outlive the
    /// transaction that produced them.
    static_caster_records: Vec<render::PointCasterRecord>,
    dynamic_caster_records: Vec<render::PointCasterRecord>,
    cascade_matrices: [[[f32; 4]; 4]; CASCADE_COUNT],
    cascade_projections: [Option<CascadeProjection>; CASCADE_COUNT],
    cascade_origins: [[f32; 3]; CASCADE_COUNT],
    actor_crops: [[f32; 4]; 3],
    cascade_spheres: [[f32; 4]; CASCADE_COUNT],
    cascade_splits: [CascadeSplit; CASCADE_COUNT],
    /// Stabilized light direction paired with each retained atlas quadrant.
    cascade_suns: [[f32; 3]; CASCADE_COUNT],
    // Directional atlas metadata is published as one immutable camera/sun
    // epoch. Atmosphere must never consume a newer sun than the retained maps.
    cascade_sun: [f32; 3],
    production_stage: ShadowProductionStage,
    /// Whether the active transaction may have changed a persistent point face.
    point_texture_writes_started: bool,
    /// Interval-accumulated, opt-in shadow-producer summary counters.
    ///
    /// Device-scoped beside the producer resources; resets with a device. It
    /// never affects rendering and is consulted at most once per transaction.
    debug_log: ShadowDebugLog,
}

/// Caster data prepared once and consumed within one common-shadow invocation.
///
/// Owns the existing reusable vectors temporarily. Borrowed root identities
/// must be cleared before `restore` returns their storage to device resources;
/// neither a no-work miss nor a D3D failure may extend their engine lifetime.
struct PreparedShadowInputs {
    roots: Vec<DirectionalRoot>,
    roots_complete: bool,
    directional_signatures: Option<[DirectionalRootSetSignature; CASCADE_COUNT]>,
    actor_bounds: Vec<[f32; 4]>,
    actor_roots: Vec<DirectionalRoot>,
    actor_face_masks: Vec<[u8; POINT_LIGHT_CAPACITY]>,
    actor_bounds_complete: bool,
    static_face_masks: Vec<[u8; POINT_LIGHT_CAPACITY]>,
    static_spatial: native::PointStaticSpatialIndex,
    static_masks_complete: bool,
    spatial_complete: bool,
    points: PointMapPlan<POINT_LIGHT_CAPACITY>,
    static_root_signature: Option<u64>,
}

impl PreparedShadowInputs {
    /// Discard all borrowed identities and restore reusable allocation owners.
    fn restore(mut self, resources: &mut ShadowResources) {
        self.roots.clear();
        self.actor_bounds.clear();
        self.actor_roots.clear();
        self.actor_face_masks.clear();
        self.static_face_masks.clear();
        resources.directional_roots = self.roots;
        resources.point_actor_bounds = self.actor_bounds;
        resources.point_actor_roots = self.actor_roots;
        resources.point_actor_face_masks = self.actor_face_masks;
        resources.point_static_face_masks = self.static_face_masks;
        resources.point_static_spatial = self.static_spatial;
    }
}

/// Exact failed point-resource request retained until its inputs change.
///
/// A resolution switch can fail because the driver cannot satisfy the peak
/// allocation while the last-good family remains live. Remembering the full
/// request prevents a render-hook allocation storm, while including capacity
/// permits a cheaper retry after the user lowers the light budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PointResourceFailure {
    device_generation: u32,
    resolution: u32,
    capacity: usize,
}

/// Successful lazy branch changes which invalidate retained producer maps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct BranchTransition {
    point_resources_replaced: bool,
}

/// Exterior-only map family. It is created on first exterior production so
/// an interior session never pays for the 4096 atlas or FP16 work surfaces.
struct DirectionalResources {
    /// Optional independent resolve for a group of shared actor maps. Never
    /// aliases a persistent destination sampled by the conversion pass.
    actor_shared_resolve: Option<(Texture9, Surface9)>,
    atlas: Texture9,
    atlas_surface: Surface9,
    /// Four-sample generation target matching NVR custom-quality coverage.
    directional_generation_surface: Surface9,
    /// Reusable single-sample resolve for static and actor map publication.
    _directional_moments: Texture9,
    /// Single-sample resolve copied into one persistent atlas quadrant.
    directional_moments_surface: Surface9,
    /// Bounded multisample targets used to regenerate only exposed clipmap
    /// rows or columns. Their fixed 64-texel minor axis is the executable
    /// producer budget; larger motion falls back to a complete scratch map.
    horizontal_strip: DirectionalStripResources,
    vertical_strip: DirectionalStripResources,
    /// Coverage-aware two-channel actor work target. Static EVSM4 and actor
    /// coverage cannot share a resolve format: averaging a hardware-zero
    /// EVSM clear with a valid sample does not produce a valid distribution.
    directional_actor_generation_surface: Surface9,
    /// Actor near/middle maps packed side-by-side. Packing them behind one
    /// sampler lowers the already-heavy compositor's static instruction and
    /// texture-read footprint. Their fitted projection preserves or increases
    /// caster texel density at half the static-map dimension.
    actor_near_middle_moments: Texture9,
    actor_near_middle_surface: Surface9,
    /// Actor-only far map; cascade three never admits animated actors.
    actor_far_moments: Texture9,
    actor_far_surface: Surface9,
    directional_depth: Surface9,
    directional_actor_depth: Surface9,
    samples: u32,
}

/// One fixed-size multisampled directional strip and its exact resolve.
struct DirectionalStripResources {
    generation_surface: Surface9,
    _moments: Texture9,
    moments_surface: Surface9,
    depth: Surface9,
    width: u32,
    height: u32,
}

/// Canonical point-caster inventory borrowed for one serialized transaction.
///
/// Static signatures and static submissions must consume `roots` together;
/// accepting a different engine-owned leaf list for either side could retain a
/// cube without an occluding wall. `actor_roots` is an optional compact view of
/// the same inventory and never introduces independent ownership.
struct PointCasterIndex<'a> {
    roots: &'a [DirectionalRoot],
    static_spatial: Option<&'a native::PointStaticSpatialIndex>,
    actor_roots: &'a [DirectionalRoot],
    actor_face_masks: &'a [[u8; POINT_LIGHT_CAPACITY]],
    actor_bounds_complete: bool,
}

impl DirectionalStripResources {
    fn create(device: &Device9Ref<'_>, width: u32, height: u32) -> Direct3DResult<Self> {
        let generation_surface = device.create_render_target_surface(
            width,
            height,
            D3DFMT_A16B16G16R16F,
            D3DMULTISAMPLE_4_SAMPLES,
            0,
            false,
        )?;
        let moments = device.create_render_target_texture(width, height, D3DFMT_A16B16G16R16F)?;
        let moments_surface = moments.surface_level(0)?;
        let depth = device.create_depth_stencil_surface(
            width,
            height,
            D3DFMT_D24S8,
            D3DMULTISAMPLE_4_SAMPLES,
            0,
            true,
        )?;
        Ok(Self {
            generation_surface,
            _moments: moments,
            moments_surface,
            depth,
            width,
            height,
        })
    }
}

impl DirectionalResources {
    fn create(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        let atlas = device.create_render_target_texture(
            ATLAS_RESOLUTION,
            ATLAS_RESOLUTION,
            D3DFMT_A16B16G16R16F,
        )?;
        let atlas_surface = atlas.surface_level(0)?;
        // Receiver filtering can soften a recorded edge, but it cannot recover
        // a thin triangle missed by a center-only raster sample. NVR custom
        // quality uses four coverage samples. OMV retains that silhouette
        // quality on one reusable 2048 work surface instead of NVR's complete
        // 4096 multisampled atlas, then resolves only a quadrant that changed.
        let directional_generation_surface = device.create_render_target_surface(
            NVR_CASCADE_RESOLUTION,
            NVR_CASCADE_RESOLUTION,
            D3DFMT_A16B16G16R16F,
            D3DMULTISAMPLE_4_SAMPLES,
            0,
            false,
        )?;
        let directional_moments = device.create_render_target_texture(
            NVR_CASCADE_RESOLUTION,
            NVR_CASCADE_RESOLUTION,
            D3DFMT_A16B16G16R16F,
        )?;
        let directional_moments_surface = directional_moments.surface_level(0)?;
        let horizontal_strip = DirectionalStripResources::create(
            device,
            NVR_CASCADE_RESOLUTION,
            MAX_CLIPMAP_STRIP_WIDTH,
        )?;
        let vertical_strip = DirectionalStripResources::create(
            device,
            MAX_CLIPMAP_STRIP_WIDTH,
            NVR_CASCADE_RESOLUTION,
        )?;
        let create_actor_family = |format| -> Direct3DResult<_> {
            let generation = device.create_render_target_surface(
                ACTOR_MAP_RESOLUTION,
                ACTOR_MAP_RESOLUTION,
                format,
                D3DMULTISAMPLE_4_SAMPLES,
                0,
                false,
            )?;
            let near_middle = device.create_render_target_texture(
                ACTOR_MAP_RESOLUTION * 2,
                ACTOR_MAP_RESOLUTION,
                format,
            )?;
            let far = device.create_render_target_texture(
                ACTOR_MAP_RESOLUTION,
                ACTOR_MAP_RESOLUTION,
                format,
            )?;
            let near_middle_surface = near_middle.surface_level(0)?;
            let far_surface = far.surface_level(0)?;
            Ok((
                generation,
                near_middle,
                near_middle_surface,
                far,
                far_surface,
            ))
        };
        // G16R16F halves the presentation-rate actor bandwidth. Some early
        // shader-model-three devices expose the format for textures but not
        // four-sample render targets; retain a quality-equivalent A16B16G16R16F
        // family there instead of making the complete shadow branch fail.
        let (
            directional_actor_generation_surface,
            actor_near_middle,
            actor_near_middle_surface,
            actor_far,
            actor_far_surface,
        ) = create_actor_family(D3DFMT_G16R16F)
            .or_else(|_| create_actor_family(D3DFMT_A16B16G16R16F))?;
        let directional_depth = device.create_depth_stencil_surface(
            NVR_CASCADE_RESOLUTION,
            NVR_CASCADE_RESOLUTION,
            D3DFMT_D24S8,
            D3DMULTISAMPLE_4_SAMPLES,
            0,
            true,
        )?;
        let directional_actor_depth = device.create_depth_stencil_surface(
            ACTOR_MAP_RESOLUTION,
            ACTOR_MAP_RESOLUTION,
            D3DFMT_D24S8,
            D3DMULTISAMPLE_4_SAMPLES,
            0,
            true,
        )?;
        let actor_shared_resolve = (|| {
            let format = actor_far_surface.desc()?.Format;
            let texture = device.create_render_target_texture(
                ACTOR_MAP_RESOLUTION,
                ACTOR_MAP_RESOLUTION,
                format,
            )?;
            let surface = texture.surface_level(0)?;
            Ok::<_, libpsycho::os::windows::directx9::Direct3DError>((texture, surface))
        })()
        .map_err(|error| {
            log::warn!("[SHADOWS] Shared actor resolve unavailable; retaining independent actor maps: {error}");
            error
        })
        .ok();
        Ok(Self {
            actor_shared_resolve,
            atlas,
            atlas_surface,
            directional_generation_surface,
            _directional_moments: directional_moments,
            directional_moments_surface,
            horizontal_strip,
            vertical_strip,
            directional_actor_generation_surface,
            actor_near_middle_moments: actor_near_middle,
            actor_near_middle_surface,
            actor_far_moments: actor_far,
            actor_far_surface,
            directional_depth,
            directional_actor_depth,
            samples: 4,
        })
    }
}

/// Conservative raster footprint of current or previously published actors.
/// Unknown bounds and eye-plane crossings require a complete face restore.
#[derive(Clone, Copy)]
enum PointActorRegion {
    Empty,
    Rect(ClipmapRect),
    Full,
}

impl PointActorRegion {
    fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Full, _) | (_, Self::Full) => Self::Full,
            (Self::Empty, other) | (other, Self::Empty) => other,
            (Self::Rect(a), Self::Rect(b)) => Self::Rect(ClipmapRect {
                left: a.left.min(b.left),
                top: a.top.min(b.top),
                right: a.right.max(b.right),
                bottom: a.bottom.max(b.bottom),
            }),
        }
    }

    fn rect(self, resolution: u32) -> Option<RECT> {
        match self {
            Self::Empty => None,
            Self::Rect(rect) => Some(d3d_rect(rect)),
            Self::Full => Some(RECT {
                left: 0,
                top: 0,
                right: resolution as i32,
                bottom: resolution as i32,
            }),
        }
    }
}

/// Project copied enclosing spheres through the exact generation matrix.
/// A sphere's AABB encloses every descendant; perspective extrema of that
/// box occur at its corners only while all corners have positive w. Two
/// texels cover rounding, D3D9 raster-center offset and cube sample selection.
fn point_actor_region(
    roots: &[DirectionalRoot],
    point: &native::PointLight,
    matrix: [[f32; 4]; 4],
    origin: [f32; 3],
    face: usize,
    resolution: u32,
) -> PointActorRegion {
    let mut region = PointActorRegion::Empty;
    for root in roots
        .iter()
        .copied()
        .filter(|root| root.intersects_point_face(point.position, point.cube_radius, face))
    {
        let Some(bound) = root.world_sphere() else {
            return PointActorRegion::Full;
        };
        let mut minimum = [f32::INFINITY; 2];
        let mut maximum = [f32::NEG_INFINITY; 2];
        for corner in 0..8 {
            let position: [f32; 4] = [
                bound[0] - origin[0] + if corner & 1 == 0 { -bound[3] } else { bound[3] },
                bound[1] - origin[1] + if corner & 2 == 0 { -bound[3] } else { bound[3] },
                bound[2] - origin[2] + if corner & 4 == 0 { -bound[3] } else { bound[3] },
                1.0,
            ];
            let projected: [f32; 4] = std::array::from_fn(|column| {
                (0..4).map(|row| position[row] * matrix[row][column]).sum()
            });
            if !projected.into_iter().all(f32::is_finite) || projected[3] <= 0.0 {
                return PointActorRegion::Full;
            }
            let uv = [
                projected[0] / projected[3] * 0.5 + 0.5,
                0.5 - projected[1] / projected[3] * 0.5,
            ];
            for axis in 0..2 {
                minimum[axis] = minimum[axis].min(uv[axis]);
                maximum[axis] = maximum[axis].max(uv[axis]);
            }
        }
        let rect = ClipmapRect {
            left: (minimum[0] * resolution as f32 - 2.0)
                .floor()
                .clamp(0.0, resolution as f32) as u32,
            top: (minimum[1] * resolution as f32 - 2.0)
                .floor()
                .clamp(0.0, resolution as f32) as u32,
            right: (maximum[0] * resolution as f32 + 2.0)
                .ceil()
                .clamp(0.0, resolution as f32) as u32,
            bottom: (maximum[1] * resolution as f32 + 2.0)
                .ceil()
                .clamp(0.0, resolution as f32) as u32,
        };
        if rect.left < rect.right && rect.top < rect.bottom {
            region = region.union(PointActorRegion::Rect(rect));
        }
    }
    region
}

/// Project changed static root spheres through the exact generation matrix.
///
/// Conservative superset of `point_actor_region` for arbitrary world spheres:
/// spheres outside the face pyramid are skipped, and a non-finite projection or
/// a sphere without a usable bound returns `Full`. The caller therefore falls
/// back to a full-face rebuild whenever the scissor could cut a shadow the
/// full render would have produced.
fn point_bounds_region(
    bounds: &[[f32; 4]],
    light_position: [f32; 3],
    light_radius: f32,
    matrix: [[f32; 4]; 4],
    origin: [f32; 3],
    face: usize,
    resolution: u32,
) -> PointActorRegion {
    let mut region = PointActorRegion::Empty;
    for bound in bounds {
        // Use the caster inventory's finite influence sphere for both old and
        // new bounds. A distant change cannot alter radial depth on this light.
        if !sphere_intersects_point_light(
            [bound[0], bound[1], bound[2]],
            bound[3],
            light_position,
            light_radius,
        ) {
            continue;
        }
        let center_from_light = [
            bound[0] - light_position[0],
            bound[1] - light_position[1],
            bound[2] - light_position[2],
        ];
        if !sphere_intersects_cube_face(center_from_light, bound[3], face) {
            continue;
        }
        let mut minimum = [f32::INFINITY; 2];
        let mut maximum = [f32::NEG_INFINITY; 2];
        for corner in 0..8 {
            let position: [f32; 4] = [
                bound[0] - origin[0] + if corner & 1 == 0 { -bound[3] } else { bound[3] },
                bound[1] - origin[1] + if corner & 2 == 0 { -bound[3] } else { bound[3] },
                bound[2] - origin[2] + if corner & 4 == 0 { -bound[3] } else { bound[3] },
                1.0,
            ];
            let projected: [f32; 4] = std::array::from_fn(|column| {
                (0..4).map(|row| position[row] * matrix[row][column]).sum()
            });
            if !projected.into_iter().all(f32::is_finite) || projected[3] <= 0.0 {
                return PointActorRegion::Full;
            }
            let uv = [
                projected[0] / projected[3] * 0.5 + 0.5,
                0.5 - projected[1] / projected[3] * 0.5,
            ];
            for axis in 0..2 {
                minimum[axis] = minimum[axis].min(uv[axis]);
                maximum[axis] = maximum[axis].max(uv[axis]);
            }
        }
        let rect = ClipmapRect {
            left: (minimum[0] * resolution as f32 - 2.0)
                .floor()
                .clamp(0.0, resolution as f32) as u32,
            top: (minimum[1] * resolution as f32 - 2.0)
                .floor()
                .clamp(0.0, resolution as f32) as u32,
            right: (maximum[0] * resolution as f32 + 2.0)
                .ceil()
                .clamp(0.0, resolution as f32) as u32,
            bottom: (maximum[1] * resolution as f32 + 2.0)
                .ceil()
                .clamp(0.0, resolution as f32) as u32,
        };
        if rect.left < rect.right && rect.top < rect.bottom {
            region = region.union(PointActorRegion::Rect(rect));
        }
    }
    region
}

/// Bounded local-light map family shared by interior and exterior locations.
struct PointResources {
    /// Last successfully written animated footprint per physical cube face.
    actor_regions: [[PointActorRegion; 6]; POINT_LIGHT_CAPACITY],
    /// Published nearest static-or-animated depth sampled by the receiver.
    point_cubes: Vec<CubeTexture9>,
    /// Cached face interfaces for the published cubes in light-major order.
    point_surfaces: Vec<Surface9>,
    /// Immutable world geometry reused as the base of each published face.
    static_cubes: Vec<CubeTexture9>,
    /// Cached face interfaces for the immutable cubes in light-major order.
    static_surfaces: Vec<Surface9>,
    point_depth: Surface9,
    /// Square face dimension shared by both cube families and depth.
    resolution: u32,
}

impl PointResources {
    /// Create a complete point family without exposing partial allocations.
    ///
    /// The caller retains the old family until this returns `Ok`, so COM
    /// resources accumulated in either local vector are released naturally on
    /// every early error and the render path can continue with its last-good
    /// profile after the user selects that profile again.
    fn create(device: &Device9Ref<'_>, count: usize, resolution: u32) -> Direct3DResult<Self> {
        let mut point_cubes = Vec::with_capacity(POINT_LIGHT_CAPACITY);
        let mut static_cubes = Vec::with_capacity(POINT_LIGHT_CAPACITY);
        for _ in 0..count {
            point_cubes.push(device.create_cube_render_target_texture(resolution, D3DFMT_R32F)?);
            static_cubes.push(device.create_cube_render_target_texture(resolution, D3DFMT_R32F)?);
        }
        let mut point_surfaces = Vec::with_capacity(POINT_LIGHT_CAPACITY * 6);
        let mut static_surfaces = Vec::with_capacity(POINT_LIGHT_CAPACITY * 6);
        for cube in &point_cubes {
            for face in CUBE_FACES {
                point_surfaces.push(cube.surface(face, 0)?);
            }
        }
        for cube in &static_cubes {
            for face in CUBE_FACES {
                static_surfaces.push(cube.surface(face, 0)?);
            }
        }
        let point_depth = device.create_depth_stencil_surface(
            resolution,
            resolution,
            D3DFMT_D24S8,
            D3DMULTISAMPLE_NONE,
            0,
            true,
        )?;
        Ok(Self {
            actor_regions: [[PointActorRegion::Full; 6]; POINT_LIGHT_CAPACITY],
            point_cubes,
            point_surfaces,
            static_cubes,
            static_surfaces,
            point_depth,
            resolution,
        })
    }

    /// Add missing same-resolution cube slots without replacing valid maps.
    ///
    /// Every new COM owner is first constructed in local vectors. Failure
    /// therefore leaves this family byte-for-byte unchanged; success appends
    /// into pointer arrays whose complete configured capacity was reserved at
    /// initial creation. Existing physical cube identities and cached faces
    /// survive a growing nearby-light set.
    fn grow(&mut self, device: &Device9Ref<'_>, count: usize) -> Direct3DResult<()> {
        let requested = count.min(POINT_LIGHT_CAPACITY);
        if requested <= self.point_cubes.len() {
            return Ok(());
        }
        let additional = requested - self.point_cubes.len();
        let mut point_cubes = Vec::with_capacity(additional);
        let mut static_cubes = Vec::with_capacity(additional);
        for _ in 0..additional {
            point_cubes
                .push(device.create_cube_render_target_texture(self.resolution, D3DFMT_R32F)?);
            static_cubes
                .push(device.create_cube_render_target_texture(self.resolution, D3DFMT_R32F)?);
        }
        let mut point_surfaces = Vec::with_capacity(additional * 6);
        let mut static_surfaces = Vec::with_capacity(additional * 6);
        for cube in &point_cubes {
            for face in CUBE_FACES {
                point_surfaces.push(cube.surface(face, 0)?);
            }
        }
        for cube in &static_cubes {
            for face in CUBE_FACES {
                static_surfaces.push(cube.surface(face, 0)?);
            }
        }
        self.point_cubes.extend(point_cubes);
        self.point_surfaces.extend(point_surfaces);
        self.static_cubes.extend(static_cubes);
        self.static_surfaces.extend(static_surfaces);
        Ok(())
    }

    /// Report retained texture/depth payload, excluding driver bookkeeping.
    ///
    /// Cube owners grow to demand and do not shrink with selected-light count.
    fn payload_bytes(&self) -> u64 {
        u64::from(self.resolution).pow(2)
            * ((self.point_cubes.len() + self.static_cubes.len()) as u64 * 6 * 4 + 4)
    }

    /// Return whether this family can satisfy a request without reallocating.
    fn supports(&self, capacity: usize, resolution: u32) -> bool {
        self.resolution == resolution && self.point_cubes.len() >= capacity
    }

    fn shares_resolution(&self, resolution: u32) -> bool {
        self.resolution == resolution
    }

    /// Return one cached published face without a render-time COM query.
    fn point_surface(&self, light: usize, face: usize) -> Direct3DResult<&Surface9> {
        let index = light
            .checked_mul(6)
            .and_then(|base| base.checked_add(face))
            .ok_or_else(direct3d_failure)?;
        self.point_surfaces.get(index).ok_or_else(direct3d_failure)
    }

    /// Clear the changed region in the face that owns current scenery depth.
    /// The caller submits identical static casters under the resulting scissor.
    fn begin_static_refresh(
        &self,
        device: &Device9Ref<'_>,
        light: usize,
        face: usize,
        region: PointActorRegion,
        sampled: bool,
    ) -> Direct3DResult<()> {
        crate::render_state::clear_sampler(device, 1)?;
        let target = if sampled {
            self.point_surface(light, face)?
        } else {
            self.static_surface(light, face)?
        };
        device.set_render_target(0, target)?;
        device.set_depth_stencil_surface(Some(&self.point_depth))?;
        set_viewport(device, 0, 0, self.resolution, self.resolution)?;
        let flags = (D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER | D3DCLEAR_STENCIL) as u32;
        if let PointActorRegion::Rect(rect) = region {
            let rect = d3d_rect(rect);
            device.clear_attachment_rect(&rect, flags, 0xFFFF_FFFF, 1.0, 0)?;
            device.set_render_state(D3DRS_SCISSORTESTENABLE, 1)?;
            device.set_scissor_rect(rect.left, rect.top, rect.right, rect.bottom)
        } else {
            device.clear_attachments(flags, 0xFFFF_FFFF, 1.0, 0)
        }
    }

    /// Snapshot the complete current world depth before the first actor write.
    /// Later actor movement can expose any part of the face.
    fn save_static_backing(
        &self,
        device: &Device9Ref<'_>,
        light: usize,
        face: usize,
    ) -> Direct3DResult<()> {
        crate::render_state::clear_sampler(device, 1)?;
        device.stretch_rect(
            self.point_surface(light, face)?,
            None,
            self.static_surface(light, face)?,
            None,
            D3DTEXF_NONE,
        )
    }

    /// Return one cached immutable face without a render-time COM query.
    fn static_surface(&self, light: usize, face: usize) -> Direct3DResult<&Surface9> {
        let index = light
            .checked_mul(6)
            .and_then(|base| base.checked_add(face))
            .ok_or_else(direct3d_failure)?;
        self.static_surfaces.get(index).ok_or_else(direct3d_failure)
    }
}

fn requested_point_resource_capacity(
    point_lights: bool,
    configured_capacity: usize,
    selected_count: usize,
) -> usize {
    if point_lights {
        selected_count.min(configured_capacity.clamp(1, POINT_LIGHT_CAPACITY))
    } else {
        0
    }
}

impl ShadowResources {
    /// Emit one aggregated shadow-producer summary for the opt-in diagnostics.
    ///
    /// Logged at `info` so the per-effect toggle works at the default logger
    /// level without raising global verbosity. At most one line per second; the
    /// disabled path is a single boolean test. Never mutates rendering state or
    /// performs per-draw work.
    fn emit_debug_log(&mut self, settings: NativeShadowsSettings, now_millis: u64) {
        if !settings.debug_logging {
            return;
        }
        let elapsed = now_millis.saturating_sub(self.debug_log.last_millis);
        if elapsed < 1_000 {
            return;
        }
        log::info!(
            "[SHADOWS] Producer summary per {}ms: transactions={}, dirty_lights={}, moving_lights={}, rebuilt_faces={}, refresh_faces={}, publish_faces={}, merge_faces={}, root_all_changed={}, root_nolod_changed={}, moving_position={}, moving_radius={}, moving_both={}",
            elapsed,
            self.debug_log.transactions,
            self.debug_log.dirty_lights,
            self.debug_log.moving_lights,
            self.debug_log.rebuilt_faces,
            self.debug_log.refresh_faces,
            self.debug_log.publish_faces,
            self.debug_log.merge_faces,
            self.debug_log.root_all_changed,
            self.debug_log.root_nolod_changed,
            self.debug_log.moving_position,
            self.debug_log.moving_radius,
            self.debug_log.moving_both,
        );
        self.debug_log = ShadowDebugLog {
            last_millis: now_millis,
            ..Default::default()
        };
    }

    fn create(device: &Device9Ref<'_>, bytecode: &ShadowBytecode) -> Direct3DResult<Self> {
        let render_target_count = device.simultaneous_render_target_count()?.min(4);
        Ok(Self {
            device_identity: device.as_raw() as usize,
            render_target_count,
            programs: GenerationPrograms {
                directional_vertex: [
                    device.create_vertex_shader(&bytecode.directional_vertex[0])?,
                    device.create_vertex_shader(&bytecode.directional_vertex[1])?,
                    device.create_vertex_shader(&bytecode.directional_vertex[2])?,
                ],
                directional_pixel: device.create_pixel_shader(&bytecode.directional_pixel)?,
                cube_vertex: [
                    device.create_vertex_shader(&bytecode.cube_vertex[0])?,
                    device.create_vertex_shader(&bytecode.cube_vertex[1])?,
                    device.create_vertex_shader(&bytecode.cube_vertex[2])?,
                ],
                cube_pixel: device.create_pixel_shader(&bytecode.cube_pixel)?,
            },
            far_clear_pixel: device.create_pixel_shader(&bytecode.far_clear_pixel)?,
            actor_reproject_pixel: device
                .create_pixel_shader(&bytecode.actor_reproject_pixel)
                .map_err(|error| {
                    log::warn!("[SHADOWS] Actor depth conversion unavailable; retaining independent actor maps: {error}");
                    error
                })
                .ok(),
            point_pixel_one: device.create_pixel_shader(&bytecode.point_accumulation_one)?,
            point_pixel_six: device.create_pixel_shader(&bytecode.point_accumulation_six)?,
            point_pixel_twelve: device.create_pixel_shader(&bytecode.point_accumulation_twelve)?,
            contact_pixel: device.create_pixel_shader(&bytecode.contact)?,
            composite_pixel: device.create_pixel_shader(&bytecode.composite)?,
            point_only_composite_pixel: device
                .create_pixel_shader(&bytecode.point_only_composite)?,
            exterior_point_only_composite_pixel: device
                .create_pixel_shader(&bytecode.exterior_point_only_composite)?,
            directional_composite_pixel: device
                .create_pixel_shader(&bytecode.directional_composite)?,
            directional: None,
            points: None,
            directional_failure_generation: None,
            point_failure: None,
            consumer: None,
            scratch: TraversalScratch::with_capacity(),
            retained_actor_pose: Vec::new(),
            actor_pose_scratch: Vec::new(),
            actor_fingerprint_stack: Vec::with_capacity(MAX_NODE_FINGERPRINT_STACK),
            point_demanded_last: [false; POINT_LIGHT_CAPACITY],
            retained_static_roots: Vec::new(),
            static_root_scratch: Vec::new(),
            changed_static_bounds: Vec::new(),
            changed_static_full: true,
            static_caster_records: Vec::new(),
            dynamic_caster_records: Vec::new(),
            directional_roots: Vec::with_capacity(DIRECTIONAL_ROOT_CACHE_CAPACITY),
            point_actor_bounds: Vec::with_capacity(POINT_ACTOR_BOUND_CACHE_CAPACITY),
            point_actor_roots: Vec::with_capacity(POINT_ACTOR_BOUND_CACHE_CAPACITY),
            point_actor_face_masks: Vec::with_capacity(POINT_ACTOR_BOUND_CACHE_CAPACITY),
            point_static_face_masks: Vec::with_capacity(DIRECTIONAL_ROOT_CACHE_CAPACITY),
            point_static_spatial: native::PointStaticSpatialIndex::with_capacity(),
            point_static_faces: PointStaticFaceCache::default(),
            point_static_root_signature: None,
            root_signature_all: None,
            root_signature_non_lod: None,
            cascade_matrices: [[[0.0; 4]; 4]; CASCADE_COUNT],
            cascade_projections: [None; CASCADE_COUNT],
            cascade_origins: [[0.0; 3]; CASCADE_COUNT],
            actor_crops: [[1.0, 1.0, 0.0, 0.0]; 3],
            cascade_spheres: [[0.0; 4]; CASCADE_COUNT],
            cascade_splits: [CascadeSplit {
                near: 0.0,
                far: 0.0,
            }; CASCADE_COUNT],
            cascade_suns: [[0.0; 3]; CASCADE_COUNT],
            cascade_sun: [0.0; 3],
            production_stage: ShadowProductionStage::Idle,
            point_texture_writes_started: false,
            debug_log: ShadowDebugLog::default(),
        })
    }

    fn ensure_branch(
        &mut self,
        device: &Device9Ref<'_>,
        directional: bool,
        point_capacity: usize,
        generation: u32,
        settings: NativeShadowsSettings,
    ) -> Direct3DResult<BranchTransition> {
        let mut transition = BranchTransition::default();
        if point_capacity != 0 {
            let requested = point_capacity;
            let resolution = settings.dynamic_shadow_quality.cube_resolution();
            let has_matching_resources = self
                .points
                .as_ref()
                .is_some_and(|points| points.supports(requested, resolution));
            let failure = PointResourceFailure {
                device_generation: generation,
                resolution,
                capacity: requested,
            };
            if has_matching_resources {
                // Moving to a working profile is also an explicit retry
                // boundary. If the user later selects a formerly failed tier,
                // make one fresh attempt instead of poisoning it forever.
                self.point_failure = None;
            } else {
                if self.point_failure == Some(failure) {
                    return Err(direct3d_failure());
                }
                let point_update = if let Some(points) = self
                    .points
                    .as_mut()
                    .filter(|points| points.shares_resolution(resolution))
                {
                    points.grow(device, requested).map(|()| None)
                } else {
                    PointResources::create(device, requested, resolution).map(Some)
                };
                match point_update {
                    Ok(Some(points)) => {
                        log::debug!(
                            "[SHADOWS] Local-light resources ready (lights={}, cube_resolution={}, retained_bytes={})",
                            requested,
                            resolution,
                            points.payload_bytes()
                        );
                        // Assignment is the commit point: until every cube and
                        // the matching depth surface exists, `self.points`
                        // continues to own the last-good resource family.
                        self.points = Some(points);
                        self.point_static_faces = PointStaticFaceCache::default();
                        self.point_static_root_signature = None;
                        self.point_failure = None;
                        transition.point_resources_replaced = true;
                    }
                    Ok(None) => {
                        log::debug!(
                            "[SHADOWS] Local-light resources expanded (lights={}, cube_resolution={}, retained_bytes={})",
                            requested,
                            resolution,
                            self.points
                                .as_ref()
                                .map_or(0, PointResources::payload_bytes)
                        );
                        // Same-resolution growth appends complete cube owners
                        // transactionally. Existing maps and their cache
                        // identities remain valid, so no publication reset or
                        // transition is necessary.
                        self.point_failure = None;
                    }
                    Err(error) => {
                        self.point_failure = Some(failure);
                        log::warn!(
                            "[SHADOWS] Could not prepare requested local-light resources (lights={}, cube_resolution={}, device_generation={}): {}",
                            requested,
                            resolution,
                            generation,
                            error
                        );
                        return Err(error);
                    }
                }
            }
        }
        if directional {
            if self.directional_failure_generation == Some(generation) {
                return Err(direct3d_failure());
            }
            if self.directional.is_none() {
                match DirectionalResources::create(device) {
                    Ok(directional) => {
                        log::debug!(
                            "[SHADOWS] Experimental sun resources ready ({} x {} EVSM4 cascades, {}x sampling)",
                            CASCADE_COUNT,
                            NVR_CASCADE_RESOLUTION,
                            directional.samples
                        );
                        self.directional = Some(directional);
                    }
                    Err(error) => {
                        self.directional_failure_generation = Some(generation);
                        log::warn!(
                            "[SHADOWS] Could not create experimental sun resources for device generation {}: {}",
                            generation,
                            error
                        );
                        return Err(error);
                    }
                }
            }
        }
        Ok(transition)
    }

    /// Match invalidation to the exact maps which own the retained pixels.
    /// Publish a fresh signature only after a rebuild/scroll succeeds, because
    /// camera-requested projections do not describe skipped atlas quadrants.
    fn regional_directional_signatures(
        &self,
        roots: &[DirectionalRoot],
    ) -> [DirectionalRootSetSignature; CASCADE_COUNT] {
        let maps = std::array::from_fn(|index| {
            let projection = self.cascade_projections[index]?;
            let minimum =
                cascade_minimum_caster_radius(index, projection.radius, NVR_CASCADE_RESOLUTION)?;
            Some((projection, self.cascade_origins[index], minimum))
        });
        native::regional_directional_root_set_signatures(roots, maps)
    }

    /// Prepare one borrowed caster snapshot and point-map plan before D3D work.
    ///
    /// Native owners remain live only for this serialized common-shadow call.
    /// All vectors retain their existing reserved capacity
    /// and must be returned with `restore` before the native tail resumes.
    unsafe fn prepare_shadow_inputs(
        &mut self,
        scene: NativeScene,
        points: native::PointLightSelection,
        directional: bool,
        demand_cameras: Option<[CameraFrame; 2]>,
        active_cache: PointMapCache,
        active_static_faces: PointStaticFaceCache,
        retained_root_signature: Option<u64>,
    ) -> PreparedShadowInputs {
        self.production_stage = ShadowProductionStage::PointLightInputs;
        let mut prepared = PreparedShadowInputs {
            roots: core::mem::take(&mut self.directional_roots),
            roots_complete: false,
            directional_signatures: None,
            actor_bounds: core::mem::take(&mut self.point_actor_bounds),
            actor_roots: core::mem::take(&mut self.point_actor_roots),
            actor_face_masks: core::mem::take(&mut self.point_actor_face_masks),
            actor_bounds_complete: false,
            static_face_masks: core::mem::take(&mut self.point_static_face_masks),
            static_spatial: core::mem::take(&mut self.point_static_spatial),
            static_masks_complete: false,
            spatial_complete: false,
            points: PointMapPlan::empty(),
            static_root_signature: None,
        };
        let demanded = std::array::from_fn(|source| {
            points.shadowed().get(source).is_none_or(|point| {
                demand_cameras.is_none_or(|cameras| {
                    cameras
                        .into_iter()
                        .any(|camera| point_volume_is_observable(camera, point))
                })
            })
        });
        let has_points = points.shadowed().len() != 0;
        prepared.roots_complete = !(directional || has_points)
            || unsafe { native::collect_directional_roots(scene, &mut prepared.roots) };
        prepared.directional_signatures = (directional && prepared.roots_complete)
            .then(|| self.regional_directional_signatures(prepared.roots.as_slice()));
        prepared.actor_bounds_complete = !(directional || has_points)
            || (prepared.roots_complete
                && unsafe {
                    native::collect_point_actor_bounds(
                        prepared.roots.as_slice(),
                        &mut prepared.actor_bounds,
                        &mut prepared.actor_roots,
                    )
                });
        let mut current = [PointMapSignature::EMPTY; POINT_LIGHT_CAPACITY];
        let mut current_static_faces = [[0_u64; 6]; POINT_LIGHT_CAPACITY];
        let mut dynamic_faces = [0_u8; POINT_LIGHT_CAPACITY];
        prepared.static_face_masks.clear();
        let mut static_masks_complete =
            prepared.roots.len() <= prepared.static_face_masks.capacity();
        let prepared_dynamic_faces = prepared
            .actor_bounds_complete
            .then(|| {
                native::collect_point_actor_face_masks(
                    prepared.actor_bounds.as_slice(),
                    points.shadowed(),
                    demanded,
                    &mut prepared.actor_face_masks,
                )
            })
            .flatten();
        if prepared_dynamic_faces.is_none() {
            prepared.actor_bounds_complete = false;
        }
        // Actor pose delta. A face re-submits actor geometry only when a
        // covering actor's pose changed, entered, or left. The complete current
        // footprint (`prepared_dynamic_faces`) still drives which faces submit
        // actor geometry; this delta drives which faces actually re-render.
        let mut dynamic_dirty_faces = [0_u8; POINT_LIGHT_CAPACITY];
        if prepared_dynamic_faces.is_some() && prepared.actor_bounds_complete {
            let mut current_actors = core::mem::take(&mut self.actor_pose_scratch);
            current_actors.clear();
            for (actor_index, root) in prepared.actor_roots.iter().enumerate() {
                let fingerprint = unsafe {
                    render::actor_pose_fingerprint(root.node(), &mut self.actor_fingerprint_stack)
                };
                current_actors.push(RetainedActorPose {
                    root: root.node() as usize,
                    fingerprint,
                    masks: prepared
                        .actor_face_masks
                        .get(actor_index)
                        .copied()
                        .unwrap_or([0; POINT_LIGHT_CAPACITY]),
                });
            }
            current_actors.sort_unstable_by_key(|actor| actor.root);
            let mut retained = core::mem::take(&mut self.retained_actor_pose);
            retained.sort_unstable_by_key(|actor| actor.root);
            let (mut retained_index, mut current_index) = (0_usize, 0_usize);
            while retained_index < retained.len() || current_index < current_actors.len() {
                if retained_index < retained.len()
                    && (current_index == current_actors.len()
                        || retained[retained_index].root < current_actors[current_index].root)
                {
                    // Departed actor: erase each retained silhouette this frame.
                    for face in 0..POINT_LIGHT_CAPACITY {
                        dynamic_dirty_faces[face] |= retained[retained_index].masks[face];
                    }
                    retained_index += 1;
                    continue;
                }
                if current_index < current_actors.len()
                    && (retained_index == retained.len()
                        || current_actors[current_index].root < retained[retained_index].root)
                {
                    // New actor: submit every face it now covers.
                    for face in 0..POINT_LIGHT_CAPACITY {
                        dynamic_dirty_faces[face] |= current_actors[current_index].masks[face];
                    }
                    current_index += 1;
                    continue;
                }
                // Same actor: refresh faces whose coverage changed or whose pose
                // changed.
                let previous = retained[retained_index];
                let current = current_actors[current_index];
                for face in 0..POINT_LIGHT_CAPACITY {
                    dynamic_dirty_faces[face] |= previous.masks[face] ^ current.masks[face];
                    if previous.fingerprint != current.fingerprint {
                        dynamic_dirty_faces[face] |= current.masks[face];
                    }
                }
                retained_index += 1;
                current_index += 1;
            }
            self.retained_actor_pose = current_actors;
            self.actor_pose_scratch = retained;
        } else {
            dynamic_dirty_faces = [super::contract::ALL_CUBE_FACES; POINT_LIGHT_CAPACITY];
            self.retained_actor_pose.clear();
        }
        // A light that becomes camera-observable after being deferred must
        // redraw its actor coverage once, because its retained faces were frozen
        // while it was not demanded.
        for index in 0..points.shadowed().len().min(POINT_LIGHT_CAPACITY) {
            if !self.point_demanded_last[index] && demanded[index] {
                dynamic_dirty_faces[index] |= prepared_dynamic_faces
                    .map_or(super::contract::ALL_CUBE_FACES, |faces| faces[index]);
            }
            self.point_demanded_last[index] = demanded[index];
        }
        let previous_root_signature = self.root_signature_non_lod;
        let current_static_root_signature = has_points.then(|| {
            let (all, non_lod) =
                native::point_static_root_set_signature_pair(prepared.roots.as_slice());
            // Opt-in churn attribution: how often the scene-wide static root set
            // changed, with and without object-LOD roots. A stable non-LOD hash
            // beside a churning all-roots hash implicates the LOD root.
            if self.root_signature_all != Some(all) {
                self.debug_log.root_all_changed = self.debug_log.root_all_changed.saturating_add(1);
            }
            if self.root_signature_non_lod != Some(non_lod) {
                self.debug_log.root_nolod_changed =
                    self.debug_log.root_nolod_changed.saturating_add(1);
            }
            self.root_signature_all = Some(all);
            self.root_signature_non_lod = Some(non_lod);
            // The reuse gate covers exactly the point-caster root set, which
            // excludes object LOD, so a churning LOD bound cannot force a
            // per-frame regional rescan.
            non_lod
        });
        let can_reuse_static_signatures = current_static_root_signature == retained_root_signature;
        // Region-scoped static refresh: identify exactly which static roots
        // changed since the last transaction. The union of their old and new
        // world bounds scopes the static re-render to the neighborhood whose
        // depth can actually differ, instead of re-rasterizing the whole face.
        // An add/remove, a missing bound, or overflow forces a full-face
        // fallback so the scissor can never leave a hole.
        self.changed_static_bounds.clear();
        self.changed_static_full = true;
        {
            let mut current = core::mem::take(&mut self.static_root_scratch);
            current.clear();
            for root in prepared
                .roots
                .iter()
                .copied()
                .filter(|root| !root.is_land && !root.is_lod && !root.is_dynamic_actor())
            {
                current.push(RetainedStaticRoot {
                    root: root.node() as usize,
                    world_state: root.world_state_hash(),
                    bound: root.world_sphere(),
                });
            }
            current.sort_unstable_by_key(|entry| entry.root);
            let mut retained = core::mem::take(&mut self.retained_static_roots);
            retained.sort_unstable_by_key(|entry| entry.root);
            let mut changed = core::mem::take(&mut self.changed_static_bounds);
            changed.clear();
            // First observation of a nonempty static set has no retained region
            // to compare against, so it rebuilds in full.
            let mut full = !current.is_empty() && retained.is_empty();
            let (mut retained_index, mut current_index) = (0_usize, 0_usize);
            while retained_index < retained.len() || current_index < current.len() {
                if retained_index < retained.len()
                    && (current_index == current.len()
                        || retained[retained_index].root < current[current_index].root)
                {
                    match retained[retained_index].bound {
                        Some(bound) => changed.push(bound),
                        None => full = true,
                    }
                    retained_index += 1;
                } else if current_index < current.len()
                    && (retained_index == retained.len()
                        || current[current_index].root < retained[retained_index].root)
                {
                    match current[current_index].bound {
                        Some(bound) => changed.push(bound),
                        None => full = true,
                    }
                    current_index += 1;
                } else {
                    if retained[retained_index].world_state != current[current_index].world_state {
                        match (retained[retained_index].bound, current[current_index].bound) {
                            (Some(old), Some(new)) => {
                                changed.push(old);
                                changed.push(new);
                            }
                            _ => full = true,
                        }
                    }
                    retained_index += 1;
                    current_index += 1;
                }
                if changed.len() > MAX_CHANGED_STATIC_BOUNDS {
                    full = true;
                    changed.clear();
                    break;
                }
            }
            self.retained_static_roots = current;
            self.static_root_scratch = retained;
            self.changed_static_bounds = changed;
            // A failed transaction can advance the root observation before
            // the corresponding pixels commit. Its next delta alone cannot
            // describe everything that must be redrawn on the retained faces.
            self.changed_static_full = full || previous_root_signature != retained_root_signature;
        }
        let mut spatial_attempted = false;
        let mut spatial_complete = false;
        // Cube-face resolution owns the per-light projected caster minimum.
        let point_resolution = self.points.as_ref().map_or(0, |points| points.resolution);
        for (index, point) in points.shadowed().iter().enumerate() {
            let current_dynamic_faces = prepared_dynamic_faces
                .map_or(super::contract::ALL_CUBE_FACES, |faces| faces[index]);
            let mut signature = PointMapSignature {
                identity: point.identity,
                position: point.position,
                radius: point.cube_radius,
                caster_signature: 0,
            };
            // Opt-in moving-light attribution: classify a projection change as
            // position, radius, or both. `moving_lights` in the summary counts
            // exact-projection rejections; this separates real motion from a
            // radius-only change (for example an animated or flickering source).
            if demanded[index]
                && let Some(retained) = active_cache.retained_signature(point.identity)
            {
                let position_changed =
                    retained.position.map(f32::to_bits) != signature.position.map(f32::to_bits);
                let radius_changed = retained.radius.to_bits() != signature.radius.to_bits();
                match (position_changed, radius_changed) {
                    (true, true) => {
                        self.debug_log.moving_both = self.debug_log.moving_both.saturating_add(1);
                    }
                    (true, false) => {
                        self.debug_log.moving_position =
                            self.debug_log.moving_position.saturating_add(1);
                    }
                    (false, true) => {
                        self.debug_log.moving_radius =
                            self.debug_log.moving_radius.saturating_add(1);
                    }
                    (false, false) => {}
                }
            }
            if !demanded[index] {
                signature.caster_signature = u64::MAX;
                current[index] = signature;
                current_static_faces[index] = [u64::MAX; 6];
                continue;
            }
            let minimum_radius =
                super::contract::point_caster_minimum_radius(point.cube_radius, point_resolution);
            let retained = (can_reuse_static_signatures
                && active_cache.static_roots_match(
                    active_static_faces,
                    signature,
                    current_static_root_signature,
                ))
            .then(|| active_cache.retained_static_signatures(active_static_faces, signature));
            let (cube_signature, face_signatures) = retained.flatten().unwrap_or_else(|| {
                let current = if static_masks_complete {
                    if prepared.static_face_masks.is_empty() && !prepared.roots.is_empty() {
                        // Stable rooms do not touch the 512 KiB mask buffer.
                        // Initialize it only when one exact projection or root
                        // change actually needs regional caster ownership.
                        prepared
                            .static_face_masks
                            .resize(prepared.roots.len(), [0; POINT_LIGHT_CAPACITY]);
                    }
                    if !spatial_attempted {
                        spatial_complete =
                            prepared.static_spatial.rebuild(prepared.roots.as_slice());
                        spatial_attempted = true;
                    }
                    let indexed = spatial_complete.then(|| {
                        prepared.static_spatial.collect_face_masks_for_light(
                            prepared.roots.as_slice(),
                            point.position,
                            point.cube_radius,
                            minimum_radius,
                            index,
                            prepared.static_face_masks.as_mut_slice(),
                        )
                    });
                    let current = indexed.flatten().or_else(|| {
                        native::collect_point_static_face_masks_for_light(
                            prepared.roots.as_slice(),
                            point.position,
                            point.cube_radius,
                            minimum_radius,
                            index,
                            prepared.static_face_masks.as_mut_slice(),
                        )
                    });
                    match current {
                        Some(current) => current,
                        None => {
                            static_masks_complete = false;
                            native::point_scene_static_signatures(
                                prepared.roots.as_slice(),
                                point.position,
                                point.cube_radius,
                                minimum_radius,
                            )
                        }
                    }
                } else {
                    native::point_scene_static_signatures(
                        prepared.roots.as_slice(),
                        point.position,
                        point.cube_radius,
                        minimum_radius,
                    )
                };
                (current.cube, current.faces)
            });
            signature.caster_signature = cube_signature;
            current[index] = signature;
            current_static_faces[index] = face_signatures;
            dynamic_faces[index] = current_dynamic_faces;
        }
        prepared.points = active_cache.plan_with_static_faces_and_delta(
            active_static_faces,
            current,
            current_static_faces,
            dynamic_faces,
            dynamic_dirty_faces,
            points.shadowed().len(),
        );
        prepared
            .points
            .tag_static_roots(current_static_root_signature);
        prepared
            .points
            .defer_unobserved(demanded, active_cache, active_static_faces);
        prepared.static_masks_complete = static_masks_complete;
        prepared.spatial_complete = spatial_complete;
        prepared.static_root_signature = current_static_root_signature;
        prepared
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_maps(
        &mut self,
        device: &Device9Ref<'_>,
        identity: ShadowPublicationIdentity,
        scene: NativeScene,
        camera: CameraFrame,
        shadow_camera: ShadowCamera,
        points: native::PointLightSelection,
        scheduler: &mut CascadeScheduler,
        last_scene: &mut Option<SceneKind>,
        last_sun: &mut Option<[f32; 3]>,
        last_frustum: &mut Option<[f32; 6]>,
        last_directional_profile: &mut Option<[f32; 2]>,
        last_dynamic_cascade_mask: &mut u8,
        last_directional_roots: &mut Option<[DirectionalRootSetSignature; CASCADE_COUNT]>,
        point_cache: &mut PointMapCache,
        point_cell_identity: &mut usize,
        point_static_faces: &mut PointStaticFaceCache,
        point_static_root_signature: &mut Option<u64>,
        point_transition_identities: &mut [usize; POINT_LIGHT_CAPACITY],
        point_transition_starts: &mut [u64; POINT_LIGHT_CAPACITY],
        now_millis: u64,
        settings: NativeShadowsSettings,
        prepared: &PreparedShadowInputs,
    ) -> Direct3DResult<Option<PublishedFrame>> {
        clear_auxiliary_targets(device, self.render_target_count)?;
        let directional = settings.directional_enabled_for(scene.kind);
        let point_lights = settings.point_enabled_for(scene.kind);
        let sun_competition = capture_sun_competition(scene.kind, directional, point_lights);
        let mut actor_overlay_mask = 0_u8;
        // One cell/root snapshot owns static invalidation, directional actor
        // overlays, and point-light actor coverage. Rewalking every selected
        // light's potentially 8,192-entry geometry list was the dominant CPU
        // cost in light-heavy exteriors and interiors.
        let directional_roots = &prepared.roots;
        let roots_complete = prepared.roots_complete;
        if directional {
            self.production_stage = ShadowProductionStage::DirectionalInputs;
            let sky = backend::native_sky_frame().ok_or_else(direct3d_failure)?;
            let sun = directional_generation_sun(
                *last_sun,
                self.cascade_suns,
                sky.sun_direction,
                crate::fnv_world_pipeline::needs_directional_shadows(),
            )
            .ok_or_else(direct3d_failure)?;
            let frustum = camera_signature(camera);
            let directional_profile = [settings.exterior_distance, settings.cascade_split_lambda];
            let splits = practical_cascade_splits(
                camera.near_z,
                camera.far_z,
                settings.exterior_distance,
                settings.cascade_split_lambda,
            )
            .ok_or_else(direct3d_failure)?;
            let first_projection =
                cascade_projection(shadow_camera, splits[0], sun, NVR_CASCADE_RESOLUTION)
                    .ok_or_else(direct3d_failure)?;
            let mut projections = [first_projection; CASCADE_COUNT];
            for index in 1..CASCADE_COUNT {
                projections[index] =
                    cascade_projection(shadow_camera, splits[index], sun, NVR_CASCADE_RESOLUTION)
                        .ok_or_else(direct3d_failure)?;
            }
            // Collect once so actor bounds can route near animation to the
            // independent overlay and invalidate only intersecting outer maps.
            // The same cache is then reused by every submitted map; it never
            // survives the engine-owned common-shadow transaction.
            let current_root_signature = prepared.directional_signatures;
            let world_admission = crate::fnv_world_pipeline::needs_directional_shadows();
            let dynamic_cascade_mask = if roots_complete && prepared.actor_bounds_complete {
                let requested_maps =
                    world_admission.then(|| projections.map(|projection| (projection, [0.0; 3])));
                let mut mask = native::directional_dynamic_cascade_mask(
                    prepared.actor_roots.as_slice(),
                    splits,
                    shadow_camera.forward,
                    camera.world_transform.translation,
                    requested_maps.as_ref(),
                );
                // Skipped or scrolled maps may retain a different generation
                // origin. Keep their actor work until the actual rendered map
                // family is known, then select overlays against that family.
                if world_admission
                    && let Some(retained) = actor_world_maps(
                        self.cascade_projections,
                        self.cascade_origins,
                        camera.world_transform.translation,
                    )
                {
                    mask |= native::directional_dynamic_cascade_mask(
                        prepared.actor_roots.as_slice(),
                        splits,
                        shadow_camera.forward,
                        camera.world_transform.translation,
                        Some(&retained),
                    );
                }
                mask
            } else {
                // The complete overflow visitor cannot cheaply precompute
                // actor bounds. Conservatively refresh all actor-capable maps.
                0b0111
            };
            let caster_work = directional_caster_work(
                *last_dynamic_cascade_mask,
                dynamic_cascade_mask,
                roots_complete,
            );
            let frustum_changed = last_frustum
                .is_none_or(|previous| projection_materially_changed(previous, frustum));
            let root_dirty =
                directional_root_set_dirty(*last_directional_roots, current_root_signature);
            let invalidating_change = *last_scene != Some(scene.kind) || frustum_changed;
            let profile_dirty =
                (*last_directional_profile != Some(directional_profile)).then(|| {
                    CascadeDirty::from_mask(cascade_split_change_mask(self.cascade_splits, splits))
                });
            let (mandatory_dirty, quality_dirty) = directional_refresh_work(
                invalidating_change,
                root_dirty,
                profile_dirty,
                caster_work.static_map_mask,
                self.cascade_spheres,
                self.cascade_origins,
                self.cascade_suns,
                projections,
                camera.world_transform.translation,
                sun,
            );
            let mut plan =
                scheduler.plan_refreshes_at_millis(mandatory_dirty, quality_dirty, now_millis);
            // Cell and reference lists are identical for every due cascade.
            // Apply each map's form profile from the scalar metadata gathered
            // above. A capacity overflow uses the complete visitor below; it
            // never drops casters or allocates in this render transaction.
            let render_result = (|| -> Direct3DResult<()> {
                for index in 0..CASCADE_COUNT {
                    if plan.render[index] {
                        self.production_stage = ShadowProductionStage::StaticCascade(index as u8);
                        crate::graphics_diagnostics::add(
                            crate::graphics_diagnostics::Counter::ShadowCascade,
                            1,
                        );
                        let requested_projection = projections[index];
                        let minimum_radius = cascade_minimum_caster_radius(
                            index,
                            requested_projection.radius,
                            NVR_CASCADE_RESOLUTION,
                        )
                        .ok_or_else(direct3d_failure)?;
                        let retained_projection = self.cascade_projections[index];
                        let update = if roots_complete
                            && !mandatory_dirty.contains(index)
                            && self.cascade_suns[index] == sun
                            && let Some(retained) = retained_projection
                        {
                            // Compare both transforms in the retained map's
                            // coordinate origin. Stable clipmaps differ by an
                            // exact integer XY translation; their light-space
                            // depth is deliberately kept in the old domain.
                            let desired = translate_shadow_matrix(
                                requested_projection.world_to_shadow,
                                self.cascade_origins[index],
                                camera.world_transform.translation,
                            );
                            clipmap_texel_delta(
                                retained.world_to_shadow,
                                desired,
                                NVR_CASCADE_RESOLUTION,
                            )
                            .and_then(|delta| {
                                ShadowMapUpdate::scroll(delta[0], delta[1], NVR_CASCADE_RESOLUTION)
                            })
                            .unwrap_or(ShadowMapUpdate::Rebuild)
                        } else {
                            ShadowMapUpdate::Rebuild
                        };

                        let projection = match (update, retained_projection) {
                            (ShadowMapUpdate::Scroll(scroll), Some(retained)) => {
                                let desired = translate_shadow_matrix(
                                    requested_projection.world_to_shadow,
                                    self.cascade_origins[index],
                                    camera.world_transform.translation,
                                );
                                let mut scrolled = retained
                                    .with_xy_origin_from(desired)
                                    .ok_or_else(direct3d_failure)?;
                                let stored = self.cascade_spheres[index];
                                let stored_absolute: [f32; 3] = std::array::from_fn(|axis| {
                                    self.cascade_origins[index][axis] + stored[axis]
                                });
                                let toward_camera: [f32; 3] = std::array::from_fn(|axis| {
                                    camera.world_transform.translation[axis] - stored_absolute[axis]
                                });
                                let parallel = dot3(toward_camera, sun);
                                let perpendicular: [f32; 3] = std::array::from_fn(|axis| {
                                    toward_camera[axis] - sun[axis] * parallel
                                });
                                scrolled.center =
                                    std::array::from_fn(|axis| stored[axis] + perpendicular[axis]);
                                scrolled.receiver_radius = requested_projection.receiver_radius;
                                unsafe {
                                    self.draw_directional_scroll(
                                        device,
                                        scene,
                                        index,
                                        scrolled,
                                        self.cascade_origins[index],
                                        minimum_radius,
                                        directional_roots.as_slice(),
                                        roots_complete && index < 3,
                                        scroll,
                                    )?
                                };
                                scrolled
                            }
                            (ShadowMapUpdate::Reuse, _) => {
                                // Pure light-axis translation does not expose
                                // an XY texel. Retain the valid depth volume;
                                // its guard will request a complete rebuild if
                                // that motion becomes material.
                                plan.render[index] = false;
                                continue;
                            }
                            _ => {
                                unsafe {
                                    self.draw_directional_map(
                                        device,
                                        scene,
                                        index,
                                        requested_projection,
                                        camera.world_transform.translation,
                                        minimum_radius,
                                        roots_complete.then_some(directional_roots.as_slice()),
                                        roots_complete && index < 3,
                                    )?
                                };
                                requested_projection
                            }
                        };
                        // A cached atlas quadrant and its projection are one
                        // immutable result. Replacing only the matrix on skipped
                        // cadence frames samples old moments through a new
                        // transform, producing neutral or displaced shadows while
                        // wasting CPU on a projection that cannot be rendered.
                        // The consumer rebases this retained transform from the
                        // generation origin to the current camera instead.
                        self.cascade_matrices[index] = projection.world_to_shadow;
                        self.cascade_projections[index] = Some(projection);
                        if !matches!(update, ShadowMapUpdate::Scroll(_)) {
                            self.cascade_origins[index] = camera.world_transform.translation;
                        }
                        self.cascade_spheres[index] = [
                            projection.center[0],
                            projection.center[1],
                            projection.center[2],
                            projection.radius,
                        ];
                        self.cascade_splits[index] = splits[index];
                        self.cascade_suns[index] = sun;
                    }
                }
                // Outer overlays are copied first only to keep the historical
                // near-last ordering deterministic. Every result now leaves
                // the reusable resolve immediately for its packed persistent
                // slot, so no later overlay can overwrite a published map.
                // Without optional shared scratch, the far texture doubles
                // as the same-size MSAA resolve. Near/middle first and far
                // last keep that complete fallback's publication intact.
                let overlay_work = if world_admission && prepared.actor_bounds_complete {
                    let maps = actor_world_maps(
                        self.cascade_projections,
                        self.cascade_origins,
                        camera.world_transform.translation,
                    )
                    .ok_or_else(direct3d_failure)?;
                    native::directional_dynamic_cascade_mask(
                        prepared.actor_roots.as_slice(),
                        splits,
                        shadow_camera.forward,
                        camera.world_transform.translation,
                        Some(&maps),
                    )
                } else {
                    caster_work.actor_overlay_mask
                };
                let mut actor_projections = [None; 3];
                let mut actor_crops = [[1.0, 1.0, 0.0, 0.0]; 3];
                for index in 0..3 {
                    if overlay_work & (1 << index) == 0 {
                        continue;
                    }
                    let static_projection =
                        self.cascade_projections[index].ok_or_else(direct3d_failure)?;
                    self.production_stage = ShadowProductionStage::ActorBounds(index as u8);
                    let actor_bounds = if prepared.actor_bounds_complete {
                        native::directional_actor_bounds(
                            prepared.actor_roots.as_slice(),
                            index,
                            static_projection,
                            self.cascade_origins[index],
                        )
                    } else {
                        native::DirectionalActorBounds::FullProjection
                    };
                    let (actor_projection, actor_crop) = match actor_bounds {
                        native::DirectionalActorBounds::NoWork => continue,
                        native::DirectionalActorBounds::Croppable(bounds) => {
                            if let Some(cropped) = static_projection
                                .cropped_to_actor_bounds(bounds, ACTOR_MAP_RESOLUTION)
                            {
                                (cropped.projection, cropped.uv_scale_offset)
                            } else {
                                (static_projection, [1.0, 1.0, 0.0, 0.0])
                            }
                        }
                        native::DirectionalActorBounds::FullProjection => {
                            (static_projection, [1.0, 1.0, 0.0, 0.0])
                        }
                    };
                    actor_projections[index] = Some(actor_projection);
                    actor_crops[index] = actor_crop;
                }
                let mut suppliers = [0_usize, 1, 2];
                let mut map_data = [[1.0, 0.0]; 3];
                let original_crops = actor_crops;
                if prepared.actor_bounds_complete
                    && self.actor_reproject_pixel.is_some()
                    && self
                        .directional
                        .as_ref()
                        .is_some_and(|directional| directional.actor_shared_resolve.is_some())
                {
                    for target in 0..3 {
                        let Some(target_projection) = actor_projections[target] else {
                            continue;
                        };
                        for supplier in 0..3 {
                            if supplier == target {
                                continue;
                            }
                            let Some(shared_projection) = actor_projections[supplier] else {
                                continue;
                            };
                            if self.cascade_suns[target].map(f32::to_bits)
                                != self.cascade_suns[supplier].map(f32::to_bits)
                                || !actor_map_is_at_least_as_dense(
                                    shared_projection,
                                    target_projection,
                                )
                                || (actor_map_is_at_least_as_dense(
                                    target_projection,
                                    shared_projection,
                                ) && supplier > target)
                                || !native::actor_maps_have_same_complete_casters(
                                    prepared.actor_roots.as_slice(),
                                    (
                                        target,
                                        self.cascade_projections[target]
                                            .ok_or_else(direct3d_failure)?,
                                        self.cascade_origins[target],
                                    ),
                                    (
                                        supplier,
                                        self.cascade_projections[supplier]
                                            .ok_or_else(direct3d_failure)?,
                                        self.cascade_origins[supplier],
                                    ),
                                )
                            {
                                continue;
                            }
                            if let Some((crop, depth)) = actor_map_binding(
                                self.cascade_projections[target].ok_or_else(direct3d_failure)?,
                                self.cascade_origins[target],
                                shared_projection,
                                self.cascade_origins[supplier],
                            ) {
                                suppliers[target] = supplier;
                                actor_crops[target] = crop;
                                map_data[target] = depth;
                                break;
                            }
                        }
                    }
                    // A supplier may itself share a denser map. Resolve the
                    // bounded three-entry chain before publishing texture IDs.
                    for target in 0..3 {
                        let mut supplier = suppliers[target];
                        for _ in 0..3 {
                            supplier = suppliers[supplier];
                        }
                        if supplier != target && supplier != suppliers[target] {
                            if let Some((crop, depth)) = actor_map_binding(
                                self.cascade_projections[target].ok_or_else(direct3d_failure)?,
                                self.cascade_origins[target],
                                actor_projections[supplier].ok_or_else(direct3d_failure)?,
                                self.cascade_origins[supplier],
                            ) {
                                suppliers[target] = supplier;
                                actor_crops[target] = crop;
                                map_data[target] = depth;
                            } else {
                                suppliers[target] = target;
                                actor_crops[target] = original_crops[target];
                                map_data[target] = [1.0, 0.0];
                            }
                        }
                    }
                }
                for index in [1_usize, 0, 2] {
                    let Some(actor_projection) = actor_projections[index] else {
                        continue;
                    };
                    if suppliers[index] == index {
                        self.production_stage = ShadowProductionStage::ActorOverlay(index as u8);
                        unsafe {
                            let bindings: [Option<[f32; 2]>; 3] = std::array::from_fn(|target| {
                                (actor_projections[target].is_some() && suppliers[target] == index)
                                    .then_some(map_data[target])
                            });
                            self.draw_directional_actor_overlay(
                                device,
                                scene,
                                index,
                                actor_projection,
                                self.cascade_origins[index],
                                if prepared.actor_bounds_complete {
                                    prepared.actor_roots.as_slice()
                                } else {
                                    directional_roots.as_slice()
                                },
                                (bindings.iter().flatten().count() > 1).then_some(&bindings),
                            )?
                        };
                    }
                    self.actor_crops[index] = actor_crops[index];
                    actor_overlay_mask |= 1 << index;
                }
                Ok(())
            })();
            render_result?;
            scheduler.commit(plan);
            if plan.render[0] {
                self.cascade_sun = sun;
            }
            *last_sun = Some(sun);
            *last_directional_profile = Some(directional_profile);
            *last_dynamic_cascade_mask = dynamic_cascade_mask;
            *last_directional_roots = roots_complete
                .then(|| self.regional_directional_signatures(directional_roots.as_slice()));
            if frustum_changed {
                // Keep the last materially distinct projection as the
                // comparison anchor. Updating this on every sub-pixel jitter
                // would let a slowly changing FOV remain forever inside the
                // per-frame dead band instead of accumulating to a rebuild.
                *last_frustum = Some(frustum);
            }
        }

        // Local sources remain part of native scene lighting outdoors too.
        // Omitting their cubes made the Pip-Boy and practical lights cast no
        // shadow whenever a directional atlas was active. Selection is still
        // capped by the same user-owned budget and unchanged cubes are cached.
        self.production_stage = ShadowProductionStage::PointCasterInputs;
        if !point_caster_inventory_is_complete(points.shadowed().len(), roots_complete) {
            return Err(direct3d_failure());
        }
        let plan = prepared.points;
        let point_draw_result = unsafe {
            self.draw_point_maps(
                device,
                scene,
                camera,
                points.shadowed(),
                PointCasterIndex {
                    roots: directional_roots.as_slice(),
                    static_spatial: prepared
                        .spatial_complete
                        .then_some(&prepared.static_spatial),
                    actor_roots: prepared.actor_roots.as_slice(),
                    actor_face_masks: prepared.actor_face_masks.as_slice(),
                    actor_bounds_complete: prepared.actor_bounds_complete,
                },
                plan,
            )
        };
        point_draw_result?;
        *point_cache = plan.next;
        *point_static_faces = plan.next_static_faces;
        *point_static_root_signature = prepared.static_root_signature;
        *point_cell_identity = scene.cell as usize;
        let point_map_metadata = plan.published;

        // Location identity participates in directional dirty detection. It
        // advances for interiors too, so the retained atlas is neutralized and
        // rebuilt when the next exterior becomes active.
        *last_scene = Some(scene.kind);
        let mut published_points = [PublishedPointLight::default(); POINT_LIGHT_CAPACITY];
        for slot in 0..points.shadowed().len() {
            let source = plan.source_index(slot).ok_or_else(direct3d_failure)?;
            let point = points.shadowed().get(source).ok_or_else(direct3d_failure)?;
            let map = point_map_metadata[slot];
            let (transition_identity, transition_start, transition_weight) =
                point_shadow_transition(
                    point_transition_identities[slot],
                    point_transition_starts[slot],
                    map.identity,
                    now_millis,
                    settings.dynamic_shadow_fade_millis(),
                )
                .ok_or_else(direct3d_failure)?;
            point_transition_identities[slot] = transition_identity;
            point_transition_starts[slot] = transition_start;
            published_points[slot] = PublishedPointLight {
                map_valid: plan.map_is_valid(slot),
                identity: point.identity,
                position: map.position,
                color: point.color,
                receiver_radius: point.receiver_radius,
                cube_radius: map.radius,
                receiver_bias: settings.interior_receiver_bias,
                producer_transition_fade: transition_weight,
                transition_start_millis: transition_start,
            };
        }
        for slot in points.shadowed().len()..POINT_LIGHT_CAPACITY {
            point_transition_identities[slot] = 0;
            point_transition_starts[slot] = now_millis;
        }
        // Native nodes never cross the common-prefix lifetime boundary. Only
        // the allocation is retained for the next serialized invocation.
        Ok(Some(PublishedFrame {
            identity,
            scene: scene.kind,
            directional,
            sun_direction: self.cascade_sun,
            matrices: self.cascade_matrices,
            matrix_origins: self.cascade_origins,
            actor_crops: self.actor_crops,
            actor_overlay_mask,
            splits: self.cascade_splits,
            points: published_points,
            point_count: points.shadowed().len(),
            sun_competition,
        }))
    }

    unsafe fn draw_directional_map(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        cascade: usize,
        projection: CascadeProjection,
        camera_translation: [f32; 3],
        minimum_radius: f32,
        cached_roots: Option<&[DirectionalRoot]>,
        exclude_dynamic_actors: bool,
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        device.set_render_target(0, &directional.directional_generation_surface)?;
        device.set_depth_stencil_surface(Some(&directional.directional_depth))?;
        set_viewport(device, 0, 0, NVR_CASCADE_RESOLUTION, NVR_CASCADE_RESOLUTION)?;
        device.clear_attachments(D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32, 0, 1.0, 0)?;
        draw_evsm_far_clear(
            device,
            &self.far_clear_pixel,
            NVR_CASCADE_RESOLUTION,
            NVR_CASCADE_RESOLUTION,
        )?;
        // The clear helper temporarily detaches depth for its transformed
        // full-screen vertices. Reattach the already-cleared matching depth
        // surface before any geometry writes moments.
        device.set_depth_stencil_surface(Some(&directional.directional_depth))?;
        render::configure_generation_state(device)?;
        render::begin_directional_map(device, &self.programs, projection.world_to_shadow)?;
        let mut draw_result = Ok(());
        let mut draw_root = |root: *mut u8, is_land: bool, is_lod: bool| {
            if draw_result.is_ok() {
                draw_result = unsafe {
                    render::draw_directional_root(
                        device,
                        &self.programs,
                        scene.renderer,
                        projection,
                        camera_translation,
                        scene.first_person_root,
                        root,
                        is_land,
                        is_lod,
                        minimum_radius,
                        false,
                        &mut self.scratch,
                    )
                };
            }
        };
        if let Some(roots) = cached_roots {
            for root in roots.iter().copied().filter(|root| {
                root.enabled_for(cascade) && !(exclude_dynamic_actors && root.is_dynamic_actor())
            }) {
                draw_root(root.node(), root.is_land, root.is_lod);
            }
        } else {
            let complete = unsafe {
                // Capacity overflow is rare and intentionally preserves the
                // old complete bounded visitor instead of reallocating or
                // accepting a partial shadow map.
                native::visit_directional_roots(scene, cascade, |root, is_land, is_lod| {
                    draw_root(root, is_land, is_lod);
                })
            };
            if !complete {
                return Err(direct3d_failure());
            }
        }
        draw_result?;
        self.copy_cascade_to_atlas(device, cascade)
    }

    /// Assemble one translated cascade in unpublished scratch storage.
    ///
    /// The old overlap and every exposed band cover the scratch map exactly.
    /// Publication is a single final copy, so any failed clear, draw, resolve,
    /// or state mutation leaves the currently sampled atlas quadrant intact.
    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_directional_scroll(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        cascade: usize,
        projection: CascadeProjection,
        generation_origin: [f32; 3],
        minimum_radius: f32,
        roots: &[DirectionalRoot],
        exclude_dynamic_actors: bool,
        scroll: ClipmapScroll,
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        let (atlas_x, atlas_y) = cascade_origin(cascade);
        let source_overlap = offset_rect(scroll.source_overlap(), atlas_x, atlas_y);
        let destination_overlap = d3d_rect(scroll.overlap());
        crate::render_state::clear_sampler(device, 0)?;
        device.stretch_rect(
            &directional.atlas_surface,
            Some(&source_overlap),
            &directional.directional_moments_surface,
            Some(&destination_overlap),
            D3DTEXF_NONE,
        )?;

        for rect in scroll.exposed().iter().copied() {
            let horizontal = rect.width() > MAX_CLIPMAP_STRIP_WIDTH;
            let strip = if horizontal {
                &directional.horizontal_strip
            } else {
                &directional.vertical_strip
            };
            debug_assert!(rect.width() <= strip.width && rect.height() <= strip.height);
            let strip_projection = projection
                .cropped_to_texel_rect(rect, NVR_CASCADE_RESOLUTION)
                .ok_or_else(direct3d_failure)?;
            device.set_render_target(0, &strip.generation_surface)?;
            device.set_depth_stencil_surface(Some(&strip.depth))?;
            set_viewport(device, 0, 0, rect.width(), rect.height())?;
            device.clear_attachments(
                D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32,
                0,
                1.0,
                0,
            )?;
            draw_evsm_far_clear(device, &self.far_clear_pixel, rect.width(), rect.height())?;
            device.set_depth_stencil_surface(Some(&strip.depth))?;
            render::configure_generation_state(device)?;
            render::begin_directional_map(
                device,
                &self.programs,
                strip_projection.world_to_shadow,
            )?;
            for root in roots.iter().copied().filter(|root| {
                root.enabled_for(cascade) && !(exclude_dynamic_actors && root.is_dynamic_actor())
            }) {
                unsafe {
                    render::draw_directional_root(
                        device,
                        &self.programs,
                        scene.renderer,
                        strip_projection,
                        generation_origin,
                        scene.first_person_root,
                        root.node(),
                        root.is_land,
                        root.is_lod,
                        minimum_radius,
                        false,
                        &mut self.scratch,
                    )?
                };
            }
            crate::render_state::clear_sampler(device, 0)?;
            device.stretch_rect(
                &strip.generation_surface,
                None,
                &strip.moments_surface,
                None,
                D3DTEXF_NONE,
            )?;
            let strip_source = RECT {
                left: 0,
                top: 0,
                right: rect.width() as i32,
                bottom: rect.height() as i32,
            };
            let scratch_destination = d3d_rect(rect);
            device.stretch_rect(
                &strip.moments_surface,
                Some(&strip_source),
                &directional.directional_moments_surface,
                Some(&scratch_destination),
                D3DTEXF_NONE,
            )?;
        }

        let atlas_destination = RECT {
            left: atlas_x as i32,
            top: atlas_y as i32,
            right: (atlas_x + NVR_CASCADE_RESOLUTION) as i32,
            bottom: (atlas_y + NVR_CASCADE_RESOLUTION) as i32,
        };
        device.stretch_rect(
            &directional.directional_moments_surface,
            None,
            &directional.atlas_surface,
            Some(&atlas_destination),
            D3DTEXF_NONE,
        )?;
        Ok(())
    }

    /// Render animated actors for one cascade into the reusable resolve.
    ///
    /// The static atlas excludes these roots, so a changing player/NPC pose
    /// cannot leave a ghost. A caster-fitted 1024 four-sample target
    /// concentrates samples on occupied light space rather than shading the
    /// empty extent of a full static cascade.
    unsafe fn draw_directional_actor_overlay(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        cascade: usize,
        projection: CascadeProjection,
        camera_translation: [f32; 3],
        roots: &[DirectionalRoot],
        shared_bindings: Option<&[Option<[f32; 2]>; 3]>,
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        device.set_render_target(0, &directional.directional_actor_generation_surface)?;
        device.set_depth_stencil_surface(Some(&directional.directional_actor_depth))?;
        set_viewport(device, 0, 0, ACTOR_MAP_RESOLUTION, ACTOR_MAP_RESOLUTION)?;
        // RG stores `(depth * coverage, coverage)`. A black multisample clear
        // is therefore an exact neutral distribution, while resolve and
        // bilinear filtering preserve partial silhouette coverage linearly.
        // Hardware-zero EVSM4 was not closed under either operation and made
        // tiny actor edge coverage expand into the rectangular artifacts in
        // the 2026-08-13 actor captures.
        device.clear_attachments(
            D3DCLEAR_TARGET as u32 | D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32,
            0,
            1.0,
            0,
        )?;
        render::configure_generation_state(device)?;
        render::begin_directional_map(device, &self.programs, projection.world_to_shadow)?;
        for root in roots
            .iter()
            .copied()
            .filter(|root| unsafe { root.is_active_dynamic_actor() } && root.enabled_for(cascade))
        {
            unsafe {
                render::draw_directional_root(
                    device,
                    &self.programs,
                    scene.renderer,
                    projection,
                    camera_translation,
                    scene.first_person_root,
                    root.node(),
                    false,
                    false,
                    0.0,
                    true,
                    &mut self.scratch,
                )?
            };
        }
        if let Some(bindings) = shared_bindings {
            let (texture, surface) = directional
                .actor_shared_resolve
                .as_ref()
                .ok_or_else(direct3d_failure)?;
            crate::render_state::clear_sampler(device, 0)?;
            device.stretch_rect(
                &directional.directional_actor_generation_surface,
                None,
                surface,
                None,
                D3DTEXF_NONE,
            )?;
            for (target, conversion) in bindings.iter().copied().enumerate() {
                let Some([scale, offset]) = conversion else {
                    continue;
                };
                let (destination, x) = if target < 2 {
                    (
                        &directional.actor_near_middle_surface,
                        target as u32 * ACTOR_MAP_RESOLUTION,
                    )
                } else {
                    (&directional.actor_far_surface, 0)
                };
                publish_shared_actor_distribution(
                    device,
                    self.actor_reproject_pixel
                        .as_ref()
                        .ok_or_else(direct3d_failure)?,
                    texture,
                    destination,
                    x,
                    ACTOR_MAP_RESOLUTION,
                    [scale, offset],
                )?;
            }
            crate::render_state::clear_sampler(device, 0)?;
            return Ok(());
        }
        // Resolve once and copy the complete actor distribution into its
        // persistent packed slot. A full 2048x2048 static/actor merge every
        // frame was substantially more work than selecting the nearer moments
        // only at visible receivers.
        crate::render_state::clear_sampler(device, 0)?;
        // A shared group can publish the far slot before a later independent
        // near/middle draw. Keep that far publication out of resolve scratch.
        // Without the optional scratch, sharing is disabled and the original
        // near/middle/far order still makes the far surface safe to reuse.
        let resolve_surface = if cascade < 2 {
            directional
                .actor_shared_resolve
                .as_ref()
                .map_or(&directional.actor_far_surface, |(_, surface)| surface)
        } else {
            &directional.actor_far_surface
        };
        device.stretch_rect(
            &directional.directional_actor_generation_surface,
            None,
            resolve_surface,
            None,
            D3DTEXF_NONE,
        )?;
        let (destination, destination_rect) = match cascade {
            0 | 1 => {
                let left = cascade as i32 * ACTOR_MAP_RESOLUTION as i32;
                (
                    &directional.actor_near_middle_surface,
                    Some(RECT {
                        left,
                        top: 0,
                        right: left + ACTOR_MAP_RESOLUTION as i32,
                        bottom: ACTOR_MAP_RESOLUTION as i32,
                    }),
                )
            }
            // The full-surface resolve above is already the persistent far
            // publication. Avoid a redundant self-copy, which D3D9 does not
            // define and which would add another 1024-square transfer.
            2 => return Ok(()),
            _ => return Err(direct3d_failure()),
        };
        device.stretch_rect(
            resolve_surface,
            None,
            destination,
            destination_rect.as_ref(),
            D3DTEXF_NONE,
        )?;
        Ok(())
    }

    /// Publish one completed generation map into its persistent atlas slot.
    ///
    /// Filtering at generation time touched every 2048x2048 texel twice even
    /// when only a small on-screen region sampled the map. The consumer now
    /// performs a bounded stable kernel at visible receivers, so this exact
    /// GPU copy is the only full-map publication work.
    fn copy_cascade_to_atlas(
        &mut self,
        device: &Device9Ref<'_>,
        cascade: usize,
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        let (x, y) = cascade_origin(cascade);
        crate::render_state::clear_sampler(device, 0)?;
        // D3D9 resolves a multisampled render target only through a full-size
        // StretchRect into a single-sample surface of the same format. Keep
        // this explicit intermediate separate from the quadrant copy; a
        // partial resolve is not a portable D3D9 operation.
        device.stretch_rect(
            &directional.directional_generation_surface,
            None,
            &directional.directional_moments_surface,
            None,
            D3DTEXF_NONE,
        )?;
        let destination = RECT {
            left: x as i32,
            top: y as i32,
            right: (x + NVR_CASCADE_RESOLUTION) as i32,
            bottom: (y + NVR_CASCADE_RESOLUTION) as i32,
        };
        device.stretch_rect(
            &directional.directional_moments_surface,
            None,
            &directional.atlas_surface,
            Some(&destination),
            D3DTEXF_NONE,
        )?;
        Ok(())
    }

    unsafe fn draw_point_maps(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        points: &PointLightSet,
        casters: PointCasterIndex<'_>,
        plan: PointMapPlan<POINT_LIGHT_CAPACITY>,
    ) -> Direct3DResult<()> {
        if !plan.render_faces.into_iter().any(|faces| faces != 0) {
            return Ok(());
        }
        let point_resolution = self
            .points
            .as_ref()
            .ok_or_else(direct3d_failure)?
            .resolution;
        // A captured engine state may have any prior texture bound. D3D9
        // rejects a cube face as a render target while that cube aliases a
        // sampler, so unbind every pixel sampler inside the state-blocked
        // transaction before touching either persistent cube family.
        for sampler in 0..16 {
            crate::render_state::clear_sampler(device, sampler)?;
        }
        for index in 0..points.len() {
            if plan.render_faces[index] == 0 {
                continue;
            }
            self.debug_log.dirty_lights = self.debug_log.dirty_lights.saturating_add(1);
            if plan.direct_faces[index] != 0 {
                self.debug_log.moving_lights = self.debug_log.moving_lights.saturating_add(1);
            }
            let source = plan.source_index(index).ok_or_else(direct3d_failure)?;
            let point = points.get(source).ok_or_else(direct3d_failure)?;
            let views = point_cube_views(point.relative_position, point.cube_radius)
                .ok_or_else(direct3d_failure)?;
            // One hierarchy walk per light, reused across every dirty face, so a
            // moved light and a scoped static refresh no longer re-traverse the
            // same subtrees once per face. The per-light projected minimum is
            // shared by the signature and the render so they stay identical.
            let minimum_radius =
                super::contract::point_caster_minimum_radius(point.cube_radius, point_resolution);
            if plan.static_faces[index] | plan.direct_faces[index] != 0 {
                unsafe {
                    self.collect_point_static_casters(
                        device,
                        scene,
                        camera,
                        point,
                        casters.roots,
                        casters.static_spatial,
                        minimum_radius,
                    )?
                }
            }
            if plan.dynamic_draw_faces[index] & plan.render_faces[index] != 0 {
                let dynamic_roots = if casters.actor_bounds_complete {
                    casters.actor_roots
                } else {
                    casters.roots
                };
                let dynamic_masks = casters
                    .actor_bounds_complete
                    .then_some(casters.actor_face_masks);
                unsafe {
                    self.collect_point_dynamic_casters(
                        device,
                        scene,
                        camera,
                        point,
                        dynamic_roots,
                        dynamic_masks,
                        source,
                        minimum_radius,
                    )?
                };
            }
            for face in 0..6 {
                if plan.render_faces[index] & (1 << face) == 0 {
                    continue;
                }
                device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
                let current_region = if plan.dynamic_draw_faces[index] & (1 << face) == 0 {
                    PointActorRegion::Empty
                } else if casters.actor_bounds_complete {
                    point_actor_region(
                        casters.actor_roots,
                        point,
                        views[face].world_to_shadow,
                        camera.world_transform.translation,
                        face,
                        point_resolution,
                    )
                } else {
                    PointActorRegion::Full
                };
                let previous_region = self
                    .points
                    .as_ref()
                    .ok_or_else(direct3d_failure)?
                    .actor_regions[index][face];
                let static_dirty = plan.static_faces[index] & (1 << face) != 0;
                // A deferred face may have missed earlier changed bounds.
                // Only an uninterrupted, current face can use this frame's scissor.
                let scoped_static = plan.scoped_static_faces[index] & (1 << face) != 0
                    && !self.changed_static_full
                    && !self.changed_static_bounds.is_empty();
                let static_region = if !static_dirty {
                    PointActorRegion::Empty
                } else if scoped_static {
                    match point_bounds_region(
                        &self.changed_static_bounds,
                        point.position,
                        point.cube_radius,
                        views[face].world_to_shadow,
                        camera.world_transform.translation,
                        face,
                        point_resolution,
                    ) {
                        PointActorRegion::Empty => PointActorRegion::Full,
                        region => region,
                    }
                } else {
                    PointActorRegion::Full
                };
                let restore_region = static_region.union(previous_region).union(current_region);
                for operation in plan.face_operations(index, face).into_iter().flatten() {
                    match operation {
                        PointFaceOperation::RebuildPublished => {
                            self.debug_log.rebuilt_faces =
                                self.debug_log.rebuilt_faces.saturating_add(1);
                            self.production_stage =
                                ShadowProductionStage::PointDirect(index as u8, face as u8);
                            crate::graphics_diagnostics::add(
                                crate::graphics_diagnostics::Counter::ShadowFaceStatic,
                                1,
                            );
                            self.point_texture_writes_started = true;
                            crate::render_state::clear_sampler(device, 1)?;
                            let point_resources =
                                self.points.as_ref().ok_or_else(direct3d_failure)?;
                            let published_surface = point_resources.point_surface(index, face)?;
                            device.set_render_target(0, published_surface)?;
                            device.set_depth_stencil_surface(Some(&point_resources.point_depth))?;
                            set_viewport(device, 0, 0, point_resolution, point_resolution)?;
                            device.clear_attachments(
                                D3DCLEAR_TARGET as u32
                                    | D3DCLEAR_ZBUFFER as u32
                                    | D3DCLEAR_STENCIL as u32,
                                0xFFFF_FFFF,
                                1.0,
                                0,
                            )?;
                            unsafe {
                                self.submit_point_static_face(
                                    device,
                                    scene,
                                    camera,
                                    point,
                                    views[face].world_to_shadow,
                                    face,
                                )?
                            };
                            if plan.dynamic_draw_faces[index] & (1 << face) != 0 {
                                unsafe {
                                    self.submit_point_dynamic_face(
                                        device,
                                        scene,
                                        camera,
                                        point,
                                        views[face].world_to_shadow,
                                        face,
                                        false,
                                    )?
                                };
                            }
                        }
                        PointFaceOperation::RefreshStatic
                        | PointFaceOperation::RefreshSampledStatic => {
                            self.debug_log.refresh_faces =
                                self.debug_log.refresh_faces.saturating_add(1);
                            self.production_stage =
                                ShadowProductionStage::PointStatic(index as u8, face as u8);
                            crate::graphics_diagnostics::add(
                                crate::graphics_diagnostics::Counter::ShadowFaceStatic,
                                1,
                            );
                            self.point_texture_writes_started = true;
                            self.points
                                .as_ref()
                                .ok_or_else(direct3d_failure)?
                                .begin_static_refresh(
                                    device,
                                    index,
                                    face,
                                    static_region,
                                    operation == PointFaceOperation::RefreshSampledStatic,
                                )?;
                            unsafe {
                                self.submit_point_static_face(
                                    device,
                                    scene,
                                    camera,
                                    point,
                                    views[face].world_to_shadow,
                                    face,
                                )?
                            };
                        }
                        PointFaceOperation::SaveStaticBacking => {
                            self.production_stage =
                                ShadowProductionStage::PointPublish(index as u8, face as u8);
                            self.point_texture_writes_started = true;
                            self.points
                                .as_ref()
                                .ok_or_else(direct3d_failure)?
                                .save_static_backing(device, index, face)?;
                        }
                        PointFaceOperation::PublishStatic => {
                            self.debug_log.publish_faces =
                                self.debug_log.publish_faces.saturating_add(1);
                            self.production_stage =
                                ShadowProductionStage::PointPublish(index as u8, face as u8);
                            self.point_texture_writes_started = true;
                            let point_resources =
                                self.points.as_ref().ok_or_else(direct3d_failure)?;
                            let static_surface = point_resources.static_surface(index, face)?;
                            let published_surface = point_resources.point_surface(index, face)?;
                            // The sampled cube always starts as the complete
                            // retained world. Replacing this copy with a far
                            // clear produces an animated-only map: static
                            // shadows disappear while every producer and
                            // receiver cost remains.
                            if let Some(rect) = restore_region.rect(point_resolution) {
                                restore_static_point_region(
                                    device,
                                    &static_surface,
                                    &published_surface,
                                    rect,
                                )?;
                            }
                        }
                        PointFaceOperation::MergeAnimated => {
                            self.debug_log.merge_faces =
                                self.debug_log.merge_faces.saturating_add(1);
                            crate::graphics_diagnostics::add(
                                crate::graphics_diagnostics::Counter::ShadowFaceDynamic,
                                1,
                            );
                            self.production_stage =
                                ShadowProductionStage::PointAnimated(index as u8, face as u8);
                            self.point_texture_writes_started = true;
                            let point_resources =
                                self.points.as_ref().ok_or_else(direct3d_failure)?;
                            let published_surface = point_resources.point_surface(index, face)?;
                            device.set_render_target(0, published_surface)?;
                            device.set_depth_stencil_surface(Some(&point_resources.point_depth))?;
                            set_viewport(device, 0, 0, point_resolution, point_resolution)?;
                            // The reusable D3D depth surface contains only
                            // this actor pass. The pixel shader therefore
                            // merges actor and retained static radial depths.
                            let Some(rect) = current_region.rect(point_resolution) else {
                                continue;
                            };
                            device.clear_attachment_rect(
                                &rect,
                                D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32,
                                0,
                                1.0,
                                0,
                            )?;
                            device.set_scissor_rect(
                                rect.left,
                                rect.top,
                                rect.right,
                                rect.bottom,
                            )?;
                            device.set_render_state(D3DRS_SCISSORTESTENABLE, 1)?;
                            device.set_cube_texture(1, &point_resources.static_cubes[index])?;
                            set_point_clamp_sampler(device, 1)?;
                            unsafe {
                                self.submit_point_dynamic_face(
                                    device,
                                    scene,
                                    camera,
                                    point,
                                    views[face].world_to_shadow,
                                    face,
                                    true,
                                )?
                            };
                        }
                    }
                }
                device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
                self.points
                    .as_mut()
                    .ok_or_else(direct3d_failure)?
                    .actor_regions[index][face] = current_region;
            }
        }
        Ok(())
    }

    /// Collect immutable point casters once for every dirty face of one light.
    ///
    /// # Safety
    ///
    /// `scene`, `point`, and every root must remain live for the common-shadow
    /// transaction.
    unsafe fn collect_point_static_casters(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        point: &native::PointLight,
        roots: &[DirectionalRoot],
        static_spatial: Option<&native::PointStaticSpatialIndex>,
        minimum_radius: f32,
    ) -> Direct3DResult<()> {
        self.static_caster_records.clear();
        let programs = &self.programs;
        let scratch = &mut self.scratch;
        let records = &mut self.static_caster_records;
        let mut collect_candidate = |root_index: usize| -> Direct3DResult<()> {
            let root = roots[root_index];
            if !root.is_point_static_caster(point.position, point.cube_radius, minimum_radius) {
                return Ok(());
            }
            unsafe {
                render::collect_point_casters(
                    device,
                    programs,
                    scene.renderer,
                    camera.world_transform.translation,
                    scene.first_person_root,
                    point.relative_position,
                    point.cube_radius,
                    minimum_radius,
                    root.node(),
                    root.is_land,
                    root.is_lod,
                    CasterSubset::Static,
                    scratch,
                    records,
                )
            }
        };
        if let Some(spatial) = static_spatial {
            spatial.try_visit_light_candidates(
                roots,
                point.position,
                point.cube_radius,
                &mut collect_candidate,
            )?;
        } else {
            for root_index in 0..roots.len() {
                collect_candidate(root_index)?;
            }
        }
        Ok(())
    }

    /// Collect animated point casters once for every dirty face of one light.
    ///
    /// A root is pre-filtered by the light volume; the per-face filter is the
    /// collected record mask, which is the same predicate the per-face path uses.
    ///
    /// # Safety
    ///
    /// `scene`, `point`, and all `roots` must belong to the active serialized
    /// common-shadow transaction.
    unsafe fn collect_point_dynamic_casters(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        point: &native::PointLight,
        roots: &[DirectionalRoot],
        actor_face_masks: Option<&[[u8; POINT_LIGHT_CAPACITY]]>,
        source: usize,
        minimum_radius: f32,
    ) -> Direct3DResult<()> {
        self.dynamic_caster_records.clear();
        let programs = &self.programs;
        let scratch = &mut self.scratch;
        let records = &mut self.dynamic_caster_records;
        for (root_index, root) in roots.iter().copied().enumerate() {
            let touches_light = actor_face_masks
                .and_then(|masks| masks.get(root_index))
                .and_then(|masks| masks.get(source))
                .map_or_else(
                    || root.intersects_point_light(point.position, point.cube_radius),
                    |faces| *faces != 0,
                );
            if !root.is_dynamic_actor()
                || !unsafe { root.is_active_dynamic_actor() }
                || !touches_light
            {
                continue;
            }
            unsafe {
                render::collect_point_casters(
                    device,
                    programs,
                    scene.renderer,
                    camera.world_transform.translation,
                    scene.first_person_root,
                    point.relative_position,
                    point.cube_radius,
                    minimum_radius,
                    root.node(),
                    root.is_land,
                    root.is_lod,
                    CasterSubset::DynamicDirect,
                    scratch,
                    records,
                )?
            };
        }
        Ok(())
    }

    /// Submit the collected immutable records for one point-cube face.
    ///
    /// # Safety
    ///
    /// The face target/depth/viewport must already be bound; records must come
    /// from a collection in this transaction.
    #[allow(clippy::too_many_arguments)]
    unsafe fn submit_point_static_face(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        point: &native::PointLight,
        world_to_shadow: [[f32; 4]; 4],
        face: usize,
    ) -> Direct3DResult<()> {
        render::configure_generation_state(device)?;
        render::begin_point_face(
            device,
            &self.programs,
            world_to_shadow,
            [
                point.relative_position[0],
                point.relative_position[1],
                point.relative_position[2],
                point.cube_radius,
            ],
        )?;
        unsafe {
            render::submit_point_casters(
                device,
                &self.programs,
                scene.renderer,
                camera.world_transform.translation,
                scene.first_person_root,
                point.relative_position,
                point.cube_radius,
                face,
                CasterSubset::Static,
                &mut self.scratch,
                &self.static_caster_records,
            )
        }
    }

    /// Submit the collected animated records for one point-cube face.
    ///
    /// # Safety
    ///
    /// The face target/depth/viewport and any retained-cube sampler must already
    /// be bound; records must come from a collection in this transaction.
    #[allow(clippy::too_many_arguments)]
    unsafe fn submit_point_dynamic_face(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        point: &native::PointLight,
        world_to_shadow: [[f32; 4]; 4],
        face: usize,
        merge_static: bool,
    ) -> Direct3DResult<()> {
        render::configure_generation_state(device)?;
        render::begin_point_face(
            device,
            &self.programs,
            world_to_shadow,
            [
                point.relative_position[0],
                point.relative_position[1],
                point.relative_position[2],
                point.cube_radius,
            ],
        )?;
        let subset = if merge_static {
            CasterSubset::DynamicMerge
        } else {
            CasterSubset::DynamicDirect
        };
        unsafe {
            render::submit_point_casters(
                device,
                &self.programs,
                scene.renderer,
                camera.world_transform.translation,
                scene.first_person_root,
                point.relative_position,
                point.cube_radius,
                face,
                subset,
                &mut self.scratch,
                &self.dynamic_caster_records,
            )
        }
    }

    unsafe fn consume(
        &mut self,
        device: Device9Ref<'_>,
        context: ActiveWorldContext,
        mut publication: PublishedFrame,
        now_millis: u64,
        settings: NativeShadowsSettings,
    ) -> Direct3DResult<bool> {
        // Atmosphere may request maps while surface sun shadows stay disabled.
        // Mask only this copied consumer publication; the atlas remains available.
        publication.directional &= settings.sun_shadows;
        if !consumer_has_shadow_work(publication.directional, publication.point_count) {
            return Ok(false);
        }
        let provider = backend::active_depth_provider();
        let source = device.render_target(0)?;
        let desc = source.desc()?;
        if desc.Width == 0 || desc.Height == 0 {
            return Ok(false);
        }
        if source.as_raw() as usize != context.color_surface {
            return Ok(false);
        }
        let camera = context.depth_camera;
        if !camera.world_transform.available {
            return Ok(false);
        }
        let point_plan =
            point_consumer_plan_for_frame(publication, camera, desc.Width, desc.Height)
                .ok_or_else(direct3d_failure)?;
        let Some(work) = ShadowConsumerWorkPlan::new(publication.directional, point_plan) else {
            // Point-light selection is view-invariant for producer stability,
            // but a point-only publication with no visible receiver pixels is
            // a mathematical color no-op. Stop before depth acquisition,
            // target allocation, and the 243-call consumer state journal.
            return Ok(false);
        };
        let depth = match unsafe {
            backend::resolve_scene_depth(
                provider,
                device.as_raw().cast(),
                Some(context.rendered_texture as *mut c_void),
                DepthResolveSlot::World,
                DepthResolveStage::PreAlphaWorld,
                Some(context.depth_camera),
                "FNV shadows before alpha and atmosphere",
                context.render_epoch,
            )
        } {
            DepthResolveOutcome::Resolved { depth, .. } => depth,
            DepthResolveOutcome::Busy | DepthResolveOutcome::Rejected => return Ok(false),
        };
        let Some(depth_texture) = depth.texture else {
            return Ok(false);
        };
        if depth.world_projection.reversed_depth.is_none() {
            return Ok(false);
        }
        if depth.world_projection.source_surface != context.depth_surface {
            return Ok(false);
        }
        let recreate = self
            .consumer
            .as_ref()
            .is_none_or(|targets| !targets.matches(&desc));
        if recreate {
            self.consumer = Some(ConsumerTargets::create(&device, &desc)?);
        }
        self.consumer
            .as_mut()
            .ok_or_else(direct3d_failure)?
            .ensure_branch(
                &device,
                work.has_point_work(),
                publication.directional && settings.contact_shadows,
                &desc,
            )?;
        let targets = self.consumer.as_ref().ok_or_else(direct3d_failure)?;
        let slots = RenderTargetSlots::from_reported_count(self.render_target_count);
        let attachments = RenderAttachments::capture(&device, slots)?;
        let d3d_state = capture_exact_render_state(|| ShadowConsumerState9::capture(&device))?;
        let draw_result = self.draw_consumer(
            &device,
            &source,
            &desc,
            depth,
            depth_texture.as_ptr(),
            camera,
            publication,
            now_millis,
            work,
            targets,
            settings,
        );
        if draw_result.is_err()
            && let Some(local_lights) = targets.local_lights.as_ref()
        {
            // The accumulation targets persist across frames but D3D writes
            // are not transactional. A failure after one scissored batch may
            // leave data outside the last successfully published coverage.
            // Force the next admitted frame through a full clear instead of
            // allowing that unknown prefix to survive as a rectangular island.
            local_lights.invalidate();
        }
        finish_exact_render_transaction(&device, &attachments, draw_result, || {
            d3d_state.restore(&device)
        })?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_consumer(
        &self,
        device: &Device9Ref<'_>,
        source: &Surface9,
        desc: &D3DSURFACE_DESC,
        depth: DepthFrame,
        depth_texture: *mut c_void,
        camera: CameraFrame,
        publication: PublishedFrame,
        now_millis: u64,
        work: ShadowConsumerWorkPlan,
        targets: &ConsumerTargets,
        settings: NativeShadowsSettings,
    ) -> Direct3DResult<()> {
        clear_auxiliary_targets(device, self.render_target_count)?;
        bind_fullscreen_state(device)?;
        let common = consumer_camera_constants(desc, depth, camera);
        let mut matrices = publication.matrices;
        for index in 0..CASCADE_COUNT {
            matrices[index] = translate_shadow_matrix(
                matrices[index],
                camera.world_transform.translation,
                publication.matrix_origins[index],
            );
        }
        let splits = publication.cascade_splits();

        let mut point_camera = common;
        point_camera[1] = point_depth_constants(common[1], common[6][0]);
        point_camera[2] = point_frustum_constants(common[2]);
        if work.has_point_work() {
            let local_lights = targets.local_lights.as_ref().ok_or_else(direct3d_failure)?;
            let mut constants = point_camera;
            constants[6] = [
                depth.world_projection.reversed_depth_f32(),
                0.0,
                settings.interior_receiver_bias,
                self.points
                    .as_ref()
                    .ok_or_else(direct3d_failure)?
                    .resolution as f32,
            ];
            device.set_render_target(0, &local_lights.deficit_surface)?;
            device.set_render_target(1, &local_lights.total_surface)?;
            set_viewport(device, 0, 0, local_lights.width, local_lights.height)?;
            let plan = work.points();
            let view = shadow_camera(camera).ok_or_else(direct3d_failure)?;
            let current_coverage = plan.coverage();
            prepare_local_light_accumulation(device, local_lights)?;
            // Reconstruct depth and the edge-aware normal inside the same
            // scissored draw that consumes the cubes. The equations are
            // identical to the former geometry pass, but its full-resolution
            // FP16 write/read pair and render-target transition disappear.
            unsafe { device.set_raw_base_texture(0, depth_texture)? };
            set_point_clamp_sampler(device, 0)?;
            device.set_pixel_shader_constant_f(0, &constants)?;
            let mut drew_batch = false;
            for draw in plan.draws() {
                let point_pixel = match draw.count {
                    0 | 1 => &self.point_pixel_one,
                    2..=6 => &self.point_pixel_six,
                    _ => &self.point_pixel_twelve,
                };
                device.set_pixel_shader(point_pixel)?;
                let mut positions = [[0.0; 4]; POINT_CONSUMER_BATCH_SIZE];
                let mut colors = [[0.0; 4]; POINT_CONSUMER_BATCH_SIZE];
                let mut metadata = [[0.0; 4]; POINT_CONSUMER_BATCH_SIZE];
                for (slot, index) in draw
                    .indices
                    .into_iter()
                    .take(draw.count as usize)
                    .enumerate()
                {
                    let light = publication.points[index as usize];
                    let relative: [f32; 3] = std::array::from_fn(|axis| {
                        light.position[axis] - camera.world_transform.translation[axis]
                    });
                    positions[slot] = [relative[0], relative[1], relative[2], light.cube_radius];
                    colors[slot] = [light.color[0], light.color[1], light.color[2], 0.0];
                    let shadow_fade = light
                        .presentation_weight(
                            relative,
                            view.forward,
                            settings.interior_light_draw_distance,
                            now_millis,
                            settings.dynamic_shadow_fade_millis(),
                        )
                        .ok_or_else(direct3d_failure)?;
                    metadata[slot] = [light.receiver_radius, shadow_fade, 0.0, 0.0];
                    device.set_cube_texture(
                        (slot + 1) as u32,
                        &self
                            .points
                            .as_ref()
                            .ok_or_else(direct3d_failure)?
                            .point_cubes[index as usize],
                    )?;
                    set_point_clamp_sampler(device, (slot + 1) as u32)?;
                }
                device.set_scissor_rect(
                    draw.scissor.left as i32,
                    draw.scissor.top as i32,
                    draw.scissor.right as i32,
                    draw.scissor.bottom as i32,
                )?;
                device.set_render_state(D3DRS_SCISSORTESTENABLE, 1)?;
                device.set_pixel_shader_constant_f(
                    6,
                    &[{
                        let mut control = constants[6];
                        control[1] = draw.count as f32;
                        control
                    }],
                )?;
                device.set_pixel_shader_constant_f(7, &positions)?;
                device.set_pixel_shader_constant_f(19, &colors)?;
                device.set_pixel_shader_constant_f(31, &metadata)?;
                device.set_render_state(D3DRS_ALPHABLENDENABLE, drew_batch as u32)?;
                if drew_batch {
                    device.set_render_state(D3DRS_SRCBLEND, D3DBLEND_ONE.0 as u32)?;
                    device.set_render_state(D3DRS_DESTBLEND, D3DBLEND_ONE.0 as u32)?;
                    device.set_render_state(D3DRS_BLENDOP, D3DBLENDOP_ADD.0 as u32)?;
                }
                draw_quad(device, 0, 0, local_lights.width, local_lights.height)?;
                drew_batch = true;
            }
            device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
            device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
            local_lights.previous_coverage.set(current_coverage);
            // Subsequent contact and composition targets are single-output.
            // D3D9 requires every attached MRT to match the active viewport,
            // so detach the full-resolution auxiliary target immediately.
            device.clear_render_target(1)?;
        }

        let contact_distance =
            effective_contact_distance(settings.contact_distance, camera.far_z).unwrap_or(0.0);
        let contact_enabled = publication.directional
            && settings.contact_shadows
            && contact_distance > 0.0
            && targets.contact.is_some();
        if contact_enabled {
            let contact = targets.contact.as_ref().ok_or_else(direct3d_failure)?;
            let view = shadow_camera(camera).ok_or_else(direct3d_failure)?;
            let view_sun = [
                dot3(publication.sun_direction, view.right),
                dot3(publication.sun_direction, view.up),
                dot3(publication.sun_direction, view.forward),
                0.0,
            ];
            device.set_render_target(0, &contact.raw_surface)?;
            set_viewport(device, 0, 0, contact.width, contact.height)?;
            device.set_pixel_shader(&self.contact_pixel)?;
            unsafe { device.set_raw_base_texture(0, depth_texture)? };
            set_point_clamp_sampler(device, 0)?;
            device.set_pixel_shader_constant_f(0, &common[..3])?;
            device.set_pixel_shader_constant_f(
                6,
                &[[
                    depth.world_projection.reversed_depth_f32(),
                    contact_distance,
                    settings.contact_ray_distance,
                    20.0,
                ]],
            )?;
            device.set_pixel_shader_constant_f(7, &[view_sun])?;
            device.set_pixel_shader_constant_f(8, &[nvr_contact_sample_offsets()])?;
            device.set_pixel_shader_constant_f(
                9,
                &[[
                    1.0 / depth.world_projection.sampled_depth_levels(),
                    0.0,
                    0.0,
                    0.0,
                ]],
            )?;
            draw_quad(device, 0, 0, contact.width, contact.height)?;
        }

        // Source-owned composition is necessary for two distinct identities:
        // directional neutral is one, while local-deficit neutral is zero.
        // A scene copy lets one pass preserve sky/HDR emitters and combine both
        // terms without an illegal read/write alias or two incompatible blends.
        for sampler in 0..=8 {
            crate::render_state::clear_sampler(device, sampler)?;
        }
        let point_only_coverage = (!work.has_directional_work())
            .then(|| work.points().coverage())
            .flatten();
        copy_consumer_source(device, source, &targets.source_surface, point_only_coverage)?;
        device.set_render_target(0, source)?;
        set_viewport(device, 0, 0, desc.Width, desc.Height)?;
        device.set_pixel_shader(
            match (
                publication.directional,
                publication.scene,
                work.has_point_work(),
            ) {
                (true, _, false) => &self.directional_composite_pixel,
                (true, _, true) => &self.composite_pixel,
                (false, SceneKind::Interior, true) => &self.point_only_composite_pixel,
                (false, _, true) => &self.exterior_point_only_composite_pixel,
                (false, _, false) => return Err(direct3d_failure()),
            },
        )?;
        device.set_texture(0, &targets.source)?;
        unsafe { device.set_raw_base_texture(1, depth_texture)? };
        set_linear_clamp_sampler(device, 0)?;
        set_point_clamp_sampler(device, 1)?;
        if publication.directional {
            let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
            device.set_texture(2, &directional.atlas)?;
            set_linear_clamp_sampler(device, 2)?;
            if publication.actor_overlay_mask & 0b011 != 0 {
                device.set_texture(3, &directional.actor_near_middle_moments)?;
                set_linear_clamp_sampler(device, 3)?;
            }
            if publication.actor_overlay_mask & 0b100 != 0 {
                device.set_texture(4, &directional.actor_far_moments)?;
                set_linear_clamp_sampler(device, 4)?;
            }
        }
        if work.has_point_work() {
            let local_lights = targets.local_lights.as_ref().ok_or_else(direct3d_failure)?;
            let deficit_sampler = if publication.directional { 5 } else { 3 };
            device.set_texture(deficit_sampler, &local_lights.deficit)?;
            device.set_texture(6, &local_lights.total)?;
            set_point_clamp_sampler(device, deficit_sampler)?;
            set_point_clamp_sampler(device, 6)?;
        }
        if contact_enabled {
            let contact = targets.contact.as_ref().ok_or_else(direct3d_failure)?;
            device.set_texture(7, &contact.raw)?;
            // The half-resolution march is blended into composition with a
            // linear filter; point sampling would expose texel steps.
            set_linear_clamp_sampler(device, 7)?;
        }
        let point_darkness = if publication.scene == SceneKind::Interior {
            settings.interior_darkness
        } else {
            settings.exterior_darkness
        };
        let composite_constants = if publication.directional {
            &common[..6]
        } else if publication.scene == SceneKind::Interior {
            &point_camera[..2]
        } else {
            &point_camera[..6]
        };
        device.set_pixel_shader_constant_f(0, composite_constants)?;
        if publication.directional {
            for (index, matrix) in matrices.iter().enumerate() {
                device.set_pixel_shader_constant_f((6 + index * 4) as u32, matrix)?;
            }
            device.set_pixel_shader_constant_f(
                22,
                &[
                    splits,
                    [
                        depth.world_projection.reversed_depth_f32(),
                        1.0,
                        settings.exterior_darkness,
                        0.0,
                    ],
                    [
                        splits[0] * 0.05,
                        splits[1] * 0.05,
                        splits[2] * 0.05,
                        splits[3] * 0.05,
                    ],
                    [
                        0.5 / NVR_CASCADE_RESOLUTION as f32,
                        1.0 - 0.5 / NVR_CASCADE_RESOLUTION as f32,
                        0.75 / NVR_CASCADE_RESOLUTION as f32,
                        0.0,
                    ],
                ],
            )?;
            device.set_pixel_shader_constant_f(
                27,
                &[[
                    publication.sun_direction[0],
                    publication.sun_direction[1],
                    publication.sun_direction[2],
                    0.0,
                ]],
            )?;
            device.set_pixel_shader_constant_f(
                28,
                &[std::array::from_fn(|index| {
                    u8::from(publication.actor_overlay_mask & (1 << index) != 0) as f32
                })],
            )?;
            device.set_pixel_shader_constant_f(29, &publication.actor_crops)?;
            device.set_pixel_shader_constant_f(
                32,
                &[[
                    0.5 / ACTOR_MAP_RESOLUTION as f32,
                    1.0 - 0.5 / ACTOR_MAP_RESOLUTION as f32,
                    0.0,
                    0.0,
                ]],
            )?;
            device.set_pixel_shader_constant_f(
                33,
                &[[contact_enabled as u8 as f32, 0.0, 0.0, 0.0]],
            )?;
            device.set_pixel_shader_constant_f(
                34,
                &[[work.has_point_work() as u8 as f32, point_darkness, 0.0, 0.0]],
            )?;
        }
        device.set_pixel_shader_constant_f(
            23,
            &[[
                depth.world_projection.reversed_depth_f32(),
                publication.directional as u8 as f32,
                settings.exterior_darkness,
                0.0,
            ]],
        )?;
        device.set_pixel_shader_constant_f(26, &[[1.0 / 65_536.0, 0.0, 0.0, 0.0]])?;
        if !publication.directional {
            if publication.scene != SceneKind::Interior {
                device.set_pixel_shader_constant_f(
                    6,
                    &publication.sun_competition.shader_constants(),
                )?;
            }
            device.set_pixel_shader_constant_f(31, &[[0.0; 4]])?;
            device.set_pixel_shader_constant_f(
                32,
                &[[work.has_point_work() as u8 as f32, point_darkness, 0.0, 0.0]],
            )?;
        }
        device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
        device.set_render_state(D3DRS_COLORWRITEENABLE, 0xF)?;
        if let Some(coverage) = point_only_coverage {
            draw_point_composite(device, work.points(), coverage, desc.Width, desc.Height)?;
        } else {
            draw_quad(device, 0, 0, desc.Width, desc.Height)?;
        }
        Ok(())
    }
}

impl PublishedFrame {
    fn cascade_splits(self) -> [f32; 4] {
        self.splits.map(|split| split.far)
    }
}

struct ConsumerTargets {
    width: u32,
    height: u32,
    format: libpsycho::os::windows::directx9::D3DFORMAT,
    source: Texture9,
    source_surface: Surface9,
    local_lights: Option<LocalLightConsumerTargets>,
    contact: Option<ContactConsumerTargets>,
}

/// Full-resolution exact RGB local-light ownership and occlusion estimates.
struct LocalLightConsumerTargets {
    deficit: Texture9,
    deficit_surface: Surface9,
    total: Texture9,
    total_surface: Surface9,
    width: u32,
    height: u32,
    initialized: Cell<bool>,
    previous_coverage: Cell<Option<super::contract::LightScissorRect>>,
}

/// Full-resolution current-frame contact evidence and bilateral resolve.
struct ContactConsumerTargets {
    raw: Texture9,
    raw_surface: Surface9,
    width: u32,
    height: u32,
}

impl ConsumerTargets {
    fn create(device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> Direct3DResult<Self> {
        // Direct scene multiplication is legal only for formats which expose
        // post-pixel-shader blending. Fail transactionally so the established
        // native fallback remains available on an unusual D3D9 device.
        device.check_render_target_blending_support(desc.Format)?;
        let source = device.create_render_target_texture(desc.Width, desc.Height, desc.Format)?;
        let source_surface = source.surface_level(0)?;
        Ok(Self {
            width: desc.Width,
            height: desc.Height,
            format: desc.Format,
            source,
            source_surface,
            local_lights: None,
            contact: None,
        })
    }

    fn ensure_branch(
        &mut self,
        device: &Device9Ref<'_>,
        point_lights: bool,
        contact_shadows: bool,
        desc: &D3DSURFACE_DESC,
    ) -> Direct3DResult<()> {
        if point_lights && self.local_lights.is_none() {
            self.local_lights = Some(LocalLightConsumerTargets::create(device, desc)?);
        }
        if contact_shadows && self.contact.is_none() {
            self.contact = Some(ContactConsumerTargets::create(device, desc)?);
        }
        Ok(())
    }

    fn matches(&self, desc: &D3DSURFACE_DESC) -> bool {
        self.width == desc.Width && self.height == desc.Height && self.format == desc.Format
    }
}

impl LocalLightConsumerTargets {
    fn create(device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> Direct3DResult<Self> {
        if device.simultaneous_render_target_count()? < 2 {
            return Err(direct3d_failure());
        }
        device.check_render_target_blending_support(D3DFMT_A16B16G16R16F)?;
        // The same scissored draw emits exact RGB totals and exact RGB
        // deficits. Keeping these in equal-format MRTs avoids both a second
        // fullscreen pass and cross-channel artifacts between colored lights.
        let width = desc.Width.max(1);
        let height = desc.Height.max(1);
        let deficit = device.create_render_target_texture(width, height, D3DFMT_A16B16G16R16F)?;
        let total = device.create_render_target_texture(width, height, D3DFMT_A16B16G16R16F)?;
        Ok(Self {
            deficit_surface: deficit.surface_level(0)?,
            deficit,
            total_surface: total.surface_level(0)?,
            total,
            width,
            height,
            initialized: Cell::new(false),
            previous_coverage: Cell::new(None),
        })
    }

    /// Mark persistent accumulation contents unknown after an interrupted draw.
    fn invalidate(&self) {
        self.initialized.set(false);
        self.previous_coverage.set(None);
    }
}

/// Clear both MRTs over the last successful batch footprint. The initial
/// full clear and scissored writes leave all other texels at zero, including
/// newly entered coverage. Interrupted draws invalidate both targets.
fn prepare_local_light_accumulation(
    device: &Device9Ref<'_>,
    targets: &LocalLightConsumerTargets,
) -> Direct3DResult<()> {
    if !targets.initialized.get() {
        // Allocation and failed transactions both leave target contents unknown.
        device.clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)?;
        targets.initialized.set(true);
        return Ok(());
    }
    let Some(clear) = targets.previous_coverage.get() else {
        return Ok(());
    };
    device.clear_attachment_rect(
        &RECT {
            left: clear.left as i32,
            top: clear.top as i32,
            right: clear.right as i32,
            bottom: clear.bottom as i32,
        },
        D3DCLEAR_TARGET as u32,
        0,
        1.0,
        0,
    )
}

impl ContactConsumerTargets {
    /// Half-resolution contact march.
    ///
    /// Contact evidence is a short-ray visibility field filtered by a
    /// depth-tolerance gate before composition; halving both dimensions cuts
    /// the per-pixel ray march fourfold while the consumer's depth-key
    /// comparison keeps foreign samples rejected exactly as before. The
    /// consumer samples this target with a linear filter so the composition
    /// blends adjacent evidence instead of showing texel steps.
    fn create(device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> Direct3DResult<Self> {
        let width = (desc.Width / 2).max(1);
        let height = (desc.Height / 2).max(1);
        let raw = device.create_render_target_texture(width, height, D3DFMT_G16R16F)?;
        Ok(Self {
            raw_surface: raw.surface_level(0)?,
            raw,
            width,
            height,
        })
    }
}

fn shadow_camera(camera: CameraFrame) -> Option<ShadowCamera> {
    let transform = camera.world_transform;
    let right = [
        transform.rotation[0][2],
        transform.rotation[1][2],
        transform.rotation[2][2],
    ];
    let up = [
        transform.rotation[0][1],
        transform.rotation[1][1],
        transform.rotation[2][1],
    ];
    let forward = [
        transform.rotation[0][0],
        transform.rotation[1][0],
        transform.rotation[2][0],
    ];
    let candidate = ShadowCamera {
        near: camera.near_z,
        far: camera.far_z,
        frustum_left: camera.frustum_left,
        frustum_right: camera.frustum_right,
        frustum_bottom: camera.frustum_bottom,
        frustum_top: camera.frustum_top,
        forward,
        up,
        right,
        translation: transform.translation,
        // This helper is called only from the serialized world-shadow
        // producer/consumer epochs where WorldSceneGraph is live.
        fov_compensation: unsafe { native::directional_fov_compensation() },
    };
    (camera.available && transform.available).then_some(candidate)
}

fn camera_signature(camera: CameraFrame) -> [f32; 6] {
    [
        camera.near_z,
        camera.far_z,
        camera.frustum_left,
        camera.frustum_right,
        camera.frustum_bottom,
        camera.frustum_top,
    ]
}

/// Build receiver selection spheres in the camera domain used by composition.
///
/// Cached matrices deliberately remain tied to their generation origins, but
/// cascade choice is a property of the current view. Reusing a cached map's
/// larger coverage sphere here makes the blend shell move across world walls
/// and then jump whenever that map refreshes.
#[cfg(test)]
pub(super) fn consumer_selection_spheres(
    mut camera: ShadowCamera,
    splits: [CascadeSplit; CASCADE_COUNT],
    sun_direction: [f32; 3],
) -> Option<[[f32; 4]; CASCADE_COUNT]> {
    // The depth buffer was rasterized with TAA's off-centre lens, so depth
    // reconstruction must retain that lens. Cascade ownership is different:
    // the atlas producer uses the restored output camera. Remove only the lens
    // centre here while preserving its exact width, height, pose, and FOV.
    // Otherwise every Halton sample moves the blend shell across static walls.
    let half_width = (camera.frustum_right - camera.frustum_left) * 0.5;
    let half_height = (camera.frustum_top - camera.frustum_bottom) * 0.5;
    camera.frustum_left = -half_width;
    camera.frustum_right = half_width;
    camera.frustum_bottom = -half_height;
    camera.frustum_top = half_height;
    let first = cascade_projection(camera, splits[0], sun_direction, NVR_CASCADE_RESOLUTION)?;
    let mut spheres = [first.receiver_sphere(); CASCADE_COUNT];
    for index in 1..CASCADE_COUNT {
        spheres[index] =
            cascade_projection(camera, splits[index], sun_direction, NVR_CASCADE_RESOLUTION)?
                .receiver_sphere();
    }
    Some(spheres)
}

/// Return the atlas quadrants whose complete frustum interval changed.
///
/// NVR derives every interval from the configured distance. Distance and
/// lambda edits therefore invalidate every quadrant whose near or far plane
/// changed; retaining a hybrid near profile creates atlas crop seams.
fn cascade_split_change_mask(
    previous: [CascadeSplit; CASCADE_COUNT],
    current: [CascadeSplit; CASCADE_COUNT],
) -> u8 {
    const SPLIT_EPSILON: f32 = 0.001;
    previous
        .into_iter()
        .zip(current)
        .enumerate()
        .fold(0, |mask, (index, (previous, current))| {
            if (previous.near - current.near).abs() > SPLIT_EPSILON
                || (previous.far - current.far).abs() > SPLIT_EPSILON
            {
                mask | (1 << index)
            } else {
                mask
            }
        })
}

/// Distinguish a real projection change from OMV's sub-pixel TAA lens shift.
///
/// The frustum edge pairs can translate together by less than one pixel while
/// their shape remains unchanged. Rebuilding four 2048 maps for that shift is
/// both wasteful and visually less stable. Width, height, near, and far still
/// use a tight relative tolerance, while an off-center lens shift is admitted
/// only below one 2048-map texel in normalized frustum space.
fn projection_materially_changed(previous: [f32; 6], current: [f32; 6]) -> bool {
    if !previous
        .iter()
        .chain(current.iter())
        .all(|value| value.is_finite())
    {
        return true;
    }

    const SHAPE_RELATIVE_EPSILON: f32 = 0.0001;
    const CENTER_NORMALIZED_EPSILON: f32 = 1.0 / NVR_CASCADE_RESOLUTION as f32;
    let relative_changed = |left: f32, right: f32| {
        let scale = left.abs().max(right.abs()).max(1.0);
        (left - right).abs() > scale * SHAPE_RELATIVE_EPSILON
    };
    if relative_changed(previous[0], current[0]) || relative_changed(previous[1], current[1]) {
        return true;
    }

    let previous_width = previous[3] - previous[2];
    let current_width = current[3] - current[2];
    let previous_height = previous[5] - previous[4];
    let current_height = current[5] - current[4];
    if previous_width <= 0.0
        || current_width <= 0.0
        || previous_height <= 0.0
        || current_height <= 0.0
        || relative_changed(previous_width, current_width)
        || relative_changed(previous_height, current_height)
    {
        return true;
    }

    let center_x_shift =
        ((current[2] + current[3]) - (previous[2] + previous[3])).abs() * 0.5 / previous_width;
    let center_y_shift =
        ((current[4] + current[5]) - (previous[4] + previous[5])).abs() * 0.5 / previous_height;
    center_x_shift > CENTER_NORMALIZED_EPSILON || center_y_shift > CENTER_NORMALIZED_EPSILON
}

fn consumer_camera_constants(
    desc: &D3DSURFACE_DESC,
    depth: DepthFrame,
    camera: CameraFrame,
) -> [[f32; 4]; 7] {
    let near = camera.near_z.max(0.01);
    let far = camera.far_z.max(near + 1.0);
    let transform = camera.world_transform;
    [
        [
            desc.Width as f32,
            desc.Height as f32,
            1.0 / desc.Width.max(1) as f32,
            1.0 / desc.Height.max(1) as f32,
        ],
        [near * far, far - near, near, far],
        [
            camera.frustum_left,
            camera.frustum_right,
            camera.frustum_bottom,
            camera.frustum_top,
        ],
        [
            transform.rotation[0][2] * transform.scale,
            transform.rotation[0][1] * transform.scale,
            transform.rotation[0][0] * transform.scale,
            0.0,
        ],
        [
            transform.rotation[1][2] * transform.scale,
            transform.rotation[1][1] * transform.scale,
            transform.rotation[1][0] * transform.scale,
            0.0,
        ],
        [
            transform.rotation[2][2] * transform.scale,
            transform.rotation[2][1] * transform.scale,
            transform.rotation[2][0] * transform.scale,
            0.0,
        ],
        [depth.world_projection.reversed_depth_f32(), 0.0, 0.0, 0.0],
    ]
}

/// Fold the uniform depth direction into the point receiver's affine denominator.
/// The other shader families keep their own constant layouts.
fn point_depth_constants([product, span, near, far]: [f32; 4], reversed: f32) -> [f32; 4] {
    if reversed > 0.5 {
        [product, span, near, far]
    } else {
        [product, -span, far, far]
    }
}

/// Convert viewport UV directly to a view ray with a multiply and add.
fn point_frustum_constants([left, right, bottom, top]: [f32; 4]) -> [f32; 4] {
    [right - left, bottom - top, left, top]
}

/// Rebase a retained map's camera-relative matrix without changing its image.
pub(super) fn translate_shadow_matrix(
    matrix: [[f32; 4]; 4],
    current_origin: [f32; 3],
    map_origin: [f32; 3],
) -> [[f32; 4]; 4] {
    let delta: [f32; 3] = std::array::from_fn(|index| current_origin[index] - map_origin[index]);
    let mut adjusted = matrix;
    for column in 0..4 {
        adjusted[3][column] = matrix[3][column]
            + delta[0] * matrix[0][column]
            + delta[1] * matrix[1][column]
            + delta[2] * matrix[2][column];
    }
    adjusted
}

fn draw_evsm_far_clear(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    width: u32,
    height: u32,
) -> Direct3DResult<()> {
    bind_fullscreen_state(device)?;
    device.set_pixel_shader(shader)?;
    let moments = evsm4_moments(1.0, true).ok_or_else(direct3d_failure)?;
    device.set_pixel_shader_constant_f(0, &[moments])?;
    draw_quad(device, 0, 0, width, height)
}

fn bind_fullscreen_state(device: &Device9Ref<'_>) -> Direct3DResult<()> {
    device.set_depth_stencil_surface(None)?;
    device.clear_vertex_shader()?;
    unsafe { device.set_raw_vertex_declaration(core::ptr::null_mut())? };
    device.set_fvf(ScreenVertex::FVF)?;
    device.set_render_state(D3DRS_ZENABLE, 0)?;
    device.set_render_state(D3DRS_ZWRITEENABLE, 0)?;
    device.set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)?;
    device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
    // The producer is entered from several native shadow branches and the
    // consumer runs before OMV's regular screen pipeline establishes state.
    // In both cases Fallout may leave pixel-rejection state enabled. D3D9
    // still reports a successful draw when alpha/stencil reject every pixel,
    // which previously paid the complete map/contact cost with no visible
    // composition.
    device.set_render_state(D3DRS_ALPHATESTENABLE, 0)?;
    device.set_render_state(D3DRS_ALPHAREF, 0)?;
    device.set_render_state(D3DRS_ALPHAFUNC, D3DCMP_ALWAYS.0 as u32)?;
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
    device.set_render_state(D3DRS_COLORWRITEENABLE, 0xF)?;
    // Point-light accumulation uses same-format MRTs. The native caller may
    // leave RT1's independent mask disabled even when RT0 is writable.
    device.set_render_state(D3DRS_COLORWRITEENABLE1, 0xF)?;
    Ok(())
}

fn clear_auxiliary_targets(
    device: &Device9Ref<'_>,
    render_target_count: u32,
) -> Direct3DResult<()> {
    for target in 1..render_target_count {
        device.clear_render_target(target)?;
    }
    Ok(())
}

fn set_viewport(
    device: &Device9Ref<'_>,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> Direct3DResult<()> {
    device.set_viewport(&D3DVIEWPORT9 {
        X: x,
        Y: y,
        Width: width,
        Height: height,
        MinZ: 0.0,
        MaxZ: 1.0,
    })
}

fn draw_quad(
    device: &Device9Ref<'_>,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> Direct3DResult<()> {
    let left = x as f32 - 0.5;
    let top = y as f32 - 0.5;
    let right = (x + width) as f32 - 0.5;
    let bottom = (y + height) as f32 - 0.5;
    let quad = [
        ScreenVertex::new(left, top, 0.0, 0.0),
        ScreenVertex::new(right, top, 1.0, 0.0),
        ScreenVertex::new(left, bottom, 0.0, 1.0),
        ScreenVertex::new(right, bottom, 1.0, 1.0),
    ];
    unsafe { crate::render_state::draw_fullscreen_quad(device, &quad) }
}

/// Draw point-only color from the immutable scene copy. UVs retain the full
/// target mapping at each rectangle's D3D9 half-pixel boundary. Overlapping
/// quads overwrite identical results because blending is disabled.
fn draw_point_composite(
    device: &Device9Ref<'_>,
    plan: PointConsumerPlan,
    bounds: LightScissorRect,
    width: u32,
    height: u32,
) -> Direct3DResult<()> {
    let inv_width = 1.0 / width as f32;
    let inv_height = 1.0 / height as f32;
    let vertex = |x: u32, y: u32| {
        ScreenVertex::new(
            x as f32 - 0.5,
            y as f32 - 0.5,
            x as f32 * inv_width,
            y as f32 * inv_height,
        )
    };
    let quad = |r: LightScissorRect| {
        [
            vertex(r.left, r.top),
            vertex(r.right, r.top),
            vertex(r.left, r.bottom),
            vertex(r.right, r.bottom),
        ]
    };
    if !plan.sparse_composition(bounds) {
        // The caller has bound the fullscreen ScreenVertex FVF.
        return unsafe { crate::render_state::draw_fullscreen_quad(device, &quad(bounds)) };
    }
    let mut vertices = [ScreenVertex::default(); 6 * POINT_LIGHT_CAPACITY];
    let used = &mut vertices[..6 * plan.draw_count()];
    for (chunk, draw) in used.chunks_exact_mut(6).zip(plan.draws()) {
        let [tl, tr, bl, br] = quad(draw.scissor);
        chunk.copy_from_slice(&[tl, tr, bl, bl, tr, br]);
    }
    // Each six-vertex group supplies two complete triangles in ScreenVertex layout.
    unsafe {
        crate::render_state::draw_fullscreen_vertices(
            device,
            used,
            libpsycho::os::windows::directx9::D3DPT_TRIANGLELIST,
            (used.len() / 3) as u32,
        )
    }
}

/// Copy exactly the source pixels sampled by this consumer transaction.
fn copy_consumer_source(
    device: &Device9Ref<'_>,
    source: &Surface9,
    destination: &Surface9,
    point_only_coverage: Option<LightScissorRect>,
) -> Direct3DResult<()> {
    let region = point_only_coverage.map(|coverage| RECT {
        left: coverage.left as i32,
        top: coverage.top as i32,
        right: coverage.right as i32,
        bottom: coverage.bottom as i32,
    });
    crate::render_state::copy_exact_color_surface_region(
        device,
        source,
        destination,
        region.as_ref(),
    )
}

fn set_linear_clamp_sampler(device: &Device9Ref<'_>, sampler: u32) -> Direct3DResult<()> {
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MINFILTER, D3DTEXF_LINEAR.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_SRGBTEXTURE, 0)
}

fn set_point_clamp_sampler(device: &Device9Ref<'_>, sampler: u32) -> Direct3DResult<()> {
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_SRGBTEXTURE, 0)
}

/// Publish shared coverage in one parent's original normalized depth domain.
/// Source and destination must be distinct resources. Production owns this
/// call inside its captured producer state and cleared auxiliary targets.
fn publish_shared_actor_distribution(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    source: &Texture9,
    destination: &Surface9,
    x: u32,
    resolution: u32,
    conversion: [f32; 2],
) -> Direct3DResult<()> {
    bind_fullscreen_state(device)?;
    device.set_render_target(0, destination)?;
    set_viewport(device, x, 0, resolution, resolution)?;
    device.set_texture(0, source)?;
    set_point_clamp_sampler(device, 0)?;
    device.set_pixel_shader(shader)?;
    device.set_pixel_shader_constant_f(0, &[[conversion[0], conversion[1], 0.0, 0.0]])?;
    draw_quad(device, x, 0, resolution, resolution)
}

/// Seed one sampled point-cube face from its retained world depth.
///
/// This copy is an observable publication operation, not an optimization
/// detail: an animated-only clear leaves the expensive producer and consumer
/// active while removing every static-object shadow from the final image.
#[cfg(test)]
fn publish_static_point_face(
    device: &Device9Ref<'_>,
    static_surface: &Surface9,
    published_surface: &Surface9,
) -> Direct3DResult<()> {
    crate::render_state::clear_sampler(device, 1)?;
    device.stretch_rect(static_surface, None, published_surface, None, D3DTEXF_NONE)
}

fn restore_static_point_region(
    device: &Device9Ref<'_>,
    static_surface: &Surface9,
    published_surface: &Surface9,
    region: RECT,
) -> Direct3DResult<()> {
    crate::render_state::clear_sampler(device, 1)?;
    device.stretch_rect(
        static_surface,
        Some(&region),
        published_surface,
        Some(&region),
        D3DTEXF_NONE,
    )
}

fn cascade_origin(cascade: usize) -> (u32, u32) {
    (
        (cascade as u32 % 2) * NVR_CASCADE_RESOLUTION,
        (cascade as u32 / 2) * NVR_CASCADE_RESOLUTION,
    )
}

fn d3d_rect(rect: ClipmapRect) -> RECT {
    RECT {
        left: rect.left as i32,
        top: rect.top as i32,
        right: rect.right as i32,
        bottom: rect.bottom as i32,
    }
}

fn offset_rect(rect: ClipmapRect, x: u32, y: u32) -> RECT {
    RECT {
        left: (rect.left + x) as i32,
        top: (rect.top + y) as i32,
        right: (rect.right + x) as i32,
        bottom: (rect.bottom + y) as i32,
    }
}

fn dot3(left: [f32; 3], right: [f32; 3]) -> f32 {
    left[0] * right[0] + left[1] * right[1] + left[2] * right[2]
}

#[cfg(test)]
mod tests {
    use super::{
        CUBE_FACES, LocalLightConsumerTargets, PointResources, PublishedPointLight,
        ShadowProductionStage, bind_fullscreen_state, cascade_split_change_mask,
        consumer_selection_spheres, copy_consumer_source, directional_no_work_state_changed,
        directional_refresh_work, prepare_local_light_accumulation, projection_materially_changed,
        publish_static_point_face, remember_first_production_failure,
        requested_point_resource_capacity, set_point_clamp_sampler, set_viewport,
        translate_shadow_matrix,
    };

    use crate::effects::shadows::{
        contract::{
            CascadeDirty, CascadeScheduler, LightScissorRect, NVR_CASCADE_RESOLUTION,
            cascade_sphere_selection, clipmap_texel_delta, practical_cascade_splits,
        },
        math::{ShadowCamera, cascade_projection},
        shaders::CUBE_PIXEL_SOURCE,
    };
    use libpsycho::os::windows::{
        directx9::{
            D3DCLEAR_TARGET, D3DCULL_NONE, D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_R32F,
            D3DFVF_XYZ, D3DPT_TRIANGLELIST, D3DRS_ALPHABLENDENABLE, D3DRS_COLORWRITEENABLE,
            D3DRS_CULLMODE, D3DRS_ZENABLE, D3DRS_ZWRITEENABLE, Device9, Device9Ref, RECT,
            ShadowConsumerState9, ShadowProducerState9, Surface9, create_direct3d9,
        },
        winapi::{get_active_window, get_desktop_window, get_foreground_window},
    };
    use std::cell::Cell;

    #[test]
    fn point_resource_capacity_follows_actual_selected_demand() {
        assert_eq!(requested_point_resource_capacity(false, 12, 7), 0);
        assert_eq!(requested_point_resource_capacity(true, 12, 0), 0);
        assert_eq!(requested_point_resource_capacity(true, 12, 3), 3);
        assert_eq!(requested_point_resource_capacity(true, 2, 7), 2);
    }

    #[test]
    fn producer_cleanup_does_not_overwrite_the_first_failure_stage() {
        let mut failure = None;
        remember_first_production_failure(&mut failure, ShadowProductionStage::PointAnimated(1, 4));
        remember_first_production_failure(
            &mut failure,
            ShadowProductionStage::RestoreNativeJournal,
        );
        remember_first_production_failure(&mut failure, ShadowProductionStage::EndScene);
        remember_first_production_failure(&mut failure, ShadowProductionStage::RestoreD3dState);

        assert_eq!(failure, Some(ShadowProductionStage::PointAnimated(1, 4)));
    }

    #[test]
    fn retained_stationary_lamp_uses_consumer_time_for_its_reveal() {
        let light = PublishedPointLight {
            receiver_radius: 512.0,
            transition_start_millis: 10_000,
            ..PublishedPointLight::default()
        };

        assert_eq!(
            light.presentation_weight([0.0; 3], [0.0, 1.0, 0.0], 8_000.0, 10_000, 750),
            Some(0.0)
        );
        let middle = light
            .presentation_weight([0.0; 3], [0.0, 1.0, 0.0], 8_000.0, 10_375, 750)
            .expect("midpoint presentation");
        assert!(
            (middle - 0.5).abs() < 1.0e-6,
            "a retained practical-light cube reused its producer-time weight"
        );
        let retiring = light
            .presentation_weight([0.0, 8_312.0, 0.0], [0.0, 1.0, 0.0], 8_000.0, 10_750, 750)
            .expect("discovery retirement midpoint");
        assert!(
            (retiring - 0.5).abs() < 1.0e-6,
            "a stationary lamp did not retire continuously at the current camera distance"
        );
        assert_eq!(
            light.presentation_weight([0.0, 8_513.0, 0.0], [0.0, 1.0, 0.0], 8_000.0, 10_750, 750,),
            Some(0.0),
            "a lamp outside discovery coverage retained stale occlusion"
        );
    }

    #[test]
    fn consumer_transition_cannot_erase_producer_visible_occlusion() {
        let light = PublishedPointLight {
            receiver_radius: 512.0,
            producer_transition_fade: 0.65,
            transition_start_millis: 10_000,
            ..PublishedPointLight::default()
        };

        let consumer_weight = light
            .presentation_weight([0.0; 3], [0.0, 1.0, 0.0], 8_000.0, 10_000, 750)
            .expect("consumer presentation");
        assert!(
            consumer_weight >= light.producer_transition_fade,
            "consumer transition erased producer-visible occlusion: producer={}, consumer={consumer_weight}",
            light.producer_transition_fade
        );
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PositionVertex {
        position: [f32; 3],
    }

    fn raster_test_device() -> Device9 {
        let window = [
            get_active_window(),
            get_foreground_window(),
            get_desktop_window().unwrap_or(std::ptr::null_mut()),
        ]
        .into_iter()
        .find(|window| !window.is_null())
        .expect("Wine must expose a window for D3D9 raster validation");
        let direct3d = create_direct3d9().expect("D3D9 runtime");
        direct3d
            .create_windowed_device(window, 4, 4, D3DDEVTYPE_HAL)
            .or_else(|_| direct3d.create_windowed_device(window, 4, 4, D3DDEVTYPE_NULLREF))
            .expect("HAL or NULLREF D3D9 device")
    }

    fn read_r32f(device: &Device9Ref<'_>, surface: &Surface9) -> Vec<f32> {
        let desc = surface.desc().expect("render-target description");
        let staging = device
            .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
            .expect("system-memory readback surface");
        device
            .copy_render_target_data(surface, &staging)
            .expect("render-target readback");
        staging.read_r32f().expect("R32F pixels")
    }

    #[test]
    fn shared_actor_conversion_preserves_actual_multisample_generation() {
        use super::super::shaders::{
            ACTOR_REPROJECT_SOURCE, DIRECTIONAL_PIXEL_SOURCE, DIRECTIONAL_VERTEX_SOURCE,
        };
        use libpsycho::os::windows::directx9::{D3DFMT_A16B16G16R16F, D3DMULTISAMPLE_4_SAMPLES};
        let owner = raster_test_device();
        let device = owner.as_ref();
        let vertex_code = crate::shaders::compile_hlsl_source_target(
            "actor-reference.vs",
            DIRECTIONAL_VERTEX_SOURCE,
            "vs_3_0",
        )
        .unwrap();
        let pixel_code = crate::shaders::compile_hlsl_source_target(
            "actor-reference.ps",
            DIRECTIONAL_PIXEL_SOURCE,
            "ps_3_0",
        )
        .unwrap();
        let convert_code = crate::shaders::compile_hlsl_source_target(
            "actor-convert.ps",
            ACTOR_REPROJECT_SOURCE,
            "ps_3_0",
        )
        .unwrap();
        let vertex = device.create_vertex_shader(&vertex_code).unwrap();
        let pixel = device.create_pixel_shader(&pixel_code).unwrap();
        let convert = device.create_pixel_shader(&convert_code).unwrap();
        let generation = device
            .create_render_target_surface(
                32,
                32,
                D3DFMT_A16B16G16R16F,
                D3DMULTISAMPLE_4_SAMPLES,
                0,
                false,
            )
            .unwrap();
        let baseline = device
            .create_render_target_texture(32, 32, D3DFMT_A16B16G16R16F)
            .unwrap();
        let shared = device
            .create_render_target_texture(32, 32, D3DFMT_A16B16G16R16F)
            .unwrap();
        let published = device
            .create_render_target_texture(64, 32, D3DFMT_A16B16G16R16F)
            .unwrap();
        let read = |surface: &Surface9| {
            let desc = surface.desc().unwrap();
            let staging = device
                .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
                .unwrap();
            device.copy_render_target_data(surface, &staging).unwrap();
            staging.read_rgba16f().unwrap()
        };
        for depth in [0.02, 0.2, 0.7, 0.95] {
            device.begin_scene().unwrap();
            for (path, target) in [&baseline, &shared].into_iter().enumerate() {
                bind_fullscreen_state(&device).unwrap();
                device.set_render_target(0, &generation).unwrap();
                set_viewport(&device, 0, 0, 32, 32).unwrap();
                device
                    .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
                    .unwrap();
                device.set_fvf(D3DFVF_XYZ).unwrap();
                device.set_vertex_shader(&vertex).unwrap();
                device.set_pixel_shader(&pixel).unwrap();
                let identity = [
                    [1.0, 0.0, 0.0, 0.0],
                    [0.0, 1.0, 0.0, 0.0],
                    [0.0, 0.0, 1.0, 0.0],
                    [0.0, 0.0, 0.0, 1.0],
                ];
                let mut projection = identity;
                if path == 1 {
                    projection[2][2] = 0.5;
                    projection[3][2] = 0.1;
                }
                device.set_vertex_shader_constant_f(0, &identity).unwrap();
                device.set_vertex_shader_constant_f(4, &projection).unwrap();
                device.set_vertex_shader_constant_f(8, &[[0.0; 4]]).unwrap();
                device
                    .set_pixel_shader_constant_f(0, &[[0.0, 0.0, 0.0, 2.0]])
                    .unwrap();
                let triangle = [
                    PositionVertex {
                        position: [-0.73, -0.71, depth],
                    },
                    PositionVertex {
                        position: [0.77, -0.62, depth],
                    },
                    PositionVertex {
                        position: [-0.21, 0.83, depth],
                    },
                ];
                unsafe { device.draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle) }.unwrap();
                device
                    .stretch_rect(
                        &generation,
                        None,
                        &target.surface_level(0).unwrap(),
                        None,
                        super::D3DTEXF_NONE,
                    )
                    .unwrap();
            }
            bind_fullscreen_state(&device).unwrap();
            device
                .set_render_target(0, &published.surface_level(0).unwrap())
                .unwrap();
            set_viewport(&device, 0, 0, 64, 32).unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
                .unwrap();
            super::publish_shared_actor_distribution(
                &device,
                &convert,
                &shared,
                &published.surface_level(0).unwrap(),
                32,
                32,
                [2.0, -0.2],
            )
            .unwrap();
            crate::render_state::clear_sampler(&device, 0).unwrap();
            device.end_scene().unwrap();
            let reference = read(&baseline.surface_level(0).unwrap());
            let actual = read(&published.surface_level(0).unwrap());
            assert!(
                reference
                    .iter()
                    .any(|pixel| pixel[1] > 0.0 && pixel[1] < 1.0),
                "MSAA coverage was not exercised"
            );
            for y in 0..32 {
                for x in 0..32 {
                    let a = actual[y * 64 + x + 32];
                    let r = reference[y * 32 + x];
                    assert!(
                        (a[0] - r[0]).abs() <= 0.001 && a[1] == r[1],
                        "shared depth/coverage mismatch at {x},{y}: {r:?}, {a:?}"
                    );
                    assert_eq!(
                        actual[y * 64 + x],
                        [0.0; 4],
                        "packed neighboring map changed"
                    );
                }
            }
        }
    }

    #[test]
    #[ignore = "explicit shared actor generation GPU benchmark"]
    fn benchmark_shared_actor_generation_graph() {
        use super::super::shaders::{
            ACTOR_REPROJECT_SOURCE, DIRECTIONAL_PIXEL_SOURCE, DIRECTIONAL_VERTEX_SOURCE,
        };
        use libpsycho::os::windows::directx9::{
            D3DFMT_D24S8, D3DFMT_G16R16F, D3DMULTISAMPLE_4_SAMPLES, GpuTimer9,
        };
        libpsycho::logger::Logger::new()
            .with_level(log::LevelFilter::Info)
            .init()
            .unwrap();
        let owner = raster_test_device();
        let device = owner.as_ref();
        let size = 1024;
        let vertex = device
            .create_vertex_shader(
                &crate::shaders::compile_hlsl_source_target(
                    "actor-graph.vs",
                    DIRECTIONAL_VERTEX_SOURCE,
                    "vs_3_0",
                )
                .unwrap(),
            )
            .unwrap();
        let pixel = device
            .create_pixel_shader(
                &crate::shaders::compile_hlsl_source_target(
                    "actor-graph.ps",
                    DIRECTIONAL_PIXEL_SOURCE,
                    "ps_3_0",
                )
                .unwrap(),
            )
            .unwrap();
        let conversion = device
            .create_pixel_shader(
                &crate::shaders::compile_hlsl_source_target(
                    "actor-graph-convert.ps",
                    ACTOR_REPROJECT_SOURCE,
                    "ps_3_0",
                )
                .unwrap(),
            )
            .unwrap();
        let generation = device
            .create_render_target_surface(
                size,
                size,
                D3DFMT_G16R16F,
                D3DMULTISAMPLE_4_SAMPLES,
                0,
                false,
            )
            .unwrap();
        let depth = device
            .create_depth_stencil_surface(
                size,
                size,
                D3DFMT_D24S8,
                D3DMULTISAMPLE_4_SAMPLES,
                0,
                true,
            )
            .unwrap();
        let scratch = device
            .create_render_target_texture(size, size, D3DFMT_G16R16F)
            .unwrap();
        let scratch_surface = scratch.surface_level(0).unwrap();
        let packed = device
            .create_render_target_texture(size * 2, size, D3DFMT_G16R16F)
            .unwrap();
        let packed_surface = packed.surface_level(0).unwrap();
        let far = device
            .create_render_target_texture(size, size, D3DFMT_G16R16F)
            .unwrap();
        let far_surface = far.surface_level(0).unwrap();
        let identity = [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ];
        let triangle = [
            PositionVertex {
                position: [-0.73, -0.71, 0.5],
            },
            PositionVertex {
                position: [0.77, -0.62, 0.5],
            },
            PositionVertex {
                position: [-0.21, 0.83, 0.5],
            },
        ];
        for submissions in [1, 32, 128] {
            let generate = || {
                bind_fullscreen_state(&device).unwrap();
                device.set_render_target(0, &generation).unwrap();
                device.set_depth_stencil_surface(Some(&depth)).unwrap();
                set_viewport(&device, 0, 0, size, size).unwrap();
                device
                    .clear_attachments(
                        (super::D3DCLEAR_TARGET | super::D3DCLEAR_ZBUFFER | super::D3DCLEAR_STENCIL)
                            as u32,
                        0,
                        1.0,
                        0,
                    )
                    .unwrap();
                super::render::configure_generation_state(&device).unwrap();
                device.set_fvf(D3DFVF_XYZ).unwrap();
                device.set_vertex_shader(&vertex).unwrap();
                device.set_pixel_shader(&pixel).unwrap();
                device.set_vertex_shader_constant_f(0, &identity).unwrap();
                device.set_vertex_shader_constant_f(4, &identity).unwrap();
                device.set_vertex_shader_constant_f(8, &[[0.0; 4]]).unwrap();
                device
                    .set_pixel_shader_constant_f(0, &[[0.0, 0.0, 0.0, 2.0]])
                    .unwrap();
                for _ in 0..submissions {
                    unsafe { device.draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle) }.unwrap();
                }
            };
            let draw = |shared: bool| {
                for target in 0..if shared { 1 } else { 3 } {
                    generate();
                    device
                        .stretch_rect(
                            &generation,
                            None,
                            if !shared && target == 2 {
                                &far_surface
                            } else {
                                &scratch_surface
                            },
                            None,
                            super::D3DTEXF_NONE,
                        )
                        .unwrap();
                    if !shared {
                        let rect = RECT {
                            left: (target * size) as i32,
                            top: 0,
                            right: ((target + 1) * size) as i32,
                            bottom: size as i32,
                        };
                        if target < 2 {
                            device
                                .stretch_rect(
                                    &scratch_surface,
                                    None,
                                    &packed_surface,
                                    Some(&rect),
                                    super::D3DTEXF_NONE,
                                )
                                .unwrap();
                        }
                    }
                }
                if shared {
                    for target in 0..3 {
                        super::publish_shared_actor_distribution(
                            &device,
                            &conversion,
                            &scratch,
                            if target < 2 {
                                &packed_surface
                            } else {
                                &far_surface
                            },
                            if target < 2 { target * size } else { 0 },
                            size,
                            [1.0, 0.0],
                        )
                        .unwrap();
                    }
                    crate::render_state::clear_sampler(&device, 0).unwrap();
                }
            };
            let mut medians = [0.0; 2];
            for (variant, shared) in [false, true].into_iter().enumerate() {
                let mut samples = Vec::new();
                for round in 0..4 {
                    let mut timer = GpuTimer9::new(&device).unwrap();
                    device.begin_scene().unwrap();
                    timer.begin().unwrap();
                    for _ in 0..8 {
                        draw(shared);
                    }
                    timer.end().unwrap();
                    device.end_scene().unwrap();
                    let started = std::time::Instant::now();
                    let seconds = loop {
                        if let Some(value) = timer.poll_seconds(true).unwrap() {
                            break value;
                        }
                        assert!(started.elapsed().as_secs() < 10, "actor GPU timer timeout");
                        std::thread::yield_now();
                    };
                    if round != 0 {
                        samples.push(seconds / 8.0);
                    }
                }
                samples.sort_by(f64::total_cmp);
                medians[variant] = samples[1];
            }
            log::info!(
                "[SHADOWS] Actor graph submissions={submissions} independent_ms={:.4} shared_ms={:.4}",
                medians[0] * 1000.0,
                medians[1] * 1000.0
            );
        }
        libpsycho::logger::Logger::shutdown();
    }

    #[test]
    fn animated_region_restore_preserves_untouched_point_texels() {
        let owner = raster_test_device();
        let device = owner.as_ref();
        let resources = PointResources::create(&device, 1, 8).unwrap();
        let retained = resources.static_surface(0, 0).unwrap();
        let published = resources.point_surface(0, 0).unwrap();
        set_viewport(&device, 0, 0, 8, 8).unwrap();
        device.set_depth_stencil_surface(None).unwrap();
        device.set_render_target(0, retained).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0x0040_0000, 1.0, 0)
            .unwrap();
        device.set_render_target(0, published).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0x00c0_0000, 1.0, 0)
            .unwrap();
        let region = RECT {
            left: 2,
            top: 1,
            right: 6,
            bottom: 5,
        };
        super::restore_static_point_region(&device, retained, published, region).unwrap();
        let pixels = read_r32f(&device, published);
        for y in 0..8 {
            for x in 0..8 {
                let expected = if (2..6).contains(&x) && (1..5).contains(&y) {
                    64.0 / 255.0
                } else {
                    192.0 / 255.0
                };
                assert!(
                    (pixels[y * 8 + x] - expected).abs() < 0.001,
                    "regional restore changed ({x},{y}): {}",
                    pixels[y * 8 + x]
                );
            }
        }
    }

    #[test]
    #[ignore = "explicit D3D9 point-face clear and publication GPU benchmark"]
    fn benchmark_static_point_face_publication() {
        use libpsycho::os::windows::directx9::GpuTimer9;
        libpsycho::logger::Logger::new()
            .with_level(log::LevelFilter::Info)
            .init()
            .unwrap();
        let owner = raster_test_device();
        let device = owner.as_ref();
        let resolution = 512;
        let resources = PointResources::create(&device, 1, resolution).unwrap();
        for region in [
            super::PointActorRegion::Full,
            super::PointActorRegion::Rect(super::ClipmapRect {
                left: 64,
                top: 64,
                right: 128,
                bottom: 128,
            }),
        ] {
            let rect = region.rect(resolution).unwrap();
            let mut samples = [Vec::new(), Vec::new()];
            // Alternate order and discard the first pair. Time the six actual
            // target clears and optional publication transfers without casters.
            for round in 0..8 {
                for sampled in [round % 2 != 0, round % 2 == 0] {
                    let mut timer = GpuTimer9::new(&device).unwrap();
                    device.begin_scene().unwrap();
                    timer.begin().unwrap();
                    for _ in 0..8 {
                        for face in 0..6 {
                            device
                                .set_render_state(super::D3DRS_SCISSORTESTENABLE, 0)
                                .unwrap();
                            resources
                                .begin_static_refresh(&device, 0, face, region, sampled)
                                .unwrap();
                            if !sampled {
                                super::restore_static_point_region(
                                    &device,
                                    resources.static_surface(0, face).unwrap(),
                                    resources.point_surface(0, face).unwrap(),
                                    rect,
                                )
                                .unwrap();
                            }
                        }
                    }
                    timer.end().unwrap();
                    device.end_scene().unwrap();
                    let start = std::time::Instant::now();
                    let seconds = loop {
                        if let Some(elapsed) = timer.poll_seconds(true).unwrap() {
                            break elapsed;
                        }
                        assert!(start.elapsed().as_secs() < 10);
                        std::thread::yield_now();
                    };
                    if round != 0 {
                        samples[usize::from(sampled)].push(seconds * 1000.0 / 8.0);
                    }
                }
            }
            let [backed, direct] = samples.map(|mut times| {
                times.sort_by(f64::total_cmp);
                times[times.len() / 2]
            });
            log::info!(
                "[SHADOWS] Six static face clears, region width {}: copied {backed:.4} ms, direct {direct:.4} ms",
                rect.right - rect.left
            );
        }
        libpsycho::logger::Logger::shutdown();
    }

    #[test]
    fn static_refresh_scissor_excludes_changes_beyond_the_light_volume() {
        let matrix = super::point_cube_views([0.0; 3], 512.0).unwrap()[0].world_to_shadow;
        let footprint = |bounds: &[[f32; 4]]| {
            super::point_bounds_region(bounds, [0.0; 3], 512.0, matrix, [0.0; 3], 0, 512)
                .rect(512)
                .map(|r| (r.left, r.top, r.right, r.bottom))
        };
        let local = [128.0, 50.0, 16.0, 8.0];
        let remote = [2048.0, -1024.0, -1200.0, 128.0];
        let crossing = [516.0, 0.0, 0.0, 8.0];
        let local_rect = footprint(&[local]).unwrap();
        assert_eq!(footprint(&[local, remote]), Some(local_rect));
        assert!(footprint(&[remote]).is_none());
        assert!(footprint(&[crossing]).is_some());
    }

    #[test]
    fn scoped_static_refresh_preserves_complete_depth_for_first_actor_and_departure() {
        let owner = raster_test_device();
        let device = owner.as_ref();
        let resources = PointResources::create(&device, 1, 8).unwrap();
        let sampled = resources.point_surface(0, 2).unwrap();
        let backing = resources.static_surface(0, 2).unwrap();
        device.set_depth_stencil_surface(None).unwrap();
        for (target, color) in [(sampled, 0x0040_0000), (backing, 0x00C0_0000)] {
            device.set_render_target(0, target).unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
                .unwrap();
        }

        let region = super::PointActorRegion::Rect(super::ClipmapRect {
            left: 2,
            top: 1,
            right: 5,
            bottom: 7,
        });
        resources
            .begin_static_refresh(&device, 0, 2, region, true)
            .unwrap();
        resources.save_static_backing(&device, 0, 2).unwrap();
        let expected = read_r32f(&device, sampled);
        for y in 0..8 {
            for x in 0..8 {
                let depth = if (2..5).contains(&x) && (1..7).contains(&y) {
                    1.0
                } else {
                    64.0 / 255.0
                };
                assert!((expected[y * 8 + x] - depth).abs() < 0.001);
            }
        }
        assert_eq!(read_r32f(&device, backing), expected);

        let actor = RECT {
            left: 1,
            top: 3,
            right: 7,
            bottom: 6,
        };
        device
            .set_render_state(super::D3DRS_SCISSORTESTENABLE, 0)
            .unwrap();
        device.set_render_target(0, sampled).unwrap();
        device
            .clear_attachment_rect(&actor, D3DCLEAR_TARGET as u32, 0, 1.0, 0)
            .unwrap();
        assert_ne!(read_r32f(&device, sampled), expected);
        super::restore_static_point_region(&device, backing, sampled, actor).unwrap();
        assert_eq!(read_r32f(&device, sampled), expected);
    }

    #[test]
    fn point_resources_cache_every_face_with_the_matching_cube_owner() {
        let owner = raster_test_device();
        let device = owner.as_ref();
        let resources = PointResources::create(&device, 2, 4).expect("point resources");

        assert_eq!(resources.point_surfaces.len(), 12);
        assert_eq!(resources.static_surfaces.len(), 12);
        for light in 0..2 {
            for (face, cube_face) in CUBE_FACES.into_iter().enumerate() {
                let queried_point = resources.point_cubes[light]
                    .surface(cube_face, 0)
                    .expect("published face query");
                let queried_static = resources.static_cubes[light]
                    .surface(cube_face, 0)
                    .expect("static face query");
                assert_eq!(
                    resources
                        .point_surface(light, face)
                        .expect("cached published face")
                        .as_raw(),
                    queried_point.as_raw()
                );
                assert_eq!(
                    resources
                        .static_surface(light, face)
                        .expect("cached static face")
                        .as_raw(),
                    queried_static.as_raw()
                );
            }
        }
    }

    #[test]
    fn same_quality_point_resource_growth_preserves_existing_cube_maps() {
        let owner = raster_test_device();
        let device = owner.as_ref();
        let mut resources = PointResources::create(&device, 1, 4).expect("point resources");
        let point_identity = resources
            .point_surface(0, 0)
            .expect("initial published face")
            .as_raw();
        let static_identity = resources
            .static_surface(0, 0)
            .expect("initial static face")
            .as_raw();
        device
            .set_render_target(
                0,
                resources
                    .point_surface(0, 0)
                    .expect("initial published target"),
            )
            .expect("bind initial published target");
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0x0040_0000, 1.0, 0)
            .expect("seed retained point depth");

        resources.grow(&device, 2).expect("grow point resources");

        assert_eq!(resources.point_cubes.len(), 2);
        assert_eq!(resources.static_cubes.len(), 2);
        assert_eq!(resources.point_surfaces.len(), 12);
        assert_eq!(resources.static_surfaces.len(), 12);
        assert_eq!(
            resources
                .point_surface(0, 0)
                .expect("retained published face")
                .as_raw(),
            point_identity
        );
        assert_eq!(
            resources
                .static_surface(0, 0)
                .expect("retained static face")
                .as_raw(),
            static_identity
        );
        let retained = read_r32f(
            &device,
            resources
                .point_surface(0, 0)
                .expect("retained published depth"),
        );
        assert!(
            retained
                .iter()
                .all(|depth| (depth - 64.0 / 255.0).abs() < 0.01),
            "same-quality growth discarded the existing point map: {retained:?}"
        );
        resources.point_surface(1, 5).expect("new published face");
        resources.static_surface(1, 5).expect("new static face");
    }

    #[test]
    fn point_accumulation_clears_departed_coverage_from_both_mrt_targets() {
        let owner = raster_test_device();
        let device = owner.as_ref();
        let deficit = device
            .create_render_target_texture(4, 4, D3DFMT_R32F)
            .expect("deficit test target");
        let total = device
            .create_render_target_texture(4, 4, D3DFMT_R32F)
            .expect("total test target");
        let targets = LocalLightConsumerTargets {
            deficit_surface: deficit.surface_level(0).expect("deficit surface"),
            deficit,
            total_surface: total.surface_level(0).expect("total surface"),
            total,
            width: 4,
            height: 4,
            initialized: Cell::new(false),
            previous_coverage: Cell::new(None),
        };
        device
            .set_render_target(0, &targets.deficit_surface)
            .expect("deficit MRT binding");
        device
            .set_render_target(1, &targets.total_surface)
            .expect("total MRT binding");

        let previous = LightScissorRect {
            left: 0,
            top: 0,
            right: 2,
            bottom: 2,
        };
        prepare_local_light_accumulation(&device, &targets).expect("initial full clear");
        device
            .clear_attachment_rect(
                &RECT {
                    left: 0,
                    top: 0,
                    right: 2,
                    bottom: 2,
                },
                D3DCLEAR_TARGET as u32,
                0x00ff_0000,
                1.0,
                0,
            )
            .expect("first-frame point data");
        targets.previous_coverage.set(Some(previous));

        // Mark a texel in the gap between coverage rectangles. Readback
        // distinguishes a redundant MRT write from an untouched pixel.
        device
            .clear_attachment_rect(
                &RECT {
                    left: 3,
                    top: 0,
                    right: 4,
                    bottom: 1,
                },
                D3DCLEAR_TARGET as u32,
                0x0080_0000,
                1.0,
                0,
            )
            .expect("instrument the clear footprint");

        let current = LightScissorRect {
            left: 2,
            top: 1,
            right: 4,
            bottom: 3,
        };
        prepare_local_light_accumulation(&device, &targets)
            .expect("clear last successful coverage");
        device
            .clear_attachment_rect(
                &RECT {
                    left: 2,
                    top: 1,
                    right: 4,
                    bottom: 3,
                },
                D3DCLEAR_TARGET as u32,
                0x00ff_0000,
                1.0,
                0,
            )
            .expect("second-frame point data");

        let deficit_pixels = read_r32f(&device, &targets.deficit_surface);
        let total_pixels = read_r32f(&device, &targets.total_surface);
        assert_eq!(deficit_pixels, total_pixels, "MRT clear ownership diverged");
        for y in 0..4 {
            for x in 0..4 {
                let expected = if (2..4).contains(&x) && (1..3).contains(&y) {
                    1.0
                } else if x == 3 && y == 0 {
                    128.0 / 255.0
                } else {
                    0.0
                };
                assert!(
                    (deficit_pixels[y * 4 + x] - expected).abs() <= f32::EPSILON,
                    "stale point accumulation at ({x}, {y}): {:?}",
                    deficit_pixels
                );
            }
        }

        targets.previous_coverage.set(Some(current));
        targets.invalidate();
        prepare_local_light_accumulation(&device, &targets).expect("post-failure full clear");
        device
            .clear_attachment_rect(
                &RECT {
                    left: 0,
                    top: 3,
                    right: 1,
                    bottom: 4,
                },
                D3DCLEAR_TARGET as u32,
                0x00ff_0000,
                1.0,
                0,
            )
            .expect("recovered point data");
        let recovered_deficit = read_r32f(&device, &targets.deficit_surface);
        let recovered_total = read_r32f(&device, &targets.total_surface);
        assert_eq!(recovered_deficit, recovered_total);
        for y in 0..4 {
            for x in 0..4 {
                let expected = if x == 0 && y == 3 { 1.0 } else { 0.0 };
                assert!(
                    (recovered_deficit[y * 4 + x] - expected).abs() <= f32::EPSILON,
                    "interrupted-frame data survived recovery at ({x}, {y}): {:?}",
                    recovered_deficit
                );
            }
        }
    }

    #[test]
    fn point_only_source_copy_preserves_pixels_outside_receiver_coverage() {
        let owner = raster_test_device();
        let device = owner.as_ref();
        let source = device
            .create_render_target_texture(4, 4, D3DFMT_R32F)
            .expect("point-only source texture");
        let destination = device
            .create_render_target_texture(4, 4, D3DFMT_R32F)
            .expect("point-only destination texture");
        let source_surface = source.surface_level(0).expect("point-only source surface");
        let destination_surface = destination
            .surface_level(0)
            .expect("point-only destination surface");
        device
            .set_render_target(0, &source_surface)
            .expect("bind point-only source");
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0x00ff_0000, 1.0, 0)
            .expect("seed point-only source");
        device
            .set_render_target(0, &destination_surface)
            .expect("bind point-only destination");
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0x0040_0000, 1.0, 0)
            .expect("seed point-only destination");

        let coverage = LightScissorRect {
            left: 1,
            top: 1,
            right: 3,
            bottom: 3,
        };
        copy_consumer_source(
            &device,
            &source_surface,
            &destination_surface,
            Some(coverage),
        )
        .expect("copy point-only source coverage");

        let pixels = read_r32f(&device, &destination_surface);
        for y in 0..4 {
            for x in 0..4 {
                let expected = if (1..3).contains(&x) && (1..3).contains(&y) {
                    1.0
                } else {
                    64.0 / 255.0
                };
                assert!(
                    (pixels[y * 4 + x] - expected).abs() < 0.01,
                    "point-only source copy overwrote ({x}, {y}) outside {coverage:?}: {pixels:?}"
                );
            }
        }
    }

    #[test]
    fn local_shadow_silhouette_has_coverage_between_lit_and_blocked_receivers() {
        for reversed in [false, true] {
            verify_local_shadow_edge(reversed);
        }
    }

    fn verify_local_shadow_edge(reversed: bool) {
        use super::super::shaders::{point_accumulation_source, point_only_composite_source};
        use libpsycho::os::windows::directx9::D3DFMT_A16B16G16R16F;
        let owner = raster_test_device();
        let device = owner.as_ref();
        const SIZE: u32 = 32;
        let surface_texture = |format| {
            device
                .create_render_target_texture(SIZE, SIZE, format)
                .unwrap()
        };
        let depth = surface_texture(D3DFMT_R32F);
        let source = surface_texture(D3DFMT_A16B16G16R16F);
        let deficit = surface_texture(D3DFMT_A16B16G16R16F);
        let total = surface_texture(D3DFMT_A16B16G16R16F);
        let output = surface_texture(D3DFMT_R32F);
        let clear = |surface: &Surface9, size, color| {
            device.set_render_target(0, surface).unwrap();
            set_viewport(&device, 0, 0, size, size).unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
                .unwrap();
        };
        bind_fullscreen_state(&device).unwrap();
        let cube = device
            .create_cube_render_target_texture(256, D3DFMT_R32F)
            .unwrap();
        for face in CUBE_FACES {
            clear(&cube.surface(face, 0).unwrap(), 256, 0xffffffff);
        }
        // A hard blocker ends halfway across the occupied negative-Z face.
        // The shipped receiver reads radial depth, reconstructs its floor
        // normal, and publishes real FP16 deficit, total and receiver keys.
        // The last bound face is negative Z. A sloped silhouette crosses
        // several raster rows. Leave the farther half of each row clear.
        for y in 0..256 {
            device
                .clear_attachment_rect(
                    &RECT {
                        left: 0,
                        top: y,
                        right: 128 + (y - 128) / 3,
                        bottom: y + 1,
                    },
                    D3DCLEAR_TARGET as u32,
                    0x000a0000,
                    1.0,
                    0,
                )
                .unwrap();
        }
        clear(&source.surface_level(0).unwrap(), SIZE, 0xff808080);
        clear(
            &depth.surface_level(0).unwrap(),
            SIZE,
            if reversed { 0x007f0000 } else { 0x00800000 },
        );
        device
            .clear_attachment_rect(
                &RECT {
                    left: 0,
                    top: 0,
                    right: 32,
                    bottom: 4,
                },
                D3DCLEAR_TARGET as u32,
                if reversed { 0 } else { 0xffffffff },
                1.0,
                0,
            )
            .unwrap();
        let program = |name, src: Vec<u8>| {
            device
                .create_pixel_shader(
                    &crate::shaders::compile_hlsl_source_target(name, &src, "ps_3_0").unwrap(),
                )
                .unwrap()
        };
        let receiver = program("point-silhouette-receiver", point_accumulation_source(1));
        let compose = program("point-silhouette-compose", point_only_composite_source());
        let size = SIZE as f32;
        device
            .set_render_target(0, &deficit.surface_level(0).unwrap())
            .unwrap();
        device
            .set_render_target(1, &total.surface_level(0).unwrap())
            .unwrap();
        device.set_texture(0, &depth).unwrap();
        device.set_cube_texture(1, &cube).unwrap();
        for sampler in [0, 1] {
            set_point_clamp_sampler(&device, sampler).unwrap();
        }
        device
            .set_pixel_shader_constant_f(
                0,
                &[
                    [size, size, 1.0 / size, 1.0 / size],
                    super::point_depth_constants([5000.0, 995.0, 5.0, 1000.0], f32::from(reversed)),
                    super::point_frustum_constants([-0.2, 0.2, -0.2, 0.2]),
                    [1.0, 0.0, 0.0, 0.0],
                    [0.0, 1.0, 0.0, 0.0],
                    [0.0, 0.0, 1.0, 0.0],
                    [0.0, 1.0, 0.018, 256.0],
                    [0.0, 0.0, 0.0, 100.0],
                ],
            )
            .unwrap();
        device
            .set_pixel_shader_constant_f(19, &[[1.0, 1.0, 1.0, 0.0]])
            .unwrap();
        device
            .set_pixel_shader_constant_f(31, &[[100.0, 1.0, 0.0, 0.0]])
            .unwrap();
        device.set_pixel_shader(&receiver).unwrap();
        device.begin_scene().unwrap();
        super::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
        device.clear_render_target(1).unwrap();
        device
            .set_render_target(0, &output.surface_level(0).unwrap())
            .unwrap();
        for (sampler, texture) in [(0, &source), (1, &depth), (3, &deficit), (6, &total)] {
            device.set_texture(sampler, texture).unwrap();
            set_point_clamp_sampler(&device, sampler).unwrap();
        }
        device.set_pixel_shader_constant_f(23, &[[0.0; 4]]).unwrap();
        device
            .set_pixel_shader_constant_f(26, &[[1.0 / 65536.0, 0.0, 0.0, 0.0]])
            .unwrap();
        device
            .set_pixel_shader_constant_f(31, &[[0.0; 4], [1.0, 1.0, 0.0, 0.0]])
            .unwrap();
        device.set_pixel_shader(&compose).unwrap();
        super::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
        device.end_scene().unwrap();
        let image = read_r32f(&device, &output.surface_level(0).unwrap());
        let lit = 128.0 / 255.0;
        assert!(
            image[..3 * 32].iter().all(|v| (v - lit).abs() < 0.002),
            "sky acquired shadow"
        );
        for row in image.chunks_exact(32).skip(10).take(12) {
            assert!(
                row.iter().filter(|&&v| v < 0.002).count() >= 9,
                "lost blocker: {row:?}"
            );
            assert!(
                row.iter().filter(|&&v| (v - lit).abs() < 0.002).count() >= 9,
                "lost lit floor: {row:?}"
            );
            assert!(
                row.iter().any(|&v| v > 0.02 && v < lit - 0.02),
                "binary floor silhouette: {row:?}"
            );
        }
        // Render the same final pixels through two separated light regions.
        // A sentinel in the gap proves the draw skips it on the real device.
        let regions = [
            Some(LightScissorRect {
                left: 0,
                top: 2,
                right: 19,
                bottom: 22,
            }),
            Some(LightScissorRect {
                left: 24,
                top: 8,
                right: 32,
                bottom: 30,
            }),
        ];
        let plan = super::point_consumer_plan(regions, 2);
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0x00400000, 1.0, 0)
            .unwrap();
        device.begin_scene().unwrap();
        super::draw_point_composite(&device, plan, plan.coverage().unwrap(), SIZE, SIZE).unwrap();
        device.end_scene().unwrap();
        let sparse = read_r32f(&device, &output.surface_level(0).unwrap());
        for (i, pixel) in sparse.into_iter().enumerate() {
            let (x, y) = (i as u32 % SIZE, i as u32 / SIZE);
            let covered = regions
                .iter()
                .flatten()
                .any(|r| (r.left..r.right).contains(&x) && (r.top..r.bottom).contains(&y));
            let expected = if covered { image[i] } else { 64.0 / 255.0 };
            assert!(
                (pixel - expected).abs() < 0.002,
                "sparse composition at ({x},{y}): {pixel} vs {expected}"
            );
        }
    }

    #[test]
    fn point_cube_gpu_path_publishes_static_depth_and_merges_the_matching_direction() {
        let owner = raster_test_device();
        let device = owner.as_ref();
        let static_cube = device
            .create_cube_render_target_texture(4, D3DFMT_R32F)
            .expect("static cube");
        let published_cube = device
            .create_cube_render_target_texture(4, D3DFMT_R32F)
            .expect("published cube");

        for (face, face_type) in CUBE_FACES.into_iter().enumerate() {
            let surface = static_cube.surface(face_type, 0).expect("static face");
            device
                .set_render_target(0, &surface)
                .expect("static target");
            let red = match face {
                // The test vertex publishes `toLight = +X`; D3D cube sampling
                // must apply the receiver's (-X, -Y, +Z) transform and select
                // NEGATIVE_X. POSITIVE_X is deliberately farther so the old,
                // untransformed lookup produces a measurably wrong result.
                0 => 0x00C0_0000,
                1 => 0x0040_0000,
                _ => 0x00FF_0000,
            };
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, red, 1.0, 0)
                .expect("static face clear");
        }

        let static_surface = static_cube
            .surface(CUBE_FACES[1], 0)
            .expect("negative-X static face");
        let published_surface = published_cube
            .surface(CUBE_FACES[4], 0)
            .expect("published test face");
        publish_static_point_face(&device, &static_surface, &published_surface)
            .expect("static publication");
        let static_pixels = read_r32f(&device, &published_surface);
        assert!(
            static_pixels
                .iter()
                .all(|depth| (depth - 64.0 / 255.0).abs() < 0.01),
            "static-only publication produced neutral or corrupted depth: {static_pixels:?}"
        );

        const TEST_VERTEX: &[u8] = br#"
float4 LightVector : register(c0);
struct Input { float4 position : POSITION; };
struct Output {
    float4 position : POSITION;
    float3 lightVector : TEXCOORD0;
    float2 uv : TEXCOORD1;
};
Output Main(Input input) {
    Output output;
    output.position = input.position;
    output.lightVector = LightVector.xyz;
    output.uv = 0.0f;
    return output;
}
"#;
        let vertex_bytecode = crate::shaders::compile_hlsl_source_target(
            "shadow_cube_execution_test.vs",
            TEST_VERTEX,
            "vs_3_0",
        )
        .expect("test vertex shader");
        let pixel_bytecode = crate::shaders::compile_hlsl_source_target(
            "shadow_cube_execution_test.ps",
            CUBE_PIXEL_SOURCE,
            "ps_3_0",
        )
        .expect("production cube pixel shader");
        let vertex_shader = device
            .create_vertex_shader(&vertex_bytecode)
            .expect("vertex shader object");
        let pixel_shader = device
            .create_pixel_shader(&pixel_bytecode)
            .expect("pixel shader object");

        device
            .set_render_target(0, &published_surface)
            .expect("published target");
        device
            .set_depth_stencil_surface(None)
            .expect("no depth surface");
        set_viewport(&device, 0, 0, 4, 4).expect("test viewport");
        device.set_fvf(D3DFVF_XYZ).expect("position FVF");
        device
            .set_vertex_shader(&vertex_shader)
            .expect("test vertex program");
        device
            .set_pixel_shader(&pixel_shader)
            .expect("production cube program");
        device
            .set_vertex_shader_constant_f(0, &[[1.0, 0.0, 0.0, 0.0]])
            .expect("light vector");
        device
            .set_pixel_shader_constant_f(0, &[[0.0, 0.0, 2.0, 1.0]])
            .expect("radial-depth contract");
        device
            .set_cube_texture(1, &static_cube)
            .expect("static cube sampler");
        set_point_clamp_sampler(&device, 1).expect("point cube sampler");
        device
            .set_render_state(D3DRS_ZENABLE, 0)
            .expect("disable depth test");
        device
            .set_render_state(D3DRS_ZWRITEENABLE, 0)
            .expect("disable depth writes");
        device
            .set_render_state(D3DRS_ALPHABLENDENABLE, 0)
            .expect("disable blending");
        device
            .set_render_state(D3DRS_COLORWRITEENABLE, 0xF)
            .expect("enable color writes");
        device
            .set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)
            .expect("disable culling");
        let triangle = [
            PositionVertex {
                position: [-1.0, -1.0, 0.5],
            },
            PositionVertex {
                position: [-1.0, 3.0, 0.5],
            },
            PositionVertex {
                position: [3.0, -1.0, 0.5],
            },
        ];
        device.begin_scene().expect("begin raster test");
        unsafe {
            device
                .draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle)
                .expect("actor-depth draw");
        }
        device.end_scene().expect("end raster test");

        let merged = read_r32f(&device, &published_surface);
        assert!(
            merged
                .iter()
                .all(|depth| (depth - 64.0 / 255.0).abs() < 0.02),
            "actor merge sampled the wrong cube direction or erased static depth: {merged:?}"
        );
    }

    #[test]
    fn shadow_state_journals_restore_their_extended_constant_ranges() {
        let owner = raster_test_device();
        let device = owner.as_ref();
        assert_eq!(ShadowProducerState9::TEXTURE_STAGE_COUNT, 16);
        assert_eq!(ShadowProducerState9::SAMPLER_COUNT, 2);
        assert_eq!(ShadowProducerState9::STREAM_COUNT, 16);
        assert_eq!(ShadowProducerState9::VERTEX_CONSTANT_COUNT, 146);
        assert_eq!(ShadowProducerState9::PIXEL_CONSTANT_COUNT, 1);
        assert_eq!(ShadowConsumerState9::TEXTURE_STAGE_COUNT, 13);
        assert_eq!(ShadowConsumerState9::SAMPLER_COUNT, 13);
        assert_eq!(ShadowConsumerState9::STREAM_COUNT, 1);
        assert_eq!(ShadowConsumerState9::VERTEX_CONSTANT_COUNT, 0);
        assert_eq!(ShadowConsumerState9::PIXEL_CONSTANT_COUNT, 43);

        let expected = [[0.125, 0.25, 0.5, 1.0]];
        device
            .set_pixel_shader_constant_f(42, &expected)
            .expect("last point-metadata constant");
        device
            .set_render_state(D3DRS_ZENABLE, 1)
            .expect("initial depth state");
        let journal = ShadowConsumerState9::capture(&device).expect("consumer state journal");
        device
            .set_pixel_shader_constant_f(42, &[[9.0; 4]])
            .expect("mutated point metadata");
        device
            .set_render_state(D3DRS_ZENABLE, 0)
            .expect("mutated depth state");
        journal.restore(&device).expect("consumer state restore");

        let mut restored = [[0.0; 4]];
        device
            .pixel_shader_constant_f(42, &mut restored)
            .expect("restored point metadata");
        assert_eq!(restored, expected);
        assert_eq!(device.render_state(D3DRS_ZENABLE).expect("depth state"), 1);
    }

    #[test]
    fn extending_shadow_distance_refreshes_every_changed_nvr_interval() {
        let base = practical_cascade_splits(5.0, 28_000.0, 6_000.0, 0.9).expect("base splits");
        let extended =
            practical_cascade_splits(5.0, 28_000.0, 20_000.0, 0.9).expect("extended splits");
        assert_eq!(cascade_split_change_mask(base, extended), 0b1111);
    }

    #[test]
    fn travel_refresh_keeps_receiver_coverage_during_streamed_root_changes() {
        // The existing camera fixture and shipped default split policy feed
        // the actual map constructor, work classifier, and scheduler. No
        // native pointers or reconstructed projection formula participate.
        let camera = ShadowCamera {
            near: 5.0,
            far: 28_000.0,
            frustum_left: -1.0,
            frustum_right: 1.0,
            frustum_bottom: -0.5625,
            frustum_top: 0.5625,
            forward: [1.0, 0.0, 0.0],
            up: [0.0, 0.0, 1.0],
            right: [0.0, 1.0, 0.0],
            translation: [10_000.0, -4_000.0, 800.0],
            fov_compensation: 1.0,
        };
        let sun = [0.4, 0.3, 0.866_025_4];
        let splits = practical_cascade_splits(camera.near, camera.far, 6_000.0, 0.9).unwrap();
        let cached = splits
            .map(|split| cascade_projection(camera, split, sun, NVR_CASCADE_RESOLUTION).unwrap());
        let spheres = cached.map(|projection| {
            [
                projection.center[0],
                projection.center[1],
                projection.center[2],
                projection.radius,
            ]
        });
        let mut scheduler = CascadeScheduler::default();
        scheduler.commit(scheduler.plan_at_millis(CascadeDirty::all(), 0));

        let dropped = ShadowCamera {
            translation: [
                camera.translation[0],
                camera.translation[1],
                camera.translation[2] - cached[0].radius * 0.25,
            ],
            ..camera
        };
        let requested = splits
            .map(|split| cascade_projection(dropped, split, sun, NVR_CASCADE_RESOLUTION).unwrap());
        let (mandatory, quality) = directional_refresh_work(
            false,
            CascadeDirty::from_mask(0b0100),
            None,
            0,
            spheres,
            [camera.translation; 4],
            [sun; 4],
            requested,
            dropped.translation,
            sun,
        );
        assert!(
            scheduler
                .plan_refreshes_at_millis(mandatory, quality, 1)
                .render[0],
            "a streamed outer-root change suppressed the mandatory near-map rebuild after a vertical drop"
        );

        // Cover a near-map guard crossing, an outer-map guard crossing, and
        // a discontinuity outside the complete retained volume. Both signs
        // exercise climbing and falling; all axes exercise ordinary travel.
        for distance in [
            cached[0].radius * 0.25,
            cached[3].radius * 0.25,
            cached[3].radius * 2.0,
        ] {
            for axis in 0..3 {
                for sign in [-1.0, 1.0] {
                    let mut moved = camera;
                    moved.translation[axis] += distance * sign;
                    let requested = splits.map(|split| {
                        cascade_projection(moved, split, sun, NVR_CASCADE_RESOLUTION).unwrap()
                    });
                    let (coverage_dirty, _) = directional_refresh_work(
                        false,
                        CascadeDirty::none(),
                        None,
                        0,
                        spheres,
                        [camera.translation; 4],
                        [sun; 4],
                        requested,
                        moved.translation,
                        sun,
                    );
                    assert!(coverage_dirty.contains(0));
                    for root_mask in 0..16 {
                        for profile_dirty in [
                            None,
                            Some(CascadeDirty::none()),
                            Some(CascadeDirty::from_mask(
                                (root_mask << 1 | root_mask >> 3) & 0b1111,
                            )),
                        ] {
                            let (mandatory, quality) = directional_refresh_work(
                                false,
                                CascadeDirty::from_mask(root_mask),
                                profile_dirty,
                                0,
                                spheres,
                                [camera.translation; 4],
                                [sun; 4],
                                requested,
                                moved.translation,
                                sun,
                            );
                            let plan = scheduler.plan_refreshes_at_millis(mandatory, quality, 1);
                            for index in 0..4 {
                                assert_eq!(
                                    mandatory.contains(index),
                                    coverage_dirty.contains(index)
                                        || root_mask & (1 << index) != 0
                                        || profile_dirty.is_some_and(|dirty| dirty.contains(index)),
                                    "validity work expanded beyond the changed or expired maps"
                                );
                                if coverage_dirty.contains(index) {
                                    assert!(
                                        plan.render[index],
                                        "travel retained an expired cascade: axis={axis}, sign={sign}, distance={distance}, roots={root_mask:04b}, profile={profile_dirty:?}, cascade={index}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        // Idle maps still require zero work; the validity fix must not turn
        // every presentation into four full atlas redraws.
        let (mandatory, quality) = directional_refresh_work(
            false,
            CascadeDirty::none(),
            None,
            0,
            spheres,
            [camera.translation; 4],
            [sun; 4],
            cached,
            camera.translation,
            sun,
        );
        assert_eq!(
            scheduler
                .plan_refreshes_at_millis(mandatory, quality, 1)
                .render,
            [false; 4]
        );
        for root_mask in 0..16 {
            let (mandatory, quality) = directional_refresh_work(
                false,
                CascadeDirty::from_mask(root_mask),
                None,
                0,
                spheres,
                [camera.translation; 4],
                [sun; 4],
                cached,
                camera.translation,
                sun,
            );
            assert_eq!(
                scheduler
                    .plan_refreshes_at_millis(mandatory, quality, 1)
                    .render,
                std::array::from_fn(|index| root_mask & (1 << index) != 0),
                "regional streaming dirtied stationary unrelated maps"
            );
        }
    }

    #[test]
    fn projection_cache_ignores_subpixel_jitter_but_accumulates_real_changes() {
        let base = [5.0, 28_000.0, -1.0, 1.0, -0.5625, 0.5625];
        let mut jittered = base;
        let horizontal_half_pixel = (base[3] - base[2]) * 0.5 / 1920.0;
        let vertical_half_pixel = (base[5] - base[4]) * -0.5 / 1080.0;
        jittered[2] += horizontal_half_pixel;
        jittered[3] += horizontal_half_pixel;
        jittered[4] += vertical_half_pixel;
        jittered[5] += vertical_half_pixel;
        assert!(!projection_materially_changed(base, jittered));

        let mut changed_fov = base;
        changed_fov[2] -= 0.01;
        changed_fov[3] += 0.01;
        assert!(projection_materially_changed(base, changed_fov));

        let mut changed_lens = base;
        changed_lens[2] += 0.01;
        changed_lens[3] += 0.01;
        assert!(projection_materially_changed(base, changed_lens));
        assert!(projection_materially_changed(base, [f32::NAN; 6]));
    }

    #[test]
    fn cached_cascade_matrix_rebases_from_map_origin_to_current_camera() {
        let matrix = [
            [2.0, 3.0, 5.0, 7.0],
            [11.0, 13.0, 17.0, 19.0],
            [23.0, 29.0, 31.0, 37.0],
            [41.0, 43.0, 47.0, 53.0],
        ];
        assert_eq!(
            translate_shadow_matrix(matrix, [4.0, 5.0, 6.0], [4.0, 5.0, 6.0]),
            matrix
        );

        let adjusted = translate_shadow_matrix(matrix, [11.0, 18.0, 35.0], [10.0, 20.0, 32.0]);
        for column in 0..4 {
            let expected = matrix[3][column] + matrix[0][column] - 2.0 * matrix[1][column]
                + 3.0 * matrix[2][column];
            assert_eq!(adjusted[3][column], expected);
        }
        assert_eq!(adjusted[..3], matrix[..3]);
    }

    #[test]
    fn interior_no_work_path_ignores_dormant_exterior_state() {
        assert!(!directional_no_work_state_changed(
            false,
            CascadeDirty::all(),
            0,
            None,
        ));
        assert!(directional_no_work_state_changed(
            true,
            CascadeDirty::all(),
            0,
            Some(0),
        ));
        assert!(directional_no_work_state_changed(
            true,
            CascadeDirty::none(),
            0,
            None,
        ));
    }

    #[test]
    fn translated_clipmap_delta_matches_receiver_texel_motion() {
        let retained_camera = ShadowCamera {
            near: 5.0,
            far: 28_000.0,
            frustum_left: -1.2,
            frustum_right: 1.2,
            frustum_bottom: -0.7,
            frustum_top: 0.7,
            forward: [1.0, 0.0, 0.0],
            up: [0.0, 0.0, 1.0],
            right: [0.0, 1.0, 0.0],
            translation: [12_345.0, -4_321.0, 800.0],
            fov_compensation: 1.0,
        };
        let desired_camera = ShadowCamera {
            translation: [12_537.0, -4_257.0, 832.0],
            ..retained_camera
        };
        let split =
            practical_cascade_splits(5.0, 28_000.0, 6_000.0, 0.9).expect("cascade profile")[0];
        let sun = [0.4, 0.3, 0.866_025_4];
        let retained = cascade_projection(retained_camera, split, sun, NVR_CASCADE_RESOLUTION)
            .expect("retained projection");
        let requested = cascade_projection(desired_camera, split, sun, NVR_CASCADE_RESOLUTION)
            .expect("desired projection");
        let desired_in_retained_origin = translate_shadow_matrix(
            requested.world_to_shadow,
            retained_camera.translation,
            desired_camera.translation,
        );
        let delta = clipmap_texel_delta(
            retained.world_to_shadow,
            desired_in_retained_origin,
            NVR_CASCADE_RESOLUTION,
        )
        .expect("stable projection must move by whole texels");
        assert_ne!(delta, [0, 0]);

        // A fixed camera-relative point expressed in the retained origin
        // moves by exactly the copy offset. This proves the D3D top-left Y
        // convention as well as the source-to-destination sign.
        let point = [0.0_f32, 0.0, 0.0, 1.0];
        let project = |matrix: [[f32; 4]; 4]| {
            std::array::from_fn::<_, 4, _>(|column| {
                (0..4)
                    .map(|row| point[row] * matrix[row][column])
                    .sum::<f32>()
            })
        };
        let old = project(retained.world_to_shadow);
        let new = project(desired_in_retained_origin);
        let half = NVR_CASCADE_RESOLUTION as f32 * 0.5;
        let observed = [
            ((new[0] - old[0]) * half).round() as i32,
            (-(new[1] - old[1]) * half).round() as i32,
        ];
        assert_eq!(observed, delta);
        assert!(
            retained
                .with_xy_origin_from(desired_in_retained_origin)
                .is_some()
        );
    }

    #[test]
    fn taa_lens_jitter_cannot_move_a_directional_cascade_boundary() {
        let base = ShadowCamera {
            near: 5.0,
            far: 353_840.0,
            frustum_left: -1.791_67,
            frustum_right: 1.791_67,
            frustum_bottom: -0.75,
            frustum_top: 0.75,
            forward: [1.0, 0.0, 0.0],
            up: [0.0, 0.0, 1.0],
            right: [0.0, 1.0, 0.0],
            translation: [-72_987.38, -80_610.17, 13_890.36],
            fov_compensation: 1.0,
        };
        // This is the scale and direction of the changing frustum centers in
        // the supplied 3440x1440 runtime trace. It changes only projection
        // jitter; camera pose and FOV remain identical.
        let jittered = ShadowCamera {
            frustum_left: base.frustum_left + 0.000_45,
            frustum_right: base.frustum_right + 0.000_45,
            frustum_bottom: base.frustum_bottom - 0.000_35,
            frustum_top: base.frustum_top - 0.000_35,
            ..base
        };
        let splits = practical_cascade_splits(base.near, base.far, 6_000.0, 0.9)
            .expect("runtime cascade profile");
        let sun = [0.4, 0.3, 0.866_025_4];

        // Negative control: feeding the rendered (jittered) lens directly to
        // cascade construction moves a world-space boundary even though the
        // producer atlas was built with the restored lens.
        let raw_base = splits.map(|split| {
            cascade_projection(base, split, sun, 2_048)
                .expect("base cascade")
                .receiver_sphere()
        });
        let raw_jittered = splits.map(|split| {
            cascade_projection(jittered, split, sun, 2_048)
                .expect("jittered cascade")
                .receiver_sphere()
        });
        let first_boundary = raw_base[0][1] + raw_base[0][3];
        let jittered_boundary = raw_jittered[0][1] + raw_jittered[0][3];
        let receiver = [
            (raw_base[0][0] + raw_jittered[0][0]) * 0.5,
            (first_boundary + jittered_boundary) * 0.5,
            (raw_base[0][2] + raw_jittered[0][2]) * 0.5,
        ];
        assert_ne!(
            cascade_sphere_selection(receiver, raw_base).map(|selection| selection.cascade),
            cascade_sphere_selection(receiver, raw_jittered).map(|selection| selection.cascade),
            "negative control did not place the receiver across the moving boundary"
        );

        let selected_base =
            consumer_selection_spheres(base, splits, sun).expect("base consumer cascade family");
        let selected_jittered = consumer_selection_spheres(jittered, splits, sun)
            .expect("jittered consumer cascade family");
        assert_eq!(
            cascade_sphere_selection(receiver, selected_base).map(|selection| selection.cascade),
            cascade_sphere_selection(receiver, selected_jittered)
                .map(|selection| selection.cascade),
            "TAA lens jitter moved the live cascade/blend boundary across a static receiver"
        );
    }
}
