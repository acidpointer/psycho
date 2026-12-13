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

mod publication;
pub(crate) use publication::{ActiveWorldContext, VolumetricDirectionalFrame, WorldContextGuard};
use publication::{PublishedFrame, PublishedPointLight, capture_sun_competition};

mod sampling;
#[cfg(test)]
pub(super) use sampling::consumer_selection_spheres;
#[cfg(test)]
use sampling::publish_static_point_face;
pub(super) use sampling::translate_shadow_matrix;
use sampling::{
    bind_fullscreen_state, camera_signature, cascade_origin, cascade_split_change_mask,
    clear_auxiliary_targets, consumer_camera_constants, copy_consumer_source, d3d_rect, dot3,
    draw_point_composite, draw_quad, offset_rect, point_depth_constants, point_frustum_constants,
    projection_materially_changed, publish_shared_actor_distribution, restore_static_point_region,
    set_linear_clamp_sampler, set_point_clamp_sampler, set_viewport, shadow_camera,
};

mod receiver_resources;
use receiver_resources::ConsumerTargets;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ShadowComposite {
    Skipped,
    Native,
    Staged,
}
#[cfg(test)]
use receiver_resources::{LocalLightConsumerTargets, prepare_local_light_accumulation};

#[cfg(test)]
use super::contract::evsm4_moments;

mod map_resources;
use map_resources::{
    BranchTransition, DIRECTIONAL_DEPTH_SUPERSAMPLING, DirectionalDepthTarget,
    DirectionalRebuildJob, DirectionalResources, PointActorRegion, PointCasterIndex,
    PointResourceFailure, PointResources, PreparedShadowInputs, point_actor_region,
    point_bounds_region,
};

mod directional_maps;

mod producer;

mod receivers;

mod point_faces;

use crate::fnv_local_lights::{VolumetricPointLight, VolumetricPointLightFrame};
use core::{cell::Cell, ffi::c_void};

use std::time::Instant;

use libpsycho::os::windows::directx9::{
    BaseTexture9, CubeTexture9, D3DBLEND_ONE, D3DBLENDOP_ADD, D3DCLEAR_STENCIL, D3DCLEAR_TARGET,
    D3DCLEAR_ZBUFFER, D3DCMP_ALWAYS, D3DCUBEMAP_FACE_NEGATIVE_X, D3DCUBEMAP_FACE_NEGATIVE_Y,
    D3DCUBEMAP_FACE_NEGATIVE_Z, D3DCUBEMAP_FACE_POSITIVE_X, D3DCUBEMAP_FACE_POSITIVE_Y,
    D3DCUBEMAP_FACE_POSITIVE_Z, D3DCUBEMAP_FACES, D3DCULL_NONE, D3DFMT_A8R8G8B8,
    D3DFMT_A16B16G16R16F, D3DFMT_D24S8, D3DFMT_G16R16F, D3DFMT_INTZ, D3DFMT_NULL, D3DFMT_R32F,
    D3DMULTISAMPLE_4_SAMPLES, D3DMULTISAMPLE_NONE, D3DRS_ADAPTIVETESS_Y, D3DRS_ALPHABLENDENABLE,
    D3DRS_ALPHAFUNC, D3DRS_ALPHAREF, D3DRS_ALPHATESTENABLE, D3DRS_BLENDOP, D3DRS_COLORWRITEENABLE,
    D3DRS_COLORWRITEENABLE1, D3DRS_CULLMODE, D3DRS_DESTBLEND, D3DRS_MULTISAMPLEANTIALIAS,
    D3DRS_MULTISAMPLEMASK, D3DRS_POINTSIZE, D3DRS_SCISSORTESTENABLE, D3DRS_SRCBLEND,
    D3DRS_SRGBWRITEENABLE, D3DRS_STENCILENABLE, D3DRS_ZENABLE, D3DRS_ZWRITEENABLE,
    D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV, D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER, D3DSAMP_MIPFILTER,
    D3DSAMP_SRGBTEXTURE, D3DSURFACE_DESC, D3DTADDRESS_CLAMP, D3DTEXF_LINEAR, D3DTEXF_NONE,
    D3DTEXF_POINT, D3DVIEWPORT9, Device9Ref, Direct3DResult, PixelShader9, RECT, ScreenVertex,
    ShadowConsumerState9, ShadowProducerState9, Surface9, Texture9, direct3d_failure,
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
        DirectionalPatchRegion, DirectionalRootSetSignature, LightScissorRect,
        MAX_CLIPMAP_STRIP_WIDTH, NVR_CASCADE_RESOLUTION, POINT_CONSUMER_BATCH_SIZE,
        POINT_LIGHT_CAPACITY, PointConsumerPlan, PointFaceOperation, PointMapCache, PointMapPlan,
        PointMapSignature, PointStaticFaceCache, SceneKind, ShadowConsumerWorkPlan,
        ShadowMapUpdate, ShadowPublicationIdentity, SunCompetition, cascade_minimum_caster_radius,
        clipmap_texel_delta, consumer_has_shadow_work, directional_caster_work,
        directional_rebuild_band, directional_root_set_dirty, effective_contact_distance,
        nvr_contact_sample_offsets, point_caster_inventory_is_complete, point_consumer_plan,
        point_light_scissor, point_shadow_presentation_weight, point_shadow_transition,
        practical_cascade_splits, publication_epoch_is_usable, publication_identity_is_usable,
        retained_cascade_refresh, sphere_intersects_cube_face, sphere_intersects_point_light,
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
/// Upper bound on static roots one directional patch may account for; beyond
/// it every root-dirty cascade rebuilds completely.
const MAX_DIRECTIONAL_ROOT_CHANGES: usize = 512;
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
            resources.finish_debug_interval(settings, now_millis);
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
            render_epoch: crate::lifecycle::render_epoch(),
            color_surface,
            depth_surface,
            rendered_texture,
            device_generation: crate::lifecycle::d3d_device_generation(),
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
                render_epoch: crate::lifecycle::render_epoch(),
                transaction: 0,
                scene,
                invocation,
                color_surface: 0,
                depth_surface: 0,
                device_generation: crate::lifecycle::d3d_device_generation(),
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
                crate::lifecycle::render_epoch(),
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
            crate::lifecycle::render_epoch(),
        ) {
            return None;
        }
        let resources = self.resources.as_ref()?;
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
            let texture = resources.retain_point_cube(index)?;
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
                crate::lifecycle::render_epoch(),
            )
            || publication.identity.device_generation != crate::lifecycle::d3d_device_generation()
        {
            return None;
        }
        let resources = self.resources.as_ref()?;
        resources.volumetric_directional_frame(publication, origin)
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
        temporal_camera_for: fn(CameraFrame) -> Option<CameraFrame>,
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
        let temporal_camera = live_camera.and_then(temporal_camera_for);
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

        let generation = crate::lifecycle::d3d_device_generation();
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
            let retained_identities = if self.point_selection_cell_identity == scene.point_domain
                && self.point_selection_limit == selection_limit
            {
                self.point_selection_identities
            } else if self.point_cell_identity == scene.point_domain {
                self.point_cache.identities()
            } else {
                [0; POINT_LIGHT_CAPACITY]
            };
            let Some(points) = native::select_point_lights(
                scene_lights,
                camera.world_transform.translation,
                shadow_camera.forward,
                Some(native::PointLightView {
                    right: shadow_camera.right,
                    up: shadow_camera.up,
                    forward: shadow_camera.forward,
                    frustum: [
                        camera.frustum_left,
                        camera.frustum_right,
                        camera.frustum_bottom,
                        camera.frustum_top,
                    ],
                }),
                retained_identities,
                settings.interior_shadowed_lights,
                settings.interior_light_radius_multiplier,
                settings.interior_light_draw_distance,
            ) else {
                return ReplacementResult::FallbackNative;
            };
            let points = points.into_shadowed();
            let mut selected_identities = [0; POINT_LIGHT_CAPACITY];
            for (index, point) in points.iter().enumerate() {
                selected_identities[index] = point.identity;
            }
            self.point_selection_identities = selected_identities;
            self.point_selection_cell_identity = scene.point_domain;
            self.point_selection_limit = selection_limit;
            points
        } else {
            PointLightSet::default()
        };
        let point_capacity = requested_point_resource_capacity(
            point_lights,
            settings.interior_shadowed_lights,
            points.len(),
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
        let same_point_cell = self.point_cell_identity == scene.point_domain;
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
                // The shared generation target may hold a partly written band.
                if let Some(resources) = self.resources.as_mut() {
                    resources.cancel_directional_rebuild();
                }
                if self
                    .resources
                    .as_ref()
                    .is_some_and(ShadowResources::point_writes_pending)
                {
                    // Persistent D3D textures are not rolled back with the
                    // staged CPU metadata. A failed transaction may therefore
                    // have changed only a prefix of one cube. Discard every
                    // point-map validity claim so no later source return can
                    // republish that partial texture.
                    self.point_cache = PointMapCache::default();
                    self.point_cell_identity = 0;
                    if let Some(resources) = self.resources.as_mut() {
                        resources.invalidate_point_contents();
                    }
                }
                let stage = self.resources.as_ref().map_or(
                    ShadowProductionStage::Idle,
                    ShadowResources::production_stage,
                );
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
        points: PointLightSet,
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
        // A partially generated quality rebuild must advance or be discarded
        // by the planner; republishing would stall it on its current band.
        if directional
            && self
                .resources
                .as_ref()
                .is_some_and(|resources| resources.directional_rebuild_cascade().is_some())
        {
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
                crate::lifecycle::needs_directional_shadows(),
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
            prepared.republish_actor_mask(
                splits,
                shadow_camera.forward,
                camera.world_transform.translation,
                cascade_projections,
                cascade_origins,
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
        if point_plan.requires_draw() {
            return None;
        }

        let mut published_points = [PublishedPointLight::default(); POINT_LIGHT_CAPACITY];
        for (slot, published) in published_points.iter_mut().enumerate().take(points.len()) {
            let source = point_plan.source_index(slot)?;
            let point = points.get(source)?;
            let map = point_plan.published_map(slot);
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
        for slot in points.len()..POINT_LIGHT_CAPACITY {
            self.point_transition_identities[slot] = 0;
            self.point_transition_starts[slot] = now_millis;
        }
        self.point_cache = point_plan.next;
        // The resource owner remains present throughout this common call.
        let resources = self.resources.as_mut()?;
        resources.republish_point_cache(&point_plan, prepared);
        self.point_cell_identity = scene.point_domain;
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
            point_count: points.len(),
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
        points: PointLightSet,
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
        let (mut point_static_faces, mut point_static_root_signature) = self
            .resources
            .as_ref()
            .ok_or_else(direct3d_failure)?
            .static_cache_state();
        let mut point_transition_identities = self.point_transition_identities;
        let mut point_transition_starts = self.point_transition_starts;
        let now_millis = self
            .clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let resources = self.resources.as_mut().ok_or_else(direct3d_failure)?;
        let publication =
            resources.run_generation(device, &attachments, scene.renderer, |resources| unsafe {
                let _gpu = crate::graphics_diagnostics::gpu_span(
                    device,
                    crate::graphics_diagnostics::GpuPass::ShadowMaps,
                );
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
            })?;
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
            resources.commit_generation(point_static_faces, point_static_root_signature);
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
        full_color_target: impl FnOnce(&D3DSURFACE_DESC) -> Option<Surface9>,
    ) -> Direct3DResult<ShadowComposite> {
        let Some(context) = self.active_world_context else {
            return Ok(ShadowComposite::Skipped);
        };
        let Some(publication) = self.published else {
            return Ok(ShadowComposite::Skipped);
        };
        if !publication_epoch_is_usable(
            publication.identity.render_epoch,
            crate::lifecycle::render_epoch(),
        ) {
            self.published = None;
            return Ok(ShadowComposite::Skipped);
        }
        if publication.identity.transaction != 0 {
            let expected = context.identity(publication.scene, publication.identity.invocation);
            if !publication_identity_is_usable(publication.identity, expected) {
                self.published = None;
                return Ok(ShadowComposite::Skipped);
            }
        }
        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Err(direct3d_failure());
        };
        let Some(resources) = self.resources.as_mut() else {
            return Ok(ShadowComposite::Skipped);
        };
        if resources.device_identity != device_ptr as usize {
            self.release();
            return Ok(ShadowComposite::Skipped);
        }
        let now_millis = self
            .clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let composed = unsafe {
            resources.consume(
                device,
                context,
                publication,
                now_millis,
                settings,
                full_color_target,
            )?
        };
        if composed != ShadowComposite::Skipped {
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
/// Bit-exact identity of every retained map's root-admission inputs.
///
/// Regional root signatures depend only on each map's projection (planes and
/// quantized radius) and generation origin.
type DirectionalMapIdentity = [(Option<([u32; 16], u32)>, [u32; 3]); CASCADE_COUNT];

fn directional_map_identity(
    projections: [Option<CascadeProjection>; CASCADE_COUNT],
    origins: [[f32; 3]; CASCADE_COUNT],
) -> DirectionalMapIdentity {
    std::array::from_fn(|index| {
        (
            projections[index].map(|projection| {
                (
                    std::array::from_fn(|value| {
                        projection.world_to_shadow[value / 4][value % 4].to_bits()
                    }),
                    projection.radius.to_bits(),
                )
            }),
            origins[index].map(f32::to_bits),
        )
    })
}

/// Reserve room for a root snapshot of `roots` entries.
///
/// Growth is geometric and bounded by the root cache, so steady state never
/// allocates; only a larger loaded world grows the snapshot once.
fn reserve_root_snapshot(snapshot: &mut Vec<DirectionalRoot>, roots: usize) -> bool {
    if snapshot.capacity() < roots {
        let target = roots
            .checked_next_power_of_two()
            .unwrap_or(roots)
            .min(DIRECTIONAL_ROOT_CACHE_CAPACITY)
            .max(roots);
        if snapshot
            .try_reserve_exact(target.saturating_sub(snapshot.len()))
            .is_err()
        {
            return false;
        }
    }
    true
}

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
    directional_moments_pixel: PixelShader9,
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
    /// Native light identities in the previous actor-mask and demand order.
    point_source_identities_last: [usize; POINT_LIGHT_CAPACITY],
    directional_roots: Vec<DirectionalRoot>,
    point_actor_bounds: Vec<[f32; 4]>,
    point_actor_roots: Vec<DirectionalRoot>,
    point_actor_face_masks: Vec<[u8; POINT_LIGHT_CAPACITY]>,
    /// Root-aligned static face coverage for selected point lights.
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
    /// Static directional roots of the last committed transaction, sorted by
    /// identity. It describes the same scene as the committed
    /// `last_directional_roots`, so the difference to the current snapshot
    /// names exactly the roots behind a changed regional signature.
    directional_root_baseline: Vec<DirectionalRoot>,
    directional_root_baseline_valid: bool,
    /// Snapshot staged by the running transaction and committed with it.
    directional_root_pending: Vec<DirectionalRoot>,
    directional_root_pending_valid: bool,
    /// Identity-sorted copy of the pending snapshot for a reordered diff.
    directional_root_sorted: Vec<DirectionalRoot>,
    /// Reused list of static roots changed since the committed baseline.
    directional_root_changes: Vec<native::DirectionalRootChange>,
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
    fn finish_debug_interval(&mut self, settings: NativeShadowsSettings, now_millis: u64) {
        self.debug_log.transactions = self.debug_log.transactions.saturating_add(1);
        self.emit_debug_log(settings, now_millis);
    }

    fn volumetric_directional_frame(
        &self,
        publication: PublishedFrame,
        origin: [f32; 3],
    ) -> Option<VolumetricDirectionalFrame> {
        let directional = self.directional.as_ref()?;
        Some(VolumetricDirectionalFrame {
            device_identity: self.device_identity,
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

    fn retain_point_cube(&self, index: usize) -> Option<BaseTexture9> {
        self.points.as_ref()?.retain_cube(index)
    }

    fn static_cache_state(&self) -> (PointStaticFaceCache, Option<u64>) {
        (self.point_static_faces, self.point_static_root_signature)
    }

    fn invalidate_point_contents(&mut self) {
        self.point_static_faces = PointStaticFaceCache::default();
        self.point_static_root_signature = None;
        self.clear_point_write_marker();
    }

    fn republish_point_cache(
        &mut self,
        plan: &PointMapPlan<POINT_LIGHT_CAPACITY>,
        inputs: &PreparedShadowInputs,
    ) {
        self.point_static_faces = plan.next_static_faces;
        self.point_static_root_signature = inputs.static_root_signature;
    }

    fn production_stage(&self) -> ShadowProductionStage {
        self.production_stage
    }

    fn commit_generation(&mut self, faces: PointStaticFaceCache, root_signature: Option<u64>) {
        self.point_static_faces = faces;
        self.point_static_root_signature = root_signature;
        // The caller commits `last_directional_roots` in the same step, so the
        // baseline always describes the scene of the committed signatures.
        if self.directional_root_pending_valid {
            core::mem::swap(
                &mut self.directional_root_baseline,
                &mut self.directional_root_pending,
            );
        }
        self.directional_root_baseline_valid = self.directional_root_pending_valid;
        self.directional_root_pending_valid = false;
        self.production_stage = ShadowProductionStage::Idle;
        self.clear_point_write_marker();
    }

    fn point_writes_pending(&self) -> bool {
        self.point_texture_writes_started
    }

    fn clear_point_write_marker(&mut self) {
        self.point_texture_writes_started = false;
    }

    fn run_generation(
        &mut self,
        device: &Device9Ref<'_>,
        attachments: &RenderAttachments,
        renderer: *mut c_void,
        draw: impl FnOnce(&mut Self) -> Direct3DResult<Option<PublishedFrame>>,
    ) -> Direct3DResult<Option<PublishedFrame>> {
        self.point_texture_writes_started = false;
        self.production_stage = ShadowProductionStage::CaptureState;
        let d3d_state = capture_exact_render_state(|| ShadowProducerState9::capture(device))?;

        self.production_stage = ShadowProductionStage::BeginScene;
        let begin_result = device.begin_scene();
        if let Err(error) = begin_result {
            return finish_exact_render_transaction(device, attachments, Err(error), || {
                d3d_state.restore(device)
            })
            .map(|()| None);
        }

        self.production_stage = ShadowProductionStage::BeginNativeJournal;
        if let Err(error) = unsafe { self.scratch.begin_native_state_journal(renderer) } {
            let mut result = Err(error);
            if let Err(end_error) = device.end_scene()
                && result.is_ok()
            {
                result = Err(end_error);
            }
            return finish_exact_render_transaction(device, attachments, result, || {
                d3d_state.restore(device)
            })
            .map(|()| None);
        }

        let draw_result = draw(self);
        let mut failure_stage = draw_result.as_ref().err().map(|_| self.production_stage);
        let mut result = draw_result;
        self.production_stage = ShadowProductionStage::RestoreNativeJournal;
        if let Err(error) = unsafe { self.scratch.restore_native_state_journal() }
            && result.is_ok()
        {
            result = Err(error);
            remember_first_production_failure(
                &mut failure_stage,
                ShadowProductionStage::RestoreNativeJournal,
            );
        }
        self.production_stage = ShadowProductionStage::EndScene;
        if let Err(error) = device.end_scene()
            && result.is_ok()
        {
            result = Err(error);
            remember_first_production_failure(&mut failure_stage, ShadowProductionStage::EndScene);
        }
        let publication = result.as_ref().ok().copied().flatten();
        self.production_stage = ShadowProductionStage::RestoreD3dState;
        let finish_result =
            finish_exact_render_transaction(device, attachments, result.map(|_| ()), || {
                d3d_state.restore(device)
            });
        if let Err(error) = finish_result {
            // Cleanup stages execute even after an earlier draw failure. Keep
            // the first failing owner in the log instead of overwriting it
            // with the final restoration stage.
            self.production_stage = failure_stage.unwrap_or(ShadowProductionStage::RestoreD3dState);
            return Err(error);
        }

        Ok(publication)
    }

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
                actor_depth_pixel: device.create_pixel_shader(&bytecode.actor_depth_pixel)?,
                cube_vertex: [
                    device.create_vertex_shader(&bytecode.cube_vertex[0])?,
                    device.create_vertex_shader(&bytecode.cube_vertex[1])?,
                    device.create_vertex_shader(&bytecode.cube_vertex[2])?,
                ],
                cube_pixel: device.create_pixel_shader(&bytecode.cube_pixel)?,
                cube_direct_pixel: bytecode.cube_direct_pixel.as_deref().and_then(|code| {
                    device.create_pixel_shader(code).inspect_err(|error| {
                        log::warn!("[SHADOWS] Direct cube shader unavailable on this device; using shared cube shader: {error}");
                    }).ok()
                }),
            },
            directional_moments_pixel: device.create_pixel_shader(&bytecode.directional_moments_pixel)?,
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
            point_source_identities_last: [0; POINT_LIGHT_CAPACITY],
            retained_static_roots: Vec::new(),
            static_root_scratch: Vec::new(),
            changed_static_bounds: Vec::new(),
            changed_static_full: true,
            // Root snapshots reserve their capacity on first directional use,
            // so a point-only or sun-disabled session never pays for them.
            directional_root_baseline: Vec::new(),
            directional_root_baseline_valid: false,
            directional_root_pending: Vec::new(),
            directional_root_pending_valid: false,
            directional_root_sorted: Vec::new(),
            directional_root_changes: Vec::with_capacity(MAX_DIRECTIONAL_ROOT_CHANGES),
            static_caster_records: Vec::new(),
            dynamic_caster_records: Vec::new(),
            directional_roots: Vec::with_capacity(DIRECTIONAL_ROOT_CACHE_CAPACITY),
            point_actor_bounds: Vec::with_capacity(POINT_ACTOR_BOUND_CACHE_CAPACITY),
            point_actor_roots: Vec::with_capacity(POINT_ACTOR_BOUND_CACHE_CAPACITY),
            point_actor_face_masks: Vec::with_capacity(POINT_ACTOR_BOUND_CACHE_CAPACITY),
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
}

impl PublishedFrame {
    fn cascade_splits(self) -> [f32; 4] {
        self.splits.map(|split| split.far)
    }
}

#[cfg(test)]
mod tests;
