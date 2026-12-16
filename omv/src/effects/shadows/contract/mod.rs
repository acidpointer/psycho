//! Pure, deterministic contracts shared by the native shadow producer and its tests.
//!
//! This module intentionally contains no engine pointers, COM objects, locks,
//! allocation, or file I/O. Keeping policy and shadow math here makes the
//! reverse-engineered boundary executable on its own and prevents rendering
//! details from silently changing the contract.
//!
//! Several pure models are executable specifications used only by the test
//! build because the production path implements the same equations in HLSL or
//! native-pointer adapters. Retaining them is intentional contract evidence.

#![cfg_attr(not(test), allow(dead_code))]

mod producer_plan;
#[cfg(test)]
pub(super) use producer_plan::DIRECTIONAL_REBUILD_BANDS;
pub(super) use producer_plan::{
    ClipmapRect, ClipmapScroll, DirectionalPatchRegion, MAX_CLIPMAP_STRIP_WIDTH, ShadowMapUpdate,
    clipmap_texel_delta, directional_rebuild_band,
};
#[cfg(test)]
pub(super) use producer_plan::{ProducerResourcePlan, ShadowFramePlan, TransactionState};

mod point_maps;
pub(super) use point_maps::{
    PointFaceOperation, PointMapCache, PointMapPlan, PointMapSignature, PointStaticFaceCache,
};

mod receiver_plan;
pub(super) use receiver_plan::{
    LightScissorRect, POINT_CONSUMER_BATCH_SIZE, PointConsumerPlan, ShadowConsumerWorkPlan,
    point_consumer_plan, point_light_scissor,
};

mod filters;
#[cfg(test)]
pub(super) use filters::{
    DeferredReceiverPlan, contact_bilateral_visibility, contact_consumer_work,
    contact_depth_from_key, contact_depth_key, contact_depths_match, contact_history_visibility,
    contact_plane_raw_epsilon, contact_ray_scale, contact_sample_is_occluder,
    deferred_mask_visibility, deferred_point_depth_key, depth_sample_is_geometry,
    directional_contact_visibility, directional_projection_is_sampleable,
    directional_receiver_bias_is_required, directional_receiver_position,
    exterior_point_shadow_radiance, local_light_shadow_energy, local_light_shadow_weight,
    point_caster_depth, point_only_shadow_radiance, point_sampled_texel_center,
    point_shadow_visibility, retained_cascade_needs_refresh, shadow_receiver_is_valid,
    shadow_receiver_is_world_surface, source_owned_shadow_radiance,
};
pub(super) use filters::{
    SunCompetition, effective_contact_distance, nvr_contact_sample_offsets,
    point_shadow_presentation_weight, point_shadow_transition, retained_cascade_refresh,
    sun_projection_needs_refresh,
};

/// Number of directional cascade maps published to the consumer.
pub(super) const CASCADE_COUNT: usize = 4;
/// NVR's highest custom-quality resolution for each cascade.
pub(super) const NVR_CASCADE_RESOLUTION: u32 = 2048;
/// Number of replacement point-light cube maps produced and sampled.
pub(super) const NVR_POINT_LIGHT_COUNT: usize = 12;
pub(super) use crate::fnv_local_lights::POINT_LIGHT_CAPACITY;

/// Bit mask containing all six D3D cube faces.
pub(super) const ALL_CUBE_FACES: u8 = 0x3f;
/// Released schema-one default for the inert point-radius compatibility field.
pub(super) const NVR_POINT_RADIUS_MULTIPLIER: f32 = 1.5;
/// Modern NVR's hard upper bound for tracked point-light influence.
pub(super) const NVR_POINT_DRAW_DISTANCE: f32 = 8_000.0;

const COMPLETE_CASCADE_MASK: u8 = (1 << CASCADE_COUNT) - 1;
const NVR_CASCADE_MIN_RADIUS_PIXELS: [f32; CASCADE_COUNT] = [1.0, 1.0, 10.0, 10.0];
const EVSM4_POSITIVE_EXPONENT_FP16: f32 = 5.54;
const EVSM4_NEGATIVE_EXPONENT: f32 = 5.0;
/// Fixed linear-depth range represented by contact G16 values.
///
/// This covers the complete schema-one contact slider rather than the current
/// camera far plane, so a camera/FOV change cannot reinterpret retained data.
pub(super) const CONTACT_DEPTH_KEY_RANGE: f32 = 250_000.0;

/// Combine exterior map/contact-refined visibility with configured darkness.
///
/// Exterior directional and contact terms are both visibility values, so the
/// darker term wins before the configured darkness is applied. Interior point
/// data has different, two-channel semantics and must go through
/// [`interior_shadow_factor`]; returning `None` rejects accidental reuse of the
/// old global-darkening model.
pub(super) fn composite_shadow_factor(
    scene: SceneKind,
    directional_visibility: f32,
    contact_or_point_illumination: f32,
    darkness: f32,
) -> Option<f32> {
    if ![
        directional_visibility,
        contact_or_point_illumination,
        darkness,
    ]
    .into_iter()
    .all(f32::is_finite)
    {
        return None;
    }
    let darkness = darkness.clamp(0.0, 1.0);
    let directional_visibility = directional_visibility.clamp(0.0, 1.0);
    let local = contact_or_point_illumination.clamp(0.0, 1.0);
    let factor = match scene {
        SceneKind::Exterior | SceneKind::BehavesLikeExterior => {
            1.0 - darkness * (1.0 - directional_visibility.min(local))
        }
        SceneKind::Interior => return None,
    };
    Some(factor)
}

/// Attenuate only the point-light energy proven occluded by cube maps.
///
/// The native scene already contains ambient, emissive, and direct point-light
/// illumination. The point accumulator therefore publishes both the visible
/// contribution and the same lights' unoccluded contribution. Their positive
/// difference is the only energy the replacement may remove. In particular,
/// an unlit pixel (`0, 0`) remains unchanged instead of being globally
/// darkened merely because the interior effect is enabled.
pub(super) fn interior_shadow_factor(
    visible_local_light: f32,
    unoccluded_local_light: f32,
    darkness: f32,
) -> Option<f32> {
    if ![visible_local_light, unoccluded_local_light, darkness]
        .into_iter()
        .all(f32::is_finite)
    {
        return None;
    }
    let deficit = (unoccluded_local_light.max(0.0) - visible_local_light.max(0.0)).clamp(0.0, 1.0);
    Some(1.0 - darkness.clamp(0.0, 1.0) * deficit)
}

/// Model whether a skinned draw has the buffer which actually owns its vertices.
///
/// Kept as an executable contract because FNV stores actor vertex/index data on
/// each `NiSkinPartition::Partition`; the unrelated `NiGeometryData` buffer is
/// not a prerequisite for the NVR skinned submission route.
pub(super) const fn skinned_submission_is_available(
    _geometry_buffer_available: bool,
    partition_buffer_available: bool,
) -> bool {
    partition_buffer_available
}

/// Decide whether a caster belongs to the first-person view-model tree.
///
/// NVR publishes `NiShadeProperty::kFirstPerson` itself every fifty frames;
/// the engine does not guarantee that bit. A durable consumer must therefore
/// also honor explicit ancestry beneath `PlayerCharacter::firstPersonNiNode`.
pub(super) const fn first_person_caster_is_excluded(
    shader_flagged: bool,
    under_first_person_root: bool,
) -> bool {
    shader_flagged || under_first_person_root
}

/// Finite work budget for a native pointer traversal.
///
/// Engine lists and scene graphs are not trusted to terminate. Callers must
/// claim one unit before dereferencing each element and abandon the complete
/// shadow transaction when `claim` returns `false`. Reaching the limit is not
/// successful completion: publishing the visited prefix would cache a shadow
/// map whose missing casters are indistinguishable from empty space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TraversalBudget {
    remaining: usize,
}

impl TraversalBudget {
    /// Create a traversal budget admitting at most `limit` elements.
    pub(super) const fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    /// Claim the next element, returning `false` once the complete budget is spent.
    pub(super) const fn claim(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        true
    }
}

/// Validate a native count before iterating its complete backing array.
///
/// Clamping a count would publish a plausible but incomplete map. `None`
/// therefore means the caller must abort OMV production and retain the native
/// shadow result rather than silently skipping the tail.
pub(super) const fn complete_bounded_count(count: usize, limit: usize) -> Option<usize> {
    if count <= limit { Some(count) } else { None }
}

/// Decide whether a bounded native light-chain walk saw the complete chain.
///
/// Fallout's native shadow consumers follow `ShadowSceneNode + 0xB4` until a
/// null link and do not consult the cached count at `+0xBC`. A mod may update
/// those independently inside the serialized shadow transaction, so the
/// terminating link is the completeness proof and the count is advisory. The
/// fixed budget still rejects cycles and over-limit inventories rather than
/// accepting a prefix that could select the wrong nearest lights.
pub(super) const fn manager_light_chain_is_complete(
    visited_nodes: usize,
    cached_count: usize,
    has_unvisited_node: bool,
    limit: usize,
) -> bool {
    let _advisory_count = cached_count;
    visited_nodes <= limit && !has_unvisited_node
}

/// Binary shadow-map representation supported by one alpha property.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AlphaCasterMode {
    /// Geometry writes depth without sampling texture alpha.
    Opaque,
    /// Alpha testing defines a binary silhouette suitable for a depth map.
    Cutout,
    /// Blend-only geometry has fractional coverage which a hard depth cannot encode.
    Translucent,
}

/// Classify native alpha state for binary shadow-map generation.
///
/// Alpha testing takes precedence when both modes are enabled because the
/// texture then supplies an explicit binary coverage boundary. Blend-only
/// cards, halos, and shells are rejected: treating their entire triangles as
/// opaque is the source-near failure mode which projects lamp cards as giant
/// square shadows.
pub(super) const fn alpha_caster_mode(blend_enabled: bool, test_enabled: bool) -> AlphaCasterMode {
    if test_enabled {
        AlphaCasterMode::Cutout
    } else if blend_enabled {
        AlphaCasterMode::Translucent
    } else {
        AlphaCasterMode::Opaque
    }
}

/// Decide whether a selected point light has a complete canonical caster set.
///
/// Retained point cubes are safe only when the same root inventory supplies
/// both their static signature and their geometry submissions. A nonempty
/// engine-owned leaf list is not a completeness proof: it is produced for the
/// native camera transaction and may omit an occluding wall or contain a
/// detached view-model leaf. With no selected lights, caster enumeration is
/// unnecessary and an incomplete root cache is harmless.
pub(super) const fn point_caster_inventory_is_complete(
    point_light_count: usize,
    root_inventory_complete: bool,
) -> bool {
    point_light_count == 0 || root_inventory_complete
}

/// Pair native receiver and point-cube coverage without unlit headroom.
///
/// Every ray from a point source to a receiver inside the native light sphere
/// remains inside that sphere. Geometry wholly beyond the receiver radius
/// therefore cannot occlude a valid receiver. Expanding the cube admits no
/// physically useful caster, but it does admit unrelated room geometry and
/// worsens projection precision. The released multiplier argument remains in
/// the call boundary as inert schema-one compatibility data.
pub(super) fn point_light_radii(
    native_radius: f32,
    _compatibility_multiplier: f32,
) -> Option<(f32, f32)> {
    if !native_radius.is_finite() || native_radius <= 0.1 {
        return None;
    }
    Some((native_radius, native_radius))
}

/// Blend-index layout declared by one skinned D3D9 vertex buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub(super) enum SkinIndexEncoding {
    /// Normalized packed color; D3D exposes bytes in BGRA order.
    D3dColor = 0,
    /// Normalized bytes in declaration order.
    UByte4N = 1,
    /// Unnormalized bytes in declaration order.
    UByte4 = 2,
}

impl SkinIndexEncoding {
    /// Return the complete set which must have prepared vertex programs.
    pub(super) const ALL: [Self; 3] = [Self::D3dColor, Self::UByte4N, Self::UByte4];

    /// Return the shader-specialization value for this declaration encoding.
    pub(super) const fn shader_index(self) -> usize {
        self as usize
    }

    /// Decode one D3D9 declaration element when it owns blend-index slot zero.
    ///
    /// The numeric values are fixed D3D9 ABI constants. Unsupported element
    /// types return `None`; silently treating them as byte indices could select
    /// bone rows outside the uploaded partition.
    pub(super) const fn from_declaration_element(
        element_type: u8,
        usage: u8,
        usage_index: u8,
    ) -> Option<Self> {
        const BLEND_INDICES: u8 = 2;
        const D3D_COLOR: u8 = 4;
        const UBYTE4: u8 = 5;
        const UBYTE4N: u8 = 8;
        if usage != BLEND_INDICES || usage_index != 0 {
            return None;
        }
        match element_type {
            D3D_COLOR => Some(Self::D3dColor),
            UBYTE4N => Some(Self::UByte4N),
            UBYTE4 => Some(Self::UByte4),
            _ => None,
        }
    }
}

/// CPU reference for FNV's four-influence skinned shadow position.
///
/// The first three explicit weights correspond to the declaration's first
/// three logical blend-index slots; the fourth is their residual. D3DCOLOR is
/// the only encoding which reorders the packed bytes when D3D presents them to
/// the shader.
pub(super) fn skinned_position_reference(
    position: [f32; 3],
    blend_indices: [u8; 4],
    blend_weights: [f32; 3],
    bone_matrices: &[[[f32; 4]; 3]],
    encoding: SkinIndexEncoding,
) -> Option<[f32; 3]> {
    if !position.into_iter().all(f32::is_finite) || !blend_weights.into_iter().all(f32::is_finite) {
        return None;
    }
    let residual = 1.0 - blend_weights.into_iter().sum::<f32>();
    if residual < 0.0 {
        return None;
    }
    let indices = match encoding {
        SkinIndexEncoding::D3dColor => [
            blend_indices[2] as usize,
            blend_indices[1] as usize,
            blend_indices[0] as usize,
            blend_indices[3] as usize,
        ],
        SkinIndexEncoding::UByte4N | SkinIndexEncoding::UByte4 => blend_indices.map(usize::from),
    };
    let weights = [
        blend_weights[0],
        blend_weights[1],
        blend_weights[2],
        residual,
    ];
    let homogeneous = [position[0], position[1], position[2], 1.0];
    let mut result = [0.0; 3];
    for (index, weight) in indices.into_iter().zip(weights) {
        let matrix = bone_matrices.get(index)?;
        for axis in 0..3 {
            result[axis] += matrix[axis]
                .into_iter()
                .zip(homogeneous)
                .map(|(left, right)| left * right)
                .sum::<f32>()
                * weight;
        }
    }
    result.into_iter().all(f32::is_finite).then_some(result)
}

/// Decide whether one BS dismember skin partition contributes geometry.
///
/// The instance-wide renderable byte owns the complete skin. When a matching
/// extension entry exists its `Enabled` byte owns that partition. Missing
/// metadata is conservative and keeps geometry: dropping a body partition is
/// a visible hole, while the ordinary skin partition remains engine-valid.
pub(super) const fn dismember_partition_is_renderable(
    instance_renderable: bool,
    partition_enabled: Option<bool>,
) -> bool {
    instance_renderable
        && match partition_enabled {
            Some(enabled) => enabled,
            None => true,
        }
}

/// Receiver-side cascade choice paired with NVR's sphere-overlap blend.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct CascadeSphereSelection {
    /// First (highest-resolution) cascade containing the receiver.
    pub(super) cascade: usize,
    /// Adjacent cascade sampled only in the outer ten-percent blend shell.
    pub(super) next: Option<usize>,
    /// Smooth blend weight toward `next`, or toward neutral after the LOD map.
    pub(super) blend: f32,
}

/// Select a receiver from the exact center/radius metadata owning each map.
///
/// Depth-only selection assumes every cached map still follows the current
/// camera slice. OMV intentionally reuses distant maps; their published
/// spheres are therefore the authoritative coverage test, as in modern NVR.
pub(super) fn cascade_sphere_selection(
    receiver: [f32; 3],
    spheres: [[f32; 4]; CASCADE_COUNT],
) -> Option<CascadeSphereSelection> {
    if !receiver.into_iter().all(f32::is_finite) {
        return None;
    }
    for (cascade, sphere) in spheres.into_iter().enumerate() {
        if !sphere.into_iter().all(f32::is_finite) || sphere[3] <= 0.0 {
            continue;
        }
        let distance = receiver
            .into_iter()
            .zip(sphere)
            .take(3)
            .map(|(value, center)| {
                let delta = value - center;
                delta * delta
            })
            .sum::<f32>()
            .sqrt();
        if distance >= sphere[3] {
            continue;
        }
        let edge_start = sphere[3] * 0.9;
        let normalized = ((distance - edge_start) / (sphere[3] - edge_start)).clamp(0.0, 1.0);
        let blend = normalized * normalized * (3.0 - 2.0 * normalized);
        return Some(CascadeSphereSelection {
            cascade,
            next: (blend > 0.0 && cascade + 1 < CASCADE_COUNT).then_some(cascade + 1),
            blend,
        });
    }
    None
}

/// Select the directional cascade solely from reconstructed view depth.
///
/// Each produced map covers one practical-split depth interval. Selecting it
/// by a world-space sphere instead makes equal-depth pixels cross the blend at
/// different screen positions, producing curved clipping bands on distant
/// terrain and large walls. A five-percent outward blend retains the smooth
/// NVR transition while keeping that boundary parallel to the camera plane.
pub(super) fn cascade_depth_selection(
    view_depth: f32,
    splits: [CascadeSplit; CASCADE_COUNT],
) -> Option<CascadeSphereSelection> {
    if !view_depth.is_finite() || view_depth <= 0.0 {
        return None;
    }
    for (cascade, split) in splits.into_iter().enumerate() {
        if !split.near.is_finite()
            || !split.far.is_finite()
            || split.near < 0.0
            || split.far <= split.near
            || view_depth >= split.far
        {
            continue;
        }
        let width = (split.far * 0.05).min((split.far - split.near) * 0.5);
        let edge_start = split.far - width.max(f32::EPSILON);
        let normalized = ((view_depth - edge_start) / (split.far - edge_start)).clamp(0.0, 1.0);
        let blend = normalized * normalized * (3.0 - 2.0 * normalized);
        return Some(CascadeSphereSelection {
            cascade,
            next: (blend > 0.0 && cascade + 1 < CASCADE_COUNT).then_some(cascade + 1),
            blend,
        });
    }
    None
}

/// Coarse cell classification used by independent shadow toggles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SceneKind {
    /// A normal exterior cell.
    Exterior,
    /// An interior whose engine flag requests exterior rendering behavior.
    BehavesLikeExterior,
    /// A normal interior cell.
    Interior,
}

/// Persisted admission controls for the single Shadows effect.
///
/// Point-light shadows are the primary exterior/interior feature. Directional
/// sun shadows are a separate exterior-only experimental branch so disabling
/// them removes their map, receiver, and contact work without disabling local
/// dynamic shadows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ShadowSettings {
    /// Enables the effect as a whole.
    pub(super) enabled: bool,
    /// Enables point-light shadows in exterior-like cells.
    pub(super) exterior_enabled: bool,
    /// Enables replacement point shadows in interior cells.
    pub(super) interior_enabled: bool,
    /// Enables experimental directional sun shadows in exterior-like cells.
    pub(super) sun_shadows: bool,
}

impl Default for ShadowSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            exterior_enabled: true,
            interior_enabled: true,
            sun_shadows: false,
        }
    }
}

impl ShadowSettings {
    /// Return whether point-light shadow work is active for the current cell.
    pub(super) fn point_enabled_for(self, scene: SceneKind) -> bool {
        self.enabled
            && match scene {
                SceneKind::Exterior | SceneKind::BehavesLikeExterior => self.exterior_enabled,
                SceneKind::Interior => self.interior_enabled,
            }
    }

    /// Return whether directional sun-shadow work is active for the cell.
    pub(super) fn directional_enabled_for(self, scene: SceneKind) -> bool {
        self.enabled
            && self.sun_shadows
            && matches!(scene, SceneKind::Exterior | SceneKind::BehavesLikeExterior)
    }

    /// Return whether either replacement branch is active for the cell.
    pub(super) fn enabled_for(self, scene: SceneKind) -> bool {
        self.point_enabled_for(scene) || self.directional_enabled_for(scene)
    }

    /// Select the only legal ownership path through the common engine hook.
    ///
    /// Calling the original prefix also calls the native tail. Once the
    /// replacement owns the entry, it must bypass that prefix and invoke the
    /// tail itself exactly once. An unavailable replacement fails safely to
    /// the complete native prefix, even if a configuration toggle is active.
    pub(super) fn hook_action(
        self,
        scene: SceneKind,
        replacement_owned: bool,
        replacement_ready: bool,
    ) -> HookAction {
        if !replacement_owned || !self.enabled {
            HookAction::NativePrefix
        } else if !self.enabled_for(scene) {
            // A location toggle suppresses both OMV and native generation. It
            // needs no shader/resource readiness, so toggles remain exact
            // while deferred bytecode preparation is still completing.
            HookAction::TailOnly
        } else if replacement_ready {
            HookAction::ReplacementThenTail
        } else {
            HookAction::NativePrefix
        }
    }
}

/// Exclusive control-flow alternatives at `FalloutNV.exe + 0x00871290`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HookAction {
    /// Call the native prefix, which internally reaches the native tail.
    NativePrefix,
    /// Run the OMV producer and then call the native tail once.
    ReplacementThenTail,
    /// Suppress shadow production for this cell and call only the native tail.
    TailOnly,
}

impl HookAction {
    /// Number of explicit native-prefix calls made by this path.
    pub(super) const fn native_prefix_calls(self) -> u8 {
        match self {
            Self::NativePrefix => 1,
            Self::ReplacementThenTail | Self::TailOnly => 0,
        }
    }

    /// Number of explicit tail calls made outside the native prefix.
    pub(super) const fn explicit_tail_calls(self) -> u8 {
        match self {
            Self::NativePrefix => 0,
            Self::ReplacementThenTail | Self::TailOnly => 1,
        }
    }
}

/// Return whether a completed map publication may feed this presentation.
///
/// Kept as a pure predicate because producer and image-space callbacks are
/// separate engine transactions. Tests must cover their exact lifetime
/// relationship instead of relying on a live rendering observation.
pub(super) const fn publication_epoch_is_usable(published_epoch: u32, current_epoch: u32) -> bool {
    current_epoch == published_epoch || current_epoch == published_epoch.wrapping_add(1)
}

/// Ownership metadata retained across the native producer and world consumer.
///
/// A zero transaction identifies the executable-proven common-entry producer,
/// which runs before `RenderWorldSceneGraph` can establish its destination.
/// Nonzero transactions describe the later exact receiver context only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ShadowPublicationIdentity {
    pub(super) render_epoch: u32,
    pub(super) transaction: u64,
    pub(super) scene: SceneKind,
    pub(super) invocation: u8,
    pub(super) color_surface: usize,
    pub(super) depth_surface: usize,
    pub(super) device_generation: u32,
}

/// Return whether every field belongs to one exact world context.
///
/// This predicate is for nonzero receiver transactions. Common-entry map
/// publications use the separate current/next-epoch contract above because
/// their destination transaction does not exist yet.
pub(super) const fn publication_identity_is_usable(
    publication: ShadowPublicationIdentity,
    consumer: ShadowPublicationIdentity,
) -> bool {
    publication.transaction != 0
        && publication.render_epoch == consumer.render_epoch
        && publication.transaction == consumer.transaction
        && publication.scene as u8 == consumer.scene as u8
        && publication.invocation == consumer.invocation
        && publication.color_surface == consumer.color_surface
        && publication.depth_surface == consumer.depth_surface
        && publication.device_generation == consumer.device_generation
}

/// Return whether a publication can change any scene-color pixel.
///
/// An interior with no selected cube light has neither directional nor local
/// shadow evidence. Resolving depth, copying source color, and gamma round-
/// tripping that frame would be pure overhead and could perturb lamp values.
pub(super) const fn consumer_has_shadow_work(directional: bool, point_count: usize) -> bool {
    directional || point_count > 0
}

/// Split animated caster work from persistent directional-map work.
///
/// Rebuilding an NVR-quality cascade for actor animation resubmits terrain and
/// every static reference at 2048 with four coverage samples. When root
/// collection is complete, OMV renders actors into independent near, middle,
/// and far EVSM maps and keeps all static maps immutable. An overflow preserves
/// correctness by returning to complete-map rebuilds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DirectionalCasterWork {
    /// Animated-caster invalidations that still require complete map rebuilds.
    pub(super) static_map_mask: u8,
    /// Actor-capable cascades requiring private same-frame EVSM maps.
    pub(super) actor_overlay_mask: u8,
}

/// Plan directional actor work without dropping an unclassified root.
pub(super) const fn directional_caster_work(
    previous_dynamic_cascade_mask: u8,
    current_dynamic_cascade_mask: u8,
    complete_root_cache: bool,
) -> DirectionalCasterWork {
    let previous_dynamic_cascade_mask = previous_dynamic_cascade_mask & 0b0111;
    let current_dynamic_cascade_mask = current_dynamic_cascade_mask & 0b0111;
    // A retained map contains the last submitted actor silhouette. Crossing a
    // cascade boundary therefore dirties both sides: the new map needs the
    // actor and the old map must be regenerated without it. Current bounds
    // alone cannot remove an abandoned silhouette.
    let affected_cascades = previous_dynamic_cascade_mask | current_dynamic_cascade_mask;
    if complete_root_cache {
        DirectionalCasterWork {
            // Every actor-capable cascade has an independent overlay. Actor
            // animation and ownership transitions therefore never invalidate
            // terrain, buildings, or other immutable casters.
            static_map_mask: 0,
            // Every overlay is a same-frame publication, so an actor which
            // departed a cascade needs no clearing pass: not publishing that
            // slot makes its previous contents unreachable to the compositor.
            actor_overlay_mask: current_dynamic_cascade_mask,
        }
    } else {
        DirectionalCasterWork {
            static_map_mask: affected_cascades,
            actor_overlay_mask: 0,
        }
    }
}

/// Projection strategy for one same-frame animated-caster overlay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ActorOverlayProjectionPlan {
    NoWork,
    Cropped,
    FullProjection,
}

/// Select a correctness-preserving actor projection before D3D work begins.
pub(super) const fn actor_overlay_projection_plan(
    scheduled: bool,
    intersects_projection: bool,
    bounds_valid: bool,
    crop_valid: bool,
) -> ActorOverlayProjectionPlan {
    if !scheduled {
        ActorOverlayProjectionPlan::NoWork
    } else if !intersects_projection {
        ActorOverlayProjectionPlan::NoWork
    } else if !bounds_valid || !crop_valid {
        ActorOverlayProjectionPlan::FullProjection
    } else {
        ActorOverlayProjectionPlan::Cropped
    }
}

/// Return whether an animated root can contribute to the current view.
///
/// The native traversal rejects an application-culled root before visiting any
/// children. Dynamic invalidation must use the same predicate or first-person
/// play pays for a full actor-only map whose third-person player root submits
/// no geometry.
pub(super) const fn directional_actor_root_is_active(
    is_dynamic_actor: bool,
    ni_av_object_flags: u32,
) -> bool {
    const APP_CULLED: u32 = 1 << 0;
    is_dynamic_actor && ni_av_object_flags & APP_CULLED == 0
}

/// Dirty causes that require one or more directional maps to be rebuilt.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct CascadeDirty {
    mask: u8,
}

impl CascadeDirty {
    /// A fully dirty shadow graph, used for first publication and invalidation.
    pub(super) const fn all() -> Self {
        Self {
            mask: COMPLETE_CASCADE_MASK,
        }
    }

    /// An unchanged gameplay view eligible for cached-map reuse.
    pub(super) const fn none() -> Self {
        Self { mask: 0 }
    }

    /// Record the exact cached maps whose producer inputs changed.
    pub(super) const fn from_mask(mask: u8) -> Self {
        Self {
            mask: mask & COMPLETE_CASCADE_MASK,
        }
    }

    /// Return whether one cascade owns a mandatory invalidation.
    pub(super) const fn contains(self, cascade: usize) -> bool {
        cascade < CASCADE_COUNT && self.mask & (1 << cascade) != 0
    }

    /// Return whether no cascade is dirty.
    pub(super) const fn is_empty(self) -> bool {
        self.mask == 0
    }

    /// Remove the cascades selected by `mask`.
    pub(super) const fn without(self, mask: u8) -> Self {
        Self::from_mask(self.mask & !mask)
    }
}

/// Allocation-free identity of the roots submitted to directional maps.
///
/// Exterior cell streaming may add or remove geometry without changing the
/// camera, sun, or form profile. Retained maps must therefore own a root-set
/// identity as well as their projection. The two commutative accumulators keep
/// the result independent of cell-list order while making duplicate, added,
/// and removed roots materially distinct.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct DirectionalRootSetSignature {
    count: u32,
    xor: u32,
    sum: u32,
}

impl DirectionalRootSetSignature {
    /// Empty signature used only while constructing the current-frame value.
    pub(super) const EMPTY: Self = Self {
        count: 0,
        xor: 0,
        sum: 0,
    };

    /// Add one stable native root identity and its profile discriminator.
    pub(super) fn include(&mut self, identity: usize, profile: u32) {
        let mut mixed = (identity as u32) ^ profile.rotate_left(21);
        // Murmur3's 32-bit finalizer provides adequate avalanche for aligned
        // engine pointers. No cryptographic property is required: this is a
        // conservative cache invalidator, not an ownership or safety token.
        mixed ^= mixed >> 16;
        mixed = mixed.wrapping_mul(0x85eb_ca6b);
        mixed ^= mixed >> 13;
        mixed = mixed.wrapping_mul(0xc2b2_ae35);
        mixed ^= mixed >> 16;
        self.count = self.count.wrapping_add(1);
        self.xor ^= mixed;
        self.sum = self.sum.wrapping_add(mixed.rotate_left(profile));
    }
}

/// Invalidate retained maps when their borrowed scene-root set changed.
///
/// `None` means collection overflowed, so no complete identity exists and all
/// maps must use the complete visitor again. The previous signature is staged
/// beside the D3D transaction; callers publish the new value only after draw,
/// `EndScene`, and state restoration succeed.
pub(super) const fn directional_root_set_dirty(
    previous: Option<[DirectionalRootSetSignature; CASCADE_COUNT]>,
    current: Option<[DirectionalRootSetSignature; CASCADE_COUNT]>,
) -> CascadeDirty {
    match (previous, current) {
        (Some(previous), Some(current)) => {
            let mut mask = 0_u8;
            let mut index = 0;
            while index < CASCADE_COUNT {
                if previous[index].count != current[index].count
                    || previous[index].xor != current[index].xor
                    || previous[index].sum != current[index].sum
                {
                    mask |= 1 << index;
                }
                index += 1;
            }
            CascadeDirty::from_mask(mask)
        }
        _ => CascadeDirty::all(),
    }
}

/// Immutable rendering decision for one common-hook invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CascadePlan {
    /// Map indices that must be produced for this invocation.
    pub(super) render: [bool; CASCADE_COUNT],
    next_quality_cursor: u8,
}

/// Allocation-free cadence state for directional map reuse.
#[derive(Clone, Copy, Debug)]
pub(super) struct CascadeScheduler {
    gameplay_maps_invalid: bool,
    valid_cascades: u8,
    quality_cursor: u8,
}

impl Default for CascadeScheduler {
    fn default() -> Self {
        Self {
            gameplay_maps_invalid: true,
            valid_cascades: 0,
            quality_cursor: 0,
        }
    }
}

impl CascadeScheduler {
    /// Plan map work without mutating cadence or publication state.
    ///
    /// Only an executable-proven gameplay producer may call this planner.
    /// This includes the nested `0x0086FF70` wrapper because generation reads
    /// only global world state; unrelated menu, reflection, and screenshot
    /// routes retain native ownership before they can mutate this cache.
    pub(super) fn plan_at_millis(self, dirty: CascadeDirty, _now_millis: u64) -> CascadePlan {
        let invalid = if self.gameplay_maps_invalid {
            COMPLETE_CASCADE_MASK
        } else {
            dirty.mask | (COMPLETE_CASCADE_MASK & !self.valid_cascades)
        };
        CascadePlan {
            render: std::array::from_fn(|index| invalid & (1 << index) != 0),
            next_quality_cursor: self.quality_cursor,
        }
    }

    /// Plan mandatory and quality-only cascade refreshes independently.
    ///
    /// Mandatory validity work is never delayed. On otherwise idle
    /// presentations, at most one still-valid quality refresh is added with
    /// rotating priority so sustained camera or sun motion cannot starve an
    /// outer map or compound an already expensive validity frame.
    ///
    /// `in_progress` names a quality rebuild that is being generated over
    /// several presentations. While it is still pending it keeps the single
    /// quality slot, because its partial image owns the shared generation
    /// target; the rotation resumes after it. Mandatory work ignores it.
    pub(super) fn plan_refreshes_at_millis(
        self,
        mandatory: CascadeDirty,
        quality: CascadeDirty,
        _now_millis: u64,
        in_progress: Option<usize>,
    ) -> CascadePlan {
        if self.gameplay_maps_invalid {
            return self.plan_at_millis(CascadeDirty::all(), 0);
        }

        let mandatory = mandatory.mask | (COMPLETE_CASCADE_MASK & !self.valid_cascades);
        let mut render_mask = mandatory;
        // A mandatory map already consumes the frame's expensive generation
        // allowance. Quality-only work is safe to defer and must not turn a
        // one-map validity event into a two-map camera-rotation spike.
        let pending = if mandatory == 0 {
            quality.mask & COMPLETE_CASCADE_MASK
        } else {
            0
        };
        let mut selected_quality = None;
        let first = in_progress
            .filter(|&index| index < CASCADE_COUNT && pending & (1 << index) != 0)
            .unwrap_or(usize::from(self.quality_cursor));
        for offset in 0..CASCADE_COUNT {
            let index = (first + offset) % CASCADE_COUNT;
            if pending & (1 << index) != 0 {
                render_mask |= 1 << index;
                selected_quality = Some(index as u8);
                break;
            }
        }
        CascadePlan {
            render: std::array::from_fn(|index| render_mask & (1 << index) != 0),
            next_quality_cursor: selected_quality.map_or(self.quality_cursor, |index| {
                (index + 1) % CASCADE_COUNT as u8
            }),
        }
    }

    /// Return whether a committed plan produced this cascade's current map.
    ///
    /// Only such a map may stay published while its replacement is generated
    /// over several presentations.
    pub(super) const fn cascade_is_valid(self, cascade: usize) -> bool {
        !self.gameplay_maps_invalid
            && cascade < CASCADE_COUNT
            && self.valid_cascades & (1 << cascade) != 0
    }

    /// Commit a plan only after every requested map and state restore succeeds.
    pub(super) fn commit(&mut self, plan: CascadePlan) {
        for (index, rendered) in plan.render.into_iter().enumerate() {
            if rendered {
                self.valid_cascades |= 1 << index;
            }
        }
        self.quality_cursor = plan.next_quality_cursor;
        self.gameplay_maps_invalid = false;
    }
}

/// Convert modern NVR's per-cascade pixel threshold to a world-space radius.
///
/// NVR keeps one-pixel casters in the near and middle cascades and raises the
/// far/LOD threshold to ten pixels. The threshold scales with the stabilized
/// cascade radius, so it removes only geometry whose projected bound is below
/// the source quality profile instead of imposing an arbitrary world size.
pub(super) fn cascade_minimum_caster_radius(
    cascade: usize,
    cascade_radius: f32,
    resolution: u32,
) -> Option<f32> {
    let pixels = *NVR_CASCADE_MIN_RADIUS_PIXELS.get(cascade)?;
    if !cascade_radius.is_finite() || cascade_radius <= 0.0 || resolution == 0 {
        return None;
    }
    let radius = pixels * cascade_radius / resolution as f32;
    (radius.is_finite() && radius >= 0.0).then_some(radius)
}

/// Return whether modern NVR's default form profile admits a base form.
///
/// Near, middle, and far share the broad gameplay profile. Supplied NVR
/// defaults admit books in near/middle, keep misc objects in every map, and
/// exclude actors plus selected interactive forms only from LOD. Terrain is
/// visited through the dedicated land child and is never duplicated here.
pub(super) const fn directional_form_type_is_enabled(cascade: usize, form_type: u8) -> bool {
    const ACTIVATOR: u8 = 0x15;
    const BOOK: u8 = 0x19;
    const CONTAINER: u8 = 0x1B;
    const FURNITURE: u8 = 0x27;
    const NPC: u8 = 0x2A;
    const CREATURE: u8 = 0x2B;
    const LEVELED_CREATURE: u8 = 0x2C;
    const LAND: u8 = 0x42;
    const APPARATUS_COMPATIBILITY: u8 = 0xFE;

    if cascade >= CASCADE_COUNT || matches!(form_type, LAND | APPARATUS_COMPATIBILITY) {
        return false;
    }
    match form_type {
        BOOK => cascade < 2,
        ACTIVATOR | CONTAINER | FURNITURE | NPC | CREATURE | LEVELED_CREATURE => cascade < 3,
        // Doors, misc objects, statics, trees, and unknown compatible forms
        // remain enabled in the LOD profile exactly as in modern NVR.
        _ => true,
    }
}

/// Absolute camera-space near/far interval for one directional cascade.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct CascadeSplit {
    /// Inclusive near distance used to isolate the frustum slice.
    pub(super) near: f32,
    /// Exclusive far distance and next cascade's near boundary.
    pub(super) far: f32,
}

/// Compute NVR's practical four-cascade partition exactly.
///
/// The first slice starts ten world units beyond the camera near plane. The
/// requested distance is clamped to the camera far plane, and `lambda` blends
/// uniform (`0`) with logarithmic (`1`) placement. Every boundary uses that
/// same requested range. A private fixed near boundary made lambda and distance
/// edits produce a hybrid partition which NVR never generated, leaving cached
/// neighboring projections with visibly inconsistent crop boundaries.
pub(super) fn practical_cascade_splits(
    camera_near: f32,
    camera_far: f32,
    shadow_distance: f32,
    lambda: f32,
) -> Option<[CascadeSplit; CASCADE_COUNT]> {
    if ![camera_near, camera_far, shadow_distance, lambda]
        .iter()
        .all(|value| value.is_finite())
        || camera_near < 0.0
        || camera_far <= camera_near + 10.0
        || shadow_distance <= 10.0
        || !(0.0..=1.0).contains(&lambda)
    {
        return None;
    }
    let min_z = camera_near + 10.0;
    let max_z = (camera_near + shadow_distance).min(camera_far);
    if max_z <= min_z {
        return None;
    }
    let range = max_z - min_z;
    let ratio = max_z / min_z;
    let mut near = min_z;
    let mut splits = [CascadeSplit {
        near: 0.0,
        far: 0.0,
    }; CASCADE_COUNT];
    for index in 0..CASCADE_COUNT {
        let p = (index + 1) as f32 / CASCADE_COUNT as f32;
        let logarithmic = min_z * ratio.powf(p);
        let uniform = min_z + range * p;
        let far = uniform + lambda * (logarithmic - uniform);
        if !far.is_finite() || far <= near {
            return None;
        }
        splits[index] = CascadeSplit { near, far };
        near = far;
    }
    Some(splits)
}

/// Quantize a cascade center to its shadow texel grid.
///
/// Quantizing the light-space origin removes sub-texel projection movement,
/// which is the principal source of cascade shimmer. The Z component is
/// quantized by the same rule so cached transforms are deterministic.
pub(super) fn snap_shadow_center(
    center: [f32; 3],
    radius: f32,
    resolution: u32,
) -> Option<[f32; 3]> {
    if resolution == 0
        || !radius.is_finite()
        || radius <= 0.0
        || !center.iter().all(|value| value.is_finite())
    {
        return None;
    }
    let texel = radius * 2.0 / resolution as f32;
    if !texel.is_finite() || texel <= 0.0 {
        return None;
    }
    Some(center.map(|value| (value / texel).floor() * texel))
}

/// Bounded point-light input used by deterministic admission.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct PointLightCandidate {
    /// Stable engine-object identity used to break equal-distance ties.
    pub(super) identity: u32,
    /// Squared camera distance; avoids a hot-path square root.
    pub(super) distance_squared: f32,
    /// Effective light radius in world units.
    pub(super) radius: f32,
}

impl PointLightCandidate {
    /// Empty fixed-array sentinel rejected by selection.
    pub(super) const EMPTY: Self = Self {
        identity: 0,
        distance_squared: f32::INFINITY,
        radius: 0.0,
    };

    fn valid(self) -> bool {
        self.identity != 0
            && self.distance_squared.is_finite()
            && self.distance_squared >= 0.0
            && self.radius.is_finite()
            && self.radius > 0.0
    }

    fn precedes(self, other: Self) -> bool {
        self.distance_squared < other.distance_squared
            || (self.distance_squared == other.distance_squared && self.identity < other.identity)
    }
}

/// Fixed-capacity result shared by cube production and sampling.
#[derive(Clone, Copy, Debug)]
pub(super) struct PointLightSelection {
    shadowed: [PointLightCandidate; NVR_POINT_LIGHT_COUNT],
    shadowed_len: usize,
    unshadowed: [PointLightCandidate; NVR_POINT_LIGHT_COUNT],
    unshadowed_len: usize,
}

impl PointLightSelection {
    /// Return the number of admitted cube maps.
    pub(super) const fn len(self) -> usize {
        self.shadowed_len
    }

    /// Return cube-shadowed identities, with unused slots set to zero.
    pub(super) fn identities(self) -> [u32; NVR_POINT_LIGHT_COUNT] {
        self.shadowed.map(|value| value.identity)
    }

    /// Return the number of tracked lights that intentionally have no cube.
    pub(super) const fn unshadowed_len(self) -> usize {
        self.unshadowed_len
    }

    /// Return tracked nonshadow identities, with unused slots set to zero.
    pub(super) fn unshadowed_identities(self) -> [u32; NVR_POINT_LIGHT_COUNT] {
        self.unshadowed.map(|value| value.identity)
    }

    /// Number of cube maps the producer must update.
    pub(super) const fn produced_count(self) -> usize {
        self.shadowed_len
    }

    /// Number of cube maps the consumer is allowed to sample.
    pub(super) const fn consumer_count(self) -> usize {
        self.shadowed_len
    }
}

/// Partition nearby lights into NVR's twelve cube and twelve fallback slots.
///
/// A shadow candidate displaced from the bounded nearest-twelve cube set still
/// competes for an unshadowed slot. This preserves its local-light energy in
/// crowded rooms while keeping cube production strictly bounded. Identity is
/// a deterministic secondary key, so equal distances cannot overwrite an
/// earlier light as they do in modern NVR's integer-keyed `std::map`.
pub(super) fn select_point_lights(candidates: &[PointLightCandidate]) -> PointLightSelection {
    let mut selected = PointLightSelection {
        shadowed: [PointLightCandidate::EMPTY; NVR_POINT_LIGHT_COUNT],
        shadowed_len: 0,
        unshadowed: [PointLightCandidate::EMPTY; NVR_POINT_LIGHT_COUNT],
        unshadowed_len: 0,
    };
    for candidate in candidates
        .iter()
        .copied()
        .filter(|candidate| candidate.valid())
    {
        if selected.shadowed[..selected.shadowed_len]
            .iter()
            .chain(&selected.unshadowed[..selected.unshadowed_len])
            .any(|current| current.identity == candidate.identity)
        {
            continue;
        }
        if let Some(fallback) = insert_point_candidate(
            &mut selected.shadowed,
            &mut selected.shadowed_len,
            candidate,
        ) {
            insert_point_candidate(
                &mut selected.unshadowed,
                &mut selected.unshadowed_len,
                fallback,
            );
        }
    }
    selected
}

/// Select point lights while preferring identities that already own cubes.
///
/// A retained identity receives a bounded ten-percent distance preference.
/// This prevents nearly equal candidates from exchanging a physical cube on
/// sub-unit camera movement while allowing a materially nearer light to win.
pub(super) fn select_point_lights_stable(
    candidates: &[PointLightCandidate],
    previous: [u32; NVR_POINT_LIGHT_COUNT],
) -> PointLightSelection {
    let mut selected = PointLightSelection {
        shadowed: [PointLightCandidate::EMPTY; NVR_POINT_LIGHT_COUNT],
        shadowed_len: 0,
        unshadowed: [PointLightCandidate::EMPTY; NVR_POINT_LIGHT_COUNT],
        unshadowed_len: 0,
    };
    for mut candidate in candidates.iter().copied() {
        if previous.contains(&candidate.identity) {
            // A retained light competes with a ten-percent distance advantage.
            // The margin is large enough to absorb sub-unit camera jitter at
            // the Nth-light boundary but bounded enough that a genuinely
            // nearer source replaces it promptly.
            candidate.distance_squared =
                stable_point_light_distance_squared(candidate.distance_squared, true);
        }
        if !candidate.valid()
            || selected.shadowed[..selected.shadowed_len]
                .iter()
                .chain(&selected.unshadowed[..selected.unshadowed_len])
                .any(|current| current.identity == candidate.identity)
        {
            continue;
        }
        if let Some(fallback) = insert_point_candidate(
            &mut selected.shadowed,
            &mut selected.shadowed_len,
            candidate,
        ) {
            insert_point_candidate(
                &mut selected.unshadowed,
                &mut selected.unshadowed_len,
                fallback,
            );
        }
    }
    selected
}

/// Rank a retained point light with bounded cube-ownership hysteresis.
pub(super) const fn stable_point_light_distance_squared(
    distance_squared: f32,
    retained: bool,
) -> f32 {
    if retained {
        distance_squared * 0.81
    } else {
        distance_squared
    }
}

/// Insert into one nearest-first fixed array, returning any rejected tail.
fn insert_point_candidate(
    values: &mut [PointLightCandidate; NVR_POINT_LIGHT_COUNT],
    len: &mut usize,
    candidate: PointLightCandidate,
) -> Option<PointLightCandidate> {
    let insertion = values[..*len]
        .iter()
        .position(|current| candidate.precedes(*current))
        .unwrap_or(*len);
    if insertion >= NVR_POINT_LIGHT_COUNT {
        return Some(candidate);
    }
    let rejected = (*len == NVR_POINT_LIGHT_COUNT).then_some(values[NVR_POINT_LIGHT_COUNT - 1]);
    let last = (*len).min(NVR_POINT_LIGHT_COUNT - 1);
    for index in (insertion..last).rev() {
        values[index + 1] = values[index];
    }
    values[insertion] = candidate;
    *len = (*len + 1).min(NVR_POINT_LIGHT_COUNT);
    rejected
}

/// Return whether a caster sphere intersects a point light's finite volume.
///
/// Both positions must use the same camera-relative origin. Comparing squared
/// distance avoids a square root for every candidate while retaining objects
/// which cross the light boundary.
pub(super) fn sphere_intersects_point_light(
    sphere_center: [f32; 3],
    sphere_radius: f32,
    light_center: [f32; 3],
    light_radius: f32,
) -> bool {
    if !sphere_center.into_iter().all(f32::is_finite)
        || !light_center.into_iter().all(f32::is_finite)
        || !sphere_radius.is_finite()
        || !light_radius.is_finite()
        || sphere_radius < 0.0
        || light_radius <= 0.0
    {
        return false;
    }
    let combined = sphere_radius + light_radius;
    let distance_squared = (0..3)
        .map(|index| {
            let delta = sphere_center[index] - light_center[index];
            delta * delta
        })
        .sum::<f32>();
    distance_squared.is_finite() && distance_squared <= combined * combined
}

/// Conservatively test a caster bound against one 90-degree cube face.
///
/// The six indices follow D3D cube-face order used by `point_cube_views`:
/// +X, -X, +Y, -Y, +Z (view direction -Z), and -Z (view direction +Z).
/// A sphere touching a side plane is retained, so this optimization cannot
/// clip geometry that contributes pixels to a neighboring face seam.
pub(super) fn sphere_intersects_cube_face(
    center_from_light: [f32; 3],
    sphere_radius: f32,
    face: usize,
) -> bool {
    if !center_from_light.into_iter().all(f32::is_finite)
        || !sphere_radius.is_finite()
        || sphere_radius < 0.0
        || face >= 6
    {
        return false;
    }
    let [x, y, z] = center_from_light;
    let (forward, side_a, side_b) = match face {
        0 => (x, y.abs(), z.abs()),
        1 => (-x, y.abs(), z.abs()),
        2 => (y, x.abs(), z.abs()),
        3 => (-y, x.abs(), z.abs()),
        // The D3D face enum and NVR's right-handed view directions are
        // intentionally inverted on Z; keep the renderer's proven ordering.
        4 => (-z, x.abs(), y.abs()),
        5 => (z, x.abs(), y.abs()),
        _ => return false,
    };
    let conservative_radius = sphere_radius * core::f32::consts::SQRT_2;
    forward + sphere_radius >= 0.1
        && side_a - forward <= conservative_radius
        && side_b - forward <= conservative_radius
}

/// Classify all six point projections with one finite check and one radius
/// expansion. The side planes and the near test use the same subtraction
/// order as the single-face predicate, including the inverted Z pair.
pub(super) fn cube_face_mask(center_from_light: [f32; 3], radius: f32) -> u8 {
    if !center_from_light.into_iter().all(f32::is_finite) || !radius.is_finite() || radius < 0.0 {
        return 0;
    }
    let [x, y, z] = center_from_light;
    let [ax, ay, az] = center_from_light.map(f32::abs);
    let expanded = radius * core::f32::consts::SQRT_2;
    let touches =
        |forward: f32, side: f32| u8::from(forward + radius >= 0.1 && side - forward <= expanded);
    // For finite inputs the larger side is the limiting plane for both
    // signs of the forward axis. Keep tangencies on both neighboring faces.
    let pair = |forward: f32, side: f32| touches(forward, side) | (touches(-forward, side) << 1);
    pair(x, ay.max(az)) | (pair(y, ax.max(az)) << 2) | (pair(-z, ax.max(ay)) << 4)
}

/// Apply NVR's bounded point-light influence admission without engine access.
///
/// A light must have a useful shadow radius and overlap the fixed discovery
/// distance. Camera orientation is deliberately excluded: retained cube maps
/// describe an omnidirectional source, so a view-facing gate would invalidate
/// complete light sets as the camera rotates. Requiring the entire influence
/// sphere to fit inside the boundary would likewise reject large room lights
/// and reject more lights as the user increases the radius multiplier.
pub(super) fn point_light_influence_is_eligible(
    relative_position: [f32; 3],
    radius: f32,
    camera_forward: [f32; 3],
    max_distance: f32,
) -> bool {
    if !relative_position.into_iter().all(f32::is_finite)
        || !camera_forward.into_iter().all(f32::is_finite)
        || !radius.is_finite()
        || !max_distance.is_finite()
        || radius <= 10.0
        || max_distance <= 0.0
    {
        return false;
    }
    let distance_squared = relative_position
        .into_iter()
        .map(|component| component * component)
        .sum::<f32>();
    let forward_length_squared = camera_forward
        .into_iter()
        .map(|component| component * component)
        .sum::<f32>();
    if !distance_squared.is_finite() || forward_length_squared <= f32::EPSILON {
        return false;
    }
    let distance = distance_squared.sqrt();
    // A cube map is omnidirectional and may remain cached across many camera
    // orientations. Modern NVR's forward-dot shortcut was safe only because
    // it rebuilt the selected set every frame; retaining that shortcut made
    // complete room-light shadows pop at the instant the camera crossed 90
    // degrees. Screen-space scissoring later rejects sources with no visible
    // receiver work, so orientation is neither a correctness nor performance
    // admission criterion here.
    let _ = camera_forward;
    distance - radius <= max_distance
}

/// Return whether a point light's influence sphere can reach the view frustum.
///
/// `view_position` is camera-relative in (right, up, forward) coordinates and
/// `frustum` holds the left, right, bottom, and top tangent slopes. Every
/// receiver a cube can shadow lies inside its sphere, and every visible
/// receiver and volumetric ray lies inside the frustum, so a sphere wholly
/// outside the frustum has no visible effect this frame. The radius is
/// inflated by a guard band so a light approaching the frame edge competes
/// as visible before its first receiver appears. Invalid inputs answer
/// `true`, which never lowers a light's priority.
pub(super) fn point_light_sphere_reaches_view(
    view_position: [f32; 3],
    radius: f32,
    frustum: [f32; 4],
) -> bool {
    let [left, right, bottom, top] = frustum;
    if !view_position.into_iter().all(f32::is_finite)
        || !frustum.into_iter().all(f32::is_finite)
        || !radius.is_finite()
        || radius <= 0.0
        || right <= left
        || top <= bottom
    {
        return true;
    }
    let guarded = radius * POINT_VIEW_GUARD_SCALE;
    let [x, y, z] = view_position;
    if z + guarded <= 0.0 {
        return false;
    }
    // Signed distances to the four side planes through the eye; positive is
    // outside. A sphere is rejected only when wholly outside one plane.
    let outside = |numerator: f32, slope: f32| numerator / (1.0 + slope * slope).sqrt() > guarded;
    !(outside(x - right * z, right)
        || outside(left * z - x, left)
        || outside(y - top * z, top)
        || outside(bottom * z - y, bottom))
}

/// Influence-sphere scale used when ranking lights by view relevance.
const POINT_VIEW_GUARD_SCALE: f32 = 1.25;

/// Evaluate one coverage-aware actor-overlay edge sample.
///
/// The actor map stores premultiplied linear depth and coverage. This reference
/// is the CPU oracle for the shader consumer and proves that resolve/filtering
/// remains neutral at zero coverage and monotonic across a silhouette.
pub(super) fn actor_overlay_edge_visibility(
    actor_depth: f32,
    receiver_depth: f32,
    coverage: f32,
) -> Option<f32> {
    if !coverage.is_finite() || !(0.0..=1.0).contains(&coverage) {
        return None;
    }
    if !actor_depth.is_finite()
        || !receiver_depth.is_finite()
        || !(0.0..=1.0).contains(&actor_depth)
        || !(0.0..=1.0).contains(&receiver_depth)
    {
        return None;
    }
    if coverage <= f32::EPSILON || receiver_depth <= actor_depth + 0.000_5 {
        return Some(1.0);
    }
    // The actor target stores premultiplied linear depth and sample coverage.
    // MSAA resolve and bilinear filtering preserve both quantities linearly;
    // uncovered samples therefore remain neutral instead of becoming an
    // invalid four-moment EVSM distribution.
    Some(1.0 - coverage)
}

/// Compute NVR's terrain-LOD shadow vertex height in the required order.
///
/// Geomorphing precedes the loaded-cell land drop. The CPU oracle is paired
/// with the compiled dedicated terrain shader route so a later simplification
/// cannot silently reintroduce a different far silhouette.
pub(super) fn terrain_lod_shadow_z(
    original_z: f32,
    morph_source_z: f32,
    morph: f32,
    inside_loaded_range: bool,
    loaded_land_drop: f32,
) -> Option<f32> {
    if ![original_z, morph_source_z, morph, loaded_land_drop]
        .into_iter()
        .all(f32::is_finite)
        || !(0.0..=1.0).contains(&morph)
    {
        return None;
    }
    let geomorphed_z = morph_source_z + (original_z - morph_source_z) * morph;
    Some(geomorphed_z - f32::from(inside_loaded_range) * loaded_land_drop)
}

/// Return the shadow contribution retained at the point-light discovery edge.
///
/// This function deliberately models the currently shipped hard admission so
/// the multi-frame regression can reject it before the production selector is
/// changed. A correct implementation must retire an otherwise valid light
/// continuously before it leaves the discovery set; returning only zero or
/// one makes a static shadow appear or disappear on a one-unit camera move.
pub(super) fn point_light_distance_fade(
    relative_position: [f32; 3],
    radius: f32,
    camera_forward: [f32; 3],
    max_distance: f32,
) -> Option<f32> {
    if !relative_position
        .into_iter()
        .chain(camera_forward)
        .chain([radius, max_distance])
        .all(f32::is_finite)
        || radius <= 10.0
        || max_distance <= 0.0
    {
        return None;
    }
    if !point_light_influence_is_eligible(relative_position, radius, camera_forward, max_distance) {
        return Some(0.0);
    }
    let distance = relative_position
        .into_iter()
        .map(|component| component * component)
        .sum::<f32>()
        .sqrt();
    let edge_distance = (distance - radius).max(0.0);
    // Five percent is long enough to hide a one-frame producer/consumer
    // handoff while remaining local to the user-owned discovery distance.
    let fade_width = (max_distance * 0.05).clamp(128.0, 1_024.0);
    let retained = ((max_distance - edge_distance) / fade_width).clamp(0.0, 1.0);
    Some(retained * retained * (3.0 - 2.0 * retained))
}

/// Observable geometry attributes used by shadow-caster policy.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct CasterAdmission {
    /// The source form has not opted out of casting shadows.
    pub(super) form_casts_shadows: bool,
    /// Engine application culling is active.
    pub(super) app_culled: bool,
    /// Shader property uses refraction.
    pub(super) refraction: bool,
    /// Shader property uses fire refraction.
    pub(super) fire_refraction: bool,
    /// Shader property is a decal.
    pub(super) decal: bool,
    /// Shader property is a dynamic decal.
    pub(super) dynamic_decal: bool,
    /// Effective fade-node alpha.
    pub(super) fade_alpha: f32,
    /// World-bound radius.
    pub(super) bound_radius: f32,
    /// Object passed the cascade/light frustum.
    pub(super) within_frustum: bool,
    /// Object passed its owning multibound.
    pub(super) within_multibound: bool,
}

impl Default for CasterAdmission {
    fn default() -> Self {
        Self {
            form_casts_shadows: true,
            app_culled: false,
            refraction: false,
            fire_refraction: false,
            decal: false,
            dynamic_decal: false,
            fade_alpha: 1.0,
            bound_radius: 32.0,
            within_frustum: true,
            within_multibound: true,
        }
    }
}

/// Minimum projected caster size at a point-cube face, in face texels.
///
/// A caster whose world-bound radius is below this projects to less than this
/// many texels at the cube resolution, so its shadow cannot change the
/// point-filtered radial depth beyond the comparison bias. Mirrors the
/// directional `cascade_minimum_caster_radius` scale and keeps the retained
/// static signature and the render set identical.
const POINT_CASTER_MINIMUM_TEXELS: f32 = 0.5;

/// World-space minimum point-caster radius for one finite point light.
///
/// Raises the renderer's fixed world minimum to a fraction of one cube texel at
/// the light radius, so a large-radius light drops sub-texel casters while small
/// interior lights keep the fixed minimum. Invalid inputs fall back to it.
pub(super) fn point_caster_minimum_radius(cube_radius: f32, resolution: u32) -> f32 {
    let world_minimum = CasterPolicy::quality_default().minimum_radius;
    if !cube_radius.is_finite() || cube_radius <= 0.0 || resolution == 0 {
        return world_minimum;
    }
    (POINT_CASTER_MINIMUM_TEXELS * cube_radius / resolution as f32).max(world_minimum)
}

/// Stable reason for excluding geometry from a shadow pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CasterRejection {
    /// Source form explicitly disabled casting.
    FormOptOut,
    /// Engine application culling is active.
    AppCulled,
    /// Refraction/decal shader flags are incompatible with the depth pass.
    IncompatibleShader,
    /// Fade alpha is below NVR's accepted threshold.
    Faded,
    /// Bounds are invalid or below the selected-map threshold.
    TooSmall,
    /// Bounds do not intersect the light/cascade frustum.
    OutsideFrustum,
    /// Owning multibound rejected the object.
    OutsideMultibound,
}

/// Explicit form/geometry policy shared by every producer route.
#[derive(Clone, Copy, Debug)]
pub(super) struct CasterPolicy {
    /// Minimum accepted world-bound radius.
    pub(super) minimum_radius: f32,
    /// First-person player geometry is excluded to avoid camera self-shadowing.
    pub(super) first_person_player: bool,
    /// Third-person player geometry participates normally.
    pub(super) third_person_player: bool,
    /// Must remain false: OMV observes but never rewrites native form flags.
    pub(super) force_engine_cast_shadow_flag: bool,
}

impl CasterPolicy {
    /// Return the quality-preserving default policy derived from modern NVR.
    pub(super) const fn quality_default() -> Self {
        Self {
            minimum_radius: 0.5,
            first_person_player: false,
            third_person_player: true,
            force_engine_cast_shadow_flag: false,
        }
    }

    /// Return this policy with a validated map-specific radius threshold.
    ///
    /// Directional cascades derive this value from NVR's projected-pixel
    /// coverage rule. Keeping validation here prevents a non-finite native
    /// projection from accidentally admitting or rejecting every caster.
    pub(super) fn with_minimum_radius(self, minimum_radius: f32) -> Option<Self> {
        (minimum_radius.is_finite() && minimum_radius >= 0.0).then_some(Self {
            minimum_radius,
            ..self
        })
    }

    /// Admit a caster or return its first stable rejection reason.
    pub(super) fn admit(self, candidate: CasterAdmission) -> Result<(), CasterRejection> {
        if !candidate.form_casts_shadows {
            return Err(CasterRejection::FormOptOut);
        }
        if candidate.app_culled {
            return Err(CasterRejection::AppCulled);
        }
        if candidate.refraction
            || candidate.fire_refraction
            || candidate.decal
            || candidate.dynamic_decal
        {
            return Err(CasterRejection::IncompatibleShader);
        }
        if !candidate.fade_alpha.is_finite() || candidate.fade_alpha < 0.75 {
            return Err(CasterRejection::Faded);
        }
        if !candidate.bound_radius.is_finite() || candidate.bound_radius < self.minimum_radius {
            return Err(CasterRejection::TooSmall);
        }
        if !candidate.within_frustum {
            return Err(CasterRejection::OutsideFrustum);
        }
        if !candidate.within_multibound {
            return Err(CasterRejection::OutsideMultibound);
        }
        Ok(())
    }

    /// Admit a caster whose moments will outlive the current camera cull.
    ///
    /// The compatibility implementation delegates to the frame-local NVR
    /// policy. Retained-map tests require this route to ignore only the
    /// camera-owned `APP_CULLED` observation while preserving every material,
    /// bound, multibound, and form rejection.
    pub(super) fn admit_retained(
        self,
        mut candidate: CasterAdmission,
    ) -> Result<(), CasterRejection> {
        candidate.app_culled = false;
        self.admit(candidate)
    }
}

/// Encode one opaque depth sample as FP16-safe four-moment EVSM data.
///
/// `opaque` models the generation shader's alpha-test cutoff. Transparent
/// samples return `None`, which means the pre-cleared far-depth moment remains.
pub(super) fn evsm4_moments(depth: f32, opaque: bool) -> Option<[f32; 4]> {
    if !opaque || !depth.is_finite() || !(0.0..=1.0).contains(&depth) {
        return None;
    }
    let normalized = depth * 2.0 - 1.0;
    let positive = (EVSM4_POSITIVE_EXPONENT_FP16 * normalized).exp();
    let negative = -(-EVSM4_NEGATIVE_EXPONENT * normalized).exp();
    let moments = [positive, negative, positive * positive, negative * negative];
    moments
        .iter()
        .all(|value| value.is_finite())
        .then_some(moments)
}

fn reduce_light_bleeding(probability: f32, amount: f32) -> f32 {
    ((probability - amount) / (1.0 - amount)).clamp(0.0, 1.0)
}

fn chebyshev_upper_bound(
    mean: f32,
    mean_squared: f32,
    receiver: f32,
    minimum_variance: f32,
    bleed_reduction: f32,
) -> f32 {
    if receiver <= mean {
        return 1.0;
    }
    let variance = (mean_squared - mean * mean).max(minimum_variance);
    let distance = receiver - mean;
    reduce_light_bleeding(variance / (variance + distance * distance), bleed_reduction)
}

/// Evaluate FP16 EVSM4 visibility using NVR's two one-tailed bounds.
pub(super) fn evsm4_visibility(
    moments: [f32; 4],
    receiver_depth: f32,
    bias: f32,
    bleed_reduction: f32,
) -> Option<f32> {
    if !moments.iter().all(|value| value.is_finite())
        || !receiver_depth.is_finite()
        || !(0.0..=1.0).contains(&receiver_depth)
        || !bias.is_finite()
        || bias < 0.0
        || !bleed_reduction.is_finite()
        || !(0.0..1.0).contains(&bleed_reduction)
    {
        return None;
    }
    let normalized = receiver_depth * 2.0 - 1.0;
    let positive = (EVSM4_POSITIVE_EXPONENT_FP16 * normalized).exp();
    let negative = -(-EVSM4_NEGATIVE_EXPONENT * normalized).exp();
    let positive_scale = bias * EVSM4_POSITIVE_EXPONENT_FP16 * positive;
    let negative_scale = bias * EVSM4_NEGATIVE_EXPONENT * negative;
    let positive_visibility = chebyshev_upper_bound(
        moments[0],
        moments[2],
        positive,
        positive_scale * positive_scale,
        bleed_reduction,
    );
    let negative_visibility = chebyshev_upper_bound(
        moments[1],
        moments[3],
        negative,
        negative_scale * negative_scale,
        bleed_reduction,
    );
    let visibility = positive_visibility.min(negative_visibility);
    visibility.is_finite().then_some(visibility.clamp(0.0, 1.0))
}
