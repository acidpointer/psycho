//! Bounded access to FNV scene objects during the common shadow transaction.
//!
//! Every borrowed pointer in this module is consumed synchronously before the
//! native tail resumes. Point-map signatures and submissions share one
//! canonical root inventory; the engine's camera-owned per-light geometry list
//! is intentionally not accepted as a retained-map completeness boundary.
//! Directional maps consume the inventory's land roots, while local point
//! cubes keep landscape receiver-only to avoid hard self-shadow islands.
//! Device resources and scalar publication live in the renderer module instead.

use core::{ffi::c_void, ptr::read_unaligned};
use std::cmp::Ordering;

use libpsycho::os::windows::memory::validate_memory_range;

use super::{
    contract::{
        ALL_CUBE_FACES, CASCADE_COUNT, DirectionalRootSetSignature, POINT_LIGHT_CAPACITY,
        SceneKind, TraversalBudget, cube_face_mask, directional_actor_root_is_active,
        directional_form_type_is_enabled, point_light_influence_is_eligible, point_light_radii,
        point_light_sphere_reaches_view, sphere_intersects_point_light,
        stable_point_light_distance_squared,
    },
    engine::{NativeBound, NativeLayout, read_world_bound},
    math::{ActorBounds, CascadeProjection, Sphere, dynamic_caster_cascade_mask},
};

const MAX_GRID_SIDE: usize = 15;
const MAX_CELL_REFERENCES: usize = 4_096;
/// Preallocated root cache used to avoid rescanning every loaded cell once per
/// due cascade. Overflow falls back to the complete per-cascade visitor.
pub(super) const DIRECTIONAL_ROOT_CACHE_CAPACITY: usize = 32_768;
/// Bounded scalar actor cache shared by directional and point-light planning.
pub(super) const POINT_ACTOR_BOUND_CACHE_CAPACITY: usize = 1_024;
const POINT_SPATIAL_LEAF_CAPACITY: usize = 8;
const POINT_SPATIAL_NODE_CAPACITY: usize =
    (DIRECTIONAL_ROOT_CACHE_CAPACITY / POINT_SPATIAL_LEAF_CAPACITY) * 2;
const POINT_SPATIAL_LEAF_BIT: u16 = 1 << 15;

const GRID_SIZE: usize = 0x0C;
const GRID_CELLS: usize = 0x10;
const CELL_STRUCT: usize = 0xC4;
const CELL_STRUCT_MASTER_NODE: usize = 0x00;
const LAND_CHILD_INDEX: usize = 2;
const LIST_ITEM: usize = 0x00;
const LIST_NEXT: usize = 0x04;
const NI_TARRAY_DATA: usize = 0x04;
const NI_TARRAY_END: usize = 0x0A;

const CELL_INTERIOR: u8 = 1 << 0;
const CELL_BEHAVES_LIKE_EXTERIOR: u8 = 1 << 7;
const FORM_NOT_CAST_SHADOWS: u32 = 0x0000_0200;

/// Native scene ownership recovered at the common shadow entry.
#[derive(Clone, Copy, Debug)]
pub(super) struct NativeScene {
    /// TES manager valid for this serialized call.
    pub(super) tes: *mut u8,
    /// Player reference whose third-person node is not assumed to be present
    /// in the ordinary cell reference list.
    pub(super) player: *mut u8,
    /// First-person hand/weapon scene root. It may be null while changing view
    /// or before the view model is constructed.
    pub(super) first_person_root: *mut u8,
    /// Current player cell used for independent interior/exterior policy.
    pub(super) cell: *mut u8,
    /// Identity of the coordinate and caster domain owning point cubes.
    ///
    /// Exterior cells share one worldspace frame: crossing a cell boundary
    /// streams roots, which per-face static signatures already invalidate
    /// regionally, but does not move any light or change world coordinates.
    /// Interiors, and an exterior without a worldspace, use the cell itself.
    pub(super) point_domain: usize,
    /// Renderer receiver used by native geometry submission helpers.
    pub(super) renderer: *mut c_void,
    /// Stable location classification.
    pub(super) kind: SceneKind,
}

/// One borrowed root and the profile metadata needed by all four cascades.
#[derive(Clone, Copy, Debug)]
pub(super) struct DirectionalRoot {
    // Integer identity keeps the persistent allocation `Send`; the cache is
    // populated and consumed synchronously on the render thread only.
    root: usize,
    form_type: Option<u8>,
    /// Terrain roots bypass ordinary form filtering and minimum root size.
    pub(super) is_land: bool,
    /// Object/land LOD roots are admitted only by far and LOD profiles.
    pub(super) is_lod: bool,
    /// Stable hash of the root's absolute transform and world bound.
    world_state: u32,
    /// Valid absolute bound copied once for directional and regional point work.
    world_bound: Option<[f32; 4]>,
}

impl DirectionalRoot {
    /// Borrow the native node only inside the active common-prefix epoch.
    pub(super) fn node(self) -> *mut u8 {
        self.root as *mut u8
    }

    /// Copied absolute sphere, valid only as metadata for this transaction.
    pub(super) fn world_sphere(self) -> Option<[f32; 4]> {
        self.world_bound
    }

    /// Retained absolute world-state hash used for static change detection.
    pub(super) fn world_state_hash(self) -> u32 {
        self.world_state
    }

    /// Apply the same supplied NVR form profile previously used while walking
    /// each cell list independently for every cascade.
    pub(super) fn enabled_for(self, cascade: usize) -> bool {
        (!self.is_lod || cascade >= 2)
            && self
                .form_type
                .is_none_or(|form_type| directional_form_type_is_enabled(cascade, form_type))
    }

    /// Return whether pose/skinning changes can alter this root every frame.
    pub(super) fn is_dynamic_actor(self) -> bool {
        matches!(self.form_type, Some(0x2A..=0x2C))
    }

    /// Return whether this actor root can submit geometry in this traversal.
    ///
    /// # Safety
    ///
    /// The root must still belong to the active common-shadow transaction.
    pub(super) unsafe fn is_active_dynamic_actor(self) -> bool {
        directional_actor_root_is_active(self.is_dynamic_actor(), unsafe {
            read::<u32>(self.node(), NativeLayout::NI_AV_OBJECT_FLAGS)
        })
    }

    /// Form and LOD bits contributing to the retained root identity.
    pub(super) fn signature_profile(self) -> u32 {
        u32::from(self.form_type.unwrap_or(0))
            | (u32::from(self.form_type.is_none()) << 8)
            | (u32::from(self.is_land) << 9)
            | (u32::from(self.is_lod) << 10)
    }

    /// Return whether this root can intersect a selected point-light volume.
    ///
    /// Missing root bounds are admitted conservatively so malformed or late
    /// engine bounds cannot remove a wall from a retained cube.
    pub(super) fn intersects_point_light(
        self,
        light_position: [f32; 3],
        light_radius: f32,
    ) -> bool {
        self.world_bound.is_none_or(|bound| {
            sphere_intersects_point_light(
                [bound[0], bound[1], bound[2]],
                bound[3],
                light_position,
                light_radius,
            )
        })
    }

    /// Whether this immutable root may cast into a local-light cube.
    ///
    /// Cell landscape remains a point-shadow receiver, so props and actors
    /// still cast onto the ground. Submitting the same landscape as a caster
    /// makes shallow depressions hard self-occluders under a carried light;
    /// native material lighting already owns that relief and its normals.
    pub(super) fn is_point_static_caster(
        self,
        light_position: [f32; 3],
        light_radius: f32,
        minimum_radius: f32,
    ) -> bool {
        // Object LOD is a distant-detail representation with a huge world bound
        // that routinely intersects every local light. The point path has no
        // per-cascade LOD profile, so admitting it makes one churning LOD bound
        // invalidate every light's retained cube faces. Landscape is already
        // excluded; object LOD is excluded for the same reason and because its
        // geometry is authored for distant viewing, not local-light occlusion.
        !self.is_land
            && !self.is_lod
            && !self.is_dynamic_actor()
            && self.admits_point_static_size(minimum_radius)
            && self.intersects_point_light(light_position, light_radius)
    }

    /// Return whether this root can submit any geometry under the renderer's
    /// minimum point-caster radius.
    ///
    /// A valid root world bound encloses every descendant, so a root whose bound
    /// radius is below the per-geometry minimum can never submit a caster. The
    /// retained static face signature therefore excludes it, matching exactly
    /// what the renderer draws: a sub-threshold movable object no longer
    /// invalidates retained faces. Missing or invalid bounds stay conservatively
    /// admitted.
    fn admits_point_static_size(self, minimum_radius: f32) -> bool {
        match self.world_bound {
            Some(bound) if valid_spatial_bound(bound) => bound[3] >= minimum_radius,
            _ => true,
        }
    }
}

/// Exact ordered inputs to tree construction. Identity, material and pose
/// are read from the live slice by each query, never from this snapshot.
#[derive(PartialEq, Eq)]
enum SpatialInput {
    Excluded,
    Missing,
    Bound([u32; 4]),
}

impl SpatialInput {
    fn from_root(root: &DirectionalRoot) -> Self {
        if root.is_land || root.is_dynamic_actor() {
            Self::Excluded
        } else if let Some(bound) = root.world_bound {
            Self::Bound(bound.map(f32::to_bits))
        } else {
            Self::Missing
        }
    }
}

/// Post-Deferred spatial ownership for immutable local-light casters.
///
/// Nodes and leaves contain only indices into the current transaction's root
/// slice. Reuse requires identical ordered spatial inputs. No engine pointer
/// crosses a common-shadow boundary. Invalid or missing bounds live
/// in a conservative tail visited by every light. Building and querying reuse
/// fixed-capacity vectors and never allocate in the render transaction.
#[derive(Default)]
pub(super) struct PointStaticSpatialIndex {
    nodes: Vec<PointSpatialNode>,
    indices: Vec<u16>,
    unbounded_start: usize,
    root_count: usize,
    inputs: Vec<SpatialInput>,
    #[cfg(test)]
    sort_items: usize,
    // Ordered root indices shared by the signature scan and the caster walk.
    // A missing range means the source must use the full spatial query.
    candidates: Vec<u16>,
    ranges: [Option<std::ops::Range<usize>>; POINT_LIGHT_CAPACITY],
}

#[derive(Clone, Copy, Default)]
struct PointSpatialNode {
    minimum: [f32; 3],
    maximum: [f32; 3],
    first: u16,
    second: u16,
}

impl PointStaticSpatialIndex {
    /// Allocate the complete bounded index outside the per-frame path.
    pub(super) fn with_capacity() -> Self {
        // Failure of the optional replay buffer keeps the spatial walk.
        let mut inputs = Vec::new();
        let _ = inputs.try_reserve_exact(DIRECTIONAL_ROOT_CACHE_CAPACITY);
        let mut candidates = Vec::new();
        let _ = candidates.try_reserve_exact(DIRECTIONAL_ROOT_CACHE_CAPACITY);
        Self {
            nodes: Vec::with_capacity(POINT_SPATIAL_NODE_CAPACITY),
            indices: Vec::with_capacity(DIRECTIONAL_ROOT_CACHE_CAPACITY),
            unbounded_start: 0,
            root_count: 0,
            inputs,
            #[cfg(test)]
            sort_items: 0,
            candidates,
            ranges: std::array::from_fn(|_| None),
        }
    }

    /// Refresh from the root slice borrowed by this shadow transaction.
    ///
    /// `false` leaves an empty index and tells the caller to retain the
    /// exhaustive correctness path. It can occur only when the bounded native
    /// inventory exceeds its proven cache or internal node capacity.
    pub(super) fn rebuild(&mut self, roots: &[DirectionalRoot]) -> bool {
        // The tree is a function of ordered bounds and membership alone.
        // Per-light results also depend on the projection and live root data.
        self.candidates.clear();
        self.ranges.fill(None);
        if self.root_count == roots.len()
            && self.inputs.len() == roots.len()
            && roots
                .iter()
                .zip(&self.inputs)
                .all(|(root, saved)| SpatialInput::from_root(root) == *saved)
        {
            return true;
        }
        self.inputs.clear();
        self.nodes.clear();
        self.indices.clear();
        self.unbounded_start = 0;
        self.root_count = 0;
        if roots.len() > self.indices.capacity() {
            return false;
        }

        let mut center_minimum = [f32::INFINITY; 3];
        let mut center_maximum = [f32::NEG_INFINITY; 3];
        for (index, root) in roots.iter().copied().enumerate() {
            if root.is_land || root.is_dynamic_actor() {
                continue;
            }
            let Some(bound) = root.world_bound.filter(|bound| valid_spatial_bound(*bound)) else {
                continue;
            };
            self.indices.push(index as u16);
            for axis in 0..3 {
                center_minimum[axis] = center_minimum[axis].min(bound[axis]);
                center_maximum[axis] = center_maximum[axis].max(bound[axis]);
            }
        }

        let bounded_len = self.indices.len();
        if bounded_len != 0 {
            let sort_axis = (1..3).fold(0, |largest, axis| {
                let largest_extent = center_maximum[largest] - center_minimum[largest];
                let extent = center_maximum[axis] - center_minimum[axis];
                if extent > largest_extent {
                    axis
                } else {
                    largest
                }
            });
            #[cfg(test)]
            {
                self.sort_items += bounded_len;
            }
            self.indices[..bounded_len].sort_unstable_by(|left, right| {
                // Both indices were admitted above only after proving a valid
                // bound, and `roots` is immutable for the complete rebuild.
                let left = roots[*left as usize]
                    .world_bound
                    .expect("bounded spatial root")[sort_axis];
                let right = roots[*right as usize]
                    .world_bound
                    .expect("bounded spatial root")[sort_axis];
                left.partial_cmp(&right).unwrap_or(Ordering::Equal)
            });
            if self.build_node(roots, 0, bounded_len).is_none() {
                self.nodes.clear();
                self.indices.clear();
                return false;
            }
        }

        self.unbounded_start = self.indices.len();
        for (index, root) in roots.iter().copied().enumerate() {
            if !root.is_land
                && !root.is_dynamic_actor()
                && root
                    .world_bound
                    .is_none_or(|bound| !valid_spatial_bound(bound))
            {
                self.indices.push(index as u16);
            }
        }
        // Publish only after the complete tree and unbounded tail exist.
        // Failed optional reservation keeps the original full rebuild path.
        if self.inputs.capacity() >= roots.len() {
            self.inputs
                .extend(roots.iter().map(SpatialInput::from_root));
        }
        self.root_count = roots.len();
        true
    }

    fn build_node(&mut self, roots: &[DirectionalRoot], start: usize, end: usize) -> Option<u16> {
        if start >= end || self.nodes.len() == self.nodes.capacity() {
            return None;
        }
        let node_index = self.nodes.len();
        self.nodes.push(PointSpatialNode::default());
        let count = end - start;
        let node = if count <= POINT_SPATIAL_LEAF_CAPACITY {
            let (minimum, maximum) = spatial_range_bounds(roots, &self.indices[start..end])?;
            PointSpatialNode {
                minimum,
                maximum,
                first: start as u16,
                second: POINT_SPATIAL_LEAF_BIT | count as u16,
            }
        } else {
            let middle = start + count / 2;
            let left = self.build_node(roots, start, middle)?;
            let right = self.build_node(roots, middle, end)?;
            let left_node = self.nodes[left as usize];
            let right_node = self.nodes[right as usize];
            PointSpatialNode {
                minimum: std::array::from_fn(|axis| {
                    left_node.minimum[axis].min(right_node.minimum[axis])
                }),
                maximum: std::array::from_fn(|axis| {
                    left_node.maximum[axis].max(right_node.maximum[axis])
                }),
                first: left,
                second: right,
            }
        };
        self.nodes[node_index] = node;
        Some(node_index as u16)
    }

    /// Build one light's exact signatures and root-aligned face masks.
    ///
    /// The caller supplies a freshly zeroed column. Only roots whose finite
    /// bounds intersect this light, plus every unbounded root, are classified.
    /// Offline comparison helper for the exhaustive mask contract.
    #[cfg(test)]
    pub(super) fn collect_face_masks_for_light(
        &self,
        roots: &[DirectionalRoot],
        light_position: [f32; 3],
        light_radius: f32,
        minimum_radius: f32,
        light: usize,
        masks: &mut [[u8; POINT_LIGHT_CAPACITY]],
    ) -> Option<PointStaticSignatures> {
        self.collect_face_masks_for_light_with_observer(
            roots,
            light_position,
            light_radius,
            minimum_radius,
            light,
            masks,
            |_| {},
        )
    }

    /// Hash static ownership and remember the exact traversal order for this
    /// source until the next rebuild. Overflow discards only this light's list.
    pub(super) fn signatures_for_light(
        &mut self,
        roots: &[DirectionalRoot],
        source: usize,
        light_position: [f32; 3],
        light_radius: f32,
        minimum_radius: f32,
    ) -> Option<PointStaticSignatures> {
        *self.ranges.get_mut(source)? = None;
        if roots.len() > self.indices.capacity()
            || !light_position.into_iter().all(f32::is_finite)
            || !light_radius.is_finite()
            || light_radius < 0.0
        {
            return None;
        }
        let mut cube = StaticSignatureAccumulator::default();
        let mut faces = [StaticSignatureAccumulator::default(); 6];
        let mut candidates = core::mem::take(&mut self.candidates);
        let start = candidates.len();
        let limit = candidates.capacity().min(DIRECTIONAL_ROOT_CACHE_CAPACITY);
        let mut complete = true;
        let result = self.try_visit_light_candidates(
            roots,
            light_position,
            light_radius,
            |root_index| -> Result<(), ()> {
                let root = roots[root_index];
                if !root.is_point_static_caster(light_position, light_radius, minimum_radius) {
                    return Ok(());
                }
                // Generation admits the root before evaluating camera-relative
                // leaf masks. Preserve it even if its world-space mask is zero.
                if candidates.len() < limit {
                    // Rebuild bounds the root inventory to 32,768 entries.
                    candidates.push(root_index as u16);
                } else {
                    complete = false;
                }
                let face_mask = point_static_root_face_mask(root, light_position);
                if face_mask == 0 {
                    return Ok(());
                }
                let mixed = point_static_root_identity(root);
                cube.include(mixed);
                for (face, accumulator) in faces.iter_mut().enumerate() {
                    if face_mask & (1 << face) != 0 {
                        accumulator.include(mixed);
                    }
                }
                Ok(())
            },
        );
        if complete && result.is_ok() {
            self.ranges[source] = Some(start..candidates.len());
        } else {
            candidates.truncate(start);
        }
        self.candidates = candidates;
        result.ok()?;
        Some(PointStaticSignatures {
            cube: cube.finish(),
            faces: faces.map(StaticSignatureAccumulator::finish),
        })
    }

    /// Return a complete ordered caster list only for a source scanned in
    /// this rebuild. The caller must use the same root slice and source order.
    pub(super) fn caster_indices(&self, source: usize) -> Option<&[u16]> {
        self.candidates.get(self.ranges.get(source)?.clone()?)
    }

    #[cfg(test)]
    fn collect_face_masks_for_light_with_observer(
        &self,
        roots: &[DirectionalRoot],
        light_position: [f32; 3],
        light_radius: f32,
        minimum_radius: f32,
        light: usize,
        masks: &mut [[u8; POINT_LIGHT_CAPACITY]],
        mut observe_root: impl FnMut(usize),
    ) -> Option<PointStaticSignatures> {
        if light >= POINT_LIGHT_CAPACITY
            || masks.len() != roots.len()
            || roots.len() > self.indices.capacity()
            || !light_position.into_iter().all(f32::is_finite)
            || !light_radius.is_finite()
            || light_radius < 0.0
        {
            return None;
        }
        let mut cube = StaticSignatureAccumulator::default();
        let mut faces = [StaticSignatureAccumulator::default(); 6];
        let mut include = |root_index: usize| -> Result<(), ()> {
            observe_root(root_index);
            include_point_static_root(
                roots[root_index],
                root_index,
                light_position,
                light_radius,
                minimum_radius,
                light,
                masks,
                &mut cube,
                &mut faces,
            );
            Ok(())
        };
        self.try_visit_light_candidates(roots, light_position, light_radius, &mut include)
            .ok()?;
        Some(PointStaticSignatures {
            cube: cube.finish(),
            faces: faces.map(StaticSignatureAccumulator::finish),
        })
    }

    /// Visit only static roots which can intersect one finite local light.
    ///
    /// A mismatched root slice or invalid light conservatively visits the
    /// complete immutable inventory. The index must otherwise have been
    /// rebuilt from this exact borrowed slice immediately before the call.
    pub(super) fn try_visit_light_candidates<E>(
        &self,
        roots: &[DirectionalRoot],
        light_position: [f32; 3],
        light_radius: f32,
        mut visit: impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        if roots.len() != self.root_count
            || !light_position.into_iter().all(f32::is_finite)
            || !light_radius.is_finite()
            || light_radius < 0.0
        {
            for (index, root) in roots.iter().copied().enumerate() {
                if !root.is_land && !root.is_dynamic_actor() {
                    visit(index)?;
                }
            }
            return Ok(());
        }
        if !self.nodes.is_empty() {
            self.try_visit_node(0, roots, light_position, light_radius, &mut visit)?;
        }
        for root_index in self.indices[self.unbounded_start..].iter().copied() {
            visit(root_index as usize)?;
        }
        Ok(())
    }

    fn try_visit_node<E>(
        &self,
        node_index: usize,
        roots: &[DirectionalRoot],
        light_position: [f32; 3],
        light_radius: f32,
        visit: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        let node = self.nodes[node_index];
        if !sphere_intersects_spatial_node(light_position, light_radius, node) {
            return Ok(());
        }
        if node.second & POINT_SPATIAL_LEAF_BIT != 0 {
            let start = node.first as usize;
            let end = start + (node.second & !POINT_SPATIAL_LEAF_BIT) as usize;
            for root_index in self.indices[start..end].iter().copied() {
                let root_index = root_index as usize;
                if roots[root_index].intersects_point_light(light_position, light_radius) {
                    visit(root_index)?;
                }
            }
            return Ok(());
        }
        self.try_visit_node(
            node.first as usize,
            roots,
            light_position,
            light_radius,
            visit,
        )?;
        self.try_visit_node(
            node.second as usize,
            roots,
            light_position,
            light_radius,
            visit,
        )?;
        Ok(())
    }
}

fn valid_spatial_bound(bound: [f32; 4]) -> bool {
    bound.into_iter().all(f32::is_finite)
        && bound[3] >= 0.0
        && (0..3).all(|axis| {
            (bound[axis] - bound[3]).is_finite() && (bound[axis] + bound[3]).is_finite()
        })
}

fn spatial_range_bounds(
    roots: &[DirectionalRoot],
    indices: &[u16],
) -> Option<([f32; 3], [f32; 3])> {
    let mut minimum = [f32::INFINITY; 3];
    let mut maximum = [f32::NEG_INFINITY; 3];
    for index in indices.iter().copied() {
        let bound = roots[index as usize].world_bound?;
        if !valid_spatial_bound(bound) {
            return None;
        }
        for axis in 0..3 {
            minimum[axis] = minimum[axis].min(bound[axis] - bound[3]);
            maximum[axis] = maximum[axis].max(bound[axis] + bound[3]);
        }
    }
    Some((minimum, maximum))
}

fn sphere_intersects_spatial_node(position: [f32; 3], radius: f32, node: PointSpatialNode) -> bool {
    let distance_squared = (0..3).fold(0.0, |distance, axis| {
        let separation = if position[axis] < node.minimum[axis] {
            node.minimum[axis] - position[axis]
        } else if position[axis] > node.maximum[axis] {
            position[axis] - node.maximum[axis]
        } else {
            0.0
        };
        distance + separation * separation
    });
    distance_squared <= radius * radius
}

/// Identify the borrowed static roots owned by each cascade profile.
///
/// LOD roots are absent from the near and middle signatures because those
/// maps never submit them. Keeping four independent identities prevents
/// streaming/transform churn in distant LOD roots from invalidating two
/// expensive maps whose actual producer inputs did not change.
#[cfg(test)]
pub(super) fn directional_root_set_signatures(
    roots: &[DirectionalRoot],
) -> [DirectionalRootSetSignature; CASCADE_COUNT] {
    regional_directional_root_set_signatures(roots, [None; CASCADE_COUNT])
}

/// Hash only static roots admitted by each map's retained generation volume.
/// Missing bounds or projections retain full admission. The same form profile,
/// origin, sphere planes and minimum radius also govern root submission.
pub(super) fn regional_directional_root_set_signatures(
    roots: &[DirectionalRoot],
    maps: [Option<(CascadeProjection, [f32; 3], f32)>; CASCADE_COUNT],
) -> [DirectionalRootSetSignature; CASCADE_COUNT] {
    std::array::from_fn(|cascade| directional_root_set_signature(roots, cascade, maps[cascade]))
}

/// Return one cascade's static root-set identity for a candidate map.
///
/// `map` is `(projection, generation origin, minimum caster radius)`; `None`
/// admits every enabled root. The signature is order-independent, so this is
/// exactly the per-cascade entry of [`regional_directional_root_set_signatures`].
/// A multi-presentation rebuild compares it against the value captured when
/// the rebuild started, so every band rasterizes the same static scene.
pub(super) fn directional_root_set_signature(
    roots: &[DirectionalRoot],
    cascade: usize,
    map: Option<(CascadeProjection, [f32; 3], f32)>,
) -> DirectionalRootSetSignature {
    let mut signature = DirectionalRootSetSignature::EMPTY;
    for root in roots
        .iter()
        .copied()
        .filter(|root| !root.is_dynamic_actor() && root.enabled_for(cascade))
    {
        let intersects = map.is_none_or(|(projection, origin, minimum_radius)| {
            root.world_bound.is_none_or(|bound| {
                let sphere = Sphere {
                    center: std::array::from_fn(|axis| bound[axis] - origin[axis]),
                    radius: bound[3],
                };
                !sphere.center.into_iter().all(f32::is_finite)
                    || ((root.is_land || sphere.radius >= minimum_radius)
                        && projection.contains(sphere))
            })
        });
        if intersects {
            signature.include(
                root.root,
                root.signature_profile() ^ root.world_state.rotate_left(11),
            );
        }
    }
    signature
}

/// One static directional root that differs between two snapshots.
///
/// `previous` is absent for an admitted root and `current` for a removed
/// root. Scalar copies only; no native pointer is dereferenced later.
#[derive(Clone, Copy, Debug)]
pub(super) struct DirectionalRootChange {
    previous: Option<DirectionalRoot>,
    current: Option<DirectionalRoot>,
}

/// Copy every static (non-actor) root into `snapshot` in traversal order.
///
/// Returns false without a partial snapshot when `snapshot` cannot hold the
/// roots inside its reserved capacity, so the hot path never allocates.
pub(super) fn snapshot_static_directional_roots(
    roots: &[DirectionalRoot],
    snapshot: &mut Vec<DirectionalRoot>,
) -> bool {
    snapshot.clear();
    for root in roots
        .iter()
        .copied()
        .filter(|root| !root.is_dynamic_actor())
    {
        if snapshot.len() == snapshot.capacity() {
            snapshot.clear();
            return false;
        }
        snapshot.push(root);
    }
    true
}

/// Collect the roots whose identity, profile, or world state changed.
///
/// Both snapshots come from [`snapshot_static_directional_roots`]. Cell
/// traversal order is stable while nothing streams, so aligned snapshots are
/// compared in place. Otherwise `previous` is sorted in place, which keeps it
/// a valid set, and `current` is sorted through `sorted` so that it stays in
/// traversal order for the next transaction's aligned comparison. `sorted`
/// must already have room for `current`. Returns false when more than
/// `capacity` roots changed or an identity repeats; the caller must then
/// treat every region as dirty.
pub(super) fn diff_static_directional_roots(
    previous: &mut [DirectionalRoot],
    current: &[DirectionalRoot],
    sorted: &mut Vec<DirectionalRoot>,
    changes: &mut Vec<DirectionalRootChange>,
    capacity: usize,
) -> bool {
    changes.clear();
    let unchanged = |before: &DirectionalRoot, after: &DirectionalRoot| {
        before.world_state == after.world_state
            && before.signature_profile() == after.signature_profile()
            && before.world_bound.map(|bound| bound.map(f32::to_bits))
                == after.world_bound.map(|bound| bound.map(f32::to_bits))
    };
    let mut record = |change: DirectionalRootChange| {
        if changes.len() >= capacity || changes.len() == changes.capacity() {
            return false;
        }
        changes.push(change);
        true
    };
    if previous.len() == current.len()
        && previous
            .iter()
            .zip(current.iter())
            .all(|(before, after)| before.root == after.root)
    {
        for (before, after) in previous.iter().zip(current.iter()) {
            if !unchanged(before, after)
                && !record(DirectionalRootChange {
                    previous: Some(*before),
                    current: Some(*after),
                })
            {
                changes.clear();
                return false;
            }
        }
        return true;
    }
    if sorted.capacity() < current.len() {
        changes.clear();
        return false;
    }
    sorted.clear();
    sorted.extend_from_slice(current);
    let current = sorted.as_mut_slice();
    previous.sort_unstable_by_key(|root| root.root);
    current.sort_unstable_by_key(|root| root.root);
    // Repeated identities would make the merge ambiguous.
    if previous.windows(2).any(|pair| pair[0].root == pair[1].root)
        || current.windows(2).any(|pair| pair[0].root == pair[1].root)
    {
        changes.clear();
        return false;
    }
    let (mut old, mut new) = (0_usize, 0_usize);
    loop {
        let change = match (previous.get(old), current.get(new)) {
            (None, None) => break,
            (Some(before), Some(after)) if before.root == after.root => {
                old += 1;
                new += 1;
                if unchanged(before, after) {
                    continue;
                }
                DirectionalRootChange {
                    previous: Some(*before),
                    current: Some(*after),
                }
            }
            (Some(before), after) if after.is_none_or(|after| before.root < after.root) => {
                old += 1;
                DirectionalRootChange {
                    previous: Some(*before),
                    current: None,
                }
            }
            (_, after) => {
                new += 1;
                DirectionalRootChange {
                    previous: None,
                    current: after.copied(),
                }
            }
        };
        if !record(change) {
            changes.clear();
            return false;
        }
    }
    true
}

/// Texels of one retained map that the changed roots can affect.
///
/// `map` is the retained `(projection, generation origin, minimum radius)`.
/// A side of a change contributes exactly when the map's root signature
/// admits it and generation draws it: enabled for the cascade, land or at
/// least the minimum radius, and inside the light frustum. Returns `None`
/// when a contributing root has no usable bound or projection, because its
/// footprint cannot be bounded.
pub(super) fn directional_change_region(
    changes: &[DirectionalRootChange],
    cascade: usize,
    map: (CascadeProjection, [f32; 3], f32),
    resolution: u32,
) -> Option<super::contract::DirectionalPatchRegion> {
    let (projection, origin, minimum_radius) = map;
    let mut region = super::contract::DirectionalPatchRegion::default();
    for root in changes
        .iter()
        .flat_map(|change| [change.previous, change.current])
        .flatten()
        .filter(|root| root.enabled_for(cascade))
    {
        let bound = root.world_bound?;
        let sphere = Sphere {
            center: std::array::from_fn(|axis| bound[axis] - origin[axis]),
            radius: bound[3],
        };
        if !sphere.center.into_iter().all(f32::is_finite) {
            return None;
        }
        if !((root.is_land || sphere.radius >= minimum_radius) && projection.contains(sphere)) {
            continue;
        }
        if let Some(rect) = projection.caster_texel_rect(sphere, resolution).ok()? {
            region.add(rect);
        }
    }
    Some(region)
}

/// Return gameplay maps containing actor bounds whose pose can change now.
///
/// Roots must be the active-actor snapshot from `collect_point_actor_bounds`.
/// Bounds were copied during root collection and are reused without native
/// reads. Invalid actor bounds conservatively invalidate all three NVR
/// actor-capable maps; retaining an unknown animated silhouette is worse than
/// the exceptional extra work.
///
/// The supplied roots must be the complete active-actor snapshot from
/// [`collect_point_actor_bounds`] in the current common-shadow invocation.
/// This function reads scalar metadata only, never the borrowed node.
pub(super) fn directional_dynamic_cascade_mask(
    roots: &[DirectionalRoot],
    splits: [super::contract::CascadeSplit; CASCADE_COUNT],
    camera_forward: [f32; 3],
    camera_translation: [f32; 3],
    world_maps: Option<&[(CascadeProjection, [f32; 3]); CASCADE_COUNT]>,
) -> u8 {
    let mut mask = 0_u8;
    for root in roots.iter().copied().filter(|root| root.is_dynamic_actor()) {
        let Some(bound) = directional_actor_sphere(root, camera_translation) else {
            return 0b0111;
        };
        mask |= dynamic_caster_cascade_mask(splits, camera_forward, bound, world_maps);
    }
    mask
}

/// Conservative crop outcome for a directional actor overlay.
pub(super) enum DirectionalActorBounds {
    /// No copied active actor intersects this map.
    NoWork,
    /// Finite caster bounds relative to the map's generation origin.
    Croppable(ActorBounds),
    /// Invalid bounds require the uncropped map and complete traversal.
    FullProjection,
}

/// Compare exact copied caster membership and full unclipped bounds.
/// Unknown bounds, partial clipping and unequal form/frustum admission forbid
/// sharing; no borrowed engine object is read by this comparison.
pub(super) fn actor_maps_have_same_complete_casters(
    roots: &[DirectionalRoot],
    first: (usize, CascadeProjection, [f32; 3]),
    second: (usize, CascadeProjection, [f32; 3]),
) -> bool {
    for root in roots.iter().copied() {
        let Some(bound) = root.world_bound else {
            return false;
        };
        let first_sphere = Sphere {
            center: std::array::from_fn(|axis| bound[axis] - first.2[axis]),
            radius: bound[3],
        };
        let second_sphere = Sphere {
            center: std::array::from_fn(|axis| bound[axis] - second.2[axis]),
            radius: bound[3],
        };
        let first_admitted = root.enabled_for(first.0) && first.1.contains(first_sphere);
        let second_admitted = root.enabled_for(second.0) && second.1.contains(second_sphere);
        if first_admitted != second_admitted
            || (first_admitted
                && (!first.1.fully_contains_actor_sphere(first_sphere)
                    || !second.1.fully_contains_actor_sphere(second_sphere)))
        {
            return false;
        }
    }
    true
}

/// Bound active animated casters using their copied scalar world bounds.
///
/// `roots` must be the complete active-actor snapshot collected in this common
/// invocation. Output is relative to the retained map's generation origin,
/// which can differ from the current camera. No native object is dereferenced.
/// Invalid rebasing conservatively returns `FullProjection`.
pub(super) fn directional_actor_bounds(
    roots: &[DirectionalRoot],
    cascade: usize,
    projection: CascadeProjection,
    generation_origin: [f32; 3],
) -> DirectionalActorBounds {
    let mut minimum = [f32::INFINITY; 3];
    let mut maximum = [f32::NEG_INFINITY; 3];
    let mut found = false;
    for root in roots
        .iter()
        .copied()
        .filter(|root| root.enabled_for(cascade) && root.is_dynamic_actor())
    {
        let Some(sphere) = directional_actor_sphere(root, generation_origin) else {
            return DirectionalActorBounds::FullProjection;
        };
        if !projection.contains(sphere) {
            continue;
        }
        for axis in 0..3 {
            minimum[axis] = minimum[axis].min(sphere.center[axis] - sphere.radius);
            maximum[axis] = maximum[axis].max(sphere.center[axis] + sphere.radius);
        }
        found = true;
    }
    if found {
        DirectionalActorBounds::Croppable(ActorBounds {
            min: minimum,
            max: maximum,
        })
    } else {
        DirectionalActorBounds::NoWork
    }
}

/// Rebase the validated scalar bound copied during root collection.
/// No native read is performed. Invalid rebasing retains conservative work.
fn directional_actor_sphere(root: DirectionalRoot, origin: [f32; 3]) -> Option<Sphere> {
    let bound = root.world_bound?;
    let sphere = Sphere {
        center: std::array::from_fn(|axis| bound[axis] - origin[axis]),
        radius: bound[3],
    };
    sphere
        .center
        .into_iter()
        .all(f32::is_finite)
        .then_some(sphere)
}

/// Scalar and borrowed geometry ownership for one selected point light.
#[derive(Clone, Copy, Debug)]
pub(super) struct PointLight {
    /// Stable native-light identity used to preserve ordering.
    pub(super) identity: usize,
    /// Absolute native light position.
    pub(super) position: [f32; 3],
    /// Camera-relative light position uploaded to generation/consumer shaders.
    pub(super) relative_position: [f32; 3],
    /// Effective RGB color after the native light dimmer.
    pub(super) color: [f32; 3],
    /// Native radius which owns receiver attenuation and screen coverage.
    pub(super) receiver_radius: f32,
    /// Cube-generation coverage, never smaller than the receiver radius.
    pub(super) cube_radius: f32,
    distance_squared: f32,
    /// The influence sphere cannot reach the current view frustum.
    offscreen: bool,
}

/// Current camera basis and tangent slopes used to rank point lights.
#[derive(Clone, Copy, Debug)]
pub(super) struct PointLightView {
    /// World-space camera-right unit vector.
    pub(super) right: [f32; 3],
    /// World-space camera-up unit vector.
    pub(super) up: [f32; 3],
    /// World-space camera-forward unit vector.
    pub(super) forward: [f32; 3],
    /// Left, right, bottom, and top view tangent slopes.
    pub(super) frustum: [f32; 4],
}

/// Fixed-capacity point-light selection shared by all six-face producers.
#[derive(Clone, Copy, Debug)]
pub(super) struct PointLightSet {
    values: [Option<PointLight>; POINT_LIGHT_CAPACITY],
    len: usize,
}

impl Default for PointLightSet {
    fn default() -> Self {
        Self {
            values: [None; POINT_LIGHT_CAPACITY],
            len: 0,
        }
    }
}

impl PointLightSet {
    /// Number of selected lights. The consumer samples exactly this count.
    pub(super) const fn len(&self) -> usize {
        self.len
    }

    /// Iterate selected lights in distance/identity order.
    pub(super) fn iter(&self) -> impl Iterator<Item = &PointLight> {
        self.values[..self.len].iter().flatten()
    }

    /// Return one current nearest-order entry for stable cube-slot mapping.
    pub(super) fn get(&self, index: usize) -> Option<&PointLight> {
        self.values.get(index).and_then(Option::as_ref)
    }

    fn contains(&self, identity: usize) -> bool {
        self.iter().any(|current| current.identity == identity)
    }

    /// Insert by stable distance order and return a rejected or evicted tail.
    fn insert(&mut self, candidate: PointLight, capacity: usize) -> Option<PointLight> {
        let capacity = capacity.min(POINT_LIGHT_CAPACITY);
        if capacity == 0 {
            return Some(candidate);
        }
        let insertion = self
            .iter()
            .position(|current| point_light_precedes(candidate, *current))
            .unwrap_or(self.len);
        if insertion >= capacity {
            return Some(candidate);
        }
        let rejected = (self.len == capacity)
            .then(|| self.values[capacity - 1])
            .flatten();
        let last = self.len.min(capacity - 1);
        for index in (insertion..last).rev() {
            self.values[index + 1] = self.values[index];
        }
        self.values[insertion] = Some(candidate);
        self.len = (self.len + 1).min(capacity);
        rejected
    }
}

/// Bounded modern-NVR point-light selection for one common-entry epoch.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PointLightSelection {
    /// Lights that receive cube maps and shadow comparisons.
    shadowed: PointLightSet,
    shadow_limit: usize,
}

impl PointLightSelection {
    fn with_shadow_limit(shadow_limit: usize) -> Self {
        Self {
            shadow_limit: shadow_limit.clamp(1, POINT_LIGHT_CAPACITY),
            ..Self::default()
        }
    }

    /// Hand the complete cube-producing inventory to the renderer.
    pub(super) fn into_shadowed(self) -> PointLightSet {
        self.shadowed
    }

    #[cfg(test)]
    /// Return the ordered cube-producing subset.
    pub(super) const fn shadowed(&self) -> &PointLightSet {
        &self.shadowed
    }

    fn insert(&mut self, candidate: PointLight) {
        if self.shadowed.contains(candidate.identity) {
            return;
        }
        // Modern NVR deliberately ignores the engine cast-shadow bit because
        // JIP can leave it false for valid lights. Overflow needs no OMV
        // fallback draw: native scene color already contains every light, and
        // this pipeline subtracts only energy proven occluded by a cube.
        let _ = self.shadowed.insert(candidate, self.shadow_limit);
    }
}

/// Validate process-static globals first touched at `DeferredInit`.
pub(super) fn validate_contract() -> Result<(), &'static str> {
    for (address, label) in [
        (NativeLayout::TES_SINGLETON_PTR, "TES singleton"),
        (NativeLayout::PLAYER_SINGLETON_PTR, "player singleton"),
        (
            NativeLayout::NIDX9_RENDERER_SINGLETON_PTR,
            "NiDX9Renderer singleton",
        ),
    ] {
        validate_memory_range(address as *const c_void, size_of::<usize>()).map_err(|_| label)?;
    }
    Ok(())
}

/// Recover scene classification and owners at the common shadow entry.
///
/// # Safety
///
/// Must execute on FNV's serialized render thread while the player, cell, TES,
/// and renderer singletons are live.
pub(super) unsafe fn current_scene() -> Option<NativeScene> {
    let tes = unsafe { read_global_ptr(NativeLayout::TES_SINGLETON_PTR) }?;
    let player = unsafe { read_global_ptr(NativeLayout::PLAYER_SINGLETON_PTR) }?;
    let renderer = unsafe { read_global_ptr(NativeLayout::NIDX9_RENDERER_SINGLETON_PTR) }?;
    let cell = unsafe { read::<*mut u8>(player, NativeLayout::REFERENCE_PARENT_CELL) };
    if cell.is_null() {
        return None;
    }
    let flags = unsafe { read::<u8>(cell, NativeLayout::CELL_FLAGS) };
    let kind = if flags & CELL_INTERIOR == 0 {
        SceneKind::Exterior
    } else if flags & CELL_BEHAVES_LIKE_EXTERIOR != 0 {
        SceneKind::BehavesLikeExterior
    } else {
        SceneKind::Interior
    };
    let worldspace = if flags & CELL_INTERIOR == 0 {
        unsafe { read::<*mut u8>(cell, NativeLayout::CELL_WORLDSPACE) }
    } else {
        core::ptr::null_mut()
    };
    let point_domain = if worldspace.is_null() {
        cell as usize
    } else {
        worldspace as usize
    };
    Some(NativeScene {
        tes,
        player,
        first_person_root: unsafe {
            read::<*mut u8>(player, NativeLayout::PLAYER_FIRST_PERSON_NODE)
        },
        cell,
        point_domain,
        renderer: renderer.cast(),
        kind,
    })
}

/// Read modern NVR's zoom compensation for a directional cascade sphere.
///
/// The engine exposes the live vertical FOV on `WorldSceneGraph` and retains
/// the user's default world FOV in a process setting. NVR expands a zoomed
/// cascade by the tangent ratio so aiming cannot crop or rescale its shadow
/// coverage. Values which would shrink or unreasonably expand a map are
/// clamped; missing runtime owners select neutral compensation.
///
/// # Safety
///
/// The world scene graph must be live in the serialized common-shadow epoch.
pub(super) unsafe fn directional_fov_compensation() -> f32 {
    let Some(scene_graph) = (unsafe { read_global_ptr(NativeLayout::WORLD_SCENE_GRAPH_PTR) })
    else {
        return 1.0;
    };
    let default_fov = unsafe { read_unaligned(NativeLayout::DEFAULT_WORLD_FOV as *const f32) };
    let current_fov = unsafe { read::<f32>(scene_graph, NativeLayout::SCENE_GRAPH_CAMERA_FOV) };
    if !default_fov.is_finite()
        || !current_fov.is_finite()
        || !(1.0..179.0).contains(&default_fov)
        || !(1.0..179.0).contains(&current_fov)
    {
        return 1.0;
    }
    let ratio = (default_fov.to_radians() * 0.5).tan() / (current_fov.to_radians() * 0.5).tan();
    ratio.clamp(1.0, 4.0)
}

/// Select up to sixteen cube lights for one retained point-shadow family.
///
/// Lights whose influence sphere can reach the view frustum rank before
/// lights that cannot; distance orders each class. This only matters when
/// more lights are eligible than the configured cube budget: an offscreen
/// sphere has no visible receiver or volumetric ray, so its cube cannot
/// change the frame, while a visible farther light would otherwise lose its
/// shadow to a nearer source behind the camera. Retained identities keep the
/// bounded distance hysteresis inside their class. Without a view every light
/// is ranked by distance alone.
///
/// Equal-distance candidates use native pointer identity as a deterministic
/// tiebreaker, so no light is lost through the float-key collision present in
/// NVR's `std::map<float, ...>` path. Candidates beyond the configured limit
/// remain present in native scene color without growing the cube-map budget;
/// OMV never redraws or globally attenuates their illumination.
///
/// `None` rejects an over-limit or cyclic producer inventory. A bounded prefix
/// cannot prove which lights are actually nearest, so the caller preserves
/// native shadow ownership for that transaction.
pub(super) fn select_point_lights(
    scene_lights: &crate::fnv_local_lights::SceneLightFrame,
    camera_translation: [f32; 3],
    camera_forward: [f32; 3],
    view: Option<PointLightView>,
    retained_identities: [usize; POINT_LIGHT_CAPACITY],
    shadow_limit: usize,
    radius_multiplier: f32,
    draw_distance: f32,
) -> Option<PointLightSelection> {
    let mut selected = PointLightSelection::with_shadow_limit(shadow_limit);
    if !camera_translation.into_iter().all(f32::is_finite) {
        return Some(selected);
    }
    if !scene_lights.is_complete() {
        return None;
    }
    for source in scene_lights.lights().iter().copied() {
        if let Some(mut candidate) = point_light(
            source,
            camera_translation,
            camera_forward,
            radius_multiplier,
            draw_distance,
        ) {
            if let Some(view) = view {
                let relative = candidate.relative_position;
                candidate.offscreen = !point_light_sphere_reaches_view(
                    [
                        dot3(relative, view.right),
                        dot3(relative, view.up),
                        dot3(relative, view.forward),
                    ],
                    candidate.receiver_radius,
                    view.frustum,
                );
            }
            if retained_identities.contains(&candidate.identity) {
                // Continuous bounded hysteresis lets a materially nearer
                // source replace this cube while preventing tiny camera or
                // flame motion from exchanging a complete shadow group. A
                // shared timed lease instead synchronized every crowded-room
                // replacement at its expiry boundary.
                candidate.distance_squared =
                    stable_point_light_distance_squared(candidate.distance_squared, true);
            }
            selected.insert(candidate);
        }
    }
    Some(selected)
}

/// Immutable point-caster ownership for one cube and each of its six faces.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct PointStaticSignatures {
    /// Order-independent signature for every static root in the light volume.
    pub(super) cube: u64,
    /// Order-independent signatures for roots touching each D3D cube face.
    pub(super) faces: [u64; 6],
}

#[derive(Clone, Copy, Default)]
struct StaticSignatureAccumulator {
    count: u64,
    xor: u64,
    sum: u64,
}

impl StaticSignatureAccumulator {
    fn include(&mut self, mixed: u64) {
        self.count = self.count.wrapping_add(1);
        self.xor ^= mixed;
        self.sum = self.sum.wrapping_add(mixed.rotate_left(23));
    }

    fn finish(self) -> u64 {
        self.xor ^ self.sum.rotate_left(29) ^ self.count.wrapping_mul(0xD6E8_FEB8_6659_FD93)
    }
}

fn point_static_root_identity(root: DirectionalRoot) -> u64 {
    let mut mixed = root.root as u64;
    mixed ^= u64::from(root.signature_profile()).rotate_left(17);
    mixed ^= u64::from(root.world_state).wrapping_mul(0x9E37_79B1_85EB_CA87);
    mixed ^= mixed >> 33;
    mixed = mixed.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    mixed ^ (mixed >> 33)
}

/// Hash the complete immutable point-caster root set once per transaction.
///
/// This uses the same order-independent root identity as the regional cache.
/// Stable point cubes can reuse their retained regional and face-local
/// signatures when that complete identity is unchanged instead of rescanning
/// every root for every light.
#[cfg(test)]
pub(super) fn point_static_root_set_signature(roots: &[DirectionalRoot]) -> u64 {
    point_static_root_set_signature_pair(roots).0
}

/// Return the scene-wide static root signature both including and excluding
/// object-LOD roots.
///
/// Both hashes are computed in one pass. The pair lets diagnostics tell apart a
/// churning object-LOD root (a single huge-bound root whose transform may follow
/// the camera) from generic movable statics: if the all-roots hash changes every
/// transaction while the non-LOD hash is stable, the LOD root owns the churn.
pub(super) fn point_static_root_set_signature_pair(roots: &[DirectionalRoot]) -> (u64, u64) {
    let mut all = StaticSignatureAccumulator::default();
    let mut non_lod = StaticSignatureAccumulator::default();
    for root in roots
        .iter()
        .copied()
        .filter(|root| !root.is_land && !root.is_dynamic_actor())
    {
        let mixed = point_static_root_identity(root);
        all.include(mixed);
        if !root.is_lod {
            non_lod.include(mixed);
        }
    }
    (all.finish(), non_lod.finish())
}

/// Hash immutable point-caster ownership inside one light's influence sphere.
///
/// Bounds and world-state hashes were copied by the single cell-root snapshot,
/// so this performs only scalar work. Face-local signatures let a door or
/// streamed reference invalidate only directions which could contain its old
/// or current projection. Missing bounds remain conservative and participate
/// in every face. No light rescans its native 8,192-entry geometry list.
pub(super) fn point_scene_static_signatures(
    roots: &[DirectionalRoot],
    light_position: [f32; 3],
    light_radius: f32,
    minimum_radius: f32,
) -> PointStaticSignatures {
    let mut cube = StaticSignatureAccumulator::default();
    let mut faces = [StaticSignatureAccumulator::default(); 6];
    for root in roots
        .iter()
        .copied()
        .filter(|root| root.is_point_static_caster(light_position, light_radius, minimum_radius))
    {
        let mixed = point_static_root_identity(root);
        cube.include(mixed);

        let face_mask = point_static_root_face_mask(root, light_position);
        for (face, accumulator) in faces.iter_mut().enumerate() {
            if face_mask & (1 << face) != 0 {
                accumulator.include(mixed);
            }
        }
    }
    PointStaticSignatures {
        cube: cube.finish(),
        faces: faces.map(StaticSignatureAccumulator::finish),
    }
}

/// Classify a root after finite light and size admission.
fn point_static_root_face_mask(root: DirectionalRoot, light_position: [f32; 3]) -> u8 {
    root.world_bound.map_or(ALL_CUBE_FACES, |bound| {
        let center_from_light = std::array::from_fn(|axis| bound[axis] - light_position[axis]);
        cube_face_mask(center_from_light, bound[3])
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn include_point_static_root(
    root: DirectionalRoot,
    root_index: usize,
    light_position: [f32; 3],
    light_radius: f32,
    minimum_radius: f32,
    light: usize,
    masks: &mut [[u8; POINT_LIGHT_CAPACITY]],
    cube: &mut StaticSignatureAccumulator,
    faces: &mut [StaticSignatureAccumulator; 6],
) {
    let face_mask = if root.is_point_static_caster(light_position, light_radius, minimum_radius) {
        point_static_root_face_mask(root, light_position)
    } else {
        0
    };
    masks[root_index][light] = face_mask;
    if face_mask == 0 {
        return;
    }
    let mixed = point_static_root_identity(root);
    cube.include(mixed);
    for (face, accumulator) in faces.iter_mut().enumerate() {
        if face_mask & (1 << face) != 0 {
            accumulator.include(mixed);
        }
    }
}

/// Build one selected light's signatures and root-face masks in one scan.
///
/// `masks` is root-aligned and allocated by the post-Deferred resource owner.
/// Other light columns remain unchanged, allowing exact retained projections
/// to skip their regional scan entirely. Failure reports incomplete capacity;
/// the renderer then falls back to its conservative per-face root predicate.
/// Offline comparison helper; production consumes only the signatures.
#[cfg(test)]
pub(super) fn collect_point_static_face_masks_for_light(
    roots: &[DirectionalRoot],
    light_position: [f32; 3],
    light_radius: f32,
    minimum_radius: f32,
    light: usize,
    masks: &mut [[u8; POINT_LIGHT_CAPACITY]],
) -> Option<PointStaticSignatures> {
    if light >= POINT_LIGHT_CAPACITY || masks.len() != roots.len() {
        return None;
    }
    let mut cube = StaticSignatureAccumulator::default();
    let mut faces = [StaticSignatureAccumulator::default(); 6];
    for (root_index, root) in roots.iter().copied().enumerate() {
        include_point_static_root(
            root,
            root_index,
            light_position,
            light_radius,
            minimum_radius,
            light,
            masks,
            &mut cube,
            &mut faces,
        );
    }
    Some(PointStaticSignatures {
        cube: cube.finish(),
        faces: faces.map(StaticSignatureAccumulator::finish),
    })
}

/// Copy active actor bounds out of the borrowed root list.
///
/// The scalar spheres may be reused for every selected light. The parallel
/// actor-root list avoids scanning every static root again for each dynamic
/// face; it remains borrowed and must be discarded in this invocation.
/// `false` reports overflow or an invalid bound, requiring conservative
/// six-face dynamic work from the complete canonical root inventory.
///
/// # Safety
///
/// Every root must belong to the current serialized common-shadow epoch.
pub(super) unsafe fn collect_point_actor_bounds(
    roots: &[DirectionalRoot],
    bounds: &mut Vec<[f32; 4]>,
    actor_roots: &mut Vec<DirectionalRoot>,
) -> bool {
    bounds.clear();
    actor_roots.clear();
    for root in roots.iter().copied().filter(|root| root.is_dynamic_actor()) {
        if !unsafe { root.is_active_dynamic_actor() } {
            continue;
        }
        if bounds.len() == bounds.capacity() || actor_roots.len() == actor_roots.capacity() {
            bounds.clear();
            actor_roots.clear();
            return false;
        }
        let Some(bound) = root.world_bound else {
            bounds.clear();
            actor_roots.clear();
            return false;
        };
        bounds.push(bound);
        actor_roots.push(root);
    }
    true
}

/// Resolve cube faces touched by actor spheres inside one finite point light.
///
/// Cube-face pyramids are angular and therefore unbounded. Applying the light
/// sphere first is not merely an optimization: without it, an actor anywhere
/// in the loaded scene dirties the face pointing toward it even though the
/// generation traversal later rejects that actor from the finite light. The
/// resulting empty refresh still copies and clears a complete cube face.
#[cfg(test)]
pub(super) fn point_light_dynamic_faces_from_bounds(
    bounds: &[[f32; 4]],
    light_position: [f32; 3],
    light_radius: f32,
) -> u8 {
    let mut faces = 0_u8;
    for bound in bounds {
        faces |= point_actor_bound_faces(*bound, light_position, light_radius);
    }
    faces
}

fn point_actor_bound_faces(bound: [f32; 4], light_position: [f32; 3], light_radius: f32) -> u8 {
    if !sphere_intersects_point_light(
        [bound[0], bound[1], bound[2]],
        bound[3],
        light_position,
        light_radius,
    ) {
        return 0;
    }
    let center_from_light = std::array::from_fn(|axis| bound[axis] - light_position[axis]);
    cube_face_mask(center_from_light, bound[3])
}

/// Build face masks aligned with the compact actor-root inventory.
///
/// This performs the actor/light sphere and cube-face classification once per
/// transaction. Dynamic submissions then use one byte lookup instead of
/// repeating the same bound tests before walking each dirty face. Returning
/// `None` reports insufficient reusable capacity and requires the conservative
/// complete-root fallback.
pub(super) fn collect_point_actor_face_masks(
    bounds: &[[f32; 4]],
    points: &PointLightSet,
    demanded: [bool; POINT_LIGHT_CAPACITY],
    masks: &mut Vec<[u8; POINT_LIGHT_CAPACITY]>,
) -> Option<[u8; POINT_LIGHT_CAPACITY]> {
    masks.clear();
    if bounds.len() > masks.capacity() {
        return None;
    }
    let mut dynamic_faces = [0_u8; POINT_LIGHT_CAPACITY];
    for bound in bounds.iter().copied() {
        let mut actor_faces = [0_u8; POINT_LIGHT_CAPACITY];
        for (index, point) in points.iter().enumerate() {
            if !demanded[index] {
                continue;
            }
            let faces = point_actor_bound_faces(bound, point.position, point.cube_radius);
            actor_faces[index] = faces;
            dynamic_faces[index] |= faces;
        }
        masks.push(actor_faces);
    }
    Some(dynamic_faces)
}

/// Collect directional roots once for all maps due in this transaction.
///
/// The caller supplies a preallocated vector. Returning `false` means its
/// fixed capacity was insufficient; callers must use [`visit_directional_roots`]
/// for every map rather than render an incomplete cache.
///
/// # Safety
///
/// `scene` and every collected pointer are valid only until the native shadow
/// tail resumes. The vector must be cleared or dropped within that epoch.
pub(super) unsafe fn collect_directional_roots(
    scene: NativeScene,
    roots: &mut Vec<DirectionalRoot>,
) -> bool {
    roots.clear();
    for (offset, is_land) in [
        (NativeLayout::TES_OBJECT_LOD_ROOT, false),
        (NativeLayout::TES_LAND_LOD_ROOT, true),
    ] {
        let root = unsafe { read::<*mut u8>(scene.tes, offset) };
        if root.is_null() {
            continue;
        }
        let snapshot = unsafe { retained_object_world_snapshot(root) };
        if !push_directional_root(
            roots,
            root,
            None,
            is_land,
            true,
            snapshot.state,
            snapshot.bound,
        ) {
            roots.clear();
            return false;
        }
    }

    if scene.kind == SceneKind::Exterior {
        let grid = unsafe { read::<*mut u8>(scene.tes, NativeLayout::TES_GRID_CELL_ARRAY) };
        if !grid.is_null() {
            let side = unsafe { read::<u8>(grid, GRID_SIZE) } as usize;
            let cells = unsafe { read::<*mut *mut u8>(grid, GRID_CELLS) };
            if !(1..=MAX_GRID_SIDE).contains(&side) || cells.is_null() {
                roots.clear();
                return false;
            }
            for index in 0..side * side {
                let cell = unsafe { read_unaligned(cells.add(index)) };
                if !cell.is_null()
                    && unsafe { read::<u8>(cell, NativeLayout::CELL_FLAGS) } & CELL_INTERIOR == 0
                    && !unsafe { collect_cell_directional_roots(cell, roots) }
                {
                    roots.clear();
                    return false;
                }
            }
            return unsafe { push_player_directional_root(scene, roots) };
        }
    }

    if !unsafe { collect_cell_directional_roots(scene.cell, roots) } {
        roots.clear();
        return false;
    }
    unsafe { push_player_directional_root(scene, roots) }
}

/// Add the third-person player node through the dedicated ownership route used
/// by classic NVR's skin map. Fallout does not contractually expose the player
/// as an ordinary entry in `TESObjectCELL::objectList`; relying on that list
/// can leave only an unrelated contact-like artifact where a body shadow belongs.
unsafe fn push_player_directional_root(
    scene: NativeScene,
    roots: &mut Vec<DirectionalRoot>,
) -> bool {
    let Some(node) = (unsafe { player_directional_root(scene) }) else {
        return true;
    };
    if roots.iter().any(|root| root.node() == node) {
        return true;
    }
    // PlayerCharacter's base form is an NPC, and modern NVR enables actors in
    // the three gameplay cascades while excluding them from the LOD profile.
    // Actor pose/bounds change at presentation cadence and are owned by the
    // cropped overlay, never by retained static-map identities. Avoid hashing
    // thirteen transform floats for a value the signature deliberately drops.
    push_directional_root(
        roots,
        node,
        Some(0x2A),
        false,
        false,
        0,
        unsafe { retained_object_world_snapshot(node) }.bound,
    )
}

unsafe fn player_directional_root(scene: NativeScene) -> Option<*mut u8> {
    let render_data = unsafe { read::<*mut u8>(scene.player, NativeLayout::REFERENCE_RENDER_DATA) };
    if render_data.is_null() {
        return None;
    }
    let node = unsafe { read::<*mut u8>(render_data, NativeLayout::REFERENCE_DATA_NODE) };
    (!node.is_null()).then_some(node)
}

unsafe fn collect_cell_directional_roots(cell: *mut u8, roots: &mut Vec<DirectionalRoot>) -> bool {
    let cell_state = unsafe { read::<*mut u8>(cell, CELL_STRUCT) };
    if !cell_state.is_null() {
        let master = unsafe { read::<*mut u8>(cell_state, CELL_STRUCT_MASTER_NODE) };
        if let Some(land) = unsafe { node_child(master, LAND_CHILD_INDEX) } {
            let snapshot = unsafe { retained_object_world_snapshot(land) };
            if !push_directional_root(
                roots,
                land,
                None,
                true,
                false,
                snapshot.state,
                snapshot.bound,
            ) {
                return false;
            }
        }
    }

    let mut entry = unsafe { cell.add(NativeLayout::CELL_OBJECT_LIST) };
    let mut budget = TraversalBudget::new(MAX_CELL_REFERENCES);
    while !entry.is_null() {
        if !budget.claim() {
            return false;
        }
        let reference = unsafe { read::<*mut u8>(entry, LIST_ITEM) };
        if !reference.is_null()
            && unsafe { read::<u32>(reference, NativeLayout::TES_FORM_FLAGS) }
                & FORM_NOT_CAST_SHADOWS
                == 0
        {
            let base = unsafe { read::<*mut u8>(reference, NativeLayout::REFERENCE_BASE_FORM) };
            let render_data =
                unsafe { read::<*mut u8>(reference, NativeLayout::REFERENCE_RENDER_DATA) };
            if !base.is_null() && !render_data.is_null() {
                let node =
                    unsafe { read::<*mut u8>(render_data, NativeLayout::REFERENCE_DATA_NODE) };
                let form_type = unsafe { read::<u8>(base, NativeLayout::TES_FORM_TYPE) };
                if !node.is_null() {
                    let snapshot = unsafe { retained_object_world_snapshot(node) };
                    let world_state = if matches!(form_type, 0x2A..=0x2C) {
                        0
                    } else {
                        snapshot.state
                    };
                    if !push_directional_root(
                        roots,
                        node,
                        Some(form_type),
                        false,
                        false,
                        world_state,
                        snapshot.bound,
                    ) {
                        return false;
                    }
                }
            }
        }
        entry = unsafe { read::<*mut u8>(entry, LIST_NEXT) };
    }
    true
}

fn push_directional_root(
    roots: &mut Vec<DirectionalRoot>,
    root: *mut u8,
    form_type: Option<u8>,
    is_land: bool,
    is_lod: bool,
    world_state: u32,
    world_bound: Option<[f32; 4]>,
) -> bool {
    if roots.len() == roots.capacity() {
        return false;
    }
    roots.push(DirectionalRoot {
        root: root as usize,
        form_type,
        is_land,
        is_lod,
        world_state,
        world_bound,
    });
    true
}

#[derive(Clone, Copy)]
struct RetainedWorldSnapshot {
    state: u32,
    bound: Option<[f32; 4]>,
}

/// Copy and hash the absolute fields shared by directional and point caches.
///
/// # Safety
///
/// `object` must be a live `NiAVObject` in the current common-shadow epoch.
unsafe fn retained_object_world_snapshot(object: *mut u8) -> RetainedWorldSnapshot {
    if object.is_null() {
        return RetainedWorldSnapshot {
            state: u32::MAX,
            bound: None,
        };
    }
    let bound = unsafe { read_world_bound(object) };
    let transform = unsafe {
        read_unaligned::<[f32; 13]>(
            object
                .add(NativeLayout::NI_AV_OBJECT_WORLD_TRANSFORM)
                .cast(),
        )
    };
    let valid_bound = bound.and_then(|bound| {
        (bound.center.into_iter().all(f32::is_finite)
            && bound.radius.is_finite()
            && bound.radius >= 0.0)
            .then_some([
                bound.center[0],
                bound.center[1],
                bound.center[2],
                bound.radius,
            ])
    });
    RetainedWorldSnapshot {
        state: retained_object_state_signature(bound, transform),
        bound: valid_bound,
    }
}

/// Hash the retained fields of one native object's absolute world state.
fn retained_object_state_signature(bound: Option<NativeBound>, transform: [f32; 13]) -> u32 {
    let mut state = 0x811C_9DC5_u32;
    let bound_values = bound.map_or([f32::NAN; 4], |bound| {
        [
            bound.center[0],
            bound.center[1],
            bound.center[2],
            bound.radius,
        ]
    });
    for bits in bound_values.into_iter().map(f32::to_bits) {
        state ^= bits;
        state = state.wrapping_mul(0x0100_0193);
    }
    // A bound sphere normally changes under translation, but not under a
    // rotation around its center. Hash all 3x3 rotation, translation, and
    // scale fields so a retained door or movable mesh cannot reuse geometry
    // projected from its previous orientation.
    for bits in transform.into_iter().map(f32::to_bits) {
        state ^= bits;
        state = state.wrapping_mul(0x0100_0193);
    }
    state
}

/// Visit exterior cell/reference roots admitted by one NVR cascade profile.
///
/// The callback receives `(root, is_land, is_lod)`. Reference nodes already
/// passed the `NotCastShadows` form bit and the map-specific form-category
/// switches. Object/land LOD roots are included only for far and LOD maps.
/// Root traversal remains bounded even if a corrupted list contains a cycle.
/// The return value is `false` when any cell list exceeds that bound; callers
/// must then abandon the OMV map rather than publish the visited prefix.
///
/// # Safety
///
/// `scene` must be the current result of [`current_scene`], and `visit` must
/// consume each borrowed node synchronously.
pub(super) unsafe fn visit_directional_roots(
    scene: NativeScene,
    cascade: usize,
    mut visit: impl FnMut(*mut u8, bool, bool),
) -> bool {
    if cascade >= 2 {
        for (offset, is_land) in [
            (NativeLayout::TES_OBJECT_LOD_ROOT, false),
            (NativeLayout::TES_LAND_LOD_ROOT, true),
        ] {
            let root = unsafe { read::<*mut u8>(scene.tes, offset) };
            if !root.is_null() {
                visit(root, is_land, true);
            }
        }
    }

    if scene.kind == SceneKind::Exterior {
        let grid = unsafe { read::<*mut u8>(scene.tes, NativeLayout::TES_GRID_CELL_ARRAY) };
        if !grid.is_null() {
            let side = unsafe { read::<u8>(grid, GRID_SIZE) } as usize;
            let cells = unsafe { read::<*mut *mut u8>(grid, GRID_CELLS) };
            if !(1..=MAX_GRID_SIDE).contains(&side) || cells.is_null() {
                return false;
            }
            for index in 0..side * side {
                let cell = unsafe { read_unaligned(cells.add(index)) };
                if !cell.is_null()
                    && unsafe { read::<u8>(cell, NativeLayout::CELL_FLAGS) } & CELL_INTERIOR == 0
                {
                    if !unsafe { visit_cell_roots(cell, Some(cascade), &mut visit) } {
                        return false;
                    }
                }
            }
            if directional_form_type_is_enabled(cascade, 0x2A)
                && let Some(player) = unsafe { player_directional_root(scene) }
            {
                visit(player, false, false);
            }
            return true;
        }
    }

    // Interior cells that behave like exteriors have no grid. Their current
    // cell still supplies ordinary statics/actors and a land child when one
    // exists, so the location toggle has meaningful NVR-compatible behavior.
    if !unsafe { visit_cell_roots(scene.cell, Some(cascade), &mut visit) } {
        return false;
    }
    if directional_form_type_is_enabled(cascade, 0x2A)
        && let Some(player) = unsafe { player_directional_root(scene) }
    {
        visit(player, false, false);
    }
    true
}

unsafe fn visit_cell_roots(
    cell: *mut u8,
    directional_cascade: Option<usize>,
    visit: &mut impl FnMut(*mut u8, bool, bool),
) -> bool {
    let cell_state = unsafe { read::<*mut u8>(cell, CELL_STRUCT) };
    if !cell_state.is_null() {
        let master = unsafe { read::<*mut u8>(cell_state, CELL_STRUCT_MASTER_NODE) };
        if let Some(land) = unsafe { node_child(master, LAND_CHILD_INDEX) } {
            visit(land, true, false);
        }
    }

    let mut entry = unsafe { cell.add(NativeLayout::CELL_OBJECT_LIST) };
    let mut budget = TraversalBudget::new(MAX_CELL_REFERENCES);
    while !entry.is_null() {
        if !budget.claim() {
            return false;
        }
        let reference = unsafe { read::<*mut u8>(entry, LIST_ITEM) };
        if !reference.is_null()
            && unsafe { read::<u32>(reference, NativeLayout::TES_FORM_FLAGS) }
                & FORM_NOT_CAST_SHADOWS
                == 0
            && directional_cascade.is_none_or(|cascade| {
                let base = unsafe { read::<*mut u8>(reference, NativeLayout::REFERENCE_BASE_FORM) };
                !base.is_null()
                    && directional_form_type_is_enabled(cascade, unsafe {
                        read::<u8>(base, NativeLayout::TES_FORM_TYPE)
                    })
            })
        {
            let render_data =
                unsafe { read::<*mut u8>(reference, NativeLayout::REFERENCE_RENDER_DATA) };
            if !render_data.is_null() {
                let node =
                    unsafe { read::<*mut u8>(render_data, NativeLayout::REFERENCE_DATA_NODE) };
                if !node.is_null() {
                    visit(node, false, false);
                }
            }
        }
        entry = unsafe { read::<*mut u8>(entry, LIST_NEXT) };
    }
    true
}

fn point_light(
    source: crate::fnv_local_lights::SceneLight,
    camera_translation: [f32; 3],
    camera_forward: [f32; 3],
    radius_multiplier: f32,
    draw_distance: f32,
) -> Option<PointLight> {
    if !source.is_point() {
        return None;
    }
    let position = source.position;
    let diffuse = source.diffuse;
    let dimmer = source.dimmer;
    let native_radius = source.radius;
    // Receiver and cube coverage must match native lighting. The persisted
    // multiplier stays in this call solely to preserve the schema-one settings
    // boundary; point_light_radii deliberately gives it no rendering effect.
    let (receiver_radius, cube_radius) = point_light_radii(native_radius, radius_multiplier)?;
    let relative_position =
        std::array::from_fn(|index| position[index] - camera_translation[index]);
    if !point_light_influence_is_eligible(
        relative_position,
        receiver_radius,
        camera_forward,
        draw_distance,
    ) {
        return None;
    }
    let distance_squared = dot3(relative_position, relative_position);
    // NVR's replacement list reads `NiLight::Diff` and `Dimmer` directly.
    // `ShadowSceneLight::transition` belongs to the native prefix that OMV
    // replaces, so depending on it can turn every valid interior light black
    // before a single cube is rendered.
    let color = diffuse.map(|component| (component * dimmer).max(0.0));
    let visible_energy = color.into_iter().sum::<f32>();
    if !distance_squared.is_finite()
        || !color.into_iter().all(f32::is_finite)
        || visible_energy <= 5.0 / 255.0
    {
        return None;
    }
    Some(PointLight {
        identity: source.native_light_identity,
        position,
        relative_position,
        color,
        receiver_radius,
        cube_radius,
        distance_squared,
        offscreen: false,
    })
}

fn point_light_precedes(candidate: PointLight, current: PointLight) -> bool {
    if candidate.offscreen != current.offscreen {
        return current.offscreen;
    }
    candidate.distance_squared < current.distance_squared
        || (candidate.distance_squared == current.distance_squared
            && candidate.identity < current.identity)
}

unsafe fn node_child(node: *mut u8, index: usize) -> Option<*mut u8> {
    if node.is_null() {
        return None;
    }
    let array = unsafe { node.add(NativeLayout::NI_NODE_CHILDREN) };
    let end = unsafe { read::<u16>(array, NI_TARRAY_END) } as usize;
    let data = unsafe { read::<*mut *mut u8>(array, NI_TARRAY_DATA) };
    if index >= end || data.is_null() {
        return None;
    }
    let child = unsafe { read_unaligned(data.add(index)) };
    (!child.is_null()).then_some(child)
}

unsafe fn read_global_ptr(address: usize) -> Option<*mut u8> {
    let pointer = unsafe { read_unaligned(address as *const *mut u8) };
    (!pointer.is_null()).then_some(pointer)
}

unsafe fn read<T: Copy>(base: *const u8, offset: usize) -> T {
    unsafe { read_unaligned(base.add(offset).cast::<T>()) }
}

fn dot3(left: [f32; 3], right: [f32; 3]) -> f32 {
    left[0] * right[0] + left[1] * right[1] + left[2] * right[2]
}

const fn size_of<T>() -> usize {
    core::mem::size_of::<T>()
}

#[cfg(test)]
mod tests;
