//! Fixed-capacity broad phase for local shadows. Only scalar spatial inputs
//! and topology survive a transaction. Each refresh drops all per-light ranges.
//! If reuse cannot prove the same partition, rebuild from the borrowed roots.

use std::cmp::Ordering;

#[cfg(test)]
use super::include_point_static_root;
use super::{
    DIRECTIONAL_ROOT_CACHE_CAPACITY, DirectionalRoot, POINT_LIGHT_CAPACITY, PointStaticSignatures,
    StaticSignatureAccumulator, point_static_root_face_mask, point_static_root_identity,
};

const POINT_SPATIAL_LEAF_CAPACITY: usize = 8;
const POINT_SPATIAL_NODE_CAPACITY: usize =
    (DIRECTIONAL_ROOT_CACHE_CAPACITY / POINT_SPATIAL_LEAF_CAPACITY) * 2;
const POINT_SPATIAL_LEAF_BIT: u16 = 1 << 15;

// Parents precede their children. Drain high bits first to merge dirty
// paths without reading unrelated nodes or allocating a work queue.
type DirtyNodes = [u32; POINT_SPATIAL_NODE_CAPACITY.div_ceil(32)];

const NO_LEAF: u16 = u16::MAX;

/// Exact ordered inputs to tree construction. Identity, material and pose
/// are read from the live slice by each query, never from this snapshot.
enum SpatialInput {
    Excluded,
    Missing,
    Bound { bits: [u32; 4], leaf: u16 },
}

impl SpatialInput {
    fn from_root(root: &DirectionalRoot) -> Self {
        if !root.is_point_static_candidate() {
            Self::Excluded
        } else if let Some(bound) = root.world_bound {
            Self::Bound {
                bits: bound.map(f32::to_bits),
                leaf: NO_LEAF,
            }
        } else {
            Self::Missing
        }
    }
}

/// Post-Deferred spatial ownership for immutable local-light casters.
///
/// Nodes and leaves contain only indices into the current transaction's root
/// slice. Refits preserve the full build order. No engine pointer
/// crosses a common-shadow boundary. Invalid or missing bounds live
/// in a conservative tail visited by every light. Building and querying reuse
/// fixed-capacity vectors and never allocate in the render transaction.
#[derive(Default)]
pub(in crate::effects::shadows) struct PointStaticSpatialIndex {
    nodes: Vec<PointSpatialNode>,
    indices: Vec<u16>,
    unbounded_start: usize,
    root_count: usize,
    centers: CenterBounds,
    inputs: Vec<SpatialInput>,
    #[cfg(test)]
    pub(super) sort_items: usize,
    #[cfg(test)]
    pub(super) refit_visits: usize,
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
    parent: u16,
}

impl PointSpatialNode {
    fn leaf_range(&self) -> std::ops::Range<usize> {
        let start = self.first as usize;
        start..start + (self.second & !POINT_SPATIAL_LEAF_BIT) as usize
    }
}

impl PointStaticSpatialIndex {
    /// Allocate the complete bounded index outside the per-frame path.
    pub(in crate::effects::shadows) fn with_capacity() -> Self {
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
            centers: CenterBounds::default(),
            inputs,
            #[cfg(test)]
            sort_items: 0,
            #[cfg(test)]
            refit_visits: 0,
            candidates,
            ranges: std::array::from_fn(|_| None),
        }
    }

    /// Refresh from the root slice borrowed by this shadow transaction.
    ///
    /// `false` leaves an empty index and tells the caller to retain the
    /// exhaustive correctness path. It can occur only when the bounded native
    /// inventory exceeds its proven cache or internal node capacity.
    pub(in crate::effects::shadows) fn rebuild(&mut self, roots: &[DirectionalRoot]) -> bool {
        // The tree is a function of ordered bounds and membership alone.
        // Per-light results also depend on the projection and live root data.
        self.candidates.clear();
        self.ranges.fill(None);
        if self.root_count == roots.len() && self.inputs.len() == roots.len() && self.refit(roots) {
            return true;
        }
        // A rejected refit may have touched the old snapshot. Discard it
        // before any fallible work or return to the exhaustive path.
        self.inputs.clear();
        self.nodes.clear();
        self.indices.clear();
        self.unbounded_start = 0;
        self.root_count = 0;
        if roots.len() > self.indices.capacity() {
            return false;
        }

        if self.inputs.capacity() >= roots.len() {
            self.inputs
                .extend(roots.iter().map(SpatialInput::from_root));
        }
        self.centers = CenterBounds::default();
        // Skip the second root scan when every eligible root is already
        // in the bounded prefix.
        let mut has_unbounded = false;
        for (index, root) in roots.iter().enumerate() {
            if !root.is_point_static_candidate() {
                continue;
            }
            if let Some(bound) = root.world_bound.filter(|b| valid_spatial_bound(*b)) {
                self.centers.include(bound);
                self.indices.push(index as u16);
            } else {
                has_unbounded = true;
            }
        }

        let bounded_len = self.indices.len();
        if bounded_len != 0 {
            let sort_axis = self.centers.widest_axis();
            #[cfg(test)]
            {
                self.sort_items += bounded_len;
            }
            self.indices[..bounded_len].sort_unstable_by(|left, right| {
                let left = bounded_root(roots, *left)[sort_axis];
                let right = bounded_root(roots, *right)[sort_axis];
                left.partial_cmp(&right).unwrap_or(Ordering::Equal)
            });
            if self.build_node(roots, 0, bounded_len, 0).is_none() {
                self.inputs.clear();
                self.nodes.clear();
                self.indices.clear();
                return false;
            }
        }

        self.unbounded_start = self.indices.len();
        if has_unbounded {
            for (index, root) in roots.iter().enumerate() {
                if root.is_point_static_candidate()
                    && root
                        .world_bound
                        .is_none_or(|bound| !valid_spatial_bound(bound))
                {
                    self.indices.push(index as u16);
                }
            }
        }
        self.root_count = roots.len();
        true
    }

    #[cfg(test)]
    pub(super) fn capacities(&self) -> (usize, usize) {
        (self.indices.capacity(), self.nodes.capacity())
    }

    // Keep the common, contiguous equality scan independent of the larger
    // refit routine. Only changed roots need any tree or neighbor accesses.
    #[inline(never)]
    fn first_change(&self, roots: &[DirectionalRoot], start: usize) -> Option<usize> {
        for (offset, (root, saved)) in roots[start..].iter().zip(&self.inputs[start..]).enumerate()
        {
            let matches = match saved {
                SpatialInput::Excluded => !root.is_point_static_candidate(),
                SpatialInput::Missing => {
                    root.is_point_static_candidate() && root.world_bound.is_none()
                }
                SpatialInput::Bound { bits, .. } => {
                    root.is_point_static_candidate()
                        && root
                            .world_bound
                            .is_some_and(|bound| bound.map(f32::to_bits) == *bits)
                }
            };
            if !matches {
                return Some(start + offset);
            }
        }
        None
    }

    /// Check exact ordered membership and mark only the leaves that moved.
    /// Unchanged invalid bounds keep their conservative tail position.
    fn refit(&mut self, roots: &[DirectionalRoot]) -> bool {
        let Some(mut index) = self.first_change(roots, 0) else {
            return true;
        };
        let mut dirty = [0; POINT_SPATIAL_NODE_CAPACITY.div_ceil(32)];
        let axis = self.centers.widest_axis();
        let mut centers = self.centers;
        let mut shrank = false;
        loop {
            let SpatialInput::Bound { bits, leaf } = self.inputs[index] else {
                return false;
            };
            let root = &roots[index];
            let Some(bound) = root.world_bound else {
                return false;
            };
            if leaf == NO_LEAF || !root.is_point_static_candidate() || !valid_spatial_bound(bound) {
                return false;
            }
            let leaf = leaf as usize;
            let previous = bits.map(f32::from_bits);
            if previous[axis] != bound[axis] && !self.keeps_order(roots, index, leaf, axis) {
                return false;
            }
            shrank |= self.centers.lost_extreme(previous, bound);
            centers.include(bound);
            dirty[leaf / 32] |= 1 << (leaf % 32);
            let Some(next) = self.first_change(roots, index + 1) else {
                break;
            };
            index = next;
        }
        // The old extremum may have been unique. Only then do we need a
        // second pass over centers to prove the full build's axis choice.
        if shrank {
            centers = CenterBounds::default();
            for &index in &self.indices[..self.unbounded_start] {
                centers.include(bounded_root(roots, index));
            }
        }
        if centers.widest_axis() != axis {
            return false;
        }
        self.centers = centers;
        self.refit_nodes(roots, &mut dirty)
    }

    // Preserve every adjacent comparison, including ties, so an unstable
    // full sort would produce exactly the same order. Read both neighbors
    // from the old snapshot until all moving keys have passed this check.
    fn keeps_order(
        &self,
        roots: &[DirectionalRoot],
        index: usize,
        leaf: usize,
        axis: usize,
    ) -> bool {
        let range = self.nodes[leaf].leaf_range();
        let Some(offset) = self.indices[range.clone()]
            .iter()
            .position(|&i| i as usize == index)
        else {
            return false;
        };
        let rank = range.start + offset;
        let bounded = &self.indices[..self.unbounded_start];
        // The neighbor can occur later in the input scan and may already
        // have lost its bound. It is only known to be in the previous tree.
        let keys = |i: u16| {
            let i = i as usize;
            let SpatialInput::Bound { bits, .. } = self.inputs[i] else {
                return None;
            };
            Some((f32::from_bits(bits[axis]), roots[i].world_bound?[axis]))
        };
        bounded[rank.saturating_sub(1)..(rank + 2).min(bounded.len())]
            .windows(2)
            .all(|pair| match (keys(pair[0]), keys(pair[1])) {
                (Some((a, x)), Some((b, y))) => a.partial_cmp(&b) == x.partial_cmp(&y),
                _ => false,
            })
    }

    fn refit_nodes(&mut self, roots: &[DirectionalRoot], dirty: &mut DirtyNodes) -> bool {
        for word in (0..self.nodes.len().div_ceil(32)).rev() {
            // A parent can share this word, so reload after each update.
            while dirty[word] != 0 {
                let bit = 31 - dirty[word].leading_zeros();
                dirty[word] &= !(1 << bit);
                let i = word * 32 + bit as usize;
                #[cfg(test)]
                {
                    self.refit_visits += 1;
                }
                let node = self.nodes[i];
                let (minimum, maximum) = if node.second & POINT_SPATIAL_LEAF_BIT != 0 {
                    let indices = &self.indices[node.leaf_range()];
                    let Some(bounds) = spatial_range_bounds(roots, indices) else {
                        return false;
                    };
                    for &index in indices {
                        let SpatialInput::Bound { bits, .. } = &mut self.inputs[index as usize]
                        else {
                            return false;
                        };
                        *bits = bounded_root(roots, index).map(f32::to_bits);
                    }
                    bounds
                } else {
                    self.child_bounds(node.first, node.second)
                };
                self.nodes[i].minimum = minimum;
                self.nodes[i].maximum = maximum;
                if i != 0 {
                    let parent = node.parent as usize;
                    dirty[parent / 32] |= 1 << (parent % 32);
                }
            }
        }
        true
    }

    fn child_bounds(&self, left: u16, right: u16) -> ([f32; 3], [f32; 3]) {
        let left = self.nodes[left as usize];
        let right = self.nodes[right as usize];
        (
            std::array::from_fn(|i| left.minimum[i].min(right.minimum[i])),
            std::array::from_fn(|i| left.maximum[i].max(right.maximum[i])),
        )
    }

    fn build_node(
        &mut self,
        roots: &[DirectionalRoot],
        start: usize,
        end: usize,
        parent: u16,
    ) -> Option<u16> {
        if start >= end || self.nodes.len() == self.nodes.capacity() {
            return None;
        }
        let node_index = self.nodes.len();
        self.nodes.push(PointSpatialNode::default());
        let count = end - start;
        let node = if count <= POINT_SPATIAL_LEAF_CAPACITY {
            let (minimum, maximum) = spatial_range_bounds(roots, &self.indices[start..end])?;
            // The optional snapshot may be absent under memory pressure.
            if !self.inputs.is_empty() {
                for &index in &self.indices[start..end] {
                    if let SpatialInput::Bound { leaf, .. } = &mut self.inputs[index as usize] {
                        *leaf = node_index as u16;
                    }
                }
            }
            PointSpatialNode {
                minimum,
                maximum,
                parent,
                first: start as u16,
                second: POINT_SPATIAL_LEAF_BIT | count as u16,
            }
        } else {
            let middle = start + count / 2;
            let left = self.build_node(roots, start, middle, node_index as u16)?;
            let right = self.build_node(roots, middle, end, node_index as u16)?;
            let (minimum, maximum) = self.child_bounds(left, right);
            PointSpatialNode {
                minimum,
                maximum,
                parent,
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
    pub(in crate::effects::shadows) fn collect_face_masks_for_light(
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
    pub(in crate::effects::shadows) fn signatures_for_light(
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
    pub(in crate::effects::shadows) fn caster_indices(&self, source: usize) -> Option<&[u16]> {
        self.candidates.get(self.ranges.get(source)?.clone()?)
    }

    #[cfg(test)]
    pub(super) fn collect_face_masks_for_light_with_observer(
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
    pub(in crate::effects::shadows) fn try_visit_light_candidates<E>(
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
                if root.is_point_static_candidate() {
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
            for root_index in self.indices[node.leaf_range()].iter().copied() {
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

// Only bounded indices from the same immutable slice reach this helper.
fn bounded_root(roots: &[DirectionalRoot], index: u16) -> [f32; 4] {
    roots[index as usize]
        .world_bound
        .expect("bounded spatial root")
}

#[derive(Clone, Copy)]
struct CenterBounds {
    minimum: [f32; 3],
    maximum: [f32; 3],
}

impl Default for CenterBounds {
    fn default() -> Self {
        Self {
            minimum: [f32::INFINITY; 3],
            maximum: [f32::NEG_INFINITY; 3],
        }
    }
}

impl CenterBounds {
    fn include(&mut self, bound: [f32; 4]) {
        for axis in 0..3 {
            self.minimum[axis] = self.minimum[axis].min(bound[axis]);
            self.maximum[axis] = self.maximum[axis].max(bound[axis]);
        }
    }

    fn lost_extreme(&self, old: [f32; 4], new: [f32; 4]) -> bool {
        (0..3).any(|i| {
            (old[i] == self.minimum[i] && new[i] > old[i])
                || (old[i] == self.maximum[i] && new[i] < old[i])
        })
    }

    fn widest_axis(&self) -> usize {
        let extent = |i: usize| self.maximum[i] - self.minimum[i];
        (1..3).fold(0, |largest, i| {
            if extent(i) > extent(largest) {
                i
            } else {
                largest
            }
        })
    }
}

pub(super) fn valid_spatial_bound(bound: [f32; 4]) -> bool {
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
        // A build admits only valid bounds. A refit checks each changed
        // bound before visiting any leaf and leaves all other bits intact.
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
