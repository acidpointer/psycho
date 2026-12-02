//! Bound receiver work by visible point-light batches and conservative screen rectangles.

use super::*;

/// Inclusive-exclusive pixel bounds for one conservative local-light draw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) struct LightScissorRect {
    /// Leftmost affected pixel.
    pub(in crate::effects::shadows) left: u32,
    /// Topmost affected pixel.
    pub(in crate::effects::shadows) top: u32,
    /// One past the rightmost affected pixel.
    pub(in crate::effects::shadows) right: u32,
    /// One past the bottommost affected pixel.
    pub(in crate::effects::shadows) bottom: u32,
}

impl LightScissorRect {
    /// Number of fragments in the conservative rectangle.
    pub(in crate::effects::shadows) const fn pixels(self) -> u64 {
        (self.right - self.left) as u64 * (self.bottom - self.top) as u64
    }

    fn union(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }
}

/// Maximum complete point-shadow cubes evaluated with one depth sampler.
///
/// Pixel shader model three exposes sixteen samplers. Scene depth occupies s0;
/// the twelve bounded point-light cubes occupy s1-s12. Immutable transport is
/// consumed only while producing those cubes because a low-resolution static
/// depth sample cannot reliably classify the surface which produced it.
pub(in crate::effects::shadows) const POINT_CONSUMER_BATCH_SIZE: usize = NVR_POINT_LIGHT_COUNT;

/// One coverage-bounded point-light consumer draw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) struct PointConsumerDraw {
    /// Source cube/light indices packed into shader slots zero through count.
    pub(in crate::effects::shadows) indices: [u8; POINT_CONSUMER_BATCH_SIZE],
    /// Number of populated shader slots.
    pub(in crate::effects::shadows) count: u8,
    /// Conservative union of every populated light sphere.
    pub(in crate::effects::shadows) scissor: LightScissorRect,
}

impl PointConsumerDraw {
    const EMPTY: Self = Self {
        indices: [0; POINT_CONSUMER_BATCH_SIZE],
        count: 0,
        scissor: LightScissorRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
    };
}

/// Fixed-capacity point-light draw schedule with no render-thread allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) struct PointConsumerPlan {
    draws: [PointConsumerDraw; POINT_LIGHT_CAPACITY],
    pub(super) len: usize,
}

impl PointConsumerPlan {
    /// Whether no visible local-light receiver region requires a draw.
    pub(in crate::effects::shadows) const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Number of scissored accumulation draws in this schedule.
    pub(in crate::effects::shadows) const fn draw_count(self) -> usize {
        self.len
    }

    /// Scheduled draws in submission order.
    pub(in crate::effects::shadows) fn draws(self) -> impl Iterator<Item = PointConsumerDraw> {
        self.draws.into_iter().take(self.len)
    }

    /// Total scheduled scissor fragments before shader early-outs.
    pub(in crate::effects::shadows) fn fragment_count(self) -> u64 {
        self.draws().map(|draw| draw.scissor.pixels()).sum()
    }

    /// Use separate quads only when their total raster footprint, counting
    /// overlaps, is smaller than the common bounding rectangle.
    pub(in crate::effects::shadows) fn sparse_composition(self, bounds: LightScissorRect) -> bool {
        self.len > 1 && self.fragment_count() < bounds.pixels()
    }

    /// Conservative union of all receiver pixels written this frame.
    pub(in crate::effects::shadows) fn coverage(self) -> Option<LightScissorRect> {
        self.draws()
            .map(|draw| draw.scissor)
            .reduce(LightScissorRect::union)
    }
}

/// Visible shadow work admitted to one pre-alpha consumer transaction.
///
/// Point-light selection is intentionally view-invariant so turning the camera
/// cannot replace complete cube maps. Consumer admission is different: a
/// point-only frame whose selected spheres have no screen coverage cannot
/// modify scene color and must stop before depth acquisition, target creation,
/// or D3D state capture. Directional work remains admitted independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) struct ShadowConsumerWorkPlan {
    pub(super) directional: bool,
    points: PointConsumerPlan,
}

/// Resolution-aware pixel and draw transcript for one consumer plan.
///
/// These values describe production scheduling, not measured GPU time. They
/// intentionally exclude shadow-map generation and shader early-outs so tests
/// can lock pass topology without pretending a fragment count is an FPS
/// result.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::effects::shadows) struct ShadowConsumerWorkMetrics {
    /// Scissored point-accumulation draws.
    pub(in crate::effects::shadows) point_draws: usize,
    /// Point-accumulation pixels before shader early-outs.
    pub(in crate::effects::shadows) point_fragments: u64,
    /// Full-resolution contact-generation pixels.
    pub(in crate::effects::shadows) contact_fragments: u64,
    /// Mandatory source-owned composition pixels.
    pub(in crate::effects::shadows) composite_fragments: u64,
}

impl ShadowConsumerWorkMetrics {
    /// Total scheduled consumer fragments across all passes.
    pub(in crate::effects::shadows) const fn total_fragments(self) -> u64 {
        self.point_fragments + self.contact_fragments + self.composite_fragments
    }
}

impl ShadowConsumerWorkPlan {
    /// Build a visible consumer plan, returning `None` for a provable no-op.
    pub(in crate::effects::shadows) const fn new(
        directional: bool,
        points: PointConsumerPlan,
    ) -> Option<Self> {
        if !directional && points.is_empty() {
            None
        } else {
            Some(Self {
                directional,
                points,
            })
        }
    }

    /// Whether at least one visible point-light receiver region is scheduled.
    pub(in crate::effects::shadows) const fn has_point_work(self) -> bool {
        !self.points.is_empty()
    }

    /// Return the fixed-capacity point-light draw schedule.
    pub(in crate::effects::shadows) const fn points(self) -> PointConsumerPlan {
        self.points
    }

    /// Whether this transaction includes directional shadow composition.
    pub(in crate::effects::shadows) const fn has_directional_work(self) -> bool {
        self.directional
    }

    /// Quantify the current production passes at one output resolution.
    pub(in crate::effects::shadows) fn metrics(
        self,
        width: u32,
        height: u32,
        contact_enabled: bool,
    ) -> ShadowConsumerWorkMetrics {
        let pixels = u64::from(width) * u64::from(height);
        ShadowConsumerWorkMetrics {
            point_draws: self.points.draw_count(),
            point_fragments: self.points.fragment_count(),
            contact_fragments: if self.directional && contact_enabled {
                pixels
            } else {
                0
            },
            composite_fragments: if self.directional {
                pixels
            } else {
                self.points.coverage().map_or(0, |bounds| {
                    if self.points.sparse_composition(bounds) {
                        self.points.fragment_count()
                    } else {
                        bounds.pixels()
                    }
                })
            },
        }
    }
}

/// Batch overlapping point lights while keeping separated lights scissored.
///
/// Each draw reconstructs its receiver directly from scene depth and then uses
/// the remaining samplers for up to twelve complete point-shadow cubes. A batch is
/// profitable only when saved receiver reconstruction exceeds the extra
/// per-light work over the union. Area alone is insufficient: two adjacent
/// disjoint lights have `union == sum`, yet batching makes every covered pixel
/// evaluate both lights. The conservative model rounds the compiled receiver
/// and per-light costs upward so uncertain unions split instead of overshading.
pub(in crate::effects::shadows) fn point_consumer_plan<const N: usize>(
    scissors: [Option<LightScissorRect>; N],
    count: usize,
) -> PointConsumerPlan {
    let mut plan = PointConsumerPlan {
        draws: [PointConsumerDraw::EMPTY; POINT_LIGHT_CAPACITY],
        len: 0,
    };
    let count = count.min(N).min(POINT_LIGHT_CAPACITY);
    let mut visible = [u8::MAX; POINT_LIGHT_CAPACITY];
    let mut visible_len = 0;
    for index in 0..count {
        if scissors[index].is_some() {
            visible[visible_len] = index as u8;
            visible_len += 1;
        }
    }
    // Nearest-light order is ideal for cube ownership but unrelated to screen
    // overlap. A tiny fixed-array insertion sort groups spatial neighbors so
    // two independent clusters can each share receiver reconstruction without
    // turning the empty rectangle between them into shader work.
    for index in 1..visible_len {
        let value = visible[index];
        let rectangle = scissors[value as usize].expect("visible light");
        let key = (
            u64::from(rectangle.left) + u64::from(rectangle.right),
            u64::from(rectangle.top) + u64::from(rectangle.bottom),
        );
        let mut insertion = index;
        while insertion > 0 {
            let previous = scissors[visible[insertion - 1] as usize].expect("visible light");
            let previous_key = (
                u64::from(previous.left) + u64::from(previous.right),
                u64::from(previous.top) + u64::from(previous.bottom),
            );
            if previous_key <= key {
                break;
            }
            visible[insertion] = visible[insertion - 1];
            insertion -= 1;
        }
        visible[insertion] = value;
    }

    const RECEIVER_WORK: u64 = 256;
    const PER_LIGHT_WORK: u64 = 130;
    let work = |rectangle: LightScissorRect, lights: u8| {
        rectangle.pixels() * (RECEIVER_WORK + PER_LIGHT_WORK * u64::from(lights))
    };
    let mut current = PointConsumerDraw::EMPTY;
    for source in visible.into_iter().take(visible_len) {
        let rectangle = scissors[source as usize].expect("visible light");
        if current.count == 0 {
            current.indices[0] = source;
            current.count = 1;
            current.scissor = rectangle;
            continue;
        }
        let combined_scissor = current.scissor.union(rectangle);
        let combined_count = current.count + 1;
        let combined_work = work(combined_scissor, combined_count);
        let separate_work = work(current.scissor, current.count) + work(rectangle, 1);
        if usize::from(combined_count) <= POINT_CONSUMER_BATCH_SIZE
            && combined_work <= separate_work
        {
            current.indices[current.count as usize] = source;
            current.count = combined_count;
            current.scissor = combined_scissor;
        } else {
            plan.draws[plan.len] = current;
            plan.len += 1;
            current = PointConsumerDraw::EMPTY;
            current.indices[0] = source;
            current.count = 1;
            current.scissor = rectangle;
        }
    }
    if current.count != 0 {
        plan.draws[plan.len] = current;
        plan.len += 1;
    }
    plan
}

/// Project a view-space point-light sphere into a conservative screen scissor.
///
/// The tangent slopes are the exact perspective extrema of a circle in the
/// `(axis, depth)` plane. A sphere intersecting the eye/near plane returns the
/// full screen because no smaller rectangle is conservative. Completely
/// off-screen spheres return `None`, avoiding both the draw and its depth
/// reconstruction work.
pub(in crate::effects::shadows) fn point_light_scissor(
    view_position: [f32; 3],
    radius: f32,
    frustum: [f32; 4],
    width: u32,
    height: u32,
) -> Option<LightScissorRect> {
    if width == 0
        || height == 0
        || !view_position.into_iter().all(f32::is_finite)
        || !radius.is_finite()
        || radius <= 0.0
        || !frustum.into_iter().all(f32::is_finite)
        || frustum[1] <= frustum[0]
        || frustum[2] <= frustum[3]
    {
        return None;
    }
    let [x, y, z] = view_position;
    if z + radius <= 0.0 {
        return None;
    }
    if z <= radius {
        return Some(LightScissorRect {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        });
    }

    let tangent_slopes = |axis: f32| -> Option<[f32; 2]> {
        let denominator = z * z - radius * radius;
        let radical = (axis * axis + z * z - radius * radius).max(0.0).sqrt();
        let first = (axis * z - radius * radical) / denominator;
        let second = (axis * z + radius * radical) / denominator;
        (first.is_finite() && second.is_finite()).then_some([first.min(second), first.max(second)])
    };
    let horizontal = tangent_slopes(x)?;
    let vertical = tangent_slopes(y)?;
    let uv_left = (horizontal[0] - frustum[0]) / (frustum[1] - frustum[0]);
    let uv_right = (horizontal[1] - frustum[0]) / (frustum[1] - frustum[0]);
    // Screen V grows downward while view-space Y grows toward frustum top.
    let uv_top = (frustum[2] - vertical[1]) / (frustum[2] - frustum[3]);
    let uv_bottom = (frustum[2] - vertical[0]) / (frustum[2] - frustum[3]);
    if uv_right <= 0.0 || uv_left >= 1.0 || uv_bottom <= 0.0 || uv_top >= 1.0 {
        return None;
    }
    // Two pixels cover raster-center rules, half-texel convention, and the
    // normal reconstruction's immediate depth neighbors at the sphere edge.
    let to_min = |uv: f32, extent: u32| ((uv * extent as f32).floor() as i64 - 2).max(0) as u32;
    let to_max = |uv: f32, extent: u32| {
        ((uv * extent as f32).ceil() as i64 + 2).clamp(0, i64::from(extent)) as u32
    };
    let rectangle = LightScissorRect {
        left: to_min(uv_left, width),
        top: to_min(uv_top, height),
        right: to_max(uv_right, width),
        bottom: to_max(uv_bottom, height),
    };
    (rectangle.left < rectangle.right && rectangle.top < rectangle.bottom).then_some(rectangle)
}
