//! Plan directional atlas updates and account for shadow producer transactions and memory.

use super::*;

/// Largest directional strip accepted by the scrolling producer.
///
/// A larger displacement is deliberately classified as a rebuild. This
/// bounds both the temporary multisample surfaces and the amount of geometry
/// that one translation can submit while preserving every 2048-square texel.
pub(in crate::effects::shadows) const MAX_CLIPMAP_STRIP_WIDTH: u32 = 64;

/// Presentations that rasterize one quality-only directional rebuild.
///
/// A complete cascade rasterizes terrain and every static caster into a
/// 2048-square, four-sample A16B16G16R16F target, then resolves and copies it.
/// That single-presentation cost is the periodic "Shadow maps" spike seen while
/// the sun drifts. A quality refresh replaces a map that still covers every
/// receiver, so it may be generated over several presentations: each step
/// rasterizes one scissored band and a final step resolves and publishes.
pub(in crate::effects::shadows) const DIRECTIONAL_REBUILD_BANDS: u32 = 4;

/// Return the scissor band rasterized by one step of a sliced rebuild.
///
/// Bands are full-width row ranges that partition the map exactly. `None`
/// means every band is complete and the step resolves and publishes the map.
pub(in crate::effects::shadows) const fn directional_rebuild_band(
    completed_bands: u32,
    resolution: u32,
) -> Option<ClipmapRect> {
    if completed_bands >= DIRECTIONAL_REBUILD_BANDS
        || resolution == 0
        || resolution % DIRECTIONAL_REBUILD_BANDS != 0
    {
        return None;
    }
    let height = resolution / DIRECTIONAL_REBUILD_BANDS;
    Some(ClipmapRect {
        left: 0,
        top: completed_bands * height,
        right: resolution,
        bottom: (completed_bands + 1) * height,
    })
}

/// Inclusive-exclusive texel rectangle in one directional cascade.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::effects::shadows) struct ClipmapRect {
    /// Leftmost owned texel.
    pub(in crate::effects::shadows) left: u32,
    /// Topmost owned texel.
    pub(in crate::effects::shadows) top: u32,
    /// One past the rightmost owned texel.
    pub(in crate::effects::shadows) right: u32,
    /// One past the bottommost owned texel.
    pub(in crate::effects::shadows) bottom: u32,
}

impl ClipmapRect {
    /// Width in texels.
    pub(in crate::effects::shadows) const fn width(self) -> u32 {
        self.right - self.left
    }

    /// Height in texels.
    pub(in crate::effects::shadows) const fn height(self) -> u32 {
        self.bottom - self.top
    }

    /// Number of owned texels.
    pub(in crate::effects::shadows) const fn area(self) -> u64 {
        self.width() as u64 * self.height() as u64
    }

    /// Smallest rectangle containing both rectangles.
    pub(in crate::effects::shadows) fn union(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }
}

/// Rectangles retained before a patch region collapses to their bounds.
const MAX_DIRECTIONAL_PATCH_RECTS: usize = 8;

/// Strip-sized tiles one patch may rasterize before a full rebuild is cheaper.
///
/// Every tile walks the cascade's root list against its cropped frustum, so
/// the bound limits CPU submission work as the area bound limits fill.
const MAX_DIRECTIONAL_PATCH_TILES: u32 = 16;

/// Texels of one retained cascade whose static casters changed.
///
/// A changed caster can write only inside its old and new light-space
/// footprints. Re-rasterizing every current caster inside those rectangles
/// therefore reproduces the complete map there, while every other texel
/// already holds complete-map content. Overlapping or touching rectangles
/// merge; once the fixed capacity is reached the region collapses to one
/// bounding rectangle, which is a superset and so remains exact.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::effects::shadows) struct DirectionalPatchRegion {
    rects: [ClipmapRect; MAX_DIRECTIONAL_PATCH_RECTS],
    len: u8,
}

impl DirectionalPatchRegion {
    /// Add one rectangle that must be regenerated.
    pub(in crate::effects::shadows) fn add(&mut self, rect: ClipmapRect) {
        if rect.left >= rect.right || rect.top >= rect.bottom {
            return;
        }
        let mut merged = rect;
        let mut index = 0;
        while index < self.len as usize {
            let other = self.rects[index];
            if merged.left <= other.right
                && other.left <= merged.right
                && merged.top <= other.bottom
                && other.top <= merged.bottom
            {
                merged = merged.union(other);
                self.len -= 1;
                self.rects[index] = self.rects[self.len as usize];
                // A grown rectangle can now touch one already visited.
                index = 0;
            } else {
                index += 1;
            }
        }
        if self.len as usize == MAX_DIRECTIONAL_PATCH_RECTS {
            for other in &self.rects {
                merged = merged.union(*other);
            }
            self.len = 0;
        }
        self.rects[self.len as usize] = merged;
        self.len += 1;
    }

    /// Disjoint rectangles to regenerate.
    pub(in crate::effects::shadows) fn rects(&self) -> &[ClipmapRect] {
        &self.rects[..self.len as usize]
    }

    /// Smallest rectangle containing every patch rectangle.
    pub(in crate::effects::shadows) fn bounds(&self) -> ClipmapRect {
        self.rects()
            .iter()
            .copied()
            .reduce(ClipmapRect::union)
            .unwrap_or_default()
    }

    /// Whether no texel needs regeneration.
    pub(in crate::effects::shadows) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Restrict every rectangle to rows above `bottom`.
    pub(in crate::effects::shadows) fn above(self, bottom: u32) -> Self {
        let mut region = Self::default();
        for rect in self.rects() {
            region.add(ClipmapRect {
                bottom: rect.bottom.min(bottom),
                ..*rect
            });
        }
        region
    }

    /// Strip tiles needed when each rectangle uses its cheaper strip axis.
    pub(in crate::effects::shadows) fn tile_count(&self, strip_width: u32) -> u32 {
        if strip_width == 0 {
            return u32::MAX;
        }
        self.rects()
            .iter()
            .map(|rect| {
                rect.width()
                    .div_ceil(strip_width)
                    .min(rect.height().div_ceil(strip_width))
            })
            .fold(0_u32, u32::saturating_add)
    }

    /// Whether patching costs clearly less than a complete rebuild.
    ///
    /// A patch rasterizes at most a quarter of the map's texels and walks the
    /// root list at most [`MAX_DIRECTIONAL_PATCH_TILES`] times; a complete
    /// rebuild rasterizes every texel and walks the list once.
    pub(in crate::effects::shadows) fn is_economical(
        &self,
        resolution: u32,
        strip_width: u32,
    ) -> bool {
        let area = self
            .rects()
            .iter()
            .copied()
            .map(ClipmapRect::area)
            .sum::<u64>();
        !self.is_empty()
            && area.saturating_mul(4) <= u64::from(resolution) * u64::from(resolution)
            && self.tile_count(strip_width) <= MAX_DIRECTIONAL_PATCH_TILES
    }
}

/// Exact overlap and exposed bands for one translated directional map.
///
/// The old atlas rectangle is first copied from [`Self::source_overlap`] to
/// [`Self::destination_overlap`] in an unpublished scratch texture. The
/// disjoint [`Self::exposed`] rectangles are then rendered into that scratch
/// image. Only the complete scratch image may replace the public atlas slot,
/// so a failed strip draw can never leave a twice-scrolled live cascade.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) struct ClipmapScroll {
    source_overlap: ClipmapRect,
    destination_overlap: ClipmapRect,
    exposed: [ClipmapRect; 2],
    exposed_len: u8,
}

impl ClipmapScroll {
    /// Source rectangle retained from the old cascade.
    pub(in crate::effects::shadows) const fn source_overlap(self) -> ClipmapRect {
        self.source_overlap
    }

    /// Destination rectangle receiving the retained overlap.
    pub(in crate::effects::shadows) const fn overlap(self) -> ClipmapRect {
        self.destination_overlap
    }

    /// Disjoint destination bands which must be regenerated.
    pub(in crate::effects::shadows) fn exposed(&self) -> &[ClipmapRect] {
        &self.exposed[..self.exposed_len as usize]
    }

    /// Number of disjoint exposed bands.
    pub(in crate::effects::shadows) const fn exposed_len(self) -> usize {
        self.exposed_len as usize
    }

    /// Total texels submitted by the strip producer.
    pub(in crate::effects::shadows) fn exposed_area(self) -> u64 {
        self.exposed().iter().copied().map(ClipmapRect::area).sum()
    }
}

/// Producer action for one persistent directional cascade.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) enum ShadowMapUpdate {
    /// Reuse the complete published map without touching D3D.
    Reuse,
    /// Preserve exact overlap and render only newly exposed bands.
    Scroll(ClipmapScroll),
    /// Produce the complete map into scratch and atomically publish it.
    Rebuild,
}

impl ShadowMapUpdate {
    /// Classify an integer-texel translation for the bounded strip producer.
    pub(in crate::effects::shadows) fn scroll(
        delta_x: i32,
        delta_y: i32,
        resolution: u32,
    ) -> Option<Self> {
        if resolution == 0 {
            return None;
        }
        if delta_x == 0 && delta_y == 0 {
            return Some(Self::Reuse);
        }
        let maximum = MAX_CLIPMAP_STRIP_WIDTH as i32;
        if delta_x.abs() > maximum
            || delta_y.abs() > maximum
            || delta_x.unsigned_abs() >= resolution
            || delta_y.unsigned_abs() >= resolution
        {
            return Some(Self::Rebuild);
        }

        let destination_overlap = ClipmapRect {
            left: delta_x.max(0) as u32,
            top: delta_y.max(0) as u32,
            right: (resolution as i32 + delta_x.min(0)) as u32,
            bottom: (resolution as i32 + delta_y.min(0)) as u32,
        };
        let source_overlap = ClipmapRect {
            left: (destination_overlap.left as i32 - delta_x) as u32,
            top: (destination_overlap.top as i32 - delta_y) as u32,
            right: (destination_overlap.right as i32 - delta_x) as u32,
            bottom: (destination_overlap.bottom as i32 - delta_y) as u32,
        };

        // Horizontal owns the complete newly exposed rows. Vertical then
        // excludes those rows, making the bands disjoint at their corner.
        let horizontal = if delta_y > 0 {
            ClipmapRect {
                left: 0,
                top: 0,
                right: resolution,
                bottom: delta_y as u32,
            }
        } else if delta_y < 0 {
            ClipmapRect {
                left: 0,
                top: (resolution as i32 + delta_y) as u32,
                right: resolution,
                bottom: resolution,
            }
        } else {
            ClipmapRect::default()
        };
        let (vertical_top, vertical_bottom) = if delta_y > 0 {
            (delta_y as u32, resolution)
        } else if delta_y < 0 {
            (0, (resolution as i32 + delta_y) as u32)
        } else {
            (0, resolution)
        };
        let vertical = if delta_x > 0 {
            ClipmapRect {
                left: 0,
                top: vertical_top,
                right: delta_x as u32,
                bottom: vertical_bottom,
            }
        } else if delta_x < 0 {
            ClipmapRect {
                left: (resolution as i32 + delta_x) as u32,
                top: vertical_top,
                right: resolution,
                bottom: vertical_bottom,
            }
        } else {
            ClipmapRect::default()
        };
        let mut exposed = [ClipmapRect::default(); 2];
        let mut exposed_len = 0_u8;
        for rect in [horizontal, vertical] {
            if rect.area() != 0 {
                exposed[exposed_len as usize] = rect;
                exposed_len += 1;
            }
        }
        Some(Self::Scroll(ClipmapScroll {
            source_overlap,
            destination_overlap,
            exposed,
            exposed_len,
        }))
    }
}

/// Resolve two same-basis orthographic transforms to an integer atlas shift.
///
/// Both matrices must already consume positions in the same camera-relative
/// origin. A valid stable cascade differs only in its translation row; the Z
/// translation is intentionally ignored because scrolling retains the old
/// EVSM depth domain. Sub-texel or non-integral motion is rejected rather than
/// rounding the atlas to a transform that would sample between texel owners.
pub(in crate::effects::shadows) fn clipmap_texel_delta(
    retained: [[f32; 4]; 4],
    desired: [[f32; 4]; 4],
    resolution: u32,
) -> Option<[i32; 2]> {
    if resolution == 0
        || !retained.iter().flatten().all(|value| value.is_finite())
        || !desired.iter().flatten().all(|value| value.is_finite())
    {
        return None;
    }
    for row in 0..3 {
        for column in 0..4 {
            if (retained[row][column] - desired[row][column]).abs() > 1.0e-5 {
                return None;
            }
        }
    }
    if (retained[3][3] - desired[3][3]).abs() > 1.0e-5 {
        return None;
    }
    let half_resolution = resolution as f32 * 0.5;
    let raw = [
        (desired[3][0] - retained[3][0]) * half_resolution,
        -(desired[3][1] - retained[3][1]) * half_resolution,
    ];
    let mut delta = [0_i32; 2];
    for axis in 0..2 {
        let rounded = raw[axis].round();
        if !rounded.is_finite()
            || rounded < i32::MIN as f32
            || rounded > i32::MAX as f32
            || (raw[axis] - rounded).abs() > 0.02
        {
            return None;
        }
        delta[axis] = rounded as i32;
    }
    Some(delta)
}

/// Pure regression transcript for one shadow producer invocation.
///
/// Production performs the same decisions while validating native inputs and
/// immediately publishes a proven zero-work frame before D3D capture. This
/// compact model keeps operation and written-pixel budgets deterministic
/// across GPUs, Wine versions, and CI machines without pretending that test
/// metadata owns live engine pointers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) struct ShadowFramePlan {
    pub(super) directional: [ShadowMapUpdate; CASCADE_COUNT],
    point_faces: u32,
    actor_maps: u32,
}

impl ShadowFramePlan {
    /// Build one immutable producer transcript.
    pub(in crate::effects::shadows) const fn from_updates(
        directional: [ShadowMapUpdate; CASCADE_COUNT],
        point_faces: u32,
        actor_maps: u32,
    ) -> Self {
        Self {
            directional,
            point_faces,
            actor_maps,
        }
    }

    /// Whether any operation requires entering a D3D transaction.
    pub(in crate::effects::shadows) fn requires_d3d_transaction(self) -> bool {
        self.map_draw_count() != 0
    }

    /// Geometry-producing map draws in the transcript.
    pub(in crate::effects::shadows) fn map_draw_count(self) -> u32 {
        self.directional
            .into_iter()
            .map(|update| match update {
                ShadowMapUpdate::Reuse => 0,
                ShadowMapUpdate::Scroll(scroll) => scroll.exposed_len() as u32,
                ShadowMapUpdate::Rebuild => 1,
            })
            .sum::<u32>()
            + self.point_faces
            + self.actor_maps
    }

    /// Attachment clears required by the scheduled map draws.
    pub(in crate::effects::shadows) fn clear_count(self) -> u32 {
        self.map_draw_count()
    }

    /// Multisample resolves required by directional and actor work.
    pub(in crate::effects::shadows) fn resolve_count(self) -> u32 {
        self.directional
            .into_iter()
            .map(|update| match update {
                ShadowMapUpdate::Reuse => 0,
                ShadowMapUpdate::Scroll(scroll) => scroll.exposed_len() as u32,
                ShadowMapUpdate::Rebuild => 1,
            })
            .sum::<u32>()
            + self.actor_maps
    }

    /// Exact resource copies, including scratch assembly and publication.
    pub(in crate::effects::shadows) fn copy_count(self) -> u32 {
        self.directional
            .into_iter()
            .map(|update| match update {
                ShadowMapUpdate::Reuse => 0,
                ShadowMapUpdate::Scroll(scroll) => 2 + scroll.exposed_len() as u32,
                ShadowMapUpdate::Rebuild => 1,
            })
            .sum::<u32>()
            + self.point_faces
            + self.actor_maps
    }

    /// Sampler unbinds needed before a cube face becomes a render target.
    pub(in crate::effects::shadows) const fn sampler_unbind_count(self) -> u32 {
        if self.point_faces == 0 { 0 } else { 16 }
    }

    /// Directional color samples written by generation, excluding resolves.
    pub(in crate::effects::shadows) fn directional_written_pixels(self) -> u64 {
        self.directional
            .into_iter()
            .map(|update| match update {
                ShadowMapUpdate::Reuse => 0,
                ShadowMapUpdate::Scroll(scroll) => scroll.exposed_area(),
                ShadowMapUpdate::Rebuild => u64::from(NVR_CASCADE_RESOLUTION).pow(2),
            })
            .sum()
    }
}

/// Categories of D3D9 state touched by the producer transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub(in crate::effects::shadows) enum TransactionState {
    /// All active color attachments.
    RenderTargets = 1 << 0,
    /// Depth/stencil attachment.
    DepthStencil = 1 << 1,
    /// Complete viewport.
    Viewport = 1 << 2,
    /// Vertex and pixel shaders.
    Shaders = 1 << 3,
    /// Vertex declaration or fixed-function FVF.
    VertexDeclarationOrFvf = 1 << 4,
    /// Every mutated vertex stream.
    Streams = 1 << 5,
    /// Active index buffer.
    Indices = 1 << 6,
    /// Every mutated texture stage.
    Textures = 1 << 7,
    /// Every mutated sampler state.
    Samplers = 1 << 8,
    /// Blend, depth, cull, alpha, stencil, bias, and related states.
    RenderStates = 1 << 9,
    /// `NiSkinInstance` frame/mode stamps written by bone calculation.
    SkinCalculationCache = 1 << 10,
    /// CPU-side `NiDX9RenderState` values not captured by a D3D state block.
    EngineRendererCache = 1 << 11,
}

const COMPLETE_TRANSACTION_MASK: u16 = (1 << 12) - 1;

/// Scene-pair and restoration contract for a replacement producer.
#[derive(Clone, Copy, Debug)]
pub(in crate::effects::shadows) struct ProducerTransaction {
    restored: u16,
    /// Exactly one scene begins around all map production.
    pub(in crate::effects::shadows) begin_scene_calls: u8,
    /// A successful `BeginScene` is balanced exactly once.
    pub(in crate::effects::shadows) end_scene_calls_after_success: u8,
    /// Failed `BeginScene` must not be followed by invalid `EndScene`.
    pub(in crate::effects::shadows) end_scene_calls_after_begin_failure: u8,
}

impl ProducerTransaction {
    /// Return whether the transaction restores the requested state category.
    pub(in crate::effects::shadows) const fn restores(self, state: TransactionState) -> bool {
        self.restored & state as u16 != 0
    }

    pub(super) const fn complete() -> Self {
        Self {
            restored: COMPLETE_TRANSACTION_MASK,
            begin_scene_calls: 1,
            end_scene_calls_after_success: 1,
            end_scene_calls_after_begin_failure: 0,
        }
    }
}

/// Immutable quality and memory contract for all shadow resources.
#[derive(Clone, Copy, Debug)]
pub(in crate::effects::shadows) struct ProducerResourcePlan {
    /// Resolution of each of four persistent directional maps.
    pub(in crate::effects::shadows) cascade_resolution: u32,
    /// Number of directional maps.
    pub(in crate::effects::shadows) cascade_count: u32,
    /// Number of persistent shader-readable directional textures.
    ///
    /// These are the four-map atlas, static resolve, two strip resolves,
    /// packed near/middle actor map, and far actor map (also reused as the
    /// actor resolve scratch).
    pub(in crate::effects::shadows) directional_texture_count: u32,
    /// Width and height of the single-sample 2-by-2 consumer atlas.
    pub(in crate::effects::shadows) atlas_resolution: u32,
    /// Multisample count used by the reusable generation target.
    pub(in crate::effects::shadows) directional_samples: u32,
    /// EVSM4 channel count.
    pub(in crate::effects::shadows) directional_channels: u32,
    /// Bits per EVSM channel.
    pub(in crate::effects::shadows) directional_channel_bits: u32,
    /// True when the consumer uses four-moment exponential variance shadows.
    pub(in crate::effects::shadows) evsm4: bool,
    /// Coverage-aware actor depth channels (`depth * coverage`, `coverage`).
    pub(in crate::effects::shadows) actor_channels: u32,
    /// Coverage samples retained for actor silhouettes.
    pub(in crate::effects::shadows) actor_samples: u32,
    /// Width and height of the caster-fitted actor generation map.
    pub(in crate::effects::shadows) actor_resolution: u32,
    /// Bytes written by one complete actor generation target.
    pub(in crate::effects::shadows) actor_generation_bytes: u64,
    /// Maximum stable atlas taps used at one visible receiver.
    pub(in crate::effects::shadows) receiver_filter_samples: u32,
    /// Full-map draws required to merge an actor overlay into static moments.
    pub(in crate::effects::shadows) actor_overlay_fullscreen_merge_draws: u32,
    /// Produced/sampled point-shadow count.
    pub(in crate::effects::shadows) point_light_count: u32,
    /// Total cube textures: one published and one immutable-static cube per
    /// selected light. The latter removes static-scene traversal from actor
    /// animation updates without reducing cube resolution or update cadence.
    pub(in crate::effects::shadows) point_cube_texture_count: u32,
    /// Resolution of every cube face.
    pub(in crate::effects::shadows) point_cube_resolution: u32,
    /// Bytes owned by both point-cube families and their shared depth surface.
    pub(in crate::effects::shadows) point_resource_estimated_bytes: u64,
    /// Preferred G16R16F-actor peak bytes at the requested resolution.
    pub(in crate::effects::shadows) estimated_bytes: u64,
    /// Peak when a device requires the quality-equivalent four-channel actor
    /// target fallback because multisampled G16R16F is unavailable.
    pub(in crate::effects::shadows) fallback_estimated_bytes: u64,
    /// Peak bytes after both lazy location branches have been visited.
    ///
    /// Retaining both families prevents cell-transition allocation hitches.
    /// Both locations share one source-color copy and full-resolution RGBA
    /// local-total and local-deficit targets. Receiver geometry and
    /// directional EVSM evaluation are consumed directly in the source-owned
    /// compositor. Exterior contact adds one full-resolution G16R16F map for
    /// raw evidence and its same-frame depth-aware filter.
    pub(in crate::effects::shadows) combined_estimated_bytes: u64,
    /// Comparable lower bound for NVR's multisampled 4096 atlas path.
    pub(in crate::effects::shadows) nvr_equivalent_estimated_bytes: u64,
    /// Required complete D3D transaction.
    pub(in crate::effects::shadows) transaction: ProducerTransaction,
}

impl ProducerResourcePlan {
    /// Build the shipped dynamic-first plan for one active location branch.
    ///
    /// Point shadows retain the released 512-cube quality. Directional
    /// resource quality is represented by [`Self::for_settings`] only when the
    /// separate experimental sun gate is explicitly enabled.
    pub(in crate::effects::shadows) fn quality_default(
        scene: SceneKind,
        width: u32,
        height: u32,
    ) -> Option<Self> {
        Self::for_settings(ShadowSettings::default(), scene, width, height)
    }

    /// Build the exact lazy resource plan admitted by `settings` and `scene`.
    ///
    /// Keeping directional and point families explicit is a regression guard
    /// for the default-off sun contract: an exterior dynamic-only session must
    /// never allocate a cascade atlas or contact target merely because its cell
    /// is exterior.
    pub(in crate::effects::shadows) fn for_settings(
        settings: ShadowSettings,
        scene: SceneKind,
        width: u32,
        height: u32,
    ) -> Option<Self> {
        Self::for_settings_and_dynamic_quality(
            settings,
            crate::config::DynamicShadowQuality::default(),
            scene,
            width,
            height,
        )
    }

    /// Build a lazy resource plan for an explicit shared dynamic-shadow tier.
    ///
    /// Accepting the bounded configuration enum rather than a raw dimension
    /// keeps estimates aligned with the only resolutions the D3D owner can
    /// allocate. The selected tier applies identically to exterior and
    /// interior point branches and never changes directional resources.
    pub(in crate::effects::shadows) fn for_settings_and_dynamic_quality(
        settings: ShadowSettings,
        dynamic_quality: crate::config::DynamicShadowQuality,
        scene: SceneKind,
        width: u32,
        height: u32,
    ) -> Option<Self> {
        Self::for_point_capacity(
            settings,
            dynamic_quality,
            scene,
            width,
            height,
            NVR_POINT_LIGHT_COUNT,
        )
    }

    /// Estimate payload bytes for an explicit allocated or requested cube count.
    ///
    /// Counts through the production sixteen-light capacity are supported;
    /// larger counts or empty dimensions return `None`. Callers must supply
    /// retained allocation count for resident memory, or requested count for
    /// a proposed family. Selection count alone does not describe retained
    /// high-water allocations. Driver metadata and replacement overlap are
    /// excluded. Legacy helpers retain their twelve-light comparison profile.
    pub(in crate::effects::shadows) fn for_point_capacity(
        settings: ShadowSettings,
        dynamic_quality: crate::config::DynamicShadowQuality,
        scene: SceneKind,
        width: u32,
        height: u32,
        point_capacity: usize,
    ) -> Option<Self> {
        if point_capacity > POINT_LIGHT_CAPACITY {
            return None;
        }
        let directional = settings.directional_enabled_for(scene);
        let point_lights = settings.point_enabled_for(scene) && point_capacity != 0;
        if width == 0 || height == 0 || (!directional && !point_lights) {
            return None;
        }
        let cascade_pixels = u64::from(NVR_CASCADE_RESOLUTION).pow(2);
        let persistent_cascades = cascade_pixels * 8 * CASCADE_COUNT as u64;
        let generation_moments = cascade_pixels * 8 * 4;
        let generation_depth = cascade_pixels * 4 * 4;
        let resolved_moments = cascade_pixels * 8;
        // Actor maps need coverage-aware linear depth, not EVSM4. Two FP16
        // channels are closed under MSAA resolve and bilinear filtering, halve
        // presentation-rate color bandwidth, and retain the same four raster
        // coverage samples. Near/middle remain packed; the far texture doubles
        // as the mandatory same-size resolve scratch, avoiding a fifth texture.
        let actor_pixels = u64::from(NVR_CASCADE_RESOLUTION / 2).pow(2);
        let actor_generation = actor_pixels * 4 * 4;
        let actor_depth = actor_pixels * 4 * 4;
        let actor_moments = actor_pixels * 4 * 3;
        let point_cube_resolution = dynamic_quality.cube_resolution();
        let point_face_pixels = u64::from(point_cube_resolution).pow(2);
        let point_cubes = if point_lights {
            point_face_pixels * 6 * 4 * point_capacity as u64
        } else {
            0
        };
        let point_static_cubes = point_cubes;
        let point_depth = if point_lights {
            point_face_pixels * 4
        } else {
            0
        };
        let point_resource_estimated_bytes = point_cubes + point_static_cubes + point_depth;
        let full_resolution_pixels = u64::from(width) * u64::from(height);
        let receiver_pixels = full_resolution_pixels;
        // Equal-format MRTs preserve the exact total and occluded RGB sums in
        // one scissored draw, avoiding colored-light cross-contamination. The
        // full-resolution receiver values preserve every surface and thin
        // shadow independently; no 2x2 ownership reconstruction is involved.
        let point_accumulation = if point_lights {
            receiver_pixels * 8 * 2
        } else {
            0
        };
        let source_copy = full_resolution_pixels * 8;
        // Horizontal and vertical 64-texel strip families each own one FP16
        // four-sample target, matching depth, and one single-sample resolve.
        let strip_pixels = u64::from(NVR_CASCADE_RESOLUTION * MAX_CLIPMAP_STRIP_WIDTH);
        let directional_strips = strip_pixels * (8 * 4 + 4 * 4 + 8) * 2;
        // One full-resolution four-byte target retains visibility plus its
        // normalized receiver-depth key. Its same-frame cross filter executes
        // directly in the existing source-owned compositor.
        let contact_targets = if directional { receiver_pixels * 4 } else { 0 };
        let consumer = source_copy + point_accumulation;
        let estimated_bytes = if directional {
            persistent_cascades
                + generation_moments
                + generation_depth
                + resolved_moments
                + actor_generation
                + actor_depth
                + actor_moments
                + point_cubes
                + point_static_cubes
                + point_depth
                + consumer
                + directional_strips
                + contact_targets
        } else {
            point_cubes + point_static_cubes + point_depth + consumer
        };
        let combined_directional = settings.enabled && settings.sun_shadows;
        let combined_points = settings.enabled
            && point_capacity != 0
            && (settings.exterior_enabled || settings.interior_enabled);
        let combined_estimated_bytes = (if combined_directional {
            persistent_cascades
                + generation_moments
                + generation_depth
                + resolved_moments
                + actor_generation
                + actor_depth
                + actor_moments
                + directional_strips
                + full_resolution_pixels * 4
        } else {
            0
        }) + if combined_points {
            point_face_pixels * 6 * 4 * point_capacity as u64 * 2
                + point_face_pixels * 4
                + receiver_pixels * 8 * 2
        } else {
            0
        } + source_copy;
        let actor_fallback_extra = actor_generation + actor_moments;
        let fallback_estimated_bytes = if directional {
            estimated_bytes + actor_fallback_extra
        } else {
            estimated_bytes
        };

        let atlas_pixels = u64::from((NVR_CASCADE_RESOLUTION * 2).pow(2));
        let nvr_equivalent_estimated_bytes =
            atlas_pixels * 8 + atlas_pixels * 8 * 4 + atlas_pixels * 4 * 4;
        Some(Self {
            cascade_resolution: NVR_CASCADE_RESOLUTION,
            cascade_count: if directional { CASCADE_COUNT as u32 } else { 0 },
            directional_texture_count: if directional { 6 } else { 0 },
            atlas_resolution: if directional {
                NVR_CASCADE_RESOLUTION * 2
            } else {
                0
            },
            directional_samples: if directional { 4 } else { 0 },
            directional_channels: if directional { 4 } else { 0 },
            directional_channel_bits: if directional { 16 } else { 0 },
            evsm4: directional,
            actor_channels: if directional { 2 } else { 0 },
            actor_samples: if directional { 4 } else { 0 },
            actor_resolution: if directional {
                NVR_CASCADE_RESOLUTION / 2
            } else {
                0
            },
            actor_generation_bytes: if directional { actor_generation } else { 0 },
            receiver_filter_samples: if directional { 3 } else { 0 },
            actor_overlay_fullscreen_merge_draws: 0,
            point_light_count: if point_lights {
                point_capacity as u32
            } else {
                0
            },
            point_cube_texture_count: if point_lights {
                (point_capacity * 2) as u32
            } else {
                0
            },
            point_cube_resolution: if point_lights {
                point_cube_resolution
            } else {
                0
            },
            point_resource_estimated_bytes,
            estimated_bytes,
            fallback_estimated_bytes,
            combined_estimated_bytes,
            nvr_equivalent_estimated_bytes,
            transaction: ProducerTransaction::complete(),
        })
    }
}
