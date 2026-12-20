//! Own generation targets and depth surfaces for directional maps and point cubes.

use super::*;

/// Caster data prepared once and consumed within one common-shadow invocation.
///
/// Owns the existing reusable vectors temporarily. Borrowed root identities
/// must be cleared before `restore` returns their storage to device resources;
/// neither a no-work miss nor a D3D failure may extend their engine lifetime.
pub(super) struct PreparedShadowInputs {
    pub(super) roots: Vec<DirectionalRoot>,
    pub(super) roots_complete: bool,
    pub(super) directional_signatures: Option<[DirectionalRootSetSignature; CASCADE_COUNT]>,
    pub(super) actor_bounds: Vec<[f32; 4]>,
    pub(super) actor_roots: Vec<DirectionalRoot>,
    pub(super) actor_face_masks: Vec<[u8; POINT_LIGHT_CAPACITY]>,
    pub(super) actor_bounds_complete: bool,
    pub(super) static_spatial: native::PointStaticSpatialIndex,
    pub(super) spatial_complete: bool,
    pub(super) points: PointMapPlan<POINT_LIGHT_CAPACITY>,
    pub(super) static_root_signature: Option<u64>,
}

impl PreparedShadowInputs {
    /// Test the current actor interval against the retained directional maps.
    /// Incomplete bounds force a conservative refresh of all actor cascades.
    pub(super) fn republish_actor_mask(
        &self,
        splits: [CascadeSplit; CASCADE_COUNT],
        forward: [f32; 3],
        origin: [f32; 3],
        cascade_projections: [Option<CascadeProjection>; CASCADE_COUNT],
        cascade_origins: [[f32; 3]; CASCADE_COUNT],
    ) -> u8 {
        if !self.actor_bounds_complete {
            return 0b0111;
        }
        let world_maps = crate::lifecycle::needs_directional_shadows()
            .then(|| actor_world_maps(cascade_projections, cascade_origins, origin))
            .flatten();
        native::directional_dynamic_cascade_mask(
            self.actor_roots.as_slice(),
            splits,
            forward,
            origin,
            world_maps.as_ref(),
        )
    }

    /// Discard all borrowed identities and restore reusable allocation owners.
    pub(super) fn restore(mut self, resources: &mut ShadowResources) {
        self.roots.clear();
        self.actor_bounds.clear();
        self.actor_roots.clear();
        self.actor_face_masks.clear();
        resources.directional_roots = self.roots;
        resources.point_actor_bounds = self.actor_bounds;
        resources.point_actor_roots = self.actor_roots;
        resources.point_actor_face_masks = self.actor_face_masks;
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
pub(super) struct PointResourceFailure {
    pub(super) device_generation: u32,
    pub(super) resolution: u32,
    pub(super) capacity: usize,
}

/// Successful lazy branch changes which invalidate retained producer maps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct BranchTransition {
    pub(super) point_resources_replaced: bool,
}

/// Exterior-only map family. It is created on first exterior production so
/// an interior session never pays for the 4096 atlas or FP16 work surfaces.
pub(super) struct DirectionalResources {
    /// Optional independent resolve for a group of shared actor maps. Never
    /// aliases a persistent destination sampled by the conversion pass.
    pub(super) actor_shared_resolve: Option<(Texture9, Surface9)>,
    pub(super) atlas: Texture9,
    pub(super) atlas_surface: Surface9,
    /// Depth-only static cascade raster target. Its depth persists between
    /// presentations so a sliced rebuild can accumulate bands in it.
    pub(super) directional_generation: DirectionalDepthTarget,
    _directional_moments: Texture9,
    /// Unpublished cascade assembled from retained moments and scroll strips,
    /// then copied into one persistent atlas quadrant.
    pub(super) directional_moments_surface: Surface9,
    /// Bounded depth-only targets used to regenerate only exposed clipmap
    /// rows or columns. Their fixed 64-texel minor axis is the executable
    /// producer budget; larger motion falls back to a complete scratch map.
    pub(super) horizontal_strip: DirectionalDepthTarget,
    pub(super) vertical_strip: DirectionalDepthTarget,
    /// Coverage-aware two-channel actor work target. Static EVSM4 and actor
    /// coverage cannot share a resolve format: averaging a hardware-zero
    /// EVSM clear with a valid sample does not produce a valid distribution.
    pub(super) directional_actor_generation_surface: Surface9,
    /// Actor near/middle maps packed side-by-side. Packing them behind one
    /// sampler lowers the already-heavy compositor's static instruction and
    /// texture-read footprint. Their fitted projection preserves or increases
    /// caster texel density at half the static-map dimension.
    pub(super) actor_near_middle_moments: Texture9,
    pub(super) actor_near_middle_surface: Surface9,
    /// Actor-only far map; cascade three never admits animated actors.
    pub(super) actor_far_moments: Texture9,
    pub(super) actor_far_surface: Surface9,
    pub(super) directional_actor_depth: Surface9,
    /// Raster samples per static map texel.
    pub(super) samples: u32,
    /// Quality-only cascade rebuild whose completed bands currently live in
    /// `directional_generation`. It is owned here so replacing or releasing
    /// the generation target also discards the partial image.
    pub(super) rebuild: Option<DirectionalRebuildJob>,
}

/// Fixed inputs of one quality-only cascade rebuild spread over presentations.
///
/// Every band rasterizes with exactly these values, so the published map is
/// the image a single-presentation rebuild would have produced from them. The
/// atlas quadrant and its projection metadata are replaced together only by
/// the final publication step; until then the previous map stays sampled.
#[derive(Clone, Copy, Debug)]
pub(super) struct DirectionalRebuildJob {
    pub(super) cascade: usize,
    pub(super) projection: CascadeProjection,
    /// Camera translation used as the camera-relative geometry origin.
    pub(super) origin: [f32; 3],
    pub(super) sun: [f32; 3],
    pub(super) split: CascadeSplit,
    pub(super) minimum_radius: f32,
    /// Static roots admitted by `projection` when the rebuild started.
    pub(super) roots: DirectionalRootSetSignature,
    pub(super) completed_bands: u32,
}

/// Linear supersampling factor of static directional caster depth.
///
/// Two samples per axis give every map texel the four raster samples of
/// NVR's four-sample custom quality, with per-sample depth and per-sample
/// alpha cutout rather than one shaded value per pixel.
pub(super) const DIRECTIONAL_DEPTH_SUPERSAMPLING: u32 = 2;

/// Depth-only raster target for static directional casters.
///
/// Casters write hardware depth only; color writes are disabled. A separate
/// conversion pass turns each 2x2 depth block into one EVSM4 texel, so no
/// FP16 color is cleared, rasterized, or resolved per sample.
pub(super) struct DirectionalDepthTarget {
    /// Render target zero. `D3DFMT_NULL` owns no color storage; a device
    /// without it receives an equally sized ARGB surface that is never
    /// written because color writes stay disabled.
    pub(super) color: Surface9,
    /// Shader-readable INTZ depth sampled by the moment conversion.
    pub(super) depth: Texture9,
    pub(super) depth_surface: Surface9,
    /// Map texels covered; the depth texture is supersampled from these.
    pub(super) width: u32,
    pub(super) height: u32,
}

/// Canonical point-caster inventory borrowed for one serialized transaction.
///
/// Static signatures and static submissions must consume `roots` together;
/// accepting a different engine-owned leaf list for either side could retain a
/// cube without an occluding wall. `actor_roots` is an optional compact view of
/// the same inventory and never introduces independent ownership.
pub(super) struct PointCasterIndex<'a> {
    pub(super) roots: &'a [DirectionalRoot],
    pub(super) static_spatial: Option<&'a native::PointStaticSpatialIndex>,
    pub(super) actor_roots: &'a [DirectionalRoot],
    pub(super) actor_face_masks: &'a [[u8; POINT_LIGHT_CAPACITY]],
    pub(super) actor_bounds_complete: bool,
}

impl DirectionalDepthTarget {
    pub(super) fn create(device: &Device9Ref<'_>, width: u32, height: u32) -> Direct3DResult<Self> {
        let sample_width = width
            .checked_mul(DIRECTIONAL_DEPTH_SUPERSAMPLING)
            .ok_or_else(direct3d_failure)?;
        let sample_height = height
            .checked_mul(DIRECTIONAL_DEPTH_SUPERSAMPLING)
            .ok_or_else(direct3d_failure)?;
        let depth =
            device.create_depth_stencil_texture(sample_width, sample_height, D3DFMT_INTZ)?;
        let depth_surface = depth.surface_level(0)?;
        let color = device
            .create_render_target_surface(
                sample_width,
                sample_height,
                D3DFMT_NULL,
                D3DMULTISAMPLE_NONE,
                0,
                false,
            )
            .or_else(|error| {
                log::warn!(
                    "[SHADOWS] NULL render target unavailable ({error}); depth-only sun casters use an unwritten ARGB target"
                );
                device.create_render_target_surface(
                    sample_width,
                    sample_height,
                    D3DFMT_A8R8G8B8,
                    D3DMULTISAMPLE_NONE,
                    0,
                    false,
                )
            })?;
        Ok(Self {
            color,
            depth,
            depth_surface,
            width,
            height,
        })
    }
}

impl DirectionalResources {
    pub(super) fn create(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        let atlas = device.create_render_target_texture(
            ATLAS_RESOLUTION,
            ATLAS_RESOLUTION,
            D3DFMT_A16B16G16R16F,
        )?;
        let atlas_surface = atlas.surface_level(0)?;
        // Receiver filtering can soften a recorded edge, but it cannot recover
        // a thin triangle missed by a center-only raster sample. NVR custom
        // quality uses four coverage samples. OMV keeps four depth samples per
        // texel on one reusable depth-only target instead of NVR's complete
        // 4096 multisampled FP16 atlas, then converts only a changed quadrant.
        let directional_generation =
            DirectionalDepthTarget::create(device, NVR_CASCADE_RESOLUTION, NVR_CASCADE_RESOLUTION)?;
        let directional_moments = device.create_render_target_texture(
            NVR_CASCADE_RESOLUTION,
            NVR_CASCADE_RESOLUTION,
            D3DFMT_A16B16G16R16F,
        )?;
        let directional_moments_surface = directional_moments.surface_level(0)?;
        let horizontal_strip = DirectionalDepthTarget::create(
            device,
            NVR_CASCADE_RESOLUTION,
            MAX_CLIPMAP_STRIP_WIDTH,
        )?;
        let vertical_strip = DirectionalDepthTarget::create(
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
            directional_generation,
            _directional_moments: directional_moments,
            directional_moments_surface,
            horizontal_strip,
            vertical_strip,
            directional_actor_generation_surface,
            actor_near_middle_moments: actor_near_middle,
            actor_near_middle_surface,
            actor_far_moments: actor_far,
            actor_far_surface,
            directional_actor_depth,
            samples: DIRECTIONAL_DEPTH_SUPERSAMPLING * DIRECTIONAL_DEPTH_SUPERSAMPLING,
            rebuild: None,
        })
    }
}

/// Conservative raster footprint of current or previously published actors.
/// Unknown bounds require a complete face restore.
#[derive(Clone, Copy)]
pub(super) enum PointActorRegion {
    Empty,
    Rect(ClipmapRect),
    Full,
}

impl PointActorRegion {
    pub(super) fn union(self, other: Self) -> Self {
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

    pub(super) fn rect(self, resolution: u32) -> Option<RECT> {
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

/// Bound the silhouette itself, avoiding the empty corners of a projected
/// box. Only point_cube_views supplies this matrix. Its clip X, Y and W
/// gradients are mutually perpendicular, including the reversed Z faces.
fn project_point_sphere(
    bound: [f32; 4],
    matrix: [[f32; 4]; 4],
    origin: [f32; 3],
    resolution: u32,
) -> PointActorRegion {
    let center: [f64; 3] = std::array::from_fn(|i| f64::from(bound[i] - origin[i]));
    let radius = f64::from(bound[3]);
    if !radius.is_finite() || radius < 0.0 || !center.into_iter().all(f64::is_finite) {
        return PointActorRegion::Full;
    }
    // Keep the translation separate from the center for the error bound.
    // Before cancellation each product is bounded over the entire sphere.
    let project = |axis: usize| {
        let translation = f64::from(matrix[3][axis]);
        let mut value = translation;
        let mut norm2 = 0.0;
        let mut magnitude = translation.abs();
        for i in 0..3 {
            let coefficient = f64::from(matrix[i][axis]);
            value += coefficient * center[i];
            norm2 += coefficient * coefficient;
            magnitude += coefficient.abs() * (center[i].abs() + radius);
        }
        (value, norm2 * radius * radius, magnitude)
    };
    let (w, rw2, w_bound) = project(3);
    let nearest = w - rw2.sqrt();
    let denominator = w * w - rw2;
    if !nearest.is_finite() || !denominator.is_finite() {
        return PointActorRegion::Full;
    }
    let size = f64::from(resolution);
    let interval = |axis, sign: f64| {
        let (x, rx2, x_bound) = project(axis);
        // For a visible ray |t| <= 1, the plane error is at most the
        // sum of both dot-product errors. Keep the two raster guard texels.
        let error = (x_bound + w_bound) * (16.0 * f64::from(f32::EPSILON));
        if !error.is_finite() {
            return None;
        }
        if nearest <= error || denominator <= 0.0 {
            // Across W=0 a finite pair of tangents need not exist. A
            // positive minimum of X-tW over the sphere still proves every
            // visible ray lies beyond t. Bisect only the proven side and
            // keep the other edge open. No assumption about the near clip.
            let distance = x.abs() - error;
            if distance <= rx2.sqrt() {
                return Some((0, resolution));
            }
            let (mut lo, mut hi) = (0., 1.);
            for _ in 0..u32::BITS - resolution.leading_zeros() {
                let t = (lo + hi) * 0.5;
                let d = distance - t * w;
                if d > 0. && d * d > rx2 + t * t * rw2 {
                    lo = t;
                } else {
                    hi = t;
                }
            }
            let trim = ((1. + lo) * size * 0.5 - 2.).floor().max(0.) as u32;
            return Some(if sign * x > 0. {
                (trim, resolution)
            } else {
                (0, resolution - trim)
            });
        }
        // The tangent plane X - t W = 0 satisfies
        // (x - t w)^2 = rx^2 + t^2 rw^2. Solve in double precision.
        let delta = (x * x * rw2 + rx2 * denominator).sqrt();
        if !delta.is_finite() {
            return None;
        }
        let mid = sign * x * w;
        let pixel = |num: f64| (num / denominator + 1.0) * (0.5 * size);
        let guard = 2.0 + error / nearest * (0.5 * size);
        let lo = (pixel(mid - delta) - guard).floor().clamp(0., size);
        let hi = (pixel(mid + delta) + guard).ceil().clamp(0., size);
        Some((lo as u32, hi as u32))
    };
    let (Some((left, right)), Some((top, bottom))) = (interval(0, 1.), interval(1, -1.)) else {
        return PointActorRegion::Full;
    };
    if left >= right || top >= bottom {
        PointActorRegion::Empty
    } else if left == 0 && top == 0 && right == resolution && bottom == resolution {
        PointActorRegion::Full
    } else {
        PointActorRegion::Rect(ClipmapRect {
            left,
            top,
            right,
            bottom,
        })
    }
}

/// Union the projected enclosing spheres of all actors on the face.
pub(super) fn point_actor_region(
    roots: &[DirectionalRoot],
    masks: &[[u8; POINT_LIGHT_CAPACITY]],
    source: usize,
    matrix: [[f32; 4]; 4],
    origin: [f32; 3],
    face: usize,
    resolution: u32,
) -> PointActorRegion {
    let mut region = PointActorRegion::Empty;
    // The compact actor inventory and masks are parallel and share the
    // exact world-space sphere predicate used to schedule this face.
    if roots.len() != masks.len() || source >= POINT_LIGHT_CAPACITY {
        return PointActorRegion::Full;
    }
    for (root, faces) in roots.iter().zip(masks) {
        if faces[source] & (1 << face) == 0 {
            continue;
        }
        let Some(bound) = root.world_sphere() else {
            return PointActorRegion::Full;
        };
        region = region.union(project_point_sphere(bound, matrix, origin, resolution));
        if matches!(region, PointActorRegion::Full) {
            break;
        }
    }
    region
}

/// Project changed static root spheres through the exact generation matrix.
///
/// Uses the same projection as `point_actor_region` for arbitrary world spheres.
/// Spheres outside the face pyramid are skipped, and a non-finite projection or
/// a sphere without a usable bound returns `Full`. The caller therefore falls
/// back to a full-face rebuild whenever the scissor could cut a shadow the
/// full render would have produced.
pub(super) fn point_bounds_region(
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
        region = region.union(project_point_sphere(*bound, matrix, origin, resolution));
        if matches!(region, PointActorRegion::Full) {
            break;
        }
    }
    region
}

/// Bounded local-light map family shared by interior and exterior locations.
pub(super) struct PointResources {
    /// Last successfully written animated footprint per physical cube face.
    actor_regions: [[PointActorRegion; 6]; POINT_LIGHT_CAPACITY],
    /// Physical faces whose entire published color is the neutral far depth.
    neutral_published_faces: [Cell<u8>; POINT_LIGHT_CAPACITY],
    /// Published nearest static-or-animated depth sampled by the receiver.
    point_cubes: Vec<CubeTexture9>,
    /// Cached face interfaces for the published cubes in light-major order.
    pub(super) point_surfaces: Vec<Surface9>,
    /// Immutable world geometry reused as the base of each published face.
    static_cubes: Vec<CubeTexture9>,
    /// Cached face interfaces for the immutable cubes in light-major order.
    pub(super) static_surfaces: Vec<Surface9>,
    point_depth: Surface9,
    /// Square face dimension shared by both cube families and depth.
    pub(super) resolution: u32,
}

impl PointResources {
    #[cfg(test)]
    pub(super) fn cube_owners(&self) -> (&[CubeTexture9], &[CubeTexture9]) {
        (&self.point_cubes, &self.static_cubes)
    }

    pub(super) fn retain_cube(&self, index: usize) -> Option<BaseTexture9> {
        Some(self.point_cubes.get(index)?.retain_base_texture())
    }

    pub(super) fn actor_region(&self, index: usize, face: usize) -> PointActorRegion {
        self.actor_regions[index][face]
    }

    pub(super) fn remember_actor_region(
        &mut self,
        index: usize,
        face: usize,
        region: PointActorRegion,
    ) {
        self.actor_regions[index][face] = region;
    }

    /// Prepare a newly projected face, reusing an exact far clear when no caster touches it.
    pub(super) fn prepare_moving_face(
        &self,
        device: &Device9Ref<'_>,
        light: usize,
        face: usize,
        has_casters: bool,
        writes_started: &mut bool,
    ) -> Direct3DResult<bool> {
        let neutral_faces = &self.neutral_published_faces[light];
        let face_bit = 1 << face;
        if !has_casters && neutral_faces.get() & face_bit != 0 {
            return Ok(false);
        }

        *writes_started = true;
        crate::render_state::clear_sampler(device, 1)?;
        if has_casters {
            self.bind_published_face(device, light, face)?;
            device.clear_attachments(
                (D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER | D3DCLEAR_STENCIL) as u32,
                0xFFFF_FFFF,
                1.0,
                0,
            )?;
        } else {
            device.set_depth_stencil_surface(None)?;
            device.set_render_target(0, self.point_surface(light, face)?)?;
            set_viewport(device, 0, 0, self.resolution, self.resolution)?;
            device.clear_attachments(D3DCLEAR_TARGET as u32, 0xFFFF_FFFF, 1.0, 0)?;
            neutral_faces.set(neutral_faces.get() | face_bit);
        }
        Ok(true)
    }

    fn forget_neutral_published_face(&self, light: usize, face: usize) {
        let neutral_faces = &self.neutral_published_faces[light];
        neutral_faces.set(neutral_faces.get() & !(1 << face));
    }

    pub(super) fn bind_published_face(
        &self,
        device: &Device9Ref<'_>,
        index: usize,
        face: usize,
    ) -> Direct3DResult<()> {
        let published_surface = self.point_surface(index, face)?;
        self.forget_neutral_published_face(index, face);
        device.set_render_target(0, published_surface)?;
        device.set_depth_stencil_surface(Some(&self.point_depth))?;
        set_viewport(device, 0, 0, self.resolution, self.resolution)
    }

    pub(super) fn bind_static_cube(
        &self,
        device: &Device9Ref<'_>,
        stage: u32,
        index: usize,
    ) -> Direct3DResult<()> {
        device.set_cube_texture(stage, &self.static_cubes[index])
    }

    pub(super) fn bind_published_cube(
        &self,
        device: &Device9Ref<'_>,
        stage: u32,
        index: usize,
    ) -> Direct3DResult<()> {
        device.set_cube_texture(stage, &self.point_cubes[index])
    }

    /// Create a complete point family without exposing partial allocations.
    ///
    /// The caller retains the old family until this returns `Ok`, so COM
    /// resources accumulated in either local vector are released naturally on
    /// every early error and the render path can continue with its last-good
    /// profile after the user selects that profile again.
    pub(super) fn create(
        device: &Device9Ref<'_>,
        count: usize,
        resolution: u32,
    ) -> Direct3DResult<Self> {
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
            neutral_published_faces: [const { Cell::new(0) }; POINT_LIGHT_CAPACITY],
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
    pub(super) fn grow(&mut self, device: &Device9Ref<'_>, count: usize) -> Direct3DResult<()> {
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
    pub(super) fn payload_bytes(&self) -> u64 {
        u64::from(self.resolution).pow(2)
            * ((self.point_cubes.len() + self.static_cubes.len()) as u64 * 6 * 4 + 4)
    }

    /// Return whether this family can satisfy a request without reallocating.
    pub(super) fn supports(&self, capacity: usize, resolution: u32) -> bool {
        self.resolution == resolution && self.point_cubes.len() >= capacity
    }

    pub(super) fn shares_resolution(&self, resolution: u32) -> bool {
        self.resolution == resolution
    }

    /// Return one cached published face without a render-time COM query.
    pub(super) fn point_surface(&self, light: usize, face: usize) -> Direct3DResult<&Surface9> {
        let index = light
            .checked_mul(6)
            .and_then(|base| base.checked_add(face))
            .ok_or_else(direct3d_failure)?;
        self.point_surfaces.get(index).ok_or_else(direct3d_failure)
    }

    /// Clear the changed region in the face that owns current scenery depth.
    /// The caller submits all static casters that may overlap the scissor.
    pub(super) fn begin_static_refresh(
        &self,
        device: &Device9Ref<'_>,
        light: usize,
        face: usize,
        region: PointActorRegion,
        sampled: bool,
    ) -> Direct3DResult<()> {
        crate::render_state::clear_sampler(device, 1)?;
        let target = if sampled {
            self.forget_neutral_published_face(light, face);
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

    /// Publish the affected rectangle from the immutable backing.
    pub(super) fn publish_static_region(
        &self,
        device: &Device9Ref<'_>,
        light: usize,
        face: usize,
        rect: RECT,
    ) -> Direct3DResult<()> {
        self.forget_neutral_published_face(light, face);
        restore_static_point_region(
            device,
            self.static_surface(light, face)?,
            self.point_surface(light, face)?,
            rect,
        )
    }

    /// Snapshot the complete current world depth before the first actor write.
    /// Later actor movement can expose any part of the face.
    pub(super) fn save_static_backing(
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
    pub(super) fn static_surface(&self, light: usize, face: usize) -> Direct3DResult<&Surface9> {
        let index = light
            .checked_mul(6)
            .and_then(|base| base.checked_add(face))
            .ok_or_else(direct3d_failure)?;
        self.static_surfaces.get(index).ok_or_else(direct3d_failure)
    }
}
