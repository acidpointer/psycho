//! Project validated camera inputs and bind the fullscreen shadow pass state.

use super::*;

pub(super) fn shadow_camera(camera: CameraFrame) -> Option<ShadowCamera> {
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

pub(super) fn camera_signature(camera: CameraFrame) -> [f32; 6] {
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
pub(in crate::effects::shadows) fn consumer_selection_spheres(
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
pub(super) fn cascade_split_change_mask(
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
pub(super) fn projection_materially_changed(previous: [f32; 6], current: [f32; 6]) -> bool {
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

pub(super) fn consumer_camera_constants(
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
pub(super) fn point_depth_constants(
    [product, span, near, far]: [f32; 4],
    reversed: f32,
) -> [f32; 4] {
    if reversed > 0.5 {
        [product, span, near, far]
    } else {
        [product, -span, far, far]
    }
}

/// Convert viewport UV directly to a view ray with a multiply and add.
pub(super) fn point_frustum_constants([left, right, bottom, top]: [f32; 4]) -> [f32; 4] {
    [right - left, bottom - top, left, top]
}

/// Rebase a retained map's camera-relative matrix without changing its image.
pub(in crate::effects::shadows) fn translate_shadow_matrix(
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

pub(super) fn draw_evsm_far_clear(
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

pub(super) fn bind_fullscreen_state(device: &Device9Ref<'_>) -> Direct3DResult<()> {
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

pub(super) fn clear_auxiliary_targets(
    device: &Device9Ref<'_>,
    render_target_count: u32,
) -> Direct3DResult<()> {
    for target in 1..render_target_count {
        device.clear_render_target(target)?;
    }
    Ok(())
}

pub(super) fn set_viewport(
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

pub(super) fn draw_quad(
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
pub(super) fn draw_point_composite(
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
pub(super) fn copy_consumer_source(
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

pub(super) fn set_linear_clamp_sampler(
    device: &Device9Ref<'_>,
    sampler: u32,
) -> Direct3DResult<()> {
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MINFILTER, D3DTEXF_LINEAR.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_SRGBTEXTURE, 0)
}

pub(super) fn set_point_clamp_sampler(device: &Device9Ref<'_>, sampler: u32) -> Direct3DResult<()> {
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
pub(super) fn publish_shared_actor_distribution(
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
pub(super) fn publish_static_point_face(
    device: &Device9Ref<'_>,
    static_surface: &Surface9,
    published_surface: &Surface9,
) -> Direct3DResult<()> {
    crate::render_state::clear_sampler(device, 1)?;
    device.stretch_rect(static_surface, None, published_surface, None, D3DTEXF_NONE)
}

pub(super) fn restore_static_point_region(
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

pub(super) fn cascade_origin(cascade: usize) -> (u32, u32) {
    (
        (cascade as u32 % 2) * NVR_CASCADE_RESOLUTION,
        (cascade as u32 / 2) * NVR_CASCADE_RESOLUTION,
    )
}

pub(super) fn d3d_rect(rect: ClipmapRect) -> RECT {
    RECT {
        left: rect.left as i32,
        top: rect.top as i32,
        right: rect.right as i32,
        bottom: rect.bottom as i32,
    }
}

pub(super) fn offset_rect(rect: ClipmapRect, x: u32, y: u32) -> RECT {
    RECT {
        left: (rect.left + x) as i32,
        top: (rect.top + y) as i32,
        right: (rect.right + x) as i32,
        bottom: (rect.bottom + y) as i32,
    }
}

pub(super) fn dot3(left: [f32; 3], right: [f32; 3]) -> f32 {
    left[0] * right[0] + left[1] * right[1] + left[2] * right[2]
}
