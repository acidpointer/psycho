//! Read native geometry state and bind the proven vertex, material, and alpha inputs.

use super::*;

/// Validate the native pointers and fixed bounds required to bind one buffer.
///
/// This is a compatibility decision, not a D3D result. Mod-provided geometry
/// with an unfamiliar or incomplete buffer is simply not an OMV caster; real
/// device-call failures remain errors in [`bind_geometry_buffer`].
///
/// # Safety
///
/// `buffer` and every referenced native buffer field must remain live for the
/// current serialized shadow transaction.
pub(super) unsafe fn geometry_buffer_layout_is_supported(buffer: *mut u8) -> bool {
    if buffer.is_null() {
        return false;
    }
    let stream_count = unsafe { read::<u32>(buffer, GEOMETRY_BUFFER_STREAM_COUNT) } as usize;
    if stream_count == 0 || stream_count > 16 {
        return false;
    }
    let strides = unsafe { read::<*const u32>(buffer, GEOMETRY_BUFFER_STRIDES) };
    let chips = unsafe { read::<*const *mut u8>(buffer, GEOMETRY_BUFFER_CHIPS) };
    if strides.is_null() || chips.is_null() {
        return false;
    }
    for stream in 0..stream_count {
        let chip = unsafe { read_unaligned(chips.add(stream)) };
        if chip.is_null() {
            return false;
        }
        let vertex_buffer = unsafe { read::<*mut c_void>(chip, VERTEX_CHIP_BUFFER) };
        let stride = unsafe { read_unaligned(strides.add(stream)) };
        if vertex_buffer.is_null() || stride == 0 {
            return false;
        }
    }
    let fvf = unsafe { read::<u32>(buffer, GEOMETRY_BUFFER_FVF) };
    fvf != 0 || !unsafe { read::<*mut c_void>(buffer, GEOMETRY_BUFFER_DECLARATION) }.is_null()
}

/// Bind one structurally supported native geometry buffer.
///
/// `Ok(false)` is a caster-local compatibility rejection. An error means an
/// actual device call failed and must invalidate the map transaction.
///
/// # Safety
///
/// `buffer` and every referenced native buffer field must remain live for the
/// current serialized shadow transaction.
pub(super) unsafe fn bind_geometry_buffer(
    device: &Device9Ref<'_>,
    buffer: *mut u8,
) -> Direct3DResult<bool> {
    if !unsafe { geometry_buffer_layout_is_supported(buffer) } {
        return Ok(false);
    }
    let stream_count = unsafe { read::<u32>(buffer, GEOMETRY_BUFFER_STREAM_COUNT) } as usize;
    let strides = unsafe { read::<*const u32>(buffer, GEOMETRY_BUFFER_STRIDES) };
    let chips = unsafe { read::<*const *mut u8>(buffer, GEOMETRY_BUFFER_CHIPS) };
    for stream in 0..stream_count {
        let chip = unsafe { read_unaligned(chips.add(stream)) };
        let vertex_buffer = unsafe { read::<*mut c_void>(chip, VERTEX_CHIP_BUFFER) };
        let stride = unsafe { read_unaligned(strides.add(stream)) };
        unsafe { device.set_raw_stream_source(stream as u32, vertex_buffer, 0, stride)? };
    }
    let index_buffer = unsafe { read::<*mut c_void>(buffer, GEOMETRY_BUFFER_INDEX_BUFFER) };
    unsafe { device.set_raw_indices(index_buffer)? };
    let fvf = unsafe { read::<u32>(buffer, GEOMETRY_BUFFER_FVF) };
    if fvf != 0 {
        device.set_fvf(fvf)?;
    } else {
        let declaration = unsafe { read::<*mut c_void>(buffer, GEOMETRY_BUFFER_DECLARATION) };
        unsafe { device.set_raw_vertex_declaration(declaration)? };
    }
    Ok(true)
}

pub(super) unsafe fn upload_speedtree_constants(
    context: DrawContext<'_>,
    geometry: *mut u8,
) -> Direct3DResult<()> {
    let sun = crate::backend::native_sky_frame()
        .map(|frame| frame.sun_direction)
        .unwrap_or([0.4, 0.3, 0.866]);
    let right = normalize(cross([0.0, 0.0, 1.0], sun)).unwrap_or([1.0, 0.0, 0.0]);
    let up = normalize(cross(sun, right)).unwrap_or([0.0, 1.0, 0.0]);
    context.device.set_vertex_shader_constant_f(
        63,
        &[
            [right[0], right[1], right[2], 0.0],
            [up[0], up[1], up[2], 0.0],
        ],
    )?;
    // The three native blocks are not contiguous: c65 is rock, c66 is
    // rustle, and c67-c82 are sixteen wind rows. Reading one fabricated span
    // would consume unrelated globals between those blocks.
    let rock = unsafe { read_unaligned(SPEEDTREE_ROCK_PARAMS as *const [f32; 4]) };
    let rustle = unsafe { read_unaligned(SPEEDTREE_RUSTLE_PARAMS as *const [f32; 4]) };
    let wind = unsafe { core::slice::from_raw_parts(SPEEDTREE_WIND_ROWS as *const [f32; 4], 16) };
    context.device.set_vertex_shader_constant_f(65, &[rock])?;
    context.device.set_vertex_shader_constant_f(66, &[rustle])?;
    context.device.set_vertex_shader_constant_f(67, wind)?;
    let shade = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_PROPERTY_SHADE) };
    let leaf_data = unsafe { read::<*mut u8>(shade, SPEEDTREE_LEAF_DATA) };
    if !leaf_data.is_null() {
        let rows = unsafe { read::<*const [f32; 4]>(leaf_data, SPEEDTREE_LEAF_ROWS) };
        if !rows.is_null() {
            let rows = unsafe { core::slice::from_raw_parts(rows, 48) };
            context.device.set_vertex_shader_constant_f(83, rows)?;
        }
    }
    Ok(())
}

pub(super) unsafe fn upload_terrain_constants(
    context: DrawContext<'_>,
    geometry: *mut u8,
    world: [[f32; 4]; 4],
) -> Direct3DResult<()> {
    let transpose: [[f32; 4]; 4] =
        std::array::from_fn(|row| std::array::from_fn(|column| world[column][row]));
    context
        .device
        .set_vertex_shader_constant_f(140, &transpose)?;
    let loaded = unsafe { read_unaligned(TERRAIN_LOADED_RANGE as *const [f32; 4]) };
    let loaded = [
        loaded[0] - context.camera_translation[0],
        loaded[1] - context.camera_translation[1],
        loaded[2] - 15.0,
        loaded[3] - 15.0,
    ];
    let shade = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_PROPERTY_SHADE) };
    let morph = unsafe { read::<f32>(shade, PPLIGHTING_MORPH_DISTANCE) };
    let drop = unsafe { read_unaligned(TERRAIN_LOD_DROP as *const f32) };
    context
        .device
        .set_vertex_shader_constant_f(144, &[loaded, [morph, drop, 0.0, 0.0]])
}

pub(super) unsafe fn geometry_world_matrix(
    geometry: *mut u8,
    camera_translation: [f32; 3],
) -> Option<[[f32; 4]; 4]> {
    let transform = unsafe { geometry.add(NativeLayout::NI_AV_OBJECT_WORLD_TRANSFORM) };
    let rotation = unsafe { read_unaligned(transform.cast::<[[f32; 3]; 3]>()) };
    let translation = unsafe { read::<[f32; 3]>(transform, 0x24) };
    let scale = unsafe { read::<f32>(transform, 0x30) };
    camera_relative_world_matrix(rotation, translation, scale, camera_translation)
}

pub(super) unsafe fn object_bound_within(context: DrawContext<'_>, object: *mut u8) -> bool {
    let Some(bound) = (unsafe { object_bound(object, context.camera_translation) }) else {
        return context.projection.is_none();
    };
    // NVR expresses each form profile's minimum bound in shadow-map pixels
    // and converts it to world units from the stabilized cascade radius.
    // Land roots are exempt in the source because their aggregate bound says
    // nothing about the terrain patches beneath them.
    if !context.is_land && bound.radius < context.minimum_radius {
        return false;
    }
    if let Some(projection) = context.projection {
        projection.contains(bound)
    } else if let (Some(center), Some(radius)) = (context.cube_center, context.cube_radius) {
        sphere_intersects_point_light(bound.center, bound.radius, center, radius)
            && context.cube_face.is_none_or(|face| {
                let center_from_light =
                    std::array::from_fn(|axis| bound.center[axis] - center[axis]);
                sphere_intersects_cube_face(center_from_light, bound.radius, face)
            })
    } else {
        true
    }
}

pub(super) unsafe fn object_bound(object: *mut u8, camera_translation: [f32; 3]) -> Option<Sphere> {
    let bound = unsafe { read_world_bound(object) }?;
    let center = std::array::from_fn(|index| bound.center[index] - camera_translation[index]);
    (center.into_iter().all(f32::is_finite) && bound.radius.is_finite() && bound.radius >= 0.0)
        .then_some(Sphere {
            center,
            radius: bound.radius,
        })
}

pub(super) unsafe fn multibound_within(context: DrawContext<'_>, node: *mut u8) -> bool {
    if context.projection.is_none()
        && (context.cube_center.is_none()
            || context.cube_radius.is_none()
            || context.cube_face.is_none())
    {
        return true;
    }
    let multibound = unsafe { read::<*mut u8>(node, BS_MULTIBOUND) };
    if multibound.is_null() {
        return true;
    }
    let shape = unsafe { read::<*mut u8>(multibound, BS_MULTIBOUND_SHAPE) };
    if shape.is_null() {
        return true;
    }
    let Some(function) = (unsafe { virtual_function(shape, MULTIBOUND_SHAPE_GET_BOUND_SLOT) })
    else {
        return true;
    };
    let get_bound: GetMultiBound = unsafe { transmute(function) };
    let mut bound = NativeBound {
        center: [0.0; 3],
        radius: 0.0,
    };
    unsafe { get_bound(shape, &mut bound) };
    let sphere = Sphere {
        center: std::array::from_fn(|index| {
            bound.center[index] - context.camera_translation[index]
        }),
        radius: bound.radius,
    };
    if let Some(projection) = context.projection {
        return projection.contains(sphere);
    }
    let (Some(center), Some(radius), Some(face)) =
        (context.cube_center, context.cube_radius, context.cube_face)
    else {
        return true;
    };
    point_multibound_sphere_within(sphere, center, radius, face)
}

pub(super) fn point_multibound_sphere_within(
    sphere: Sphere,
    light_center: [f32; 3],
    light_radius: f32,
    face: usize,
) -> bool {
    if !sphere.center.into_iter().all(f32::is_finite)
        || !sphere.radius.is_finite()
        || sphere.radius < 0.0
    {
        return true;
    }
    sphere_intersects_point_light(sphere.center, sphere.radius, light_center, light_radius)
        && sphere_intersects_cube_face(
            std::array::from_fn(|axis| sphere.center[axis] - light_center[axis]),
            sphere.radius,
            face,
        )
}

pub(super) unsafe fn faded_by_parent(mut object: *mut u8) -> bool {
    for _ in 0..8 {
        object = unsafe { read::<*mut u8>(object, NativeLayout::NI_AV_OBJECT_PARENT) };
        if object.is_null() {
            return false;
        }
        let fade = unsafe { virtual_cast(object, NI_OBJECT_IS_FADE_NODE_SLOT) };
        if !fade.is_null() {
            let alpha = unsafe { read::<f32>(fade, BS_FADE_ALPHA) };
            return !alpha.is_finite() || alpha < 0.75;
        }
    }
    false
}

pub(super) unsafe fn diffuse_texture(geometry: *mut u8, speedtree: bool) -> Option<*mut u8> {
    if speedtree {
        let parent = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_AV_OBJECT_PARENT) };
        let tree = if parent.is_null() {
            core::ptr::null_mut()
        } else {
            unsafe { read::<*mut u8>(parent, NativeLayout::NI_AV_OBJECT_PARENT) }
        };
        if tree.is_null() {
            return None;
        }
        let model = unsafe { read::<*mut u8>(tree, TREE_MODEL) };
        if model.is_null() {
            return None;
        }
        let texture = unsafe { read::<*mut u8>(model, TREE_LEAF_TEXTURE) };
        return unsafe { texture_base(texture) };
    }
    let shade = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_PROPERTY_SHADE) };
    let texture_slot = unsafe { read::<*mut *mut u8>(shade, PPLIGHTING_TEXTURE_ZERO) };
    if texture_slot.is_null() {
        return None;
    }
    let texture = unsafe { read_unaligned(texture_slot) };
    unsafe { texture_base(texture) }
}

unsafe fn texture_base(texture: *mut u8) -> Option<*mut u8> {
    if texture.is_null() {
        return None;
    }
    let renderer_data = unsafe { read::<*mut u8>(texture, NI_TEXTURE_RENDERER_DATA) };
    if renderer_data.is_null() {
        return None;
    }
    let base = unsafe { read::<*mut u8>(renderer_data, DX9_TEXTURE) };
    (!base.is_null()).then_some(base)
}

/// Bind the point-sampled wrap contract for native cutout textures.
pub(in crate::effects::shadows) fn configure_alpha_sampler(
    device: &Device9Ref<'_>,
) -> Direct3DResult<()> {
    device.set_sampler_state(0, D3DSAMP_ADDRESSU, D3DTADDRESS_WRAP.0 as u32)?;
    device.set_sampler_state(0, D3DSAMP_ADDRESSV, D3DTADDRESS_WRAP.0 as u32)?;
    device.set_sampler_state(0, D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32)?;
    device.set_sampler_state(0, D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32)?;
    device.set_sampler_state(0, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
    device.set_sampler_state(0, D3DSAMP_SRGBTEXTURE, 0)
}

/// Resolve one native stencil draw mode through the renderer's handedness map.
///
/// Values outside D3D9's three legal cull modes reject the mapping instead of
/// leaking an engine-layout error into device state.
pub(in crate::effects::shadows) fn mapped_cull_mode(
    draw_mode: usize,
    left_handed: bool,
    mapping: [[u32; 2]; 4],
) -> Option<u32> {
    let value = *mapping.get(draw_mode)?.get(left_handed as usize)?;
    matches!(
        value,
        value if value == D3DCULL_NONE.0 as u32
            || value == D3DCULL_CW.0 as u32
            || value == D3DCULL_CCW.0 as u32
    )
    .then_some(value)
}

pub(super) unsafe fn set_geometry_cull_mode(
    device: &Device9Ref<'_>,
    renderer: *mut u8,
    geometry: *mut u8,
) -> Direct3DResult<()> {
    let stencil = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_PROPERTY_STENCIL) };
    if stencil.is_null() {
        return device.set_render_state(D3DRS_CULLMODE, D3DCULL_CCW.0 as u32);
    }
    let draw_mode = ((unsafe { read::<u16>(stencil, STENCIL_FLAGS) } >> 10) & 0x3) as usize;
    let render_state = if renderer.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { read::<*mut u8>(renderer, NativeLayout::NIDX9_RENDERER_RENDER_STATE) }
    };
    if !render_state.is_null() {
        let mapping = unsafe {
            read::<[[u32; 2]; 4]>(
                render_state,
                NativeLayout::NIDX9_RENDER_STATE_CULL_MODE_MAPPING,
            )
        };
        let left_handed =
            unsafe { read::<u32>(render_state, NativeLayout::NIDX9_RENDER_STATE_LEFT_HANDED) } != 0;
        if let Some(mode) = mapped_cull_mode(draw_mode, left_handed, mapping) {
            return device.set_render_state(D3DRS_CULLMODE, mode);
        }
    }
    // The engine map is preferred because it handles mirrored/left-handed
    // actor geometry. This conservative fallback retains the previous legal
    // mapping if the native renderer object is unexpectedly unavailable.
    let fallback = match draw_mode {
        2 => D3DCULL_CW,
        3 => D3DCULL_NONE,
        _ => D3DCULL_CCW,
    };
    device.set_render_state(D3DRS_CULLMODE, fallback.0 as u32)
}

pub(super) unsafe fn virtual_cast(object: *mut u8, slot: usize) -> *mut u8 {
    let Some(function) = (unsafe { virtual_function(object, slot) }) else {
        return core::ptr::null_mut();
    };
    let function: VirtualCast = unsafe { transmute(function) };
    unsafe { function(object) }
}

pub(super) unsafe fn virtual_function(object: *mut u8, slot: usize) -> Option<*const c_void> {
    if object.is_null() {
        return None;
    }
    let vtable = unsafe { read_unaligned(object.cast::<*const *const c_void>()) };
    if vtable.is_null() {
        return None;
    }
    let function = unsafe { read_unaligned(vtable.add(slot)) };
    (!function.is_null()).then_some(function)
}

pub(super) unsafe fn rtti_is_kind_of(object: *mut u8, expected: usize) -> bool {
    let Some(function) = (unsafe { virtual_function(object, NI_OBJECT_GET_RTTI_SLOT) }) else {
        return false;
    };
    let get_rtti: GetRtti = unsafe { transmute(function) };
    let mut rtti = unsafe { get_rtti(object) };
    for _ in 0..32 {
        if rtti.is_null() {
            return false;
        }
        if rtti as usize == expected {
            return true;
        }
        rtti = unsafe { (*rtti).parent };
    }
    false
}

pub(super) unsafe fn read<T: Copy>(base: *const u8, offset: usize) -> T {
    unsafe { read_unaligned(base.add(offset).cast::<T>()) }
}

pub(super) unsafe fn write<T>(base: *mut u8, offset: usize, value: T) {
    unsafe { core::ptr::write_unaligned(base.add(offset).cast::<T>(), value) };
}

pub(super) fn cross(left: [f32; 3], right: [f32; 3]) -> [f32; 3] {
    [
        left[1] * right[2] - left[2] * right[1],
        left[2] * right[0] - left[0] * right[2],
        left[0] * right[1] - left[1] * right[0],
    ]
}

pub(super) fn normalize(value: [f32; 3]) -> Option<[f32; 3]> {
    let length = value
        .into_iter()
        .map(|component| component * component)
        .sum::<f32>()
        .sqrt();
    (length.is_finite() && length > 0.0001).then(|| value.map(|component| component / length))
}
