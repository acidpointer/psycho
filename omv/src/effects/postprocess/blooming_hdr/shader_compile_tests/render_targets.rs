//! Existing D3D9 tests for final-color target sizing and inherited state.

use super::super::{bind_pipeline_state, bind_target, bloom_target_dimensions, fullscreen_quad};
use crate::render_state::RenderTargetSlots;
use libpsycho::os::windows::{
    directx9::{
        D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_A8R8G8B8, D3DFMT_D24S8, D3DMULTISAMPLE_NONE,
        D3DRS_MULTISAMPLEMASK, D3DRS_SCISSORTESTENABLE, D3DRS_SRGBWRITEENABLE, D3DRS_STENCILENABLE,
        D3DSAMP_ADDRESSU, D3DSAMP_SRGBTEXTURE, D3DTADDRESS_WRAP, Device9, create_direct3d9,
    },
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};

#[test]
fn bloom_target_dimensions_cover_tiny_odd_and_standard_backbuffers() {
    assert_eq!(bloom_target_dimensions(0, 0), (1, 1));
    assert_eq!(bloom_target_dimensions(1, 3), (1, 1));
    assert_eq!(bloom_target_dimensions(7, 9), (1, 2));
    assert_eq!(bloom_target_dimensions(1920, 1080), (480, 270));
    assert_eq!(bloom_target_dimensions(1919, 1079), (479, 269));
}

/// The final-color pipeline owns every state it depends on. This executes
/// the real bind functions on a real device that first inherits hostile
/// values, so a regression re-inheriting stencil, scissor, multisample
/// mask, sRGB, depth, auxiliary targets, or sampler sRGB decode fails on
/// observed device state instead of on source text.
#[test]
fn final_color_pipeline_neutralizes_inherited_d3d_state() {
    let owner = final_color_state_test_device();
    let device = owner.as_ref();
    device.set_render_state(D3DRS_STENCILENABLE, 1).unwrap();
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 1).unwrap();
    device.set_render_state(D3DRS_MULTISAMPLEMASK, 0x1).unwrap();
    device.set_render_state(D3DRS_SRGBWRITEENABLE, 1).unwrap();
    let depth = device
        .create_depth_stencil_surface(64, 64, D3DFMT_D24S8, D3DMULTISAMPLE_NONE, 0, false)
        .unwrap();
    device.set_depth_stencil_surface(Some(&depth)).unwrap();
    for sampler in 0..=6 {
        device
            .set_sampler_state(sampler, D3DSAMP_SRGBTEXTURE, 1)
            .unwrap();
    }
    assert_eq!(device.render_state(D3DRS_STENCILENABLE).unwrap(), 1);
    assert_eq!(device.sampler_state(6, D3DSAMP_SRGBTEXTURE).unwrap(), 1);

    let target = device
        .create_render_target_texture(64, 64, D3DFMT_A8R8G8B8)
        .unwrap();
    let surface = target.surface_level(0).unwrap();
    let slots = RenderTargetSlots::from_reported_count(2);
    bind_pipeline_state(&device).unwrap();
    bind_target(&device, &surface, 64, 64, slots).unwrap();

    assert_eq!(device.render_state(D3DRS_STENCILENABLE).unwrap(), 0);
    assert_eq!(device.render_state(D3DRS_SCISSORTESTENABLE).unwrap(), 0);
    assert_eq!(
        device.render_state(D3DRS_MULTISAMPLEMASK).unwrap(),
        u32::MAX
    );
    assert_eq!(device.render_state(D3DRS_SRGBWRITEENABLE).unwrap(), 0);
    assert!(device.depth_stencil_surface().unwrap().is_none());
    assert!(device.render_target(1).is_err());
    for sampler in 0..=6 {
        assert_eq!(
            device.sampler_state(sampler, D3DSAMP_SRGBTEXTURE).unwrap(),
            0
        );
    }
    assert_eq!(
        device.sampler_state(6, D3DSAMP_ADDRESSU).unwrap(),
        D3DTADDRESS_WRAP.0 as u32
    );
    for sampler in [0, 4, 5, 6] {
        assert!(
            !device.texture_bound(sampler),
            "final-color target binding left sampler {sampler} attached"
        );
    }
}

fn final_color_state_test_device() -> Device9 {
    let window = [
        get_active_window(),
        get_foreground_window(),
        get_desktop_window().unwrap_or(std::ptr::null_mut()),
    ]
    .into_iter()
    .find(|window| !window.is_null())
    .expect("Wine must expose a window for D3D9 state validation");
    let direct3d = create_direct3d9().expect("D3D9 runtime");
    direct3d
        .create_windowed_device(window, 64, 64, D3DDEVTYPE_HAL)
        .or_else(|_| direct3d.create_windowed_device(window, 64, 64, D3DDEVTYPE_NULLREF))
        .expect("HAL or NULLREF D3D9 device")
}

#[test]
fn fullscreen_geometry_obeys_the_d3d9_half_pixel_and_triangle_strip_contract() {
    let quad = fullscreen_quad(1919, 1079);
    assert_eq!(
        [quad[0].x, quad[0].y, quad[0].u, quad[0].v],
        [-0.5, -0.5, 0.0, 0.0]
    );
    assert_eq!(
        [quad[1].x, quad[1].y, quad[1].u, quad[1].v],
        [1918.5, -0.5, 1.0, 0.0]
    );
    assert_eq!(
        [quad[2].x, quad[2].y, quad[2].u, quad[2].v],
        [-0.5, 1078.5, 0.0, 1.0]
    );
    assert_eq!(
        [quad[3].x, quad[3].y, quad[3].u, quad[3].v],
        [1918.5, 1078.5, 1.0, 1.0]
    );
    assert!(
        quad.iter()
            .all(|vertex| vertex.z == 0.0 && vertex.rhw == 1.0)
    );
}
