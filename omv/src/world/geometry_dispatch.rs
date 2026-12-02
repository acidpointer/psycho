//! Captured native triangle submission shared by diagnostics, PBR, and shadows.

use libpsycho::os::windows::hook::pointer::PointerSlotHookContainer;
use std::{
    ffi::c_void,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

pub(crate) type RenderGeometryFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);

pub(crate) static RENDER_TRI_SHAPE_HOOK: LazyLock<PointerSlotHookContainer<RenderGeometryFn>> =
    LazyLock::new(PointerSlotHookContainer::new);
pub(crate) static RENDER_TRI_STRIPS_HOOK: LazyLock<PointerSlotHookContainer<RenderGeometryFn>> =
    LazyLock::new(PointerSlotHookContainer::new);

/// Submit one shadow-pass triangle geometry through the original renderer.
///
/// The normal OMV geometry detours are intentionally bypassed: PBR and sky
/// replacements describe the main color pass and must not overwrite the
/// shadow producer's dedicated shaders. The returned `false` means the
/// corresponding resident hook has no valid trampoline, in which case the
/// caller must abort replacement production and restore D3D state.
///
/// # Safety
///
/// `renderer` and `geometry` must be the live engine objects for the current
/// serialized render transaction. The caller must have bound valid shadow
/// shaders, constants, streams, indices, and declaration/FVF.
pub(crate) unsafe fn submit_shadow_geometry(
    renderer: *mut c_void,
    geometry: *mut c_void,
    strips: bool,
) -> bool {
    let hook = if strips {
        &RENDER_TRI_STRIPS_HOOK
    } else {
        &RENDER_TRI_SHAPE_HOOK
    };
    let Ok(original) = hook.original() else {
        return false;
    };
    unsafe { original(renderer, geometry) };
    true
}

pub(crate) static ENGINE_HOOKS_READY: AtomicBool = AtomicBool::new(false);
/// Return a stable diagnostic label for native draw ownership.
pub(crate) fn draw_interposition_status_label() -> &'static str {
    if ENGINE_HOOKS_READY.load(Ordering::Acquire) {
        "engine-owned"
    } else {
        "unavailable"
    }
}
