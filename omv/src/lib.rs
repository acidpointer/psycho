//! Loader-hosted graphics module.
//!
//! This crate is intentionally separate from `psycho-engine-fixes`: graphics
//! hooks and Direct3D state management should be developed and tested without
//! increasing the blast radius of allocator or engine-fix changes.

#[path = "support/asset_scanner.rs"]
mod asset_scanner;
mod backend;
mod compat;
mod config;
mod current_look;
mod effects;
#[path = "support/file_io.rs"]
mod file_io;
#[path = "world/fnv_local_lights/mod.rs"]
mod fnv_local_lights;
#[path = "world/fnv_render.rs"]
mod fnv_render;
#[path = "world/fnv_world_pipeline/mod.rs"]
mod fnv_world_pipeline;
#[path = "world/graphics_diagnostics.rs"]
mod graphics_diagnostics;
mod hooks;
#[path = "screen/input.rs"]
mod input;
mod interop;
#[path = "support/lifecycle.rs"]
mod lifecycle;
#[path = "screen/luts.rs"]
mod luts;
mod nvse_plugin;
mod plugininfo;
mod presets;
#[path = "world/render_state.rs"]
mod render_state;
#[path = "screen/runtime/mod.rs"]
mod runtime;
#[path = "screen/shaders/mod.rs"]
mod shaders;
mod startup;

#[cfg(test)]
#[path = "support/test_workspace.rs"]
mod test_workspace;

#[path = "screen/phases.rs"]
mod shader_phases;

#[path = "screen/hlsl.rs"]
mod hlsl;

#[path = "world/geometry_dispatch.rs"]
mod geometry_dispatch;

/// Compose the native light inventory and shadow producer at the common entry.
/// The inventory owner publishes source data independently of either consumer.
unsafe extern "C" fn world_light_callback(
    receiver: *mut core::ffi::c_void,
    caller_ebp: usize,
    variant_code: u32,
) {
    unsafe {
        fnv_local_lights::run_world_light_epoch(
            receiver,
            caller_ebp,
            variant_code,
            effects::shadows::local_light_scene_identity,
            |context, diagnostics| {
                effects::shadows::handle_common_entry(
                    context,
                    fnv_world_pipeline::shadow_generation_camera,
                    || {
                        fnv_local_lights::capture_scene_light_frame(
                            diagnostics(),
                            false,
                            effects::shadows::local_light_scene_identity,
                        )
                    },
                )
            },
        )
    }
}
