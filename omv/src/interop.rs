//! DeferredInit readiness reporting for OMV's graphics hook groups.

pub(crate) fn log_startup_matrix() {
    if !log::log_enabled!(log::Level::Debug) {
        return;
    }
    let engine = crate::hooks::interoperability_status();
    let scene = crate::fnv_render::interoperability_status();
    let pbr = crate::effects::pbr::interoperability_status();
    let sky = crate::effects::sky::interoperability_status();
    let lights = crate::fnv_local_lights::interoperability_status();
    let matrix = [
        ("Presentation", crate::lifecycle::deferred_graphics_ready()),
        ("Reset", engine.reset_ready),
        ("Image space", scene.image_space_ready),
        ("Water classification", scene.water_ready),
        ("World phase", scene.world_ready),
        ("First person", scene.first_person_ready),
        ("Pre-alpha", scene.pre_alpha_ready),
        ("Geometry", engine.geometry_ready),
        ("Texture mirror", pbr.texture_ready),
        ("PBR selection", pbr.selection_ready),
        ("PBR package", pbr.package_ready),
        ("PBR terrain", pbr.terrain_ready),
        ("Sky constants", sky.constants_ready),
        ("Local-light epoch", lights.epoch_ready),
        ("Completed shadow", lights.completed_shadow_ready),
        (
            "Native shadow replacement",
            lights.native_shadow_replacement_ready,
        ),
    ]
    .into_iter()
    .map(|(name, ready)| {
        let state = if ready { "active" } else { "unavailable" };
        format!("{name}={state}")
    })
    .collect::<Vec<_>>()
    .join(", ");
    log::debug!("[INTEROP] Deferred capability matrix: {matrix}");
}
