//! Report native PBR admission and binding decisions through the opt-in diagnostics path.

use super::*;

pub(super) fn log_land_lod_failure(reason: &'static str) {
    diagnostics::record_terrain_fallback(diagnostics::TerrainDrawFamily::LandLod);
    if !LAND_LOD_FAILURE_LOGGED.swap(true, Ordering::AcqRel) {
        log::warn!("[PBR] LandLOD PBR kept vanilla: {reason}");
    }
}

/// Native sampler names for one terrain family's required stages.
const LAND_LOD_SAMPLER_LABELS: &[(u32, &str)] = &[
    (0, "BaseMap"),
    (1, "NormalMap"),
    (4, "LODParentTex"),
    (6, "LODParentNormals"),
    (7, "LODLandNoise"),
];

const TERRAIN_FADE_SAMPLER_LABELS: &[(u32, &str)] =
    &[(0, "BaseMap"), (1, "NormalMap"), (2, "LODLandNoise")];

/// Render the missing bits of `mask` as `s<stage> <native name>` entries.
///
/// Cold path: only runs inside an already rate-limited warn branch, so the
/// small allocation is irrelevant next to making the next captured log
/// self-identifying.
pub(super) fn missing_sampler_label_list(labels: &[(u32, &str)], mask: u16) -> String {
    let mut text = String::new();
    for (stage, name) in labels {
        if *stage < 16 && mask & (1u16 << stage) != 0 {
            if !text.is_empty() {
                text.push_str(", ");
            }
            text.push_str(&format!("s{stage} {name}"));
        }
    }
    text
}

fn close_terrain_sampler_label(stage: u32) -> String {
    match stage {
        0..=6 => format!("s{stage} BaseMap[{stage}]"),
        7..=13 => format!("s{stage} NormalMap[{}]", stage - 7),
        _ => format!("s{stage} canopy/supplemental"),
    }
}

fn close_terrain_missing_sampler_labels(mask: u16) -> String {
    let mut text = String::new();
    for stage in 0..16u32 {
        if mask & (1u16 << stage) != 0 {
            if !text.is_empty() {
                text.push_str(", ");
            }
            text.push_str(&close_terrain_sampler_label(stage));
        }
    }
    text
}

pub(super) fn log_land_lod_missing_samplers(missing_sampler_mask: u16) {
    diagnostics::record_terrain_fallback(diagnostics::TerrainDrawFamily::LandLod);
    if !LAND_LOD_MISSING_SAMPLER_LOGGED.swap(true, Ordering::AcqRel) {
        log::warn!(
            "[PBR] LandLOD PBR kept vanilla: missing_sampler_mask=0x{missing_sampler_mask:04X} required_sampler_mask=0x{:04X} missing=[{}]",
            required_sampler_mask(LAND_LOD_SAMPLERS),
            missing_sampler_label_list(LAND_LOD_SAMPLER_LABELS, missing_sampler_mask),
        );
    }
}

pub(super) fn log_terrain_fade_failure(reason: &'static str) {
    diagnostics::record_terrain_fallback(diagnostics::TerrainDrawFamily::TerrainFade);
    if !TERRAIN_FADE_FAILURE_LOGGED.swap(true, Ordering::AcqRel) {
        log::warn!("[PBR] TerrainFade PBR kept vanilla: {reason}");
    }
}

pub(super) fn log_terrain_fade_missing_samplers(missing_sampler_mask: u16) {
    diagnostics::record_terrain_fallback(diagnostics::TerrainDrawFamily::TerrainFade);
    if !TERRAIN_FADE_MISSING_SAMPLER_LOGGED.swap(true, Ordering::AcqRel) {
        log::warn!(
            "[PBR] TerrainFade PBR kept vanilla: missing_sampler_mask=0x{missing_sampler_mask:04X} required_sampler_mask=0x{:04X} missing=[{}]",
            required_sampler_mask(TERRAIN_FADE_SAMPLERS),
            missing_sampler_label_list(TERRAIN_FADE_SAMPLER_LABELS, missing_sampler_mask),
        );
    }
}

pub(super) fn log_close_terrain_failure(reason: &'static str) {
    diagnostics::record_terrain_fallback(diagnostics::TerrainDrawFamily::CloseTerrain);
    if !CLOSE_TERRAIN_FAILURE_LOGGED.swap(true, Ordering::AcqRel) {
        log::warn!("[PBR] CloseTerrain PBR kept vanilla: {reason}");
    }
}

pub(super) fn log_close_terrain_missing_samplers(
    pixel_index: usize,
    texture_count: u32,
    missing_sampler_mask: u16,
) {
    diagnostics::record_terrain_fallback(diagnostics::TerrainDrawFamily::CloseTerrain);
    if !CLOSE_TERRAIN_FAILURE_LOGGED.swap(true, Ordering::AcqRel) {
        log::warn!(
            "[PBR] CloseTerrain PBR kept vanilla: pixel=B[{pixel_index}] textures={texture_count} missing_sampler_mask=0x{missing_sampler_mask:04X} missing=[{}]",
            close_terrain_missing_sampler_labels(missing_sampler_mask),
        );
    }
}

/// Map one admission rejection to a stable log bit and human-readable label.
fn object_rejection_log_entry(reason: ObjectDrawRejectReason) -> (u32, &'static str) {
    match reason {
        ObjectDrawRejectReason::CloseTerrainMaterial => (0, "close-terrain material row"),
        ObjectDrawRejectReason::TerrainZeroResource => (1, "terrain zero-resource row"),
        ObjectDrawRejectReason::TerrainLightResource => (2, "terrain light-resource row"),
        ObjectDrawRejectReason::TerrainHelper => (3, "terrain helper row"),
        ObjectDrawRejectReason::MissingD3DState => (4, "D3D state unavailable"),
        ObjectDrawRejectReason::MissingShaderRecord => (5, "shader record unavailable"),
        ObjectDrawRejectReason::MissingTableIdentity => (6, "shader table identity unavailable"),
        ObjectDrawRejectReason::TableIdentityMismatch => (7, "shader table identity mismatch"),
        ObjectDrawRejectReason::TerrainTableSlot => (8, "terrain table slot"),
        ObjectDrawRejectReason::EnvMapTableSlot => (9, "env-map table slot"),
        ObjectDrawRejectReason::UnsupportedObjectPair => (10, "unsupported object pair"),
        ObjectDrawRejectReason::MissingReplacementResource => {
            (11, "replacement resource not ready")
        }
        ObjectDrawRejectReason::HandleStateMismatch => (12, "native wrapper handle state changed"),
        ObjectDrawRejectReason::MissingSampler => (13, "required material sampler unbound"),
    }
}

/// Warn once per rejection reason when an object batch keeps native shading.
///
/// Every rejection is transient by design — the next batch re-evaluates — so
/// the line states the consequence and the automatic retry instead of
/// implying a permanent failure.
pub(super) fn log_object_admission_failure_once(reason: ObjectDrawRejectReason) {
    let (bit, label) = object_rejection_log_entry(reason);
    let mask = 1u32 << bit;
    if OBJECT_REJECTION_LOGGED_BITS.fetch_or(mask, Ordering::AcqRel) & mask == 0 {
        log::warn!("[PBR] Object draw kept native ({label}); later batches retry automatically");
    }
}

pub(super) fn close_terrain_sample_index(
    texture_count: u32,
    supplemental: bool,
    odd_row: bool,
) -> Option<usize> {
    if texture_count == 0 || texture_count > 7 {
        return None;
    }
    Some((texture_count - 1) as usize + 7 * usize::from(supplemental) + 14 * usize::from(odd_row))
}

/// Record one admitted-to-light-capture close-terrain geometry sample.
///
/// The population is every geometry that passed sampler validation, because
/// the canopy design decision depends on how often payload-carrying draws
/// coincide with odd engine rows and high layer counts on real terrain paths.
pub(in crate::effects::pbr) fn record_close_terrain_draw_sample(
    texture_count: u32,
    supplemental: bool,
    odd_row: bool,
) {
    if let Some(index) = close_terrain_sample_index(texture_count, supplemental, odd_row) {
        CLOSE_TERRAIN_DRAW_SAMPLES[index].fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) fn close_terrain_emission_due(frame: u32) -> bool {
    frame != 0 && frame % CLOSE_TERRAIN_SAMPLE_EMISSION_INTERVAL_FRAMES == 0
}

fn close_terrain_sample_group_total(supplemental: bool, odd_row: bool) -> (u64, String) {
    let mut total = 0u64;
    let mut detail = String::new();
    for texture_count in 1..=7u32 {
        let index = match close_terrain_sample_index(texture_count, supplemental, odd_row) {
            Some(index) => index,
            None => continue,
        };
        let count = CLOSE_TERRAIN_DRAW_SAMPLES[index].load(Ordering::Relaxed);
        if count == 0 {
            continue;
        }
        total += u64::from(count);
        if !detail.is_empty() {
            detail.push(' ');
        }
        detail.push_str(&format!("{texture_count}:{count}"));
    }
    (total, detail)
}

/// Emit the bounded close-terrain draw matrix at the opt-in diagnostic cadence.
///
/// Detailed diagnostics are already gated by the caller; this adds only the
/// interval check so an open menu produces a few summary lines instead of
/// per-draw traffic.
pub(in crate::effects::pbr) fn log_close_terrain_draw_samples_if_due(detailed: bool) {
    if !detailed {
        return;
    }
    let frame = CLOSE_TERRAIN_SAMPLE_EMISSION_FRAME.fetch_add(1, Ordering::Relaxed);
    if !close_terrain_emission_due(frame) {
        return;
    }
    for (odd_row, parity) in [(false, "even"), (true, "odd")] {
        for (supplemental, mode) in [(false, "native-only"), (true, "supplemental")] {
            let (total, detail) = close_terrain_sample_group_total(supplemental, odd_row);
            if total == 0 {
                continue;
            }
            log::info!(
                "[PBR] Close terrain samples {parity}/{mode}: total={total} textures={detail}"
            );
        }
    }
}

pub(super) fn log_land_lod_constants(requested: [[f32; 4]; 2], observed: [[f32; 4]; 2]) {
    let mut signature = 0x811C_9DC5u32;
    for value in requested.into_iter().flatten() {
        let quantized = (value * 1000.0).round() as i32 as u32;
        signature = (signature ^ quantized).wrapping_mul(0x0100_0193);
    }
    if LAND_LOD_LAST_CONSTANT_SIGNATURE.swap(signature, Ordering::AcqRel) == signature
        || LAND_LOD_CONSTANT_LOG_COUNT.fetch_add(1, Ordering::Relaxed) >= 16
    {
        return;
    }

    let matches = requested == observed;
    log::info!(
        "[PBR_LANDLOD_CONSTANTS] requested=c89[{:.3},{:.3},{:.3},{:.3}] c90[{:.3},{:.3},{:.3},{:.3}] observed=c89[{:.3},{:.3},{:.3},{:.3}] c90[{:.3},{:.3},{:.3},{:.3}] match={matches}",
        requested[0][0],
        requested[0][1],
        requested[0][2],
        requested[0][3],
        requested[1][0],
        requested[1][1],
        requested[1][2],
        requested[1][3],
        observed[0][0],
        observed[0][1],
        observed[0][2],
        observed[0][3],
        observed[1][0],
        observed[1][1],
        observed[1][2],
        observed[1][3],
    );
}

pub(super) unsafe extern "thiscall" fn hook_set_texture(
    render_state: *mut c_void,
    stage: u32,
    texture: *mut c_void,
) {
    let Ok(original) = SET_TEXTURE_HOOK.original() else {
        return;
    };
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::SetTexture, 1);
    // This fixed atomic mirror is shared with native sky. It must remain
    // authoritative while PBR is disabled; otherwise enabling sky alone would
    // have to query texture state back from the driver at geometry frequency.
    let selector = if super::super::detailed_enabled() {
        engine_contracts::current_draw_selector_address_fast()
    } else {
        0
    };
    super::super::samplers::record_texture_binding(stage, texture, selector);
    unsafe {
        original(render_state, stage, texture);
    }

    texture_binding_changed(stage, !texture.is_null());
}

pub(super) unsafe extern "thiscall" fn hook_remove_texture(
    render_state: *mut c_void,
    texture: *mut c_void,
) {
    let Some(hooks) = texture_lifecycle_hooks() else {
        return;
    };
    let Ok(original) = hooks.remove.original() else {
        return;
    };
    let mut removed_stages = 0u16;
    if !texture.is_null() {
        // Safety: E88A60 accesses these same sixteen pointer-aligned fields
        // on its live thiscall receiver. NiDX9TextureData destruction calls
        // this boundary before releasing the COM texture. The render path is
        // serialized; snapshot before the provider zeros matching entries.
        let cache = unsafe {
            render_state
                .cast::<u8>()
                .add(RENDER_STATE_TEXTURE_CACHE_OFFSET)
                .cast::<*mut c_void>()
        };
        for stage in 0..16 {
            if unsafe { cache.add(stage).read() } == texture {
                removed_stages |= 1u16 << stage;
            }
        }
        // A failed restore followed by cache clearing can leave the borrowed
        // s14 transaction with a rollback identity absent from the CPU cache.
        // That identity must retire before its owning texture data releases
        // the resource; the device currently retains OMV's texture instead.
        let stage = device_resources::SUPPLEMENTAL_LIGHT_SAMPLER;
        if PENDING_CLOSE_TERRAIN_LIGHT_TEXTURE_BOUND.load(Ordering::Acquire)
            && samplers::tracked_texture_binding(stage)
                == TrackedTextureBinding::Bound(texture as usize)
        {
            removed_stages |= 1u16 << stage;
        }
    }
    unsafe { original(render_state, texture) };
    // Use the native cache's exact removal mask. After ClearTextureList the
    // driver may still own a texture which is absent from that cache; matching
    // only the mirror identity would falsely report an unbind in that case.
    samplers::record_removed_texture_stages(removed_stages);
    if removed_stages & (1u16 << device_resources::SUPPLEMENTAL_LIGHT_SAMPLER) != 0
        && let Some(device_ptr) = crate::backend::d3d_device_ptr()
        && let Some(device) = unsafe { Device9Ref::from_raw_void(device_ptr) }
    {
        restore_supplemental_light_texture(&device);
    }
    for stage in 0..16 {
        if removed_stages & (1u16 << stage) != 0 {
            texture_binding_changed(stage, false);
        }
    }
}

pub(super) unsafe extern "thiscall" fn hook_clear_texture_list(render_state: *mut c_void) {
    let Some(hooks) = texture_lifecycle_hooks() else {
        return;
    };
    let Ok(original) = hooks.clear.original() else {
        return;
    };
    if let Some(device_ptr) = crate::backend::d3d_device_ptr()
        && let Some(device) = unsafe { Device9Ref::from_raw_void(device_ptr) }
    {
        restore_supplemental_sampler_state(&device);
        restore_supplemental_light_texture(&device);
    }
    unsafe { original(render_state) };
    // E889B0 only clears CPU cache entries, so null is not authoritative.
    // Preserve s14's rollback identity if device loss prevented restoration;
    // its active marker continues to block admission until restore or reset.
    let preserved = if PENDING_CLOSE_TERRAIN_LIGHT_TEXTURE_BOUND.load(Ordering::Acquire) {
        1u16 << device_resources::SUPPLEMENTAL_LIGHT_SAMPLER
    } else {
        0
    };
    samplers::invalidate_texture_bindings(preserved);
    let required = PENDING_REQUIRED_SAMPLER_MASK.load(Ordering::Relaxed);
    PENDING_MISSING_SAMPLER_MASK.store(required, Ordering::Relaxed);
    PENDING_DRAW_EVALUATED.store(false, Ordering::Release);
}
