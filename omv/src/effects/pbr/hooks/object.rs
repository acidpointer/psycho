//! Admit object replacements and track native shader-table identity across package transitions.

use super::*;

fn try_prepare_object_replacement(pass_index: u32) -> Option<PreparedObjectReplacement> {
    let selector = engine_contracts::current_draw_selector_address_fast() as *mut c_void;
    try_prepare_object_replacement_for_selector(selector, pass_index)
}

pub(super) fn try_prepare_object_replacement_for_selector(
    selector: *mut c_void,
    pass_index: u32,
) -> Option<PreparedObjectReplacement> {
    let _span = crate::graphics_diagnostics::span(
        crate::graphics_diagnostics::Interval::PbrObjectPreparation,
    );
    let Some((vertex_shader, pixel_shader)) = engine_contracts::current_pass_shaders_fast() else {
        log_object_admission_failure_once(ObjectDrawRejectReason::MissingD3DState);
        return None;
    };
    let diagnostics_enabled = super::super::detailed_enabled();

    let vertex_record = match resolve_current_shader_record(vertex_shader, ShaderStage::Vertex) {
        Ok(record) => record,
        Err(reason) => {
            if diagnostics_enabled {
                record_unresolved_table_pair(
                    engine_contracts::DrawSnapshot::default(),
                    pass_index,
                    vertex_shader,
                    pixel_shader,
                    reason,
                );
                diagnostics::record_object_draw_gate_rejection(reason, 0, 0);
            }
            log_object_admission_failure_once(reason);
            return None;
        }
    };
    let pixel_record = match resolve_current_shader_record(pixel_shader, ShaderStage::Pixel) {
        Ok(record) => record,
        Err(reason) => {
            if diagnostics_enabled {
                record_unresolved_table_pair(
                    engine_contracts::DrawSnapshot::default(),
                    pass_index,
                    vertex_shader,
                    pixel_shader,
                    reason,
                );
                diagnostics::record_object_draw_gate_rejection(reason, 0, 0);
            }
            log_object_admission_failure_once(reason);
            return None;
        }
    };
    if vertex_record.stage != ShaderStage::Vertex || pixel_record.stage != ShaderStage::Pixel {
        if diagnostics_enabled {
            diagnostics::record_object_draw_gate_rejection(
                ObjectDrawRejectReason::TableIdentityMismatch,
                0,
                0,
            );
        }
        log_object_admission_failure_once(ObjectDrawRejectReason::TableIdentityMismatch);
        return None;
    }
    let mut draw_snapshot = if diagnostics_enabled {
        engine_contracts::current_draw_snapshot(selector, pass_index)
    } else {
        engine_contracts::DrawSnapshot::default()
    };

    // Only a proven PPLighting wrapper pair authorizes interpreting the
    // callback-owned selector layout. Missing or malformed selector state is
    // fail-closed and preserves the native pair.
    let admission = engine_contracts::object_draw_admission(selector, pass_index);
    if matches!(admission, ObjectDrawAdmission::Unavailable) {
        if diagnostics_enabled {
            diagnostics::record_object_draw_gate_rejection(
                ObjectDrawRejectReason::MissingD3DState,
                0,
                selector as usize,
            );
        }
        log_object_admission_failure_once(ObjectDrawRejectReason::MissingD3DState);
        return None;
    }
    if let ObjectDrawAdmission::Reject(rejection) = admission {
        draw_snapshot.rejection = Some(rejection);
    }
    if diagnostics_enabled {
        diagnostics::record_object_draw_context(draw_snapshot);
        record_current_table_pair(vertex_shader, pixel_shader);
    }

    let draw_trace = if diagnostics_enabled {
        diagnostics::ObjectDrawTrace {
            key: object_draw_key(draw_snapshot, vertex_shader, pixel_shader),
            geometry: draw_snapshot.geometry,
            property: draw_snapshot.property,
            pass: draw_snapshot.pass,
            pass_index,
            selector: draw_snapshot.selector,
            selector_state: draw_snapshot.selector_state,
            active_layer_count: draw_snapshot.active_layer_count,
            scanned_entries: draw_snapshot.scanned_entries,
            vertex_index: vertex_record.table_index,
            pixel_index: pixel_record.table_index,
        }
    } else {
        diagnostics::ObjectDrawTrace::default()
    };
    if let Some(rejection) = draw_snapshot.rejection {
        if diagnostics_enabled {
            diagnostics::record_object_contract(
                draw_trace,
                vertex_record.table_index,
                ObjectContractState::BlockedPassEntryTerrain,
            );
            diagnostics::record_object_draw_gate_rejection(
                rejection.reason,
                rejection.row,
                rejection.selector,
            );
        }
        log_object_admission_failure_once(rejection.reason);
        return None;
    }

    if diagnostics_enabled {
        diagnostics::record_object_pair(
            template_sls(vertex_record),
            template_sls(pixel_record),
            vertex_record.table_id,
            vertex_record.table_index,
            pixel_record.table_id,
            pixel_record.table_index,
        );
    }
    let contract = match object_contract_decision(vertex_record, pixel_record) {
        Ok(contract) => contract,
        Err(reason) => {
            if diagnostics_enabled {
                diagnostics::record_object_contract(
                    draw_trace,
                    vertex_record.table_index,
                    contract_state_for_rejection(reason),
                );
                diagnostics::record_object_draw_gate_rejection(reason, 0, 0);
            }
            log_object_admission_failure_once(reason);
            return None;
        }
    };
    if let Some(reason) = object_contract_rejection(contract.state) {
        if diagnostics_enabled {
            diagnostics::record_object_contract(
                draw_trace,
                contract.normalized_vertex_index,
                contract.state,
            );
            diagnostics::record_object_draw_gate_rejection(reason, 0, 0);
        }
        log_object_admission_failure_once(reason);
        return None;
    }

    let replacement_vertex = device_resources::object_shader_handle(vertex_record.template_id);
    let replacement_pixel = device_resources::object_shader_handle(pixel_record.template_id);
    if diagnostics_enabled {
        diagnostics::record_object_handles(
            vertex_record.shader,
            pixel_record.shader,
            replacement_vertex,
            replacement_pixel,
        );
    }

    let (Some(replacement_vertex), Some(replacement_pixel)) =
        (replacement_vertex, replacement_pixel)
    else {
        if diagnostics_enabled {
            diagnostics::record_object_contract(
                draw_trace,
                contract.normalized_vertex_index,
                ObjectContractState::BlockedMissingReplacementResource,
            );
            diagnostics::record_object_draw_gate_rejection(
                ObjectDrawRejectReason::MissingReplacementResource,
                0,
                0,
            );
        }
        log_object_admission_failure_once(ObjectDrawRejectReason::MissingReplacementResource);
        return None;
    };
    let Some(native_vertex) =
        engine_contracts::shader_handle_fast(vertex_record.shader, ShaderStage::Vertex)
    else {
        log_object_admission_failure_once(ObjectDrawRejectReason::HandleStateMismatch);
        return None;
    };
    let Some(native_pixel) =
        engine_contracts::shader_handle_fast(pixel_record.shader, ShaderStage::Pixel)
    else {
        log_object_admission_failure_once(ObjectDrawRejectReason::HandleStateMismatch);
        return None;
    };

    if matches!(
        contract.state,
        ObjectContractState::ImplementedOnlyLight
            | ObjectContractState::ImplementedDiffusePoint
            | ObjectContractState::ImplementedOnlySpecular
    ) {
        engine_contracts::enable_fog_for_pass(pass_index);
    }

    Some(PreparedObjectReplacement {
        pair: ShaderPairSelection {
            vertex_wrapper: vertex_record.shader,
            pixel_wrapper: pixel_record.shader,
            native_vertex,
            native_pixel,
            replacement_vertex,
            replacement_pixel,
        },
        pixel_template_id: pixel_record.template_id,
        draw_trace,
        normalized_vertex_index: contract.normalized_vertex_index,
        contract_state: contract.state,
        uses_native_specular_fade: shader_registry::object_template_uses_native_specular_fade(
            pixel_record.template_id,
        ),
        diagnostics_enabled,
    })
}

pub(super) fn bind_object_replacement(
    pass_index: u32,
    pixel_template_id: u16,
    device_generation: u32,
    pending_pair: ShaderPairSelection,
) -> bool {
    if crate::lifecycle::d3d_device_generation() != device_generation {
        record_optional_object_bind_failure(None, ObjectDrawRejectReason::HandleStateMismatch);
        return false;
    }
    let detailed = super::super::detailed_enabled();
    let replacement = detailed
        .then(|| try_prepare_object_replacement(pass_index))
        .flatten();
    if detailed && replacement.is_none() {
        diagnostics::record_object_fallback();
        return false;
    }
    if replacement.is_some_and(|replacement| {
        replacement.pair != pending_pair || replacement.pixel_template_id != pixel_template_id
    }) || !pair_still_owns_native_wrappers(pending_pair)
    {
        record_optional_object_bind_failure(
            replacement,
            ObjectDrawRejectReason::HandleStateMismatch,
        );
        return false;
    }
    let Some(device_ptr) = crate::backend::d3d_device_ptr() else {
        record_optional_object_bind_failure(replacement, ObjectDrawRejectReason::MissingD3DState);
        return false;
    };
    let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
        record_optional_object_bind_failure(replacement, ObjectDrawRejectReason::MissingD3DState);
        return false;
    };
    // SetShaders selected this exact pair through the engine wrapper/cache
    // boundary. Reading both shaders back from D3D here would synchronize the
    // driver for diagnostic confirmation of state OMV just established.
    if detailed {
        diagnostics::record_object_d3d_state(
            pending_pair.replacement_vertex,
            pending_pair.replacement_pixel,
            pending_pair.replacement_vertex,
            pending_pair.replacement_pixel,
        );
    }
    if let Err(reason) = object_replacement_record::validate_pixel_samplers(
        pixel_template_id,
        replacement.map_or(0, |replacement| replacement.draw_trace.selector),
        detailed,
    ) {
        record_optional_object_bind_failure(replacement, reason);
        return false;
    }

    if !constants::upload_object_constants(&device) {
        record_optional_object_bind_failure(replacement, ObjectDrawRejectReason::MissingD3DState);
        return false;
    }
    if detailed {
        diagnostics::record_object_constant_upload();
    }
    if let Some(replacement) = replacement {
        if replacement.uses_native_specular_fade {
            let light_capacity = shader_registry::object_template_light_count(pixel_template_id);
            let mut light_data = [[0.0; 4]; 10];
            let light_data_ready = device.vertex_shader_constant_f(25, &mut light_data).is_ok();
            let renderer_weight = light_data_ready.then_some(light_data[0][3]);
            let light_signature = light_data_ready
                .then(|| hash_light_data(&light_data, light_capacity))
                .unwrap_or(0);
            if let Some(fade) = engine_contracts::current_object_specular_fade_snapshot(
                renderer_weight,
                light_capacity,
                light_signature,
            ) {
                diagnostics::record_object_specular_fade(
                    replacement.draw_trace,
                    fade,
                    samplers::object_sampler_identity(pixel_template_id),
                );
            }
        }
        diagnostics::record_object_contract(
            replacement.draw_trace,
            replacement.normalized_vertex_index,
            replacement.contract_state,
        );
        diagnostics::record_object_replacement();
    }
    if !OBJECT_FIRST_BIND_LOGGED.swap(true, Ordering::AcqRel) {
        log::info!("[PBR] Object PBR active pass={pass_index}");
    }
    true
}

fn record_optional_object_bind_failure(
    replacement: Option<PreparedObjectReplacement>,
    reason: ObjectDrawRejectReason,
) {
    // Production mode carries no diagnostics record for these failures, so
    // the shipped log must still expose the flip class once per reason.
    log_object_admission_failure_once(reason);
    if let Some(replacement) = replacement {
        record_object_bind_failure(replacement, reason);
    }
}

fn record_object_bind_failure(
    replacement: PreparedObjectReplacement,
    reason: ObjectDrawRejectReason,
) {
    if replacement.diagnostics_enabled {
        diagnostics::record_object_contract(
            replacement.draw_trace,
            replacement.normalized_vertex_index,
            contract_state_for_rejection(reason),
        );
        diagnostics::record_object_draw_gate_rejection(reason, 0, 0);
        diagnostics::record_object_fallback();
    }
}

fn record_unresolved_table_pair(
    snapshot: engine_contracts::DrawSnapshot,
    pass_index: u32,
    vertex_shader: *mut c_void,
    pixel_shader: *mut c_void,
    reason: ObjectDrawRejectReason,
) {
    if !super::super::detailed_enabled() {
        return;
    }
    let vertex = identify_pplighting_table_slot(vertex_shader, ShaderStage::Vertex);
    let pixel = identify_pplighting_table_slot(pixel_shader, ShaderStage::Pixel);
    let vertex_index = vertex.map_or(TABLE_INDEX_UNKNOWN, |slot| slot.index);
    let pixel_index = pixel.map_or(TABLE_INDEX_UNKNOWN, |slot| slot.index);
    diagnostics::record_object_contract(
        diagnostics::ObjectDrawTrace {
            key: object_draw_key(snapshot, vertex_shader, pixel_shader),
            geometry: snapshot.geometry,
            property: snapshot.property,
            pass: snapshot.pass,
            pass_index,
            selector: snapshot.selector,
            selector_state: snapshot.selector_state,
            active_layer_count: snapshot.active_layer_count,
            scanned_entries: snapshot.scanned_entries,
            vertex_index,
            pixel_index,
        },
        vertex_index,
        contract_state_for_rejection(reason),
    );
    diagnostics::record_unresolved_table_pair(
        snapshot,
        pass_index,
        vertex_shader,
        pixel_shader,
        vertex.map_or("other", |slot| slot.label),
        vertex_index,
        pixel.map_or("other", |slot| slot.label),
        pixel_index,
        reason,
    );
}

fn record_current_table_pair(vertex_shader: *mut c_void, pixel_shader: *mut c_void) {
    let (vertex_table, vertex_index) =
        identify_object_table_slot(vertex_shader, ShaderStage::Vertex)
            .unwrap_or((shader_record::TABLE_UNKNOWN, TABLE_INDEX_UNKNOWN));
    let (pixel_table, pixel_index) = identify_object_table_slot(pixel_shader, ShaderStage::Pixel)
        .unwrap_or((shader_record::TABLE_UNKNOWN, TABLE_INDEX_UNKNOWN));

    diagnostics::record_object_pair(
        sls_from_table_slot(ShaderStage::Vertex, vertex_table, vertex_index),
        sls_from_table_slot(ShaderStage::Pixel, pixel_table, pixel_index),
        vertex_table,
        vertex_index,
        pixel_table,
        pixel_index,
    );
    diagnostics::record_object_handles(vertex_shader, pixel_shader, None, None);
}

fn sls_from_table_slot(stage: ShaderStage, table_id: u32, table_index: u32) -> u16 {
    if table_id != expected_stage_table_id(stage) || table_index == TABLE_INDEX_UNKNOWN {
        return 0;
    }
    u16::try_from(table_index)
        .ok()
        .and_then(|index| 2000u16.checked_add(index))
        .unwrap_or(0)
}

fn resolve_current_shader_record(
    shader: *mut c_void,
    stage: ShaderStage,
) -> std::result::Result<shader_record::ShaderRecordSnapshot, ObjectDrawRejectReason> {
    if let Some(record) = shader_record::find(shader)
        && record.stage == stage
        && record_matches_expected_table_slot(record)
    {
        return Ok(record);
    }

    let Some((table_id, table_index)) = identify_object_table_slot(shader, stage) else {
        return Err(ObjectDrawRejectReason::MissingTableIdentity);
    };
    if table_id != expected_stage_table_id(stage) {
        return Err(ObjectDrawRejectReason::TableIdentityMismatch);
    }
    if object_contracts::stage_table_slot_is_terrain(stage, table_index) {
        return Err(ObjectDrawRejectReason::TerrainTableSlot);
    }
    if object_contracts::stage_table_slot_is_envmap(stage, table_index) {
        return Err(ObjectDrawRejectReason::EnvMapTableSlot);
    }

    let sls_number = sls_from_table_slot(stage, table_id, table_index);
    let Some(template_ref) = shader_registry::object_template_id(stage, sls_number) else {
        return Err(ObjectDrawRejectReason::MissingShaderRecord);
    };

    shader_record::adopt_existing(shader, stage, template_ref.id, table_id, table_index)
        .or_else(|| {
            shader_record::find(shader).filter(|record| {
                record.stage == stage && record_matches_expected_table_slot(*record)
            })
        })
        .ok_or(ObjectDrawRejectReason::MissingShaderRecord)
}

fn template_sls(record: shader_record::ShaderRecordSnapshot) -> u16 {
    shader_registry::object_template_at(record.template_id)
        .map_or(0, |template| template.sls_number)
}

fn object_contract_decision(
    vertex_record: shader_record::ShaderRecordSnapshot,
    pixel_record: shader_record::ShaderRecordSnapshot,
) -> std::result::Result<ObjectContractDecision, ObjectDrawRejectReason> {
    if vertex_record.table_id == shader_record::TABLE_UNKNOWN
        || pixel_record.table_id == shader_record::TABLE_UNKNOWN
    {
        return Err(ObjectDrawRejectReason::MissingTableIdentity);
    }
    if vertex_record.table_id != TABLE_PPLIGHTING_VERTEX_C
        || pixel_record.table_id != TABLE_PPLIGHTING_PIXEL_B
    {
        return Err(ObjectDrawRejectReason::TableIdentityMismatch);
    }
    if !record_matches_expected_table_slot(vertex_record)
        || !record_matches_expected_table_slot(pixel_record)
    {
        return Err(ObjectDrawRejectReason::TableIdentityMismatch);
    }

    Ok(object_contracts::classify_pair(
        vertex_record.table_index,
        pixel_record.table_index,
    ))
}

fn record_matches_expected_table_slot(record: shader_record::ShaderRecordSnapshot) -> bool {
    let Some(template) = shader_registry::object_template_at(record.template_id) else {
        return false;
    };
    let expected_table = match template.stage {
        ShaderStage::Vertex => TABLE_PPLIGHTING_VERTEX_C,
        ShaderStage::Pixel => TABLE_PPLIGHTING_PIXEL_B,
    };
    let expected_index = u32::from(template.sls_number.saturating_sub(2000));

    record.stage == template.stage
        && record.table_id == expected_table
        && record.table_index == expected_index
        && match record.stage {
            ShaderStage::Vertex => read_shader_array_slot(
                PPLIGHTING_VERTEX_GROUP_C_ADDR,
                PPLIGHTING_VERTEX_GROUP_C_COUNT,
                record.table_index as usize,
            ),
            ShaderStage::Pixel => read_shader_array_slot(
                PPLIGHTING_PIXEL_GROUP_B_ADDR,
                PPLIGHTING_PIXEL_GROUP_B_COUNT,
                record.table_index as usize,
            ),
        } == Some(record.shader)
}

fn object_contract_rejection(state: ObjectContractState) -> Option<ObjectDrawRejectReason> {
    if object_contracts::state_is_implemented(state) {
        return None;
    }

    Some(match state {
        ObjectContractState::BlockedTerrain | ObjectContractState::BlockedPassEntryTerrain => {
            ObjectDrawRejectReason::TerrainTableSlot
        }
        ObjectContractState::BlockedEnvMap => ObjectDrawRejectReason::EnvMapTableSlot,
        ObjectContractState::BlockedMissingTemplate
        | ObjectContractState::BlockedMissingShaderRecord => {
            ObjectDrawRejectReason::MissingShaderRecord
        }
        ObjectContractState::BlockedMissingD3DState => ObjectDrawRejectReason::MissingD3DState,
        ObjectContractState::BlockedMissingTableIdentity => {
            ObjectDrawRejectReason::MissingTableIdentity
        }
        ObjectContractState::BlockedTableIdentityMismatch => {
            ObjectDrawRejectReason::TableIdentityMismatch
        }
        ObjectContractState::BlockedMissingReplacementResource => {
            ObjectDrawRejectReason::MissingReplacementResource
        }
        ObjectContractState::BlockedHandleStateMismatch => {
            ObjectDrawRejectReason::HandleStateMismatch
        }
        ObjectContractState::BlockedMissingSampler => ObjectDrawRejectReason::MissingSampler,
        ObjectContractState::BlockedUnknown | ObjectContractState::None => {
            ObjectDrawRejectReason::UnsupportedObjectPair
        }
        _ => ObjectDrawRejectReason::UnsupportedObjectPair,
    })
}

fn contract_state_for_rejection(reason: ObjectDrawRejectReason) -> ObjectContractState {
    match reason {
        ObjectDrawRejectReason::CloseTerrainMaterial
        | ObjectDrawRejectReason::TerrainZeroResource
        | ObjectDrawRejectReason::TerrainLightResource
        | ObjectDrawRejectReason::TerrainHelper
        | ObjectDrawRejectReason::TerrainTableSlot => ObjectContractState::BlockedTerrain,
        ObjectDrawRejectReason::EnvMapTableSlot => ObjectContractState::BlockedEnvMap,
        ObjectDrawRejectReason::MissingD3DState => ObjectContractState::BlockedMissingD3DState,
        ObjectDrawRejectReason::MissingShaderRecord => {
            ObjectContractState::BlockedMissingShaderRecord
        }
        ObjectDrawRejectReason::MissingTableIdentity => {
            ObjectContractState::BlockedMissingTableIdentity
        }
        ObjectDrawRejectReason::TableIdentityMismatch => {
            ObjectContractState::BlockedTableIdentityMismatch
        }
        ObjectDrawRejectReason::UnsupportedObjectPair => ObjectContractState::BlockedUnknown,
        ObjectDrawRejectReason::MissingReplacementResource => {
            ObjectContractState::BlockedMissingReplacementResource
        }
        ObjectDrawRejectReason::HandleStateMismatch => {
            ObjectContractState::BlockedHandleStateMismatch
        }
        ObjectDrawRejectReason::MissingSampler => ObjectContractState::BlockedMissingSampler,
    }
}

pub(super) fn object_draw_key(
    snapshot: engine_contracts::DrawSnapshot,
    vertex_shader: *mut c_void,
    pixel_shader: *mut c_void,
) -> u32 {
    let mut hash = 0x811C_9DC5u32;
    if snapshot.geometry != 0 {
        hash = hash_word(hash, snapshot.geometry);
        hash = hash_word(hash, snapshot.property);
        hash = hash_word(hash, snapshot.selector);
    } else {
        hash = hash_word(hash, vertex_shader as usize);
        hash = hash_word(hash, pixel_shader as usize);
    }

    if hash == 0 { 1 } else { hash }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

fn hash_word(hash: u32, value: usize) -> u32 {
    let folded = value as u32;
    hash ^ folded.wrapping_mul(0x0100_0193).rotate_left(5)
}

pub(super) fn hash_light_data(light_data: &[[f32; 4]; 10], light_capacity: u32) -> u32 {
    let mut hash = 0x811C_9DC5u32;
    for (light_index, light) in light_data
        .iter()
        .take(light_capacity.min(light_data.len() as u32) as usize)
        .enumerate()
    {
        for (component, value) in light.iter().enumerate() {
            // LightData[0].w is the distance fade reported separately.
            if light_index == 0 && component == 3 {
                continue;
            }
            hash = (hash ^ value.to_bits()).wrapping_mul(0x0100_0193);
        }
    }
    hash
}

pub(super) fn adopt_existing_object_shaders() -> u32 {
    let mut adopted = 0u32;
    for template_id in 0..shader_registry::object_template_count() {
        let Some(template) = shader_registry::object_template_at(template_id as u16) else {
            continue;
        };
        let local_index = template.sls_number.saturating_sub(2000) as usize;
        let shader = match template.stage {
            ShaderStage::Vertex => read_shader_array_slot(
                PPLIGHTING_VERTEX_GROUP_C_ADDR,
                PPLIGHTING_VERTEX_GROUP_C_COUNT,
                local_index,
            ),
            ShaderStage::Pixel => read_shader_array_slot(
                PPLIGHTING_PIXEL_GROUP_B_ADDR,
                PPLIGHTING_PIXEL_GROUP_B_COUNT,
                local_index,
            ),
        };
        let Some(shader) = shader else {
            continue;
        };
        let Some((table_id, table_index)) = expected_object_table_slot(template) else {
            continue;
        };
        if shader_record::adopt_existing(
            shader,
            template.stage,
            template_id as u16,
            table_id,
            table_index,
        )
        .is_some()
        {
            adopted += 1;
        }
    }
    adopted
}

fn expected_object_table_slot(template: &shader_registry::ShaderTemplate) -> Option<(u32, u32)> {
    let table_id = expected_stage_table_id(template.stage);
    let index = u32::from(template.sls_number.checked_sub(2000)?);
    Some((table_id, index))
}

fn expected_stage_table_id(stage: ShaderStage) -> u32 {
    match stage {
        ShaderStage::Vertex => TABLE_PPLIGHTING_VERTEX_C,
        ShaderStage::Pixel => TABLE_PPLIGHTING_PIXEL_B,
    }
}

fn identify_object_table_slot(shader: *mut c_void, stage: ShaderStage) -> Option<(u32, u32)> {
    match stage {
        ShaderStage::Vertex => find_shader_array_index(
            PPLIGHTING_VERTEX_GROUP_C_ADDR,
            PPLIGHTING_VERTEX_GROUP_C_COUNT,
            shader,
        )
        .map(|index| (TABLE_PPLIGHTING_VERTEX_C, index)),
        ShaderStage::Pixel => find_shader_array_index(
            PPLIGHTING_PIXEL_GROUP_B_ADDR,
            PPLIGHTING_PIXEL_GROUP_B_COUNT,
            shader,
        )
        .map(|index| (TABLE_PPLIGHTING_PIXEL_B, index)),
    }
}

fn identify_pplighting_table_slot(
    shader: *mut c_void,
    stage: ShaderStage,
) -> Option<PplightingTableSlot> {
    let tables: &[(&'static str, usize, usize)] = match stage {
        ShaderStage::Vertex => &[
            (
                "A",
                PPLIGHTING_VERTEX_GROUP_A_ADDR,
                PPLIGHTING_VERTEX_GROUP_A_COUNT,
            ),
            (
                "B",
                PPLIGHTING_VERTEX_GROUP_B_ADDR,
                PPLIGHTING_VERTEX_GROUP_B_COUNT,
            ),
            (
                "C",
                PPLIGHTING_VERTEX_GROUP_C_ADDR,
                PPLIGHTING_VERTEX_GROUP_C_COUNT,
            ),
        ],
        ShaderStage::Pixel => &[
            (
                "A",
                PPLIGHTING_PIXEL_GROUP_A_ADDR,
                PPLIGHTING_PIXEL_GROUP_A_COUNT,
            ),
            (
                "B",
                PPLIGHTING_PIXEL_GROUP_B_ADDR,
                PPLIGHTING_PIXEL_GROUP_B_COUNT,
            ),
        ],
    };

    for (label, base, count) in tables {
        if let Some(index) = find_shader_array_index(*base, *count, shader) {
            return Some(PplightingTableSlot {
                label: *label,
                index,
            });
        }
    }
    None
}

/// One open-addressed slot of a per-table shader-pointer index map.
///
/// Slot zero is the empty marker: native shader COM pointers are at least
/// 16-byte aligned, so a null shader slot never collides with a live entry.
pub(super) struct TableIndexEntry {
    pub(super) shader: AtomicUsize,
    pub(super) index: AtomicU32,
    /// Table fingerprint validating negative entries: the last slot's shader
    /// pointer at the time the absence was recorded. A rebuilt or grown table
    /// changes the fingerprint and voids the cached absence.
    fingerprint: AtomicUsize,
}

/// Index sentinel marking a proven-absent shader. Validated against the
/// group's table fingerprint instead of a live slot.
const TABLE_INDEX_NEGATIVE: u32 = u32::MAX;

impl TableIndexEntry {
    pub(super) const fn empty() -> Self {
        Self {
            shader: AtomicUsize::new(0),
            index: AtomicU32::new(0),
            fingerprint: AtomicUsize::new(0),
        }
    }
}

/// Return which per-table index map serves `base`, with the group's count.
///
/// The map turns the first full linear scan of a group into a population
/// pass: every subsequently encountered shader resolves through one probe
/// and one validated slot read instead of rescanning the group.
pub(super) fn table_index_map_for_base(base: usize) -> Option<usize> {
    TABLE_INDEX_GROUPS.iter().position(|group| group.0 == base)
}

pub(super) fn table_index_map_probe(shader: usize) -> usize {
    (shader >> 4) % TABLE_INDEX_MAP_CAPACITY
}

/// Look `shader` up in the group's map and validate the mapped slot.
///
/// Validation reads the live table slot and compares it with the requested
/// shader, so a stale entry left by a rebuilt shader package cannot return a
/// wrong index; it is simply treated as a miss and overwritten by the next
/// scan.
/// Outcome of one validated map probe.
pub(super) enum TableIndexHit {
    /// Live slot validated at the returned index.
    Positive(u32),
    /// Proven absence whose table fingerprint still matches.
    Negative,
    /// No entry, or an entry whose validation failed.
    Miss,
}

/// Look `shader` up in the group's map and validate the mapped entry.
///
/// Positive entries validate against the live table slot, so a stale entry
/// left by a rebuilt shader package cannot return a wrong index. Negative
/// entries validate against the group's last-slot fingerprint, so a table
/// that grew or was rebuilt voids the cached absence and the caller rescans.
pub(super) fn table_index_map_lookup(
    maps: &[TableIndexEntry],
    group: usize,
    base: usize,
    count: usize,
    shader: usize,
) -> TableIndexHit {
    let map = &maps[group * TABLE_INDEX_MAP_CAPACITY..(group + 1) * TABLE_INDEX_MAP_CAPACITY];
    let mut probe = table_index_map_probe(shader);
    for _ in 0..TABLE_INDEX_MAP_CAPACITY {
        let entry = &map[probe];
        let stored = entry.shader.load(Ordering::Acquire);
        if stored == 0 {
            // Linear probing keeps every live entry at or after its hash
            // slot, so the first empty slot ends the probe.
            return TableIndexHit::Miss;
        }
        if stored == shader {
            let index = entry.index.load(Ordering::Relaxed);
            if index == TABLE_INDEX_NEGATIVE {
                let fingerprint = entry.fingerprint.load(Ordering::Relaxed);
                let last = unsafe { (base as *const *mut c_void).add(count - 1).read() };
                if fingerprint != 0 && last as usize == fingerprint {
                    return TableIndexHit::Negative;
                }
                return TableIndexHit::Miss;
            }
            if (index as usize) < count {
                let slot = unsafe { (base as *const *mut c_void).add(index as usize).read() };
                if slot as usize == shader {
                    return TableIndexHit::Positive(index);
                }
            }
            return TableIndexHit::Miss;
        }
        probe = (probe + 1) % TABLE_INDEX_MAP_CAPACITY;
    }
    TableIndexHit::Miss
}

/// Insert one live slot into the group's map, best-effort.
///
/// A full or contended map simply leaves the entry out; later lookups for
/// that shader fall back to the bounded linear scan, exactly as before.
pub(super) fn table_index_map_insert(
    maps: &[TableIndexEntry],
    group: usize,
    shader: usize,
    index: u32,
    fingerprint: usize,
) {
    if shader == 0 {
        return;
    }
    let map = &maps[group * TABLE_INDEX_MAP_CAPACITY..(group + 1) * TABLE_INDEX_MAP_CAPACITY];
    let mut probe = table_index_map_probe(shader);
    for _ in 0..TABLE_INDEX_MAP_CAPACITY {
        let entry = &map[probe];
        match entry
            .shader
            .compare_exchange(0, shader, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                entry.index.store(index, Ordering::Release);
                entry.fingerprint.store(fingerprint, Ordering::Release);
                return;
            }
            Err(stored) if stored == shader => {
                entry.index.store(index, Ordering::Release);
                entry.fingerprint.store(fingerprint, Ordering::Release);
                return;
            }
            Err(_) => {}
        }
        probe = (probe + 1) % TABLE_INDEX_MAP_CAPACITY;
    }
}

pub(super) fn find_shader_array_index(
    base: usize,
    count: usize,
    shader: *mut c_void,
) -> Option<u32> {
    if shader.is_null() || !*SHADER_TABLES_READABLE {
        return None;
    }

    let cache_index = ((shader as usize >> 4) ^ (base >> 4)) % TABLE_LOOKUP_CACHE_COUNT;
    let cached = &TABLE_LOOKUP_CACHE[cache_index];
    if cached.shader.load(Ordering::Acquire) == shader as usize
        && cached.base.load(Ordering::Relaxed) == base
    {
        let index = cached.index.load(Ordering::Relaxed);
        if index < count as u32 {
            let slot = unsafe { (base as *const *mut c_void).add(index as usize).read() };
            if slot == shader {
                crate::graphics_diagnostics::add(
                    crate::graphics_diagnostics::Counter::ShaderTablePositiveHit,
                    1,
                );
                return Some(index);
            }
        }
    }

    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::ShaderTableMiss, 1);
    let Some(group) = table_index_map_for_base(base) else {
        // An unindexed group keeps the original bounded linear scan.
        for index in 0..count {
            crate::graphics_diagnostics::add(
                crate::graphics_diagnostics::Counter::ShaderTableEntry,
                1,
            );
            let slot = unsafe { (base as *const *mut c_void).add(index) };
            if unsafe { slot.read() } == shader {
                cached.shader.store(0, Ordering::Release);
                cached.base.store(base, Ordering::Relaxed);
                cached.index.store(index as u32, Ordering::Relaxed);
                cached.shader.store(shader as usize, Ordering::Release);
                return Some(index as u32);
            }
        }
        return None;
    };
    let maps = &*TABLE_INDEX_MAPS;
    match table_index_map_lookup(maps, group, base, count, shader as usize) {
        TableIndexHit::Positive(index) => {
            crate::graphics_diagnostics::add(
                crate::graphics_diagnostics::Counter::ShaderTablePositiveHit,
                1,
            );
            cached.shader.store(0, Ordering::Release);
            cached.base.store(base, Ordering::Relaxed);
            cached.index.store(index, Ordering::Relaxed);
            cached.shader.store(shader as usize, Ordering::Release);
            return Some(index);
        }
        // A validated absence skips the rescan; the fingerprint check inside
        // the lookup already voided stale negatives from rebuilt tables.
        TableIndexHit::Negative => {
            return None;
        }
        TableIndexHit::Miss => {}
    }
    // One bounded scan answers this lookup and populates the group's map, so
    // later first-encounters of other shaders in this group resolve through
    // a single validated probe.
    let fingerprint = unsafe { (base as *const *mut c_void).add(count - 1).read() } as usize;
    for index in 0..count {
        crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::ShaderTableEntry, 1);
        let slot = unsafe { (base as *const *mut c_void).add(index) };
        let found = unsafe { slot.read() };
        if found == shader {
            table_index_map_insert(maps, group, found as usize, index as u32, 0);
            cached.shader.store(0, Ordering::Release);
            cached.base.store(base, Ordering::Relaxed);
            cached.index.store(index as u32, Ordering::Relaxed);
            cached.shader.store(shader as usize, Ordering::Release);
            return Some(index as u32);
        }
        table_index_map_insert(maps, group, found as usize, index as u32, 0);
    }
    // The shader is absent from this group. Cache the absence with the table
    // fingerprint so repeated negative lookups skip the scan; a table that
    // changes voids the entry through the fingerprint validation.
    table_index_map_insert(
        maps,
        group,
        shader as usize,
        TABLE_INDEX_NEGATIVE,
        fingerprint,
    );
    None
}

pub(super) fn read_shader_array_slot(
    base: usize,
    count: usize,
    index: usize,
) -> Option<*mut c_void> {
    if index >= count || !*SHADER_TABLES_READABLE {
        return None;
    }

    let slot = unsafe { (base as *const *mut c_void).add(index) };
    let shader = unsafe { slot.read() };
    (!shader.is_null()).then_some(shader)
}
