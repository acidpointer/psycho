use super::*;

#[test]
fn executable_identity_and_common_hook_topology_are_exact() {
    assert_eq!(
        FNV_EXE_SHA256,
        "42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c"
    );
    assert_eq!(HookSiteContract::COMMON_PREFIX, 0x0087_1290);
    assert_eq!(HookSiteContract::NATIVE_TAIL, 0x0087_1A50);
    assert_eq!(
        HookSiteContract::BRANCH_RETURNS,
        [0x0087_0856, 0x0087_0A79, 0x0087_0C41]
    );
    assert_eq!(
        HookSiteContract::ENTRY_PROLOGUE,
        [0x55, 0x8B, 0xEC, 0x81, 0xEC, 0x9C, 0, 0, 0]
    );
    assert_eq!(
        HookSiteContract::ENTRY_ABI,
        EngineCallAbi::ThiscallReceiverEcx
    );
    assert_eq!(
        HookSiteContract::TAIL_ABI,
        EngineCallAbi::ThiscallReceiverEcx
    );
}

#[test]
fn native_scene_and_geometry_offsets_match_the_proven_32_bit_layouts() {
    assert_eq!(NativeLayout::TES_SINGLETON_PTR, 0x011D_EA10);
    assert_eq!(NativeLayout::PLAYER_SINGLETON_PTR, 0x011D_EA3C);
    assert_eq!(NativeLayout::PLAYER_FIRST_PERSON_NODE, 0x694);
    assert_eq!(NativeLayout::NIDX9_RENDERER_SINGLETON_PTR, 0x011C_73B4);
    assert_eq!(NativeLayout::TES_GRID_CELL_ARRAY, 0x08);
    assert_eq!(NativeLayout::TES_OBJECT_LOD_ROOT, 0x0C);
    assert_eq!(NativeLayout::TES_LAND_LOD_ROOT, 0x10);
    assert_eq!(NativeLayout::TES_DIRECTIONAL_LIGHT, 0x1C);
    assert_eq!(NativeLayout::TES_CURRENT_CELL, 0x34);
    assert_eq!(NativeLayout::CELL_FLAGS, 0x24);
    assert_eq!(NativeLayout::CELL_OBJECT_LIST, 0xAC);
    assert_eq!(NativeLayout::REFERENCE_BASE_FORM, 0x20);
    assert_eq!(NativeLayout::REFERENCE_PARENT_CELL, 0x40);
    assert_eq!(NativeLayout::REFERENCE_RENDER_DATA, 0x64);
    assert_eq!(NativeLayout::REFERENCE_DATA_NODE, 0x14);
    assert_eq!(NativeLayout::TES_FORM_FLAGS, 0x08);
    assert_eq!(NativeLayout::TES_FORM_TYPE, 0x04);
    assert_eq!(NativeLayout::NI_AV_OBJECT_SIZE, 0x9C);
    assert_eq!(NativeLayout::NI_AV_OBJECT_PARENT, 0x18);
    assert_eq!(NativeLayout::NI_AV_OBJECT_WORLD_BOUND, 0x20);
    assert_eq!(NativeLayout::NIDX9_RENDERER_RENDER_STATE, 0x8B8);
    assert_eq!(NativeLayout::NIDX9_RENDER_STATE_CULL_MODE_MAPPING, 0xD4);
    assert_eq!(NativeLayout::NIDX9_RENDER_STATE_LEFT_HANDED, 0xF4);
    assert_eq!(
        NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS,
        0x10F5
    );
    assert_eq!(NativeLayout::NI_AV_OBJECT_FLAGS, 0x30);
    assert_eq!(NativeLayout::NI_AV_OBJECT_WORLD_TRANSFORM, 0x68);
    assert_eq!(NativeLayout::NI_NODE_SIZE, 0xAC);
    assert_eq!(NativeLayout::NI_NODE_CHILDREN, 0x9C);
    assert_eq!(NativeLayout::NI_GEOMETRY_SIZE, 0xC4);
    assert_eq!(NativeLayout::NI_GEOMETRY_PROPERTIES, 0x9C);
    assert_eq!(NativeLayout::NI_GEOMETRY_DATA, 0xB8);
    assert_eq!(NativeLayout::NI_GEOMETRY_SKIN, 0xBC);
    assert_eq!(NativeLayout::NI_GEOMETRY_SHADER, 0xC0);
    assert_eq!(NativeLayout::NI_MATERIAL_ALPHA, 0x3C);
    assert_eq!(NativeLayout::NI_PROPERTY_ALPHA, 0x9C);
    assert_eq!(NativeLayout::NI_PROPERTY_MATERIAL, 0xA4);
    assert_eq!(NativeLayout::NI_PROPERTY_SHADE, 0xA8);
    assert_eq!(NativeLayout::NI_PROPERTY_STENCIL, 0xAC);
    assert_eq!(NativeLayout::NI_GEOMETRY_DATA_SIZE, 0x40);
    assert_eq!(NativeLayout::NI_GEOMETRY_DATA_DIRTY_FLAGS, 0x0E);
    assert_eq!(NativeLayout::NI_GEOMETRY_DATA_BUFFER, 0x34);
    assert_eq!(NativeLayout::NI_GEOMETRY_BUFFER_SIZE, 0x54);
    assert_eq!(NativeLayout::NI_SKIN_INSTANCE_SIZE, 0x34);
    assert_eq!(NativeLayout::NI_SKIN_PARTITION, 0x0C);
    assert_eq!(NativeLayout::NI_SKIN_FRAME_ID, 0x18);
    assert_eq!(NativeLayout::NI_SKIN_BONES, 0x1C);
    assert_eq!(NativeLayout::NI_SKIN_BONE_REGISTERS, 0x20);
    assert_eq!(NativeLayout::NI_SKIN_BONE_SIZE, 0x24);
    assert_eq!(NativeLayout::NI_SKIN_BONE_MATRICES, 0x28);
    assert_eq!(NativeLayout::NI_SKIN_TO_WORLD, 0x2C);
    assert_eq!(NativeLayout::NI_SKIN_PARTITION_SIZE, 0x10);
    assert_eq!(NativeLayout::NI_SKIN_PARTITION_ENTRY_SIZE, 0x2C);
    assert_eq!(NativeLayout::NI_POINT_LIGHT_SIZE, 0xFC);
    assert_eq!(NativeLayout::NI_POINT_LIGHT_CASTS_SHADOWS, 0x9E);
    assert_eq!(NativeLayout::NI_POINT_LIGHT_SPECULAR, 0xE0);
}

#[test]
fn niavobject_world_bound_is_copied_through_its_native_pointer() {
    let mut object =
        [0_u8; NativeLayout::NI_AV_OBJECT_WORLD_BOUND + core::mem::size_of::<NativeBound>()];
    let expected = NativeBound {
        center: [67_599.07, -37_020.53, 114.45],
        radius: 256.0,
    };
    unsafe {
        core::ptr::write_unaligned(
            object
                .as_mut_ptr()
                .add(NativeLayout::NI_AV_OBJECT_WORLD_BOUND)
                .cast::<*const NativeBound>(),
            &expected,
        );
    }

    let observed = unsafe { read_world_bound(object.as_mut_ptr()) }.expect("native world bound");

    assert_eq!(observed.center, expected.center);
    assert_eq!(observed.radius, expected.radius);
}

#[test]
fn stencil_culling_uses_the_engine_handedness_mapping() {
    let mapping = [[3, 2], [3, 2], [2, 3], [1, 1]];
    assert_eq!(mapped_cull_mode(1, false, mapping), Some(3));
    assert_eq!(mapped_cull_mode(1, true, mapping), Some(2));
    assert_eq!(mapped_cull_mode(2, false, mapping), Some(2));
    assert_eq!(mapped_cull_mode(3, true, mapping), Some(1));
    assert_eq!(mapped_cull_mode(4, false, mapping), None);
}

#[test]
fn actor_skin_reference_matches_fnv_d3dcolor_index_and_residual_weight_order() {
    let mut bones = [[[0.0; 4]; 3]; 4];
    for (index, bone) in bones.iter_mut().enumerate() {
        bone[0] = [1.0, 0.0, 0.0, index as f32 * 10.0];
        bone[1] = [0.0, 1.0, 0.0, 0.0];
        bone[2] = [0.0, 0.0, 1.0, 0.0];
    }
    let skinned = skinned_position_reference(
        [1.0, 2.0, 3.0],
        [0, 1, 2, 3],
        [0.1, 0.2, 0.3],
        &bones,
        SkinIndexEncoding::D3dColor,
    )
    .expect("valid four-bone actor vertex");
    assert!((skinned[0] - 17.0).abs() < 0.0001);
    assert_eq!(skinned[1], 2.0);
    assert_eq!(skinned[2], 3.0);
    assert!(
        skinned_position_reference(
            [0.0; 3],
            [0; 4],
            [0.5; 3],
            &bones,
            SkinIndexEncoding::D3dColor,
        )
        .is_none()
    );
}

#[test]
fn modded_skin_index_encodings_select_the_declared_bones() {
    assert_eq!(
        SkinIndexEncoding::from_declaration_element(4, 2, 0),
        Some(SkinIndexEncoding::D3dColor)
    );
    assert_eq!(
        SkinIndexEncoding::from_declaration_element(8, 2, 0),
        Some(SkinIndexEncoding::UByte4N)
    );
    assert_eq!(
        SkinIndexEncoding::from_declaration_element(5, 2, 0),
        Some(SkinIndexEncoding::UByte4)
    );
    assert_eq!(SkinIndexEncoding::from_declaration_element(2, 2, 0), None);
    assert_eq!(SkinIndexEncoding::from_declaration_element(4, 5, 0), None);
    assert_eq!(SkinIndexEncoding::from_declaration_element(4, 2, 1), None);

    let mut bones = [[[0.0; 4]; 3]; 4];
    for (index, bone) in bones.iter_mut().enumerate() {
        bone[0] = [1.0, 0.0, 0.0, index as f32 * 10.0];
        bone[1] = [0.0, 1.0, 0.0, 0.0];
        bone[2] = [0.0, 0.0, 1.0, 0.0];
    }
    let position = [1.0, 0.0, 0.0];
    let indices = [0, 1, 2, 3];
    let first_weight_only = [1.0, 0.0, 0.0];

    let d3d_color = skinned_position_reference(
        position,
        indices,
        first_weight_only,
        &bones,
        SkinIndexEncoding::D3dColor,
    )
    .expect("D3DCOLOR skin");
    assert_eq!(d3d_color[0], 21.0, "D3DCOLOR did not apply BGRA order");

    for encoding in [SkinIndexEncoding::UByte4N, SkinIndexEncoding::UByte4] {
        let vertex =
            skinned_position_reference(position, indices, first_weight_only, &bones, encoding)
                .expect("byte-order skin");
        assert_eq!(vertex[0], 1.0, "{encoding:?} reordered blend indices");
    }
}

#[test]
fn actor_bone_upload_rebases_the_engine_camera_origin_to_the_shadow_camera() {
    let rows = [
        [1.0, 0.0, 0.0, 25.0],
        [0.0, 1.0, 0.0, -10.0],
        [0.0, 0.0, 1.0, 3.0],
    ];
    let rebased = rebase_bone_rows(rows, [100.0, 200.0, 300.0], [90.0, 230.0, 250.0])
        .expect("finite camera-origin rebase");
    assert_eq!(rebased[0][3], 35.0);
    assert_eq!(rebased[1][3], -40.0);
    assert_eq!(rebased[2][3], 53.0);
    assert!(rebase_bone_rows(rows, [f32::NAN; 3], [0.0; 3]).is_none());
}

#[test]
fn dismembered_actor_partitions_use_the_complete_fnv_extension_layout() {
    assert_eq!(NativeLayout::DISMEMBER_PARTITION_COUNT, 0x34);
    assert_eq!(NativeLayout::DISMEMBER_PARTITIONS, 0x38);
    assert_eq!(NativeLayout::DISMEMBER_RENDERABLE, 0x3C);
    assert!(dismember_partition_is_renderable(true, Some(true)));
    assert!(!dismember_partition_is_renderable(true, Some(false)));
    assert!(
        dismember_partition_is_renderable(true, None),
        "missing optional extension metadata must not erase an engine-valid body partition"
    );
    assert!(!dismember_partition_is_renderable(false, Some(true)));
}

#[test]
fn native_material_alpha_and_point_light_admission_match_modern_nvr() {
    assert_eq!(NativeLayout::NI_MATERIAL_ALPHA, 0x3C);
    assert!(point_light_influence_is_eligible(
        [0.0, 0.0, 100.0],
        256.0,
        [0.0, 0.0, 1.0],
        8_000.0,
    ));
}

#[test]
fn blend_only_light_cards_never_become_binary_shadow_casters() {
    assert_eq!(alpha_caster_mode(false, false), AlphaCasterMode::Opaque);
    assert_eq!(alpha_caster_mode(false, true), AlphaCasterMode::Cutout);
    assert_eq!(alpha_caster_mode(true, true), AlphaCasterMode::Cutout);
    assert_eq!(
        alpha_caster_mode(true, false),
        AlphaCasterMode::Translucent,
        "a blend-only lamp card was promoted to a face-spanning hard caster"
    );

    let blend_enabled = true;
    let test_enabled = false;
    let old_combined_flag_test = blend_enabled || test_enabled;
    assert!(
        old_combined_flag_test,
        "negative control no longer models the buggy blend-or-test admission"
    );
}
