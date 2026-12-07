use super::{
    TABLE_INDEX_GROUPS, TABLE_INDEX_MAP_CAPACITY, TableIndexEntry, TableIndexHit,
    table_index_map_for_base, table_index_map_insert, table_index_map_lookup,
    table_index_map_probe,
};

fn fresh_maps() -> Box<[TableIndexEntry]> {
    (0..TABLE_INDEX_GROUPS.len() * TABLE_INDEX_MAP_CAPACITY)
        .map(|_| TableIndexEntry::empty())
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

#[test]
fn every_indexed_group_base_resolves_and_counts_fit_capacity() {
    assert_eq!(TABLE_INDEX_GROUPS.len(), 5);
    for (base, count) in TABLE_INDEX_GROUPS {
        assert_eq!(
            table_index_map_for_base(base),
            TABLE_INDEX_GROUPS.iter().position(|group| group.0 == base)
        );
        assert!(
            count <= TABLE_INDEX_MAP_CAPACITY,
            "group exceeds map capacity"
        );
    }
    assert_eq!(table_index_map_for_base(0x1234), None);
}

#[test]
fn map_lookup_requires_a_validated_live_slot() {
    // The lookup validates against caller-supplied table memory, so the
    // test owns a fake table instead of touching engine addresses.
    let mut fake_table: [*mut core::ffi::c_void; TABLE_INDEX_MAP_CAPACITY] =
        [core::ptr::null_mut(); TABLE_INDEX_MAP_CAPACITY];
    let base = fake_table.as_mut_ptr() as usize;
    let maps = fresh_maps();
    let group = 0usize;
    let count = TABLE_INDEX_GROUPS[group].1;
    let shader = 0x0055_5550usize; // 16-aligned, nonzero
    table_index_map_insert(&maps, group, shader, 7, 0);
    // A stale or wrong table cannot satisfy the lookup.
    assert!(matches!(
        table_index_map_lookup(&maps, group, base, count, shader),
        TableIndexHit::Miss
    ));
    // Once the live slot at the mapped index holds the shader, the
    // lookup validates and returns the index.
    let mapped = {
        let mut found = None;
        for index in 0..TABLE_INDEX_MAP_CAPACITY {
            let entry = &maps[group * TABLE_INDEX_MAP_CAPACITY + index];
            if entry.shader.load(std::sync::atomic::Ordering::Acquire) == shader {
                found = Some(entry.index.load(std::sync::atomic::Ordering::Relaxed) as usize);
            }
        }
        found.expect("stored entry")
    };
    fake_table[mapped] = shader as *mut core::ffi::c_void;
    assert!(matches!(
        table_index_map_lookup(&maps, group, base, count, shader),
        TableIndexHit::Positive(7)
    ));
    // A different live shader at the mapped slot invalidates the entry.
    fake_table[mapped] = 0x0055_5560usize as *mut core::ffi::c_void;
    let base = fake_table.as_mut_ptr() as usize;
    assert!(matches!(
        table_index_map_lookup(&maps, group, base, count, shader),
        TableIndexHit::Miss
    ));
}

#[test]
fn map_probe_stays_bounded_and_handles_collisions() {
    let maps = fresh_maps();
    let group = 4usize; // pixel group B, the largest group
    let base_shader = (table_index_map_probe(0x0055_5550) + 1) * 16;
    for index in 0..TABLE_INDEX_MAP_CAPACITY {
        table_index_map_insert(&maps, group, base_shader + index * 16, index as u32, 0);
    }
    // The map is full; one more store must not panic or loop.
    table_index_map_insert(
        &maps,
        group,
        base_shader + TABLE_INDEX_MAP_CAPACITY * 16,
        0,
        0,
    );
    // A stored shader still resolves its probe slot without validation
    // (lookup validation needs a live table, so only probe reachability
    // is checked here through a direct slot scan).
    let probe = table_index_map_probe(base_shader);
    let entry = &maps[group * TABLE_INDEX_MAP_CAPACITY + probe];
    assert_ne!(
        entry.shader.load(std::sync::atomic::Ordering::Acquire),
        0,
        "hash slot must hold the first insert"
    );
}

use super::{
    CLOSE_TERRAIN_DRAW_SAMPLES, CLOSE_TERRAIN_FIRST_PIXEL_INDEX,
    CLOSE_TERRAIN_PASS_TO_PIXEL_OFFSET, LAND_LOD_SAMPLERS, OBJECT_REJECTION_LOGGED_BITS,
    PENDING_DRAW_CLOSE_TERRAIN, PENDING_DRAW_LAND_LOD, PENDING_DRAW_OBJECT,
    PENDING_DRAW_TERRAIN_FADE, TERRAIN_FADE_SAMPLERS, close_terrain_draw,
    close_terrain_emission_due, close_terrain_required_sampler_mask, close_terrain_sample_index,
    close_terrain_variant, direct_draw_requires_finish, draw_needs_evaluation, hash_light_data,
    log_object_admission_failure_once, missing_sampler_label_list,
    native_shadow_depth_table_indices, object_draw_key, record_close_terrain_draw_sample,
    required_sampler_mask, supplemental_shader_transition_needed,
};
use crate::effects::pbr::engine_contracts::{DrawSnapshot, ObjectDrawRejectReason};
use crate::effects::pbr::shader_registry::{self, ShaderStage};
use std::sync::atomic::Ordering;

#[test]
fn object_draw_key_ignores_pass_identity() {
    let first = DrawSnapshot {
        geometry: 0x1000,
        property: 0x2000,
        pass: 0x3000,
        selector: 0x4000,
        ..DrawSnapshot::default()
    };
    let second = DrawSnapshot {
        pass: 0x5000,
        ..first
    };

    assert_eq!(
        object_draw_key(first, std::ptr::null_mut(), std::ptr::null_mut()),
        object_draw_key(second, std::ptr::null_mut(), std::ptr::null_mut())
    );
}

#[test]
fn light_signature_excludes_native_distance_fade() {
    let mut first = [[0.0; 4]; 10];
    first[0] = [1.0, 2.0, 3.0, 0.25];
    let mut second = first;
    second[0][3] = 0.75;

    assert_eq!(hash_light_data(&first, 1), hash_light_data(&second, 1));

    second[0][0] = 4.0;
    assert_ne!(hash_light_data(&first, 1), hash_light_data(&second, 1));
}

#[test]
fn terrain_sampler_masks_match_the_native_shader_abi() {
    assert_eq!(required_sampler_mask(LAND_LOD_SAMPLERS), 0x00D3);
    assert_eq!(required_sampler_mask(TERRAIN_FADE_SAMPLERS), 0x0007);
}

#[test]
fn missing_sampler_labels_identify_every_required_native_stage() {
    assert_eq!(
        missing_sampler_label_list(
            &[(0, "BaseMap"), (4, "LODParentTex"), (7, "LODLandNoise")],
            0b1001_0001,
        ),
        "s0 BaseMap, s4 LODParentTex, s7 LODLandNoise"
    );
    // Bits outside the family table render nothing instead of lying.
    assert_eq!(
        missing_sampler_label_list(&[(0, "BaseMap")], (1 << 3) | (1 << 15)),
        ""
    );
}

#[test]
fn object_admission_failure_logging_is_once_per_reason() {
    let first = ObjectDrawRejectReason::MissingSampler;
    let second = ObjectDrawRejectReason::MissingReplacementResource;

    OBJECT_REJECTION_LOGGED_BITS.store(0, Ordering::Release);
    log_object_admission_failure_once(first);
    let after_first = OBJECT_REJECTION_LOGGED_BITS.load(Ordering::Acquire);
    log_object_admission_failure_once(first);
    assert_eq!(
        OBJECT_REJECTION_LOGGED_BITS.load(Ordering::Acquire),
        after_first,
        "a repeated reason must not re-arm its log line"
    );
    log_object_admission_failure_once(second);
    assert_ne!(
        OBJECT_REJECTION_LOGGED_BITS.load(Ordering::Acquire),
        after_first,
        "a distinct reason must arm its own bit"
    );
    OBJECT_REJECTION_LOGGED_BITS.store(0, Ordering::Release);
}

#[test]
fn close_terrain_draw_samples_index_all_production_buckets() {
    for texture_count in 1..=7u32 {
        for supplemental in [false, true] {
            for odd_row in [false, true] {
                let index = close_terrain_sample_index(texture_count, supplemental, odd_row)
                    .expect("in-range bucket");
                assert!(index < CLOSE_TERRAIN_DRAW_SAMPLES.len());
            }
        }
    }
    // Out-of-range layer counts are rejected instead of aliasing buckets.
    assert_eq!(close_terrain_sample_index(0, false, false), None);
    assert_eq!(close_terrain_sample_index(8, false, false), None);
}

#[test]
fn close_terrain_draw_sample_recording_and_emission_gate() {
    CLOSE_TERRAIN_DRAW_SAMPLES
        .iter()
        .for_each(|bucket| bucket.store(0, Ordering::Release));
    record_close_terrain_draw_sample(3, true, true);
    record_close_terrain_draw_sample(3, true, true);
    record_close_terrain_draw_sample(1, false, false);

    let supplemental_odd = close_terrain_sample_index(3, true, true).unwrap();
    let base_even = close_terrain_sample_index(1, false, false).unwrap();
    assert_eq!(
        CLOSE_TERRAIN_DRAW_SAMPLES[supplemental_odd].load(Ordering::Acquire),
        2
    );
    assert_eq!(
        CLOSE_TERRAIN_DRAW_SAMPLES[base_even].load(Ordering::Acquire),
        1
    );

    // Emission fires only on interval boundaries after warmup frames.
    assert!(!close_terrain_emission_due(0));
    assert!(!close_terrain_emission_due(599));
    assert!(close_terrain_emission_due(600));

    CLOSE_TERRAIN_DRAW_SAMPLES
        .iter()
        .for_each(|bucket| bucket.store(0, Ordering::Release));
}

#[test]
fn native_shadow_depth_rows_are_never_pbr_candidates() {
    for vertex in 92..=95 {
        for pixel in 90..=91 {
            assert!(native_shadow_depth_table_indices(vertex, pixel));
        }
    }
    assert!(!native_shadow_depth_table_indices(100, 92));
    assert!(!native_shadow_depth_table_indices(49, 56));
}

#[test]
fn direct_draw_rechecks_only_when_tracking_cannot_prove_ownership() {
    assert!(draw_needs_evaluation(false));
    assert!(!draw_needs_evaluation(true));
}

#[test]
fn terrain_families_require_per_geometry_cleanup() {
    assert!(!direct_draw_requires_finish(PENDING_DRAW_OBJECT));
    assert!(direct_draw_requires_finish(PENDING_DRAW_LAND_LOD));
    assert!(direct_draw_requires_finish(PENDING_DRAW_TERRAIN_FADE));
    assert!(direct_draw_requires_finish(PENDING_DRAW_CLOSE_TERRAIN));
}

#[test]
fn supplemental_shader_changes_only_when_payload_mode_changes() {
    let mut active = false;
    let mut transitions = 0;
    for requested in [false, true, true, false, false] {
        if supplemental_shader_transition_needed(active, requested) {
            transitions += 1;
            active = requested;
        }
    }
    assert_eq!(transitions, 2);
}

#[test]
fn close_terrain_mapping_covers_every_supported_variant() {
    for texture_count in 1..=7u32 {
        for (row_offset, point_light_capacity) in [(0usize, 0), (2, 6), (4, 12), (6, 24)] {
            let pixel_index =
                CLOSE_TERRAIN_FIRST_PIXEL_INDEX + (texture_count as usize - 1) * 8 + row_offset;
            let pass_index = pixel_index as u32 + CLOSE_TERRAIN_PASS_TO_PIXEL_OFFSET;
            let variant = close_terrain_variant(pass_index, pixel_index).unwrap();

            assert_eq!(variant.pixel_index, pixel_index);
            assert_eq!(variant.pixel_sls, 2000 + pixel_index as u16);
            assert_eq!(variant.texture_count, texture_count);
            assert_eq!(variant.point_light_capacity, point_light_capacity);
            assert!(!variant.native_canopy_row);
            assert_eq!(
                close_terrain_draw(pass_index, pixel_index)
                    .unwrap()
                    .replacement,
                Some(variant)
            );
            assert!(
                shader_registry::close_terrain_template_id(ShaderStage::Pixel, variant.pixel_sls)
                    .is_some()
            );
        }
    }
}

#[test]
fn canopy_companions_cover_every_texture_and_point_light_bucket() {
    for texture_count in 1..=7u32 {
        for (row_offset, point_light_capacity) in [(1usize, 0), (3, 6), (5, 12), (7, 24)] {
            let pixel_index =
                CLOSE_TERRAIN_FIRST_PIXEL_INDEX + (texture_count as usize - 1) * 8 + row_offset;
            let pass_index = pixel_index as u32 + CLOSE_TERRAIN_PASS_TO_PIXEL_OFFSET;
            let variant = close_terrain_variant(pass_index, pixel_index).unwrap();

            assert_eq!(variant.pixel_index, pixel_index);
            assert_eq!(variant.pixel_sls, 2000 + pixel_index as u16);
            assert_eq!(variant.texture_count, texture_count);
            assert_eq!(variant.point_light_capacity, point_light_capacity);
            assert!(variant.native_canopy_row);
            assert!(
                shader_registry::close_terrain_template_id(ShaderStage::Pixel, variant.pixel_sls)
                    .is_some()
            );
        }
    }
}

#[test]
fn canopy_companions_ignore_camera_projected_shadow_samplers() {
    let base = close_terrain_variant(503, CLOSE_TERRAIN_FIRST_PIXEL_INDEX).unwrap();
    let canopy = close_terrain_variant(504, CLOSE_TERRAIN_FIRST_PIXEL_INDEX + 1).unwrap();
    let seven_layer_canopy =
        close_terrain_variant(558, CLOSE_TERRAIN_FIRST_PIXEL_INDEX + 55).unwrap();

    assert_eq!(close_terrain_required_sampler_mask(base), 0x0081);
    assert_eq!(close_terrain_required_sampler_mask(canopy), 0x0081);
    assert_eq!(
        close_terrain_required_sampler_mask(seven_layer_canopy),
        0x3FFF
    );
}

#[test]
fn close_terrain_mapping_rejects_mismatched_and_foreign_rows() {
    assert_eq!(close_terrain_draw(503, 93), None);
    assert_eq!(close_terrain_draw(504, 92), None);
    assert_eq!(close_terrain_draw(502, 91), None);
    assert_eq!(close_terrain_draw(559, 148), None);
    assert_eq!(close_terrain_draw(560, 149), None);
}
