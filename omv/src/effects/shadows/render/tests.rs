use core::mem::size_of;

use super::{
    CasterSubset, NI_AV_OBJECT_APP_CULLED, TraversalScratch, cube_face_mask,
    object_is_beneath_root, point_multibound_sphere_within, presentation_object_is_visible,
    push_traversal_node, read, skinned_partition_bones_are_supported, switch_active_child_index,
    write,
};
use crate::effects::shadows::engine::NativeLayout;
use crate::effects::shadows::math::Sphere;

#[test]
fn attached_light_exits_its_shell_but_other_sources_still_cast_it() {
    // World-space spheres from two branches of an installed fixture. The light
    // anchor and the caster branches are siblings under the reference.
    let shell = Sphere {
        center: [0.5254102, 0.17107588, 11.39365],
        radius: 5.494428,
    };
    let cap = Sphere {
        center: [0.5254111, 0.17107612, 18.639877],
        radius: 5.1573353,
    };
    // The non-emissive metal base and cutout supports have broad bounds
    // enclosing the same light. Both must keep casting into this cube.
    let base = Sphere {
        center: [0.5044435, 0.12107317, 10.064851],
        radius: 11.194454,
    };
    let supports = Sphere {
        center: [0.5254113, 0.17107642, 14.487275],
        radius: 9.401295,
    };
    let source = [0., 0., 10.];
    use super::{point_leaf_faces, submission::source_surface};
    let glass = source_surface(0x12ed, [0.; 3], 1.);
    let cutout = source_surface(0x12ec, [0.; 3], 1.);
    let opaque = source_surface(0, [0.; 3], 1.);
    assert_eq!(point_leaf_faces(shell, source, 63, glass), 0);
    assert_ne!(point_leaf_faces(cap, source, 63, cutout), 0);
    assert_eq!(point_leaf_faces(base, source, 63, opaque), 63);
    assert_eq!(point_leaf_faces(supports, source, 63, cutout), 63);
    assert_eq!(point_leaf_faces(shell, source, 63, false), 63);

    // Another installed fixture uses emissive, test-only glass.
    let luminous = Sphere {
        center: [0., -3.8022665e-7, 11.66152],
        radius: 7.722891,
    };
    let emitting = source_surface(0x12ec, [1.; 3], 3.);
    assert_eq!(point_leaf_faces(luminous, [0., 0., 8.], 63, emitting), 0);
    assert_ne!(point_leaf_faces(cap, source, 63, emitting), 0);
}

#[test]
fn cube_face_mask_is_the_disjunction_of_the_six_per_face_tests() {
    use super::sphere_intersects_cube_face;
    // A +X-only caster admits exactly the +X face.
    assert_eq!(cube_face_mask([32.0, 0.0, 0.0], 2.0), 1 << 0);
    assert_eq!(cube_face_mask([0.0, 32.0, 0.0], 2.0), 1 << 2);
    // A caster enclosing the light center reaches every face.
    assert_eq!(cube_face_mask([0.0, 0.0, 0.0], 1.0), 0x3f);
    // The mask equals the disjunction of the single-face predicate, which is
    // what the removed per-face traversal applied.
    for offset in [
        [32.0, 0.0, 0.0],
        [0.0, 16.0, 0.0],
        [0.0, 0.0, 8.0],
        [-4.0, -4.0, -4.0],
    ] {
        let expected = (0..6u8).fold(0_u8, |mask, face| {
            mask | ((sphere_intersects_cube_face(offset, 2.0, face as usize) as u8) << face)
        });
        assert_eq!(cube_face_mask(offset, 2.0), expected);
    }
}

#[test]
fn point_actor_subsets_cover_rigid_equipment_and_skinned_geometry() {
    assert!(CasterSubset::Static.admits(false));
    assert!(!CasterSubset::Static.admits(true));
    assert!(CasterSubset::DynamicMerge.admits(false));
    assert!(CasterSubset::DynamicMerge.admits(true));
    assert!(CasterSubset::DynamicDirect.admits(false));
    assert!(CasterSubset::DynamicDirect.admits(true));
    assert!(CasterSubset::All.admits(false));
    assert!(CasterSubset::All.admits(true));
}

#[test]
fn point_multibounds_reject_only_hierarchies_outside_the_light_and_face() {
    let positive_x = Sphere {
        center: [32.0, 0.0, 0.0],
        radius: 2.0,
    };
    assert!(point_multibound_sphere_within(
        positive_x, [0.0; 3], 64.0, 0
    ));
    assert!(!point_multibound_sphere_within(
        positive_x, [0.0; 3], 64.0, 1
    ));
    assert!(!point_multibound_sphere_within(
        Sphere {
            center: [4_096.0, 0.0, 0.0],
            radius: 2.0,
        },
        [0.0; 3],
        64.0,
        0
    ));
    assert!(point_multibound_sphere_within(
        Sphere {
            center: [f32::NAN, 0.0, 0.0],
            radius: 2.0,
        },
        [0.0; 3],
        64.0,
        0
    ));
}

#[test]
fn point_multibound_is_read_only_from_an_engine_confirmed_owner() {
    use super::{
        BS_MULTIBOUND, BS_MULTIBOUND_SHAPE, MULTIBOUND_SHAPE_GET_BOUND_SLOT,
        NI_OBJECT_IS_MULTIBOUND_NODE_SLOT, NativeBound, VirtualCast, multibound_face_mask,
    };
    use crate::effects::shadows::contract::ALL_CUBE_FACES;

    unsafe extern "thiscall" fn deny(_object: *mut u8) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe extern "thiscall" fn confirm(object: *mut u8) -> *mut u8 {
        object
    }
    unsafe extern "thiscall" fn get_bound(_shape: *mut u8, out: *mut NativeBound) {
        unsafe {
            out.write(NativeBound {
                center: [32.0, 0.0, 0.0],
                radius: 2.0,
            })
        }
    }

    // A saved-world rebuild routinely hands the point traversal ordinary
    // BSFadeNodes whose BS_MULTIBOUND field holds an unrelated non-null
    // value. Ownership must be confirmed through the engine virtual before
    // that field is read: treating the value as a BSMultiBound pointer
    // dereferences garbage and faults.
    let mut scratch = TraversalScratch::with_capacity();
    let mut node_vtable = [deny as VirtualCast; NI_OBJECT_IS_MULTIBOUND_NODE_SLOT + 1];
    let mut object = [0_u8; BS_MULTIBOUND + core::mem::size_of::<*const core::ffi::c_void>()];
    unsafe {
        write(
            object.as_mut_ptr(),
            0,
            node_vtable.as_ptr() as *const core::ffi::c_void,
        );
        write(
            object.as_mut_ptr(),
            BS_MULTIBOUND,
            0x4441_6977_usize as *const core::ffi::c_void,
        );
    }
    assert_eq!(
        multibound_face_mask(
            &mut scratch,
            object.as_mut_ptr(),
            [0.0; 3],
            Some([0.0; 3]),
            Some(64.0)
        ),
        ALL_CUBE_FACES,
        "an unrelated field on an unconfirmed node was read as a BSMultiBound"
    );

    // A confirmed node with no resolved bound still admits every face.
    node_vtable[NI_OBJECT_IS_MULTIBOUND_NODE_SLOT] = confirm;
    unsafe {
        write(
            object.as_mut_ptr(),
            0,
            node_vtable.as_ptr() as *const core::ffi::c_void,
        );
        write(
            object.as_mut_ptr(),
            BS_MULTIBOUND,
            core::ptr::null::<core::ffi::c_void>(),
        );
    }
    assert_eq!(
        multibound_face_mask(
            &mut scratch,
            object.as_mut_ptr(),
            [0.0; 3],
            Some([0.0; 3]),
            Some(64.0)
        ),
        ALL_CUBE_FACES
    );

    // A confirmed node resolves its real shape through the same shape
    // virtual the bounded admission has always used.
    let mut shape_vtable =
        [core::ptr::null::<core::ffi::c_void>(); MULTIBOUND_SHAPE_GET_BOUND_SLOT + 1];
    shape_vtable[MULTIBOUND_SHAPE_GET_BOUND_SLOT] = get_bound as *const core::ffi::c_void;
    let mut shape = [0_u8; core::mem::size_of::<*const core::ffi::c_void>()];
    let mut multibound =
        [0_u8; BS_MULTIBOUND_SHAPE + core::mem::size_of::<*const core::ffi::c_void>()];
    unsafe {
        write(
            shape.as_mut_ptr(),
            0,
            shape_vtable.as_ptr() as *const core::ffi::c_void,
        );
        write(
            multibound.as_mut_ptr(),
            BS_MULTIBOUND_SHAPE,
            shape.as_ptr() as *const core::ffi::c_void,
        );
        write(
            object.as_mut_ptr(),
            BS_MULTIBOUND,
            multibound.as_ptr() as *const core::ffi::c_void,
        );
    }
    assert_eq!(
        multibound_face_mask(
            &mut scratch,
            object.as_mut_ptr(),
            [0.0; 3],
            Some([0.0; 3]),
            Some(64.0)
        ),
        1 << 0,
        "a +X multibound reaches only the +X face"
    );
}

#[test]
fn presentation_culling_rejects_hidden_actor_children_but_not_retained_world_roots() {
    assert!(presentation_object_is_visible(true, 0));
    assert!(!presentation_object_is_visible(
        true,
        NI_AV_OBJECT_APP_CULLED
    ));
    assert!(
        presentation_object_is_visible(false, NI_AV_OBJECT_APP_CULLED),
        "camera culling removed a wall from a retained point cube"
    );
}

#[test]
fn switch_nodes_submit_only_the_presented_child() {
    assert_eq!(switch_active_child_index(2, 4), Some(2));
    assert_eq!(switch_active_child_index(-1, 4), None);
    assert_eq!(switch_active_child_index(4, 4), None);
    assert_eq!(switch_active_child_index(0, 0), None);
}

#[test]
fn traversal_stack_rejects_overflow_without_growing_in_the_render_path() {
    let mut nodes = Vec::with_capacity(2);
    assert!(push_traversal_node(&mut nodes, 1));
    assert!(push_traversal_node(&mut nodes, 2));
    let capacity = nodes.capacity();

    assert!(!push_traversal_node(&mut nodes, 3));
    assert_eq!(nodes, [1, 2]);
    assert_eq!(nodes.capacity(), capacity);
}

#[test]
fn oversized_mod_subtree_is_omitted_before_a_partial_child_prefix() {
    use super::submission::push_children;
    let mut nodes = Vec::with_capacity(4);
    nodes.extend([1, 2]);
    assert!(!push_children(&mut nodes, [3, 4, 5].into_iter()));
    assert_eq!(nodes, [1, 2]);
    assert!(push_children(&mut nodes, [3, 4].into_iter()));
    assert_eq!(nodes, [1, 2, 4, 3]);
}

#[test]
fn unfamiliar_first_person_ancestry_excludes_only_that_caster() {
    let node_bytes = NativeLayout::NI_AV_OBJECT_PARENT + size_of::<usize>();
    let mut nodes = (0..=NativeLayout::MAX_PARENT_VISITS)
        .map(|_| vec![0_u8; node_bytes])
        .collect::<Vec<_>>();
    let pointers = nodes
        .iter_mut()
        .map(|node| node.as_mut_ptr())
        .collect::<Vec<_>>();
    for index in 0..NativeLayout::MAX_PARENT_VISITS - 1 {
        unsafe {
            write(
                pointers[index],
                NativeLayout::NI_AV_OBJECT_PARENT,
                pointers[index + 1],
            );
        }
    }

    assert!(
        unsafe {
            object_is_beneath_root(pointers[0], pointers[NativeLayout::MAX_PARENT_VISITS - 1])
        }
        .expect("root at the final admitted parent")
    );

    unsafe {
        write(
            pointers[NativeLayout::MAX_PARENT_VISITS - 1],
            NativeLayout::NI_AV_OBJECT_PARENT,
            pointers[0],
        );
    }
    assert!(
        unsafe {
            object_is_beneath_root(pointers[0], pointers[NativeLayout::MAX_PARENT_VISITS])
                .expect("unknown ancestry must remain a local caster decision")
        },
        "unknown cyclic ancestry was admitted as ordinary world ownership"
    );
}

#[test]
fn unfamiliar_skin_partition_is_omitted_without_widening_the_shader_abi() {
    assert!(skinned_partition_bones_are_supported(
        super::MAX_BONES_PER_PARTITION
    ));
    assert!(!skinned_partition_bones_are_supported(
        super::MAX_BONES_PER_PARTITION + 1
    ));
}

#[test]
fn caster_queries_share_one_probe_only_for_the_same_live_object() {
    let mut renderer = vec![0_u8; NativeLayout::NIDX9_RENDERER_RENDER_STATE + size_of::<usize>()];
    let mut render_state =
        vec![0_u8; NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS + 1];
    let renderer = renderer.as_mut_ptr();
    unsafe {
        write(
            renderer,
            NativeLayout::NIDX9_RENDERER_RENDER_STATE,
            render_state.as_mut_ptr(),
        )
    };
    let mut objects = vec![0usize; super::MAX_SKIN_STATE_SNAPSHOTS + 1];
    let mut scratch = TraversalScratch::with_capacity();
    let first = objects.as_mut_ptr().cast::<u8>();
    assert_eq!(scratch.caster_preparation_index(first as usize), None);
    unsafe { scratch.begin_native_state_journal(renderer.cast()).unwrap() };
    // A null vtable exercises the real negative type-query path.
    for slot in [
        super::NI_OBJECT_IS_GEOMETRY_SLOT,
        super::NI_OBJECT_IS_NODE_SLOT,
        super::NI_OBJECT_IS_FADE_NODE_SLOT,
        super::NI_OBJECT_IS_MULTIBOUND_NODE_SLOT,
    ] {
        assert!(unsafe { scratch.caster_virtual_cast(first, slot) }.is_null());
    }
    let entry = scratch.caster_preparation_index(first as usize).unwrap();
    let details = scratch.caster_geometry_index(first as usize).unwrap();
    scratch.caster_geometry[details].validated_partition = 17;
    assert_eq!(scratch.caster_probes, 1);
    for object in &mut objects[1..super::MAX_SKIN_STATE_SNAPSHOTS] {
        let key = core::ptr::from_mut(object) as usize;
        let other = scratch.caster_preparation_index(key).unwrap();
        assert_ne!(entry, other);
        assert_eq!(scratch.caster_keys[other].object, key);
    }
    let last = core::ptr::from_mut(objects.last_mut().unwrap()) as usize;
    assert_eq!(scratch.caster_preparation_index(last), None);
    assert_eq!(scratch.caster_preparation_index(last), None);
    assert_eq!(
        scratch.caster_preparation_index(first as usize),
        Some(entry)
    );
    assert_eq!(scratch.caster_keys[entry].geometry, Some(0));
    assert_eq!(scratch.caster_geometry_index(last), None);
    let retained = scratch.caster_geometry_index(first as usize).unwrap();
    assert_eq!(scratch.caster_geometry[retained].validated_partition, 17);
    unsafe { scratch.restore_native_state_journal().unwrap() };
    assert_eq!(scratch.caster_preparation_index(first as usize), None);
    scratch.skin_lookup_generation = u32::MAX;
    unsafe { scratch.begin_native_state_journal(renderer.cast()).unwrap() };
    let next = scratch.caster_preparation_index(first as usize).unwrap();
    assert_eq!(scratch.caster_keys[next].geometry, None);
    let renewed = scratch.caster_geometry_index(first as usize).unwrap();
    assert_eq!(scratch.caster_geometry[renewed].validated_partition, 0);
    assert!(scratch.caster_preparation_index(last).is_some());
    unsafe { scratch.restore_native_state_journal().unwrap() };
}

#[test]
fn excess_modded_skins_omit_only_the_unjournaled_caster() {
    let mut scratch = TraversalScratch::with_capacity();
    scratch.render_state = Some(super::RenderStateSnapshot {
        state: 1,
        internal_normalize_normals: 0,
    });
    scratch.skin_states.resize(
        super::MAX_SKIN_STATE_SNAPSHOTS,
        super::SkinStateSnapshot {
            skin: 1,
            frame_id: 0,
            bone_registers: 0,
            world_transform: [0; 13],
            calculation_initialized: false,
            matrix_revision: 0,
            calculation_replay: None,
        },
    );
    scratch.begin_skin_lookup_generation();
    let mut skin = vec![0_u8; NativeLayout::NI_SKIN_BONE_REGISTERS + size_of::<u32>()];

    assert_eq!(
        unsafe { scratch.capture_skin_state(skin.as_mut_ptr()) }
            .expect("journal capacity is a caster-local condition"),
        None,
        "one excess modded skin aborted the complete shadow transaction"
    );
}

#[test]
fn skin_journal_lookup_is_fixed_capacity_and_generation_scoped() {
    let mut scratch = TraversalScratch::with_capacity();
    let capacity = scratch.skin_lookup.capacity();
    scratch.begin_skin_lookup_generation();

    for index in 0..super::MAX_SKIN_STATE_SNAPSHOTS {
        let skin = 0x1000 + index * 4;
        assert!(scratch.insert_skin_state(skin, index));
        assert_eq!(scratch.skin_state_index(skin), Some(index));
    }
    assert_eq!(scratch.skin_lookup.capacity(), capacity);
    assert_eq!(scratch.skin_state_index(0xDEAD_BEE0), None);

    scratch.begin_skin_lookup_generation();
    assert_eq!(
        scratch.skin_state_index(0x1000),
        None,
        "a later producer transaction reused a stale skin/index owner"
    );
    assert_eq!(scratch.skin_lookup.capacity(), capacity);
}

#[test]
fn skinned_journal_restores_native_body_state_after_repeated_shadow_submission() {
    let mut renderer = vec![0_u8; NativeLayout::NIDX9_RENDERER_RENDER_STATE + size_of::<usize>()];
    let mut render_state =
        vec![0_u8; NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS + 1];
    let mut skin = vec![0_u8; NativeLayout::NI_SKIN_BONE_REGISTERS + size_of::<u32>()];
    let renderer_ptr = renderer.as_mut_ptr();
    let render_state_ptr = render_state.as_mut_ptr();
    let skin_ptr = skin.as_mut_ptr();
    unsafe {
        write(
            renderer_ptr,
            NativeLayout::NIDX9_RENDERER_RENDER_STATE,
            render_state_ptr,
        );
        write(
            render_state_ptr,
            NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS,
            1_u8,
        );
        write(skin_ptr, NativeLayout::NI_SKIN_FRAME_ID, 7_u32);
        write(skin_ptr, NativeLayout::NI_SKIN_BONE_REGISTERS, 4_u32);
    }

    let mut scratch = TraversalScratch::with_capacity();
    unsafe {
        scratch
            .begin_native_state_journal(renderer_ptr.cast())
            .expect("valid fake renderer");
        scratch
            .prepare_skin_calculation(skin_ptr, [1; 13])
            .expect("first caster");

        // Model `CalculateBoneMatrices`: the first shadow route claims the
        // current frame/mode and updates the renderer-global normalize flag.
        write(skin_ptr, NativeLayout::NI_SKIN_FRAME_ID, 99_u32);
        write(skin_ptr, NativeLayout::NI_SKIN_BONE_REGISTERS, 3_u32);
        write(
            render_state_ptr,
            NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS,
            0_u8,
        );

        // A point face or another cascade can submit the same transform
        // without defeating the native helper's useful same-frame cache.
        scratch
            .prepare_skin_calculation(skin_ptr, [1; 13])
            .expect("repeated transform");
        assert_eq!(read::<u32>(skin_ptr, NativeLayout::NI_SKIN_FRAME_ID), 99);

        // A shared skin under a different child transform must force the
        // helper to rebuild instead of reusing another body part's rows.
        scratch
            .prepare_skin_calculation(skin_ptr, [2; 13])
            .expect("distinct attachment transform");
        assert_eq!(
            read::<u32>(skin_ptr, NativeLayout::NI_SKIN_FRAME_ID),
            u32::MAX
        );
        assert_eq!(
            read::<u32>(skin_ptr, NativeLayout::NI_SKIN_BONE_REGISTERS),
            u32::MAX
        );
        write(skin_ptr, NativeLayout::NI_SKIN_FRAME_ID, 99_u32);
        write(skin_ptr, NativeLayout::NI_SKIN_BONE_REGISTERS, 3_u32);
        scratch
            .restore_native_state_journal()
            .expect("engine state restore");

        assert_eq!(read::<u32>(skin_ptr, NativeLayout::NI_SKIN_FRAME_ID), 7);
        assert_eq!(
            read::<u32>(skin_ptr, NativeLayout::NI_SKIN_BONE_REGISTERS),
            u32::MAX,
            "restoring a current-frame mode-4 stamp after writing mode-3 matrices makes the native cache lie"
        );
        assert_eq!(
            read::<u8>(
                render_state_ptr,
                NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS,
            ),
            1
        );
    }
}

fn point_record(geometry: usize, face_mask: u8) -> super::PreparedCaster {
    super::PreparedCaster {
        geometry,
        preparation: None,
        classification: super::GeometryClassification {
            geometry_kind: 0.,
            alpha: false,
            skinned: false,
            speedtree: false,
            terrain_lod: false,
        },
        world: super::CasterWorld::default(),
        face_mask,
    }
}

#[test]
fn point_faces_keep_order_across_blocks_and_unindexed_tail() {
    let mut batch = super::PointCasterBatch::new();
    for end in [super::MAX_NODE_VISITS, 32, 0] {
        batch.clear();
        for id in 0..end + 3 {
            let mask = match id {
                0 | 31 | 32 => 0b100001,
                _ if id == end + 2 => 0b100000,
                _ => 0b10,
            };
            batch.push(point_record(id, mask));
        }
        let mut seen = Vec::new();
        batch
            .visit_face(5, |r| {
                seen.push(r.geometry);
                Ok::<_, ()>(())
            })
            .unwrap();
        if end == 0 {
            assert_eq!(seen, [0, 2]);
        } else {
            assert_eq!(seen, [0, 31, 32, end + 2]);
        }
        assert_eq!(batch.visit_face(2, |_| Err(())), Ok(()));
        assert_eq!(batch.visit_face(0, |r| Err(r.geometry)), Err(0));
    }
}

/// Measure the bounded journal and face index independently of native draws.
/// Use the existing full-journal workload and the six legal cube directions.
#[test]
#[ignore = "explicit shadow journal and face selection CPU benchmark"]
fn benchmark_shadow_caster_work() {
    use std::{hint::black_box, time::Instant};
    let mut renderer = vec![0_u8; NativeLayout::NIDX9_RENDERER_RENDER_STATE + size_of::<usize>()];
    let mut state = vec![0_u8; NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS + 1];
    let renderer = renderer.as_mut_ptr();
    unsafe {
        write(
            renderer,
            NativeLayout::NIDX9_RENDERER_RENDER_STATE,
            state.as_mut_ptr(),
        )
    };
    let objects = vec![0usize; super::MAX_SKIN_STATE_SNAPSHOTS];
    let mut scratch = TraversalScratch::with_capacity();
    let mut batch = super::PointCasterBatch::new();
    for i in 0..super::MAX_NODE_VISITS {
        batch.push(point_record(i, 1 << (i % 6)));
    }
    let mut journal = Vec::new();
    let mut faces = Vec::new();
    for round in 0..12 {
        let start = Instant::now();
        for _ in 0..128 {
            unsafe { scratch.begin_native_state_journal(renderer.cast()).unwrap() };
            for _ in 0..6 {
                for object in &objects {
                    let address = core::ptr::from_ref(object) as usize;
                    black_box(
                        scratch
                            .caster_preparation_index(black_box(address))
                            .unwrap(),
                    );
                }
            }
            unsafe { scratch.restore_native_state_journal().unwrap() };
        }
        let elapsed = start.elapsed();
        let start = Instant::now();
        for _ in 0..128 {
            for face in 0..6 {
                black_box(&batch)
                    .visit_face(face, |record| {
                        black_box(record.geometry);
                        Ok::<_, ()>(())
                    })
                    .unwrap();
            }
        }
        if round >= 2 {
            journal.push(elapsed.as_secs_f64() * 1e6 / 128.);
            faces.push(start.elapsed().as_secs_f64() * 1e6 / 128.);
        }
    }
    for (name, times) in [("journal", &mut journal), ("faces", &mut faces)] {
        times.sort_by(f64::total_cmp);
        println!("{name} us/round {times:.3?}");
    }
}

#[test]
fn sparse_children_fit_once_or_leave_pending_siblings_untouched() {
    use super::submission::push_children;
    let mut stack = Vec::with_capacity(3);
    stack.push(7);
    let reads = std::cell::Cell::new(0);
    let children = [1, 0, 2, 0]
        .into_iter()
        .inspect(|_| reads.set(reads.get() + 1));
    assert!(push_children(&mut stack, children));
    assert_eq!(stack, [7, 2, 1]);
    stack.pop();
    assert!(!push_children(&mut stack, [3, 0, 4].into_iter()));
    assert_eq!(stack, [7, 2]);
    assert_eq!(reads.get(), 4);
}

#[test]
fn pose_walk_reserves_stack_only_for_pending_siblings() {
    use super::submission::pose_children;
    let mut pending = Vec::with_capacity(3);
    pending.push(7);
    let direct = pose_children(&mut pending, [0, 1, 0, 2].into_iter()).unwrap();
    assert_eq!(pending, [7, 2]);
    assert_eq!(direct, Some(1));
    assert_eq!(pose_children(&mut pending, [0, 0].into_iter()), Ok(None));
    assert_eq!(pose_children(&mut pending, [3].into_iter()), Ok(Some(3)));
    assert_eq!(pending, [7, 2]);
    assert!(pose_children(&mut pending, [3, 4].into_iter()).is_err());
}
