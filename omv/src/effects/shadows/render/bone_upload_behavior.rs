use super::{BoneUploadKey, BoneUploadSlot, upload_skin_bone_rows};
use libpsycho::os::windows::{
    directx9::{D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, Device9, create_direct3d9},
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};
fn device() -> Device9 {
    let window = [
        get_active_window(),
        get_foreground_window(),
        get_desktop_window().unwrap_or(core::ptr::null_mut()),
    ]
    .into_iter()
    .find(|p| !p.is_null())
    .unwrap();
    let d3d = create_direct3d9().unwrap();
    d3d.create_windowed_device(window, 64, 64, D3DDEVTYPE_HAL)
        .or_else(|_| d3d.create_windowed_device(window, 64, 64, D3DDEVTYPE_NULLREF))
        .unwrap()
}
#[test]
fn partition_upload_preserves_actual_device_registers() {
    let owner = device();
    let device = owner.as_ref();
    let sentinel = [[-1.0; 4]; 64];
    for bones in 1..=super::MAX_BONES_PER_PARTITION {
        let mut rows = [[0.0; 4]; super::MAX_BONES_PER_PARTITION * 3];
        for (index, row) in rows.iter_mut().enumerate() {
            *row = [index as f32, 1.0, -2.0, 4.0];
        }
        device.set_vertex_shader_constant_f(0, &sentinel).unwrap();
        upload_skin_bone_rows(&device, &rows[..bones * 3]).unwrap();
        let mut actual = sentinel;
        device.vertex_shader_constant_f(0, &mut actual).unwrap();
        assert_eq!(&actual[9..9 + bones * 3], &rows[..bones * 3]);
        assert_eq!(&actual[..9], &sentinel[..9]);
        assert_eq!(&actual[9 + bones * 3..], &sentinel[9 + bones * 3..]);
    }
}

/// Exercise owned copied rows at their real D3D9 register boundary.
/// Native calculation and the actor workload remain game-only; this
/// checks that intervening geometry cannot replace a retained bone block
/// and that incomplete/stale/origin-mismatched packets are rejected.
#[test]
fn copied_partition_restores_gpu_registers_after_other_geometry() {
    let owner = device();
    let device = owner.as_ref();
    for bones in 1..=super::MAX_BONES_PER_PARTITION {
        let key = BoneUploadKey {
            partition_entry: 0x1000,
            skin: 0x2000,
            matrix_revision: 1,
            // Scalar provenance only: deliberately not a live pointer.
            matrix_storage: 1,
            native_origin: [0.0_f32.to_bits(); 3],
            shadow_origin: [250.0_f32.to_bits(); 3],
            row_count: bones * 3,
        };
        let mut block = BoneUploadSlot {
            generation: 7,
            key: Some(key),
            ..Default::default()
        };
        assert!(block.copied_rows(key, 7).is_none());
        for (index, row) in block.rows.iter_mut().enumerate() {
            *row = [index as f32, 1.0, -2.0, 4.0];
        }
        block.ready = true;
        let expected = block.copied_rows(key, 7).unwrap().to_vec();
        upload_skin_bone_rows(&device, &expected).unwrap();
        // Another geometry overwrites the real GPU window. The original
        // native allocation need not exist when restoring the owned copy.
        device
            .set_vertex_shader_constant_f(9, &vec![[99.0; 4]; bones * 3])
            .unwrap();
        upload_skin_bone_rows(&device, block.copied_rows(key, 7).unwrap()).unwrap();
        let mut actual = vec![[0.0; 4]; bones * 3];
        device.vertex_shader_constant_f(9, &mut actual).unwrap();
        assert_eq!(actual, expected);
        assert!(block.copied_rows(key, 8).is_none());
        assert!(
            block
                .copied_rows(
                    BoneUploadKey {
                        matrix_revision: 2,
                        ..key
                    },
                    7
                )
                .is_none()
        );
        assert!(
            block
                .copied_rows(
                    BoneUploadKey {
                        native_origin: [1; 3],
                        ..key
                    },
                    7
                )
                .is_none()
        );
        assert!(
            block
                .copied_rows(
                    BoneUploadKey {
                        shadow_origin: [1; 3],
                        ..key
                    },
                    7
                )
                .is_none()
        );
    }
}
#[test]
#[ignore = "explicit actual D3D9 skin-upload CPU benchmark"]
fn partition_upload_removes_per_bone_submission_cost() {
    use libpsycho::logger::Logger;
    Logger::new()
        .with_level(log::LevelFilter::Info)
        .init()
        .unwrap();
    let owner = device();
    let device = owner.as_ref();
    let rows = [[1.0; 4]; super::MAX_BONES_PER_PARTITION * 3];
    let mut times = [Vec::new(), Vec::new()];
    for round in 0..6 {
        for path in 0..2 {
            let started = std::time::Instant::now();
            for _ in 0..10_000 {
                if path == 0 {
                    // Frozen released upload sequence, on the real device.
                    for (bone, matrix) in rows.chunks_exact(3).enumerate() {
                        device
                            .set_vertex_shader_constant_f((9 + bone * 3) as u32, matrix)
                            .unwrap();
                    }
                } else {
                    upload_skin_bone_rows(&device, &rows).unwrap();
                }
            }
            if round != 0 {
                times[path].push(started.elapsed().as_secs_f64());
            }
        }
    }
    for values in &mut times {
        values.sort_by(f64::total_cmp);
    }
    let ratio = times[1][2] / times[0][2];
    log::info!("[SHADOWS BENCH] Actual 18-bone partition upload CPU ratio={ratio:.6}");
    Logger::shutdown();
    assert!(
        ratio < 0.75,
        "skin upload did not reduce submission time: {ratio}"
    );
}
