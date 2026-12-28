use super::*;

fn interior_local_settings() -> AtmosphereSettings {
    let mut fog = VolumetricFogConfig::default();
    fog.enabled = false;
    AtmosphereSettings::from_config(fog, VolumetricLightingConfig::default())
}

fn local_light_camera() -> CameraFrame {
    CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        aspect_ratio: 1.0,
        frustum_left: -0.1,
        frustum_right: 0.1,
        frustum_bottom: -0.1,
        frustum_top: 0.1,
        world_transform: CameraTransformFrame {
            available: true,
            ..CameraTransformFrame::default()
        },
        available: true,
    }
}

fn local_light_frame(depth: &Texture9, is_exterior: bool) -> AtmosphereFrame {
    let camera = local_light_camera();
    let projection = DepthProjectionFrame {
        camera,
        reversed_depth: Some(true),
        depth_function: Some(7),
        source_surface: depth.as_raw_base_texture() as usize,
        sampled_depth_bits: 24,
        image: Default::default(),
    };
    AtmosphereFrame {
        camera,
        depth: DepthFrame::from_textures(
            DepthProvider::FalloutNewVegas,
            DepthTexture::new(depth.as_raw_base_texture()),
            None,
            projection,
            DepthProjectionFrame::default(),
            FRAME_EPOCH,
        ),
        environment: EnvironmentFrame::default(),
        underwater: UnderwaterFrame {
            frame_epoch: FRAME_EPOCH,
            hook_available: true,
            known: true,
            underwater: false,
        },
        sun: SunFrame::default(),
        sky: None,
        material_state: MaterialStateFrame {
            exterior_known: true,
            is_exterior,
        },
        frame_epoch: FRAME_EPOCH,
        distance_bound: 1_000.0,
    }
}

fn constant_point_cube(device: &Device9Ref<'_>, depth: u8) -> CubeTexture9 {
    let cube = device
        .create_cube_render_target_texture(8, D3DFMT_R32F)
        .expect("OMV radial-depth point cube");
    for face in [
        D3DCUBEMAP_FACE_POSITIVE_X,
        D3DCUBEMAP_FACE_NEGATIVE_X,
        D3DCUBEMAP_FACE_POSITIVE_Y,
        D3DCUBEMAP_FACE_NEGATIVE_Y,
        D3DCUBEMAP_FACE_POSITIVE_Z,
        D3DCUBEMAP_FACE_NEGATIVE_Z,
    ] {
        let surface = cube.surface(face, 0).expect("point-cube face");
        device
            .set_render_target(0, &surface)
            .expect("point-cube target");
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, u32::from(depth) << 16, 1.0, 0)
            .expect("constant point-cube radial depth");
    }
    cube
}

/// A blocker covering the whole cube: the closest-approach shadow probe
/// evaluates one cube direction per pixel, so an all-direction occluder
/// is the contract that must still cast the volumetric shadow regardless
/// of which face the probe samples.
fn whole_cube_point_blocker(device: &Device9Ref<'_>) -> CubeTexture9 {
    constant_point_cube(device, 32)
}

fn shadow_point_frame(
    device: &Device9Ref<'_>,
    cube: &CubeTexture9,
    render_epoch: u32,
) -> VolumetricPointLightFrame {
    VolumetricPointLightFrame {
        render_epoch,
        device_identity: device.as_raw() as usize,
        device_generation: crate::lifecycle::d3d_device_generation(),
        lights: std::array::from_fn(|index| {
            (index == 0).then(|| VolumetricPointLight {
                identity: 0xC011_AB1E,
                position: [100.0, 0.0, 0.0],
                color: [1.0, 0.7, 0.35],
                receiver_radius: 32.0,
                cube_radius: 32.0,
                receiver_bias: 0.018,
                shadow_weight: 1.0,
                texture: cube.retain_base_texture(),
            })
        }),
    }
}

fn render_local_light_once(
    effect: &mut AtmosphereEffect,
    device: &Device9Ref<'_>,
    world_color: &Texture9,
    epoch: Option<&LocalLightEpoch>,
    settings: AtmosphereSettings,
    is_exterior: bool,
) -> (AtmosphereDrawOutcome, Vec<[f32; 4]>) {
    let depth = raw_depth(device, false);
    render_local_light_frame_once(
        effect,
        device,
        world_color,
        epoch,
        settings,
        local_light_frame(&depth, is_exterior),
    )
}

fn render_local_light_frame_once(
    effect: &mut AtmosphereEffect,
    device: &Device9Ref<'_>,
    world_color: &Texture9,
    epoch: Option<&LocalLightEpoch>,
    settings: AtmosphereSettings,
    frame: AtmosphereFrame,
) -> (AtmosphereDrawOutcome, Vec<[f32; 4]>) {
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR local-light output");
    clear_target(device, &output);
    let output_surface = output.surface_level(0).expect("HDR local-light surface");
    let desc = output_surface.desc().expect("HDR local-light description");
    device.begin_scene().expect("begin local-light composition");
    let outcome = effect
        .draw(
            device,
            &output_surface,
            &desc,
            frame,
            Some(world_color),
            settings,
            false,
            false,
            epoch,
        )
        .expect("complete local-light composition");
    device.end_scene().expect("end local-light composition");
    let staging = device
        .create_system_memory_surface(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR local-light readback surface");
    device
        .copy_render_target_data(&output_surface, &staging)
        .expect("HDR local-light readback");
    let pixels = staging.read_rgba16f().expect("HDR local-light pixels");
    (outcome, pixels)
}

fn render_local_light(
    effect: &mut AtmosphereEffect,
    device: &Device9Ref<'_>,
    world_color: &Texture9,
    epoch: Option<&LocalLightEpoch>,
    settings: AtmosphereSettings,
    is_exterior: bool,
) -> (AtmosphereDrawOutcome, Vec<[f32; 4]>) {
    // Local lights have no admission state, so one frame is the complete
    // production image for the supplied epoch.
    render_local_light_once(effect, device, world_color, epoch, settings, is_exterior)
}

#[test]
fn night_glow_concentrates_neutral_sources_without_recoloring_blue_lights() {
    let owner = raster_device();
    let device = owner.as_ref();
    let mut effect =
        AtmosphereEffect::create_from_bytecode(&device, &AtmosphereBytecode::compile().unwrap())
            .unwrap();
    let world = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    clear_target(&device, &world);
    let depth = raw_depth(&device, false);
    let mut scene = local_light_frame(&depth, true);
    let mut sky = frame(&depth, [0.0, 0.0, -1.0]).sky.unwrap();
    // Isolate the light profile from the sky and height fog. The sphere
    // projects to a radius of about 26 pixels in this camera.
    let mut settings = interior_local_settings();
    settings.lighting_enabled = false;
    let mut draw = |daylight, color, distance| {
        sky.daylight = daylight;
        scene.sky = Some(sky);
        let epoch = source_lights_epoch_for_shader_behavior(
            &[LocalLightValues {
                position: [distance, 0.0, 0.0],
                color,
                radius: 8.0,
            }],
            scene.camera,
            91,
            device.as_raw() as usize,
            crate::lifecycle::d3d_device_generation(),
        );
        let (_, pixels) = render_local_light_frame_once(
            &mut effect,
            &device,
            &world,
            Some(&epoch),
            settings,
            scene,
        );
        [32, 45, 62].map(|x| pixels[32 * TEST_SIZE as usize + x])
    };
    let [day, wide, _] = draw(1.0, [1.0; 3], 100.0);
    let [core, halo, outside] = draw(0.0, [1.0; 3], 100.0);
    // At two radii, keep the glow localized instead of filling the screen
    // with a bright disc. The shoulder is about 2.4 degrees off-axis.
    let [near, shoulder, edge] = draw(0.0, [1.0; 3], 16.0);
    assert!(luminance(near) > luminance(day));
    assert!(
        luminance(shoulder) < 0.20 * luminance(near),
        "{near:?} {shoulder:?}"
    );
    assert!(
        luminance(edge) < 0.04 * luminance(near),
        "{near:?} {edge:?}"
    );
    let [blue, _, _] = draw(0.0, [0.1, 0.4, 1.0], 100.0);
    let [dusk, _, _] = draw(0.5, [1.0; 3], 100.0);
    assert!(luminance(day) < luminance(dusk) && luminance(dusk) < luminance(core));
    assert!(
        luminance(day) > 0.0 && luminance(core) > 5.0 * luminance(day),
        "{day:?} {core:?}"
    );
    assert!(luminance(halo) > 0.0 && luminance(halo) < 0.16 * luminance(wide));
    assert!(
        core[0] > 1.6 * core[1] && core[1] > 2.0 * core[2],
        "{core:?}"
    );
    let [warm, _, _] = draw(0.0, [1.0, 0.8, 0.5], 100.0);
    assert!((warm[1] / warm[0] - 0.8).abs() < 0.01);
    assert!((warm[2] / warm[0] - 0.5).abs() < 0.01);
    assert!(blue[2] > blue[1] && blue[1] > blue[0]);
    assert_eq!(outside, [0.0; 4]);

    // The depth texture remains live through each synchronous draw. The
    // foreground rectangle now blocks the center but leaves the wing visible.
    let mut blocked = [0xFF00_0000; (TEST_SIZE * TEST_SIZE) as usize];
    for row in blocked.chunks_mut(TEST_SIZE as usize) {
        row[24..40].fill(0xFF40_0000);
    }
    depth
        .write_level0_argb(TEST_SIZE, TEST_SIZE, &blocked)
        .unwrap();
    let [hidden, wing, _] = draw(0.0, [1.0; 3], 100.0);
    assert_eq!(hidden, [0.0; 4]);
    assert!(luminance(wing) > 0.0);
}

#[test]
fn night_surface_response_preserves_sky_and_separates_lamps_from_pavement() {
    let owner = raster_device();
    let device = owner.as_ref();
    let mut effect =
        AtmosphereEffect::create_from_bytecode(&device, &AtmosphereBytecode::compile().unwrap())
            .unwrap();
    let world = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    let mut settings = AtmosphereSettings::from_config(
        VolumetricFogConfig::default(),
        VolumetricLightingConfig::default(),
    );
    settings.lighting_enabled = false;
    for reversed in [false, true] {
        let depth = raw_depth(&device, true);
        let mut scene = frame(&depth, [0.0, 0.0, -1.0]);
        if !reversed {
            let mut values = [0xFFFF_FFFF; (TEST_SIZE * TEST_SIZE) as usize];
            for row in values.chunks_mut(TEST_SIZE as usize) {
                row[29..35].fill(0xFFBF_FFFF);
            }
            depth
                .write_level0_argb(TEST_SIZE, TEST_SIZE, &values)
                .unwrap();
            scene.depth.world_projection.reversed_depth = Some(false);
            scene.depth.world_projection.depth_function = Some(4);
        }
        scene.environment.fog_available = true;
        scene.environment.fog_color = [0.0; 3];
        let mut draw = |color, daylight| {
            device
                .set_render_target(0, &world.surface_level(0).unwrap())
                .unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
                .unwrap();
            scene.sky.as_mut().unwrap().daylight = daylight;
            let (outcome, pixels) =
                render_local_light_frame_once(&mut effect, &device, &world, None, settings, scene);
            assert_eq!(outcome, AtmosphereDrawOutcome::Composed);
            assert!(
                pixels
                    .iter()
                    .all(|p| p.iter().all(|v| v.is_finite()) && (p[3] - 0.5).abs() < 0.005)
            );
            [32, 28].map(|x| pixels[32 * TEST_SIZE as usize + x])
        };
        // The foreground stripe shares a reduced-depth cell with the sky.
        let [day, sky] = draw(0x80101010, 1.0);
        let [dark, night_sky] = draw(0x80101010, 0.0);
        let [moonlit, _] = draw(0x80181818, 0.0);
        let [moon_day, _] = draw(0x80181818, 1.0);
        let [twilight, _] = draw(0x80101010, 0.25);
        let [pool, _] = draw(0x80282828, 0.0);
        let [lamp, _] = draw(0x80D0C080, 0.0);
        let [lit, _] = draw(0x80D0C080, 1.0);
        let [black, _] = draw(0x80000000, 0.0);
        assert_eq!(sky, night_sky);
        assert_eq!(black[..3], [0.0; 3]);
        assert!(
            (0.795..0.855).contains(&(dark[1] / day[1])),
            "{dark:?} {day:?}"
        );
        assert!(
            (0.845..0.91).contains(&(moonlit[1] / moon_day[1])),
            "{moonlit:?}"
        );
        assert!(dark[1] < twilight[1] && twilight[1] < day[1]);
        assert!(
            pool[0] > pool[1] && pool[1] > pool[2] && pool[1] >= 0.15,
            "{pool:?}"
        );
        assert!(
            lamp[0] > 1.12 * lit[0] && lamp[0] > lamp[1] && lamp[1] > lamp[2],
            "{lamp:?} {lit:?}"
        );
    }
}

#[test]
fn shipped_daylight_preserves_more_distant_shadow_contrast() {
    let config: crate::config::PsychoGraphicsConfig =
        toml::from_str(include_str!("../../../../../config/omv.toml")).unwrap();
    let effects = config.graphics.embedded_effects;
    let tuned =
        AtmosphereSettings::from_config(effects.volumetric_fog, effects.volumetric_lighting);
    let previous = AtmosphereSettings {
        lighting_intensity: 0.76,
        height_density: 0.000_003,
        ..tuned
    };
    let owner = raster_device();
    let device = owner.as_ref();
    let mut effect =
        AtmosphereEffect::create_from_bytecode(&device, &AtmosphereBytecode::compile().unwrap())
            .unwrap();
    let world = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    // Reversed depth 1/255 puts the surface inside the fog volume, clear of
    // the sky endpoint. Sample lit and shaded inputs on the same view ray.
    let depth = raw_depth(&device, false);
    depth
        .write_level0_argb(
            TEST_SIZE,
            TEST_SIZE,
            &[0xFF01_0000; (TEST_SIZE * TEST_SIZE) as usize],
        )
        .unwrap();
    let mut scene = frame(&depth, [1.0, 0.0, 0.0]);
    scene.camera.near_z = 50.0;
    scene.depth.world_projection.camera = scene.camera;
    let sky = scene.sky.as_mut().unwrap();
    sky.sun_light = [1.0, 0.9, 0.8];
    sky.daylight = 1.0;
    scene.sun.daylight = 1.0;
    let [before, after] = [previous, tuned].map(|settings| {
        [0x80404040, 0x80808080].map(|color| {
            device
                .set_render_target(0, &world.surface_level(0).unwrap())
                .unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
                .unwrap();
            let (outcome, pixels) =
                render_local_light_frame_once(&mut effect, &device, &world, None, settings, scene);
            assert_eq!(outcome, AtmosphereDrawOutcome::ComposedWithLighting);
            luminance(pixels[(TEST_SIZE * TEST_SIZE / 2 + TEST_SIZE / 2) as usize])
        })
    });
    assert!(
        after[0] > 0.0 && after[0] < before[0],
        "{before:?} -> {after:?}"
    );
    assert!(
        after[1] - after[0] > before[1] - before[0],
        "{before:?} -> {after:?}"
    );
}

#[test]
fn night_air_separates_the_far_layer_without_lifting_the_foreground() {
    let owner = raster_device();
    let device = owner.as_ref();
    let mut effect =
        AtmosphereEffect::create_from_bytecode(&device, &AtmosphereBytecode::compile().unwrap())
            .unwrap();
    let world = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    clear_target(&device, &world);
    let depth = raw_depth(&device, true);
    let mut scene = frame(&depth, [0.0, 0.0, -1.0]);
    scene.environment.fog_available = true;
    scene.environment.fog_color = [0.05, 0.07, 0.10];
    let mut settings = AtmosphereSettings::from_config(
        VolumetricFogConfig::default(),
        VolumetricLightingConfig::default(),
    );
    settings.lighting_enabled = false;
    let [day, night] = [1.0, 0.0].map(|daylight| {
        scene.sky.as_mut().unwrap().daylight = daylight;
        let (_, pixels) =
            render_local_light_frame_once(&mut effect, &device, &world, None, settings, scene);
        [32, 12].map(|x| pixels[32 * TEST_SIZE as usize + x])
    });
    assert!((luminance(night[0]) - luminance(day[0])).abs() < 1.0 / 255.0);
    assert!(luminance(night[1]) - luminance(day[1]) > 2.0 / 255.0);
    assert!(night[1][2] > night[1][1] && night[1][1] > night[1][0]);
}

#[test]
fn common_scalar_source_reaches_screen_space_local_lighting_without_shadow_sampling() {
    const SHADOW_EPOCH: u32 = 71;
    const PRESENT_EPOCH: u32 = SHADOW_EPOCH + 1;

    let owner = raster_device();
    let device = owner.as_ref();
    device
        .direct3d()
        .expect("D3D9 interface")
        .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)
        .expect("HDR atmosphere targets");
    let bytecode = AtmosphereBytecode::compile().expect("shipped atmosphere bytecode");
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode)
        .expect("production atmosphere pipeline");
    let world_color = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR world color");
    clear_target(&device, &world_color);
    let device_identity = device.as_raw() as usize;
    let device_generation = crate::lifecycle::d3d_device_generation();

    let open_cube = constant_point_cube(&device, 255);
    let open_epoch = shadow_point_epoch_for_consumer(
        shadow_point_frame(&device, &open_cube, SHADOW_EPOCH),
        device_identity,
        device_generation,
        PRESENT_EPOCH,
    )
    .expect("immediately preceding shadow point frame must be usable at pre-alpha");
    let (open_outcome, open_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&open_epoch),
        interior_local_settings(),
        false,
    );
    assert_eq!(open_outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    let open_energy = total_luminance(&open_pixels);
    let mut previous = interior_local_settings();
    previous.lighting_medium_density = 0.0000025;
    let (_, previous_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&open_epoch),
        previous,
        false,
    );
    let relative_energy = open_energy / total_luminance(&previous_pixels);
    // The smaller shared floor intentionally reduces optically thin local
    // emission. Preserve visibility rather than silently boosting intensity
    // in interiors and consequently overdriving the exterior height layer.
    assert!(
        (0.79..0.82).contains(&relative_energy),
        "interior calibration changed beyond its density ratio: {relative_energy}"
    );
    let open_peak = open_pixels
        .iter()
        .copied()
        .map(luminance)
        .fold(0.0f32, f32::max);
    let mut isotropic_settings = interior_local_settings();
    isotropic_settings.anisotropy = 0.0;
    let (_, isotropic_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&open_epoch),
        isotropic_settings,
        false,
    );
    let isotropic_peak = isotropic_pixels
        .iter()
        .copied()
        .map(luminance)
        .fold(0.0f32, f32::max);
    // The requested bounded phase replaces the old absolute 0.04 peak
    // calibration. Require useful isotropic energy and bound the default
    // angular response against actual production pixels in the same medium.
    assert!(
        isotropic_peak > 0.001
            && open_peak >= isotropic_peak * 0.8
            && open_peak <= isotropic_peak * 2.0
    );

    let (exterior_outcome, exterior_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&open_epoch),
        interior_local_settings(),
        true,
    );
    assert_eq!(
        exterior_outcome,
        AtmosphereDrawOutcome::ComposedWithLighting
    );
    let exterior_peak = exterior_pixels
        .iter()
        .copied()
        .map(luminance)
        .fold(0.0f32, f32::max);
    assert!(
        (exterior_peak - open_peak).abs() < 0.000_001,
        "the same medium and source changed between interior and exterior: {exterior_peak} vs {open_peak}"
    );

    // The screen-space volumetric pass must ignore the point-shadow cube
    // completely. A face-covering blocker and every presentation weight
    // therefore produce the same final pixels as the open cube.
    let blocked_cube = whole_cube_point_blocker(&device);
    let blocked_epoch = shadow_point_epoch_for_consumer(
        shadow_point_frame(&device, &blocked_cube, SHADOW_EPOCH),
        device_identity,
        device_generation,
        PRESENT_EPOCH,
    )
    .expect("occluding point frame must pass the same production handoff");
    let (blocked_outcome, blocked_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&blocked_epoch),
        interior_local_settings(),
        false,
    );
    assert_eq!(blocked_outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    for (open, blocked) in open_pixels.iter().zip(&blocked_pixels) {
        for channel in 0..4 {
            assert!(
                (open[channel] - blocked[channel]).abs() <= 0.000_061_035_156,
                "a point-shadow cube changed the screen-space volume: open={open:?} blocked={blocked:?}"
            );
        }
    }
    for weight in [0.0, 0.5, 1.0] {
        let mut point_frame = shadow_point_frame(&device, &blocked_cube, SHADOW_EPOCH);
        point_frame.lights[0].as_mut().unwrap().shadow_weight = weight;
        let epoch = shadow_point_epoch_for_consumer(
            point_frame,
            device_identity,
            device_generation,
            PRESENT_EPOCH,
        )
        .unwrap();
        let (_, pixels) = render_local_light(
            &mut effect,
            &device,
            &world_color,
            Some(&epoch),
            interior_local_settings(),
            false,
        );
        for (open, actual) in open_pixels.iter().zip(pixels) {
            for channel in 0..4 {
                assert!(
                    (open[channel] - actual[channel]).abs() <= 0.000_061_035_156,
                    "cube weight {weight} changed the screen-space volume: open={open:?} actual={actual:?}"
                );
            }
        }
    }

    let stale = shadow_point_epoch_for_consumer(
        shadow_point_frame(&device, &open_cube, SHADOW_EPOCH),
        device_identity,
        device_generation,
        PRESENT_EPOCH + 1,
    );
    assert!(stale.is_none(), "a two-epoch-old point frame was admitted");
    let mut callback_camera = local_light_camera();
    callback_camera.world_transform.rotation[0][0] = -1.0;
    let callback_selected = source_epoch_for_shader_behavior(
        LocalLightValues {
            position: [100.0, 0.0, 0.0],
            color: [1.0, 0.7, 0.35],
            radius: 32.0,
        },
        callback_camera,
        PRESENT_EPOCH + 1,
        device_identity,
        device_generation,
    );
    let (callback_outcome, callback_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&callback_selected),
        interior_local_settings(),
        false,
    );
    assert_eq!(
        callback_outcome,
        AtmosphereDrawOutcome::NoVisibleContribution
    );
    assert!(
        callback_pixels
            .iter()
            .all(|pixel| luminance(*pixel) <= 0.000_001),
        "the mismatched producer callback camera unexpectedly admitted the light"
    );

    let scalar = common_source_epoch_for_shader_behavior(
        LocalLightValues {
            position: [100.0, 0.0, 0.0],
            color: [1.0, 0.7, 0.35],
            radius: 32.0,
        },
        local_light_camera(),
        PRESENT_EPOCH,
        PRESENT_EPOCH + 1,
        device_identity,
        device_generation,
    );
    let (stale_outcome, stale_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        scalar.as_ref(),
        interior_local_settings(),
        false,
    );
    assert_eq!(stale_outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    let stale_energy = total_luminance(&stale_pixels);
    assert!(
        stale_energy > open_energy * 0.9,
        "an expired optional cube removed or dimmed the producer-owned light: open={open_energy}, scalar={stale_energy}"
    );
}

#[test]
fn local_light_final_pixels_obey_menu_enable_intensity_and_debug_values() {
    const SHADOW_EPOCH: u32 = 81;
    const PRESENT_EPOCH: u32 = SHADOW_EPOCH + 1;

    let owner = raster_device();
    let device = owner.as_ref();
    device
        .direct3d()
        .expect("D3D9 interface")
        .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)
        .expect("HDR atmosphere targets");
    let bytecode = AtmosphereBytecode::compile().expect("shipped atmosphere bytecode");
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode)
        .expect("production atmosphere pipeline");
    let world_color = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR world color");
    clear_target(&device, &world_color);
    let device_identity = device.as_raw() as usize;
    let device_generation = crate::lifecycle::d3d_device_generation();
    let epoch = source_epoch_for_shader_behavior(
        LocalLightValues {
            position: [100.0, 0.0, 0.0],
            color: [1.0, 0.7, 0.35],
            radius: 32.0,
        },
        local_light_camera(),
        SHADOW_EPOCH,
        device_identity,
        device_generation,
    );
    assert!(
        epoch.is_current(device_identity, device_generation, PRESENT_EPOCH),
        "the preceding scalar producer epoch must reach the debug renderer"
    );

    let settings = interior_local_settings();
    let (enabled_outcome, enabled_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&epoch),
        settings,
        false,
    );
    assert_eq!(enabled_outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    let enabled_energy = total_luminance(&enabled_pixels);
    assert!(enabled_energy > 0.001, "enabled local output is black");

    let mut half_intensity = settings;
    half_intensity.local_lights_intensity *= 0.5;
    let (_, half_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&epoch),
        half_intensity,
        false,
    );
    let half_energy = total_luminance(&half_pixels);
    assert!(
        half_energy < enabled_energy * 0.8,
        "the local intensity menu value did not reduce final pixels: full={enabled_energy}, half={half_energy}"
    );

    let mut zero_intensity = settings;
    zero_intensity.local_lights_intensity = 0.0;
    let (zero_outcome, zero_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&epoch),
        zero_intensity,
        false,
    );
    assert_eq!(zero_outcome, AtmosphereDrawOutcome::NoVisibleContribution);
    assert!(
        zero_pixels
            .iter()
            .all(|pixel| luminance(*pixel) <= 0.000_001),
        "zero local intensity changed final HDR pixels"
    );

    let mut disabled = settings;
    disabled.local_lights_enabled = false;
    let (disabled_outcome, disabled_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&epoch),
        disabled,
        false,
    );
    assert_eq!(
        disabled_outcome,
        AtmosphereDrawOutcome::NoVisibleContribution
    );
    assert!(
        disabled_pixels
            .iter()
            .all(|pixel| luminance(*pixel) <= 0.000_001),
        "the local-light enable menu value did not disable final pixels"
    );

    let mut debug = settings;
    debug.debug_view = LIGHTING_DEBUG_BASE + 8;
    let (debug_outcome, debug_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&epoch),
        debug,
        false,
    );
    assert_eq!(debug_outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    let debug_peak = debug_pixels
        .iter()
        .copied()
        .map(luminance)
        .fold(0.0f32, f32::max);
    assert!(
        debug_peak > 0.05,
        "the selected local-scattering debug view produced no visible pixels: {debug_peak}"
    );

    debug.local_lights_enabled = false;
    let (disabled_debug_outcome, disabled_debug_pixels) = render_local_light(
        &mut effect,
        &device,
        &world_color,
        Some(&epoch),
        debug,
        false,
    );
    assert_eq!(disabled_debug_outcome, AtmosphereDrawOutcome::Skipped);
    assert!(
        disabled_debug_pixels
            .iter()
            .all(|pixel| luminance(*pixel) <= 0.000_001),
        "local debug output remained active after its menu enable was cleared"
    );
}

#[test]
fn local_lights_appear_and_retire_without_an_admission_fade() {
    let owner = raster_device();
    let device = owner.as_ref();
    device
        .direct3d()
        .expect("D3D9 interface")
        .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)
        .expect("HDR atmosphere targets");
    let bytecode = AtmosphereBytecode::compile().expect("shipped atmosphere bytecode");
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode)
        .expect("production atmosphere pipeline");
    let world_color = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR world color");
    clear_target(&device, &world_color);
    let device_identity = device.as_raw() as usize;
    let device_generation = crate::lifecycle::d3d_device_generation();
    let visible = source_lights_epoch_for_shader_behavior(
        &[LocalLightValues {
            position: [100.0, 0.0, 0.0],
            color: [1.0, 0.7, 0.35],
            radius: 32.0,
        }],
        local_light_camera(),
        91,
        device_identity,
        device_generation,
    );
    let retired = source_lights_epoch_for_shader_behavior(
        &[LocalLightValues {
            position: [-100.0, 0.0, 0.0],
            color: [1.0, 0.7, 0.35],
            radius: 32.0,
        }],
        local_light_camera(),
        92,
        device_identity,
        device_generation,
    );
    let settings = interior_local_settings();

    // A source is fully visible on its first frame: there is no admission
    // ramp and no hidden state carried from a previous epoch.
    let (first_outcome, first) = render_local_light_once(
        &mut effect,
        &device,
        &world_color,
        Some(&visible),
        settings,
        false,
    );
    let (second_outcome, second) = render_local_light_once(
        &mut effect,
        &device,
        &world_color,
        Some(&visible),
        settings,
        false,
    );
    assert_eq!(first_outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    assert_eq!(second_outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    let first_energy = total_luminance(&first);
    assert!(
        first_energy > 0.001,
        "a visible local light was faded in or absent on its first frame: {first_energy}"
    );
    for (first, second) in first.iter().zip(&second) {
        for channel in 0..4 {
            assert!(
                (first[channel] - second[channel]).abs() <= 0.000_001,
                "identical epochs produced different local pixels: first={first:?}, second={second:?}"
            );
        }
    }

    // Retirement is equally immediate: the next epoch owns the complete
    // image and cannot leave a fading sphere behind.
    let (gone_outcome, gone) = render_local_light_once(
        &mut effect,
        &device,
        &world_color,
        Some(&retired),
        settings,
        false,
    );
    assert_eq!(gone_outcome, AtmosphereDrawOutcome::NoVisibleContribution);
    assert!(
        total_luminance(&gone) <= 0.000_001,
        "a retired local light faded out instead of leaving immediately"
    );
}

#[test]
fn screen_space_local_lights_draw_every_visible_source_in_one_frame() {
    let owner = raster_device();
    let device = owner.as_ref();
    device
        .direct3d()
        .expect("D3D9 interface")
        .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)
        .expect("HDR atmosphere targets");
    let bytecode = AtmosphereBytecode::compile().expect("shipped atmosphere bytecode");
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode)
        .expect("production atmosphere pipeline");
    let world_color = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR world color");
    clear_target(&device, &world_color);
    let device_identity = device.as_raw() as usize;
    let device_generation = crate::lifecycle::d3d_device_generation();
    // Nine on-screen sources exceed the former Performance/High/Ultra
    // admission budgets (4/8/16-style limits included four and eight).
    let lights: [LocalLightValues; 9] = std::array::from_fn(|index| {
        let column = index % 3;
        let row = index / 3;
        LocalLightValues {
            position: [100.0, (row as f32 - 1.0) * 4.0, (column as f32 - 1.0) * 4.0],
            color: [1.0, 0.7, 0.35],
            radius: 16.0,
        }
    });
    let mut settings = interior_local_settings();
    settings.local_lights_quality = AtmosphereQuality::Performance;

    let mut individual_energy = 0.0f32;
    for light in &lights {
        let epoch = source_lights_epoch_for_shader_behavior(
            std::slice::from_ref(light),
            local_light_camera(),
            91,
            device_identity,
            device_generation,
        );
        let (outcome, pixels) = render_local_light_once(
            &mut effect,
            &device,
            &world_color,
            Some(&epoch),
            settings,
            false,
        );
        assert_eq!(outcome, AtmosphereDrawOutcome::ComposedWithLighting);
        let energy = total_luminance(&pixels);
        assert!(
            energy > 0.0,
            "a visible source produced no local pixels in an isolated frame"
        );
        individual_energy += energy;
    }

    let epoch = source_lights_epoch_for_shader_behavior(
        &lights,
        local_light_camera(),
        92,
        device_identity,
        device_generation,
    );
    let (outcome, pixels) = render_local_light_once(
        &mut effect,
        &device,
        &world_color,
        Some(&epoch),
        settings,
        false,
    );
    assert_eq!(outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    let combined_energy = total_luminance(&pixels);
    assert!(
        (combined_energy - individual_energy).abs() <= individual_energy * 0.02 + 0.000_001,
        "not every visible source was drawn immediately: isolated={individual_energy}, combined={combined_energy}"
    );
}

#[test]
fn atmosphere_target_resolution_follows_only_active_light_families() {
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().unwrap();
    let world = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    clear_target(&device, &world);
    let depth = raw_depth(&device, false);
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    let surface = output.surface_level(0).unwrap();
    let desc = surface.desc().unwrap();
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    let mut retained = Vec::new();
    for (index, sun_enabled) in [false, true, false, true].into_iter().enumerate() {
        let expected_size = if sun_enabled {
            TEST_SIZE / 2
        } else {
            TEST_SIZE / 4
        };
        let mut settings = settings(sun_enabled);
        settings.fog_enabled = true;
        settings.density = 0.000_002;
        settings.quality = AtmosphereQuality::Performance;
        settings.shaft_quality = AtmosphereQuality::Ultra;
        settings.local_lights_enabled = !sun_enabled;
        settings.local_lights_quality = AtmosphereQuality::High;
        device.begin_scene().unwrap();
        effect
            .draw(
                &device,
                &surface,
                &desc,
                frame(&depth, [0.4, 0.3, 0.866_025_4]),
                Some(&world),
                settings,
                false,
                false,
                None,
            )
            .unwrap();
        device.end_scene().unwrap();
        let actual = effect
            .targets
            .as_ref()
            .unwrap()
            .depth
            .surface
            .desc()
            .unwrap();
        assert_eq!(
            actual.Width, expected_size,
            "inactive locals or active sun chose the wrong GPU workload"
        );
        assert_eq!(actual.Height, expected_size);
        let texture = effect
            .targets
            .as_ref()
            .unwrap()
            .depth
            .texture
            .retain_base_texture();
        if index < 2 {
            retained.push(texture);
        } else {
            assert_eq!(
                texture.as_raw(),
                retained[index % 2].as_raw(),
                "switching active families allocated another resolution profile"
            );
        }
    }
}

#[test]
fn far_local_work_skip_preserves_final_pixels_for_sky_and_mixed_depth() {
    let owner = raster_device();
    let device = owner.as_ref();
    let optimized = AtmosphereBytecode::compile().unwrap();
    let mut reference = AtmosphereBytecode::compile().unwrap();
    for (tier, samples, noise) in [(0, 4, false), (1, 6, true), (2, 10, true)] {
        for batch in 1..=4 {
            for cube in [false, true] {
                let mut source = b"#define LOCAL_LIGHT_SKIP_SHARED_FAR 0\n#define LOCAL_LIGHT_UNIFORM_MEDIUM 0\n".to_vec();
                source.extend(if cube {
                    super::super::local_light_cube_shader_source(samples, batch, noise)
                } else {
                    super::super::local_light_shader_source(samples, batch, noise, false)
                });
                let code =
                    crate::shaders::compile_hlsl_source("local-far-repeat-reference", &source)
                        .unwrap();
                if cube {
                    reference.local_light.cube_shadowed[tier][batch - 1] = code;
                } else {
                    reference.local_light.shadowless[tier][batch - 1] = code;
                }
            }
        }
    }
    let world = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    clear_target(&device, &world);
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x8040_5060, 1.0, 0)
        .unwrap();
    let cube = constant_point_cube(&device, 32);
    let epoch = shadow_point_epoch_for_consumer(
        shadow_point_frame(&device, &cube, 71),
        device.as_raw() as usize,
        crate::lifecycle::d3d_device_generation(),
        72,
    )
    .unwrap();
    for quality in [
        AtmosphereQuality::Performance,
        AtmosphereQuality::High,
        AtmosphereQuality::Ultra,
    ] {
        for reversed in [false, true] {
            for mixed in [false, true] {
                let depth = raw_depth(&device, false);
                let mut raw = vec![
                    if reversed { 0xFF00_0000 } else { 0xFFFF_0000 };
                    (TEST_SIZE * TEST_SIZE) as usize
                ];
                if mixed {
                    for y in 0..TEST_SIZE as usize {
                        for x in (0..TEST_SIZE as usize).step_by(4) {
                            raw[y * TEST_SIZE as usize + x] = 0xFF80_0000;
                        }
                    }
                }
                depth.write_level0_argb(TEST_SIZE, TEST_SIZE, &raw).unwrap();
                let mut frame = local_light_frame(&depth, true);
                frame.depth.world_projection.reversed_depth = Some(reversed);
                let mut settings = interior_local_settings();
                settings.local_lights_quality = quality;
                settings.fog_enabled = true;
                settings.density = 0.000_002;
                settings.height_density = 0.000_003;
                settings.noise_amount = 0.18;
                let mut outputs = Vec::new();
                for code in [&reference, &optimized] {
                    let mut effect = AtmosphereEffect::create_from_bytecode(&device, code).unwrap();
                    outputs.push(
                        render_local_light_frame_once(
                            &mut effect,
                            &device,
                            &world,
                            Some(&epoch),
                            settings,
                            frame,
                        )
                        .1,
                    );
                }
                for (reference, actual) in outputs[0].iter().zip(&outputs[1]) {
                    for channel in 0..4 {
                        assert!(actual[channel].is_finite());
                        assert!(
                            (reference[channel] - actual[channel]).abs() <= 0.000_061_035_156,
                            "far local skip changed final pixels: quality={quality:?}, reversed={reversed}, mixed={mixed}, reference={reference:?}, actual={actual:?}"
                        );
                    }
                }
            }
        }
    }
}

/// Compare the actual two-layer local draws with the frozen reported
/// shader. Image changes are intentional and covered by separate gates;
/// this measures their combined cost on the same controlled inputs.
#[test]
#[ignore = "explicit local-light production GPU benchmark"]
fn benchmark_local_light_report_correction() {
    use super::super::{
        AtmosphereTargets, LocalShadowMode, ScissorRect, UsableLocalLight, bind_pipeline_state,
        draw_depth_reduce, draw_local_light_batch,
    };
    libpsycho::logger::Logger::new()
        .with_level(log::LevelFilter::Info)
        .init()
        .unwrap();
    let owner = raster_device();
    let device = owner.as_ref();
    let corrected = AtmosphereBytecode::compile().unwrap();
    let adapter = device
        .direct3d()
        .unwrap()
        .adapter_identifier(device.creation_parameters().unwrap().adapter_ordinal)
        .unwrap();
    log::info!(
        "[ATMOSPHERE BENCH] D3D9 adapter: {} ({})",
        adapter.description,
        adapter.driver
    );
    let mut baseline = AtmosphereBytecode::compile().unwrap();
    for batch in 1..=4 {
        let mut source = format!("#define LOCAL_LIGHT_SAMPLE_COUNT 6\n#define LOCAL_LIGHT_BATCH_SIZE {batch}\n#define LOCAL_LIGHT_USE_NOISE 1\n#define LOCAL_LIGHT_SHADOW_MODE 2\n").into_bytes();
        source.extend_from_slice(include_bytes!(
            "../../../../../shaders/tests/atmosphere_local_light_report_baseline.hlsl"
        ));
        baseline.local_light.cube_shadowed[1][batch - 1] =
            crate::shaders::compile_hlsl_source("local-report:frozen", &source).unwrap();
    }
    let effects = [
        AtmosphereEffect::create_from_bytecode(&device, &baseline).unwrap(),
        AtmosphereEffect::create_from_bytecode(&device, &corrected).unwrap(),
    ];
    let targets = AtmosphereTargets::create(&device, 1024, 1024, 2).unwrap();
    let mut totals = [0.0f64; 2];
    let mut regressions = Vec::new();
    for cube_depth in [32, 255] {
        let cube = constant_point_cube(&device, cube_depth);
        let epoch = shadow_point_epoch_for_consumer(
            shadow_point_frame(&device, &cube, 71),
            device.as_raw() as usize,
            crate::lifecycle::d3d_device_generation(),
            72,
        )
        .unwrap();
        let source = epoch.lights().next().unwrap();
        let lights = [Some(UsableLocalLight {
            values: source.values,
            shadow: source.shadow_binding(device.as_raw() as usize),
        }); 4];
        let scissor = ScissorRect {
            left: 0,
            top: 0,
            right: targets.width as i32,
            bottom: targets.height as i32,
        };
        for mixed in [false, true] {
            let depth = device
                .create_texture(1024, 1024, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
                .unwrap();
            let mut pixels = vec![0xFF00_0000; 1024 * 1024];
            if mixed {
                for y in 0..1024 {
                    for x in (0..1024).step_by(4) {
                        pixels[y * 1024 + x] = 0xFF80_0000;
                    }
                }
            }
            depth.write_level0_argb(1024, 1024, &pixels).unwrap();
            let frame = local_light_frame(&depth, true);
            device.begin_scene().unwrap();
            bind_pipeline_state(&device).unwrap();
            draw_depth_reduce(
                &device,
                &effects[0].depth_reduce_half_shader,
                &targets,
                &depth.surface_level(0).unwrap().desc().unwrap(),
                frame,
                frame.depth.texture.unwrap(),
            )
            .unwrap();
            device.end_scene().unwrap();
            for fog in [false, true] {
                let mut settings = interior_local_settings();
                settings.fog_enabled = fog;
                settings.height_density = 0.000_003;
                settings.noise_amount = 0.18;
                for batch in [1, 4] {
                    let mut times = [0.0; 2];
                    let mut rounds = [Vec::new(), Vec::new()];
                    for round in 0..9 {
                        // Alternate order in each adjacent pair to contain
                        // clock/warmup drift instead of timing entire builds
                        // in separate stretches of the benchmark.
                        for offset in 0..2 {
                            let index = (round + offset) % 2;
                            let effect = &effects[index];
                            clear_target(&device, &targets.near_atmosphere.texture);
                            clear_target(&device, &targets.far_atmosphere.texture);
                            let mut timer =
                                libpsycho::os::windows::directx9::GpuTimer9::new(&device).unwrap();
                            device.begin_scene().unwrap();
                            bind_pipeline_state(&device).unwrap();
                            timer.begin().unwrap();
                            for _ in 0..64 {
                                draw_local_light_batch(
                                    &device,
                                    effect.local_light_pipeline.as_ref().unwrap(),
                                    &targets,
                                    &effect.density_noise,
                                    frame,
                                    settings,
                                    &lights,
                                    batch,
                                    LocalShadowMode::OmvCube,
                                    scissor,
                                )
                                .unwrap();
                            }
                            timer.end().unwrap();
                            device.end_scene().unwrap();
                            let deadline =
                                std::time::Instant::now() + std::time::Duration::from_secs(10);
                            let seconds = loop {
                                if let Some(seconds) = timer.poll_seconds(true).unwrap() {
                                    break seconds;
                                }
                                assert!(
                                    std::time::Instant::now() < deadline,
                                    "local benchmark timeout"
                                );
                                std::thread::yield_now();
                            };
                            if round >= 2 {
                                rounds[index].push(seconds / 64.0);
                            }
                        }
                    }
                    for index in 0..2 {
                        rounds[index].sort_by(f64::total_cmp);
                        times[index] = rounds[index][3];
                        totals[index] += times[index];
                    }
                    log::info!(
                        "[ATMOSPHERE BENCH] Local 512-square two-layer draws: cube_depth={cube_depth}, mixed={mixed}, fog={fog}, batch={batch}, baseline_ms={:.6}, corrected_ms={:.6}, ratio={:.6}",
                        times[0] * 1000.0,
                        times[1] * 1000.0,
                        times[1] / times[0]
                    );
                    if times[1] >= times[0] {
                        regressions.push((cube_depth, mixed, fog, batch, times[1] / times[0]));
                    }
                }
            }
        }
    }
    let ratio = totals[1] / totals[0];
    log::info!("[ATMOSPHERE BENCH] Local report correction aggregate GPU ratio={ratio:.6}");
    libpsycho::logger::Logger::shutdown();
    assert!(
        regressions.is_empty(),
        "local workloads regressed: {regressions:?}"
    );
    assert!(
        ratio < 1.0,
        "local correction did not reduce the measured combined workload: {ratio}"
    );
}
