use core::ffi::c_void;

use super::{
    AtmosphereAdmission, AtmosphereDrawOutcome, AtmosphereSettings, DirectionalLight,
    FogCompositionGate, FogIntegrationGate, atmosphere_admission, atmosphere_layer_blend,
    base_medium_density, bounded_shaft_visibility, decode_extended_srgb, density_noise_pixels,
    directional_phase_response, directional_radiance, directional_scatter_amount,
    directional_source_transient, encode_extended_srgb, fog_composition_gate, fog_integration_gate,
    henyey_greenstein, integrated_uniform_scatter, layered_tap_weight, linearize_native_color,
    local_light_draw_count, local_light_scissor, option_component, project_native_shadow,
    project_sun_from_captured_camera, ray_sphere_interval, resolve_contributions,
    resolve_directional_light, resolve_medium_color, resolve_projected_shaft_light,
    retain_directional_light, selected_debug_view, shaft_visibility_from_blocked_fraction,
    union_scissor, write_batched_light_constants,
};
use crate::{
    backend::{
        AtmosphereFrame, CameraFrame, CameraTransformFrame, DepthFrame, DepthProjectionFrame,
        DepthProvider, DepthTexture, EnvironmentFrame, MaterialStateFrame, NativeSkyFrame,
        SunFrame, UnderwaterFrame,
    },
    config::{AtmosphereQuality, DirectionalOcclusionSource, EmbeddedEffectsConfig},
    shaders::{self, EmbeddedEffectKind},
};

fn settings() -> AtmosphereSettings {
    AtmosphereSettings {
        fog_enabled: true,
        lighting_enabled: false,
        density: 0.00001,
        height_density: 0.00002,
        height_falloff: 0.0001,
        base_height: 0.0,
        max_distance: 120_000.0,
        scattering_albedo: 0.9,
        noise_amount: 0.25,
        noise_scale: 0.0005,
        noise_speed: 0.02,
        temporal_stability: 0.9,
        debug_view: 0,
        quality: AtmosphereQuality::High,
        lighting_intensity: 1.0,
        lighting_medium_density: 0.00001,
        anisotropy: 0.65,
        shaft_strength: 1.0,
        sun_disk_boost: 1.0,
        shaft_quality: AtmosphereQuality::High,
        directional_occlusion: DirectionalOcclusionSource::Cascades,
        local_lights_enabled: false,
        local_lights_intensity: 1.0,
        local_lights_quality: AtmosphereQuality::High,
    }
}

fn valid_frame() -> AtmosphereFrame {
    let camera = CameraFrame {
        near_z: 5.0,
        far_z: 200_000.0,
        aspect_ratio: 16.0 / 9.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        world_transform: CameraTransformFrame {
            available: true,
            ..CameraTransformFrame::default()
        },
        available: true,
    };
    let projection = DepthProjectionFrame {
        camera,
        reversed_depth: Some(true),
        depth_function: Some(7),
        source_surface: 1,
        sampled_depth_bits: 24,
        image: Default::default(),
    };
    AtmosphereFrame {
        camera,
        depth: DepthFrame::from_textures(
            DepthProvider::FalloutNewVegas,
            DepthTexture::new(1usize as *mut c_void),
            None,
            projection,
            DepthProjectionFrame::default(),
            7,
        ),
        environment: EnvironmentFrame {
            fog_color: [0.4, 0.5, 0.6],
            fog_start: 1_000.0,
            fog_end: 120_000.0,
            fog_power: 1.0,
            fog_available: true,
        },
        underwater: UnderwaterFrame {
            frame_epoch: 7,
            hook_available: true,
            known: true,
            underwater: false,
        },
        sun: SunFrame::default(),
        sky: None,
        material_state: MaterialStateFrame {
            exterior_known: true,
            is_exterior: true,
        },
        frame_epoch: 7,
        distance_bound: 120_000.0,
    }
}

fn valid_sky(direction: [f32; 3]) -> NativeSkyFrame {
    NativeSkyFrame {
        sky_upper: [0.2, 0.3, 0.6],
        sky_lower: [0.4, 0.45, 0.55],
        horizon: [0.65, 0.6, 0.5],
        sun_light: [1.2, 1.0, 0.8],
        sun_disk: [2.0, 1.7, 1.1],
        sun_direction: direction,
        daylight: 0.85,
        game_hour: 12.0,
        is_exterior: true,
        reversed_depth: true,
    }
}

#[test]
fn quality_selects_fixed_scale_and_sample_count() {
    let mut settings = settings();
    for (quality, scale, samples) in [
        (AtmosphereQuality::Performance, 4, 8),
        (AtmosphereQuality::High, 2, 12),
        (AtmosphereQuality::Ultra, 2, 20),
    ] {
        settings.quality = quality;
        assert_eq!(settings.target_scale(false), scale);
        assert_eq!(settings.sample_count(), samples);
    }
}

#[test]
fn shaft_quality_has_fixed_quarter_resolution_work_budgets() {
    let mut settings = settings();
    let width = 3440_u32.div_ceil(4);
    let height = 1440_u32.div_ceil(4);
    assert_eq!((width, height), (860, 360));

    for (quality, samples, expected_fetches) in [
        (AtmosphereQuality::Performance, 24, 7_430_400_u64),
        (AtmosphereQuality::High, 40, 12_384_000),
        (AtmosphereQuality::Ultra, 56, 17_337_600),
    ] {
        settings.shaft_quality = quality;
        assert_eq!(settings.shaft_sample_count(), samples);
        assert_eq!(u64::from(width * height * samples), expected_fetches);
    }

    let target_bytes = u64::from(width * height) * 4 * 2;
    assert_eq!(target_bytes, 2_476_800);
    assert!(target_bytes < 5 * 1024 * 1024);
}

#[test]
fn combined_default_keeps_fog_extinction_above_lighting_only() {
    let mut config = EmbeddedEffectsConfig::default();
    config.volumetric_fog.enabled = true;
    let settings =
        AtmosphereSettings::from_config(config.volumetric_fog, config.volumetric_lighting);
    let mut frame = valid_frame();
    frame.distance_bound = 10_240.0;

    let transmittance = settings.estimated_horizontal_transmittance(frame);
    // The shared lighting medium is retained when fog is enabled. Compare
    // actual production estimates rather than the superseded fog-only
    // calibration, which excluded the lighting density floor.
    config.volumetric_fog.enabled = false;
    let lighting_only =
        AtmosphereSettings::from_config(config.volumetric_fog, config.volumetric_lighting)
            .estimated_horizontal_transmittance(frame);
    assert!(transmittance.is_finite() && transmittance > 0.0);
    assert!(transmittance < lighting_only && lighting_only < 1.0);
}

#[test]
fn lighting_default_keeps_distant_extinction_bounded() {
    let mut config = EmbeddedEffectsConfig::default();
    config.volumetric_fog.enabled = false;
    config.volumetric_lighting.enabled = true;
    let settings =
        AtmosphereSettings::from_config(config.volumetric_fog, config.volumetric_lighting);
    let frame = valid_frame();

    assert_eq!(settings.lighting_medium_density, 0.000002);
    assert!((0.786..0.788).contains(&settings.estimated_horizontal_transmittance(frame)));
}

#[test]
fn fog_options_map_to_the_fixed_atmosphere_abi() {
    let mut config = EmbeddedEffectsConfig::default();
    config.volumetric_fog.enabled = true;
    config.volumetric_fog.quality = AtmosphereQuality::Ultra;
    config.volumetric_fog.density = 0.00003;
    config.volumetric_fog.height_density = 0.00004;
    config.volumetric_fog.height_falloff = 0.0002;
    config.volumetric_fog.base_height = 345.0;
    config.volumetric_fog.max_distance = 90_000.0;
    config.volumetric_fog.scattering_albedo = 0.75;
    config.volumetric_fog.noise_amount = 0.5;
    config.volumetric_fog.noise_scale = 0.001;
    config.volumetric_fog.noise_speed = 0.04;
    config.volumetric_fog.temporal_stability = 0.8;
    config.volumetric_fog.debug_view = 8;
    let sources = shaders::merge_embedded_sources(&config, Vec::new());
    let source = sources
        .iter()
        .find(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::VolumetricFog))
        .expect("volumetric fog source");
    let settings = AtmosphereSettings::from_sources(Some(source), None);

    assert!(settings.fog_enabled);
    assert_eq!(settings.quality, AtmosphereQuality::Ultra);
    assert_eq!(settings.density, 0.00003);
    assert_eq!(settings.height_density, 0.00004);
    assert_eq!(settings.height_falloff, 0.0002);
    assert_eq!(settings.base_height, 345.0);
    assert_eq!(settings.max_distance, 90_000.0);
    assert_eq!(settings.scattering_albedo, 0.75);
    assert_eq!(settings.noise_amount, 0.5);
    assert_eq!(settings.noise_scale, 0.001);
    assert_eq!(settings.noise_speed, 0.04);
    assert_eq!(settings.temporal_stability, 0.8);
    assert_eq!(settings.debug_view, 8);
    assert!(settings.requires_depth());
    assert!(settings.requires_world_color());

    let choices = source
        .options
        .iter()
        .find(|option| option.key == "debug_view")
        .and_then(|option| option.choices.as_ref())
        .expect("debug choices");
    assert_eq!(choices.len(), 9);
    assert_eq!(choices[6], "Optical depth / transmittance");
    assert_eq!(choices[7], "Integrated scattering");
    assert_eq!(choices[8], "Bilateral acceptance");
}

#[test]
fn lighting_options_map_to_the_fixed_atmosphere_abi() {
    let mut config = EmbeddedEffectsConfig::default();
    config.volumetric_fog.enabled = false;
    config.volumetric_lighting.enabled = true;
    config.volumetric_lighting.intensity = 2.5;
    config.volumetric_lighting.medium_density = 0.00004;
    config.volumetric_lighting.max_distance = 88_000.0;
    config.volumetric_lighting.anisotropy = 0.4;
    config.volumetric_lighting.shaft_strength = 0.7;
    config.volumetric_lighting.sun_disk_boost = 3.0;
    config.volumetric_lighting.shaft_quality = AtmosphereQuality::Ultra;
    config.volumetric_lighting.local_lights_enabled = true;
    config.volumetric_lighting.local_lights_intensity = 1.75;
    config.volumetric_lighting.local_lights_quality = AtmosphereQuality::Performance;
    config.volumetric_lighting.debug_view = 8;
    let sources = shaders::merge_embedded_sources(&config, Vec::new());
    let source = sources
        .iter()
        .find(|source| {
            source.embedded_effect_kind() == Some(EmbeddedEffectKind::VolumetricLighting)
        })
        .expect("volumetric lighting source");
    let settings = AtmosphereSettings::from_sources(None, Some(source));

    assert!(!settings.fog_enabled);
    assert!(settings.lighting_enabled);
    assert_eq!(settings.lighting_intensity, 2.5);
    assert_eq!(settings.lighting_medium_density, 0.00004);
    assert_eq!(settings.max_distance, 88_000.0);
    assert_eq!(settings.anisotropy, 0.4);
    assert_eq!(settings.shaft_strength, 0.7);
    assert_eq!(settings.sun_disk_boost, 3.0);
    assert_eq!(settings.shaft_quality, AtmosphereQuality::Ultra);
    assert_eq!(settings.quality, AtmosphereQuality::Ultra);
    assert!(settings.local_lights_enabled);
    assert_eq!(settings.local_lights_intensity, 1.75);
    assert_eq!(
        settings.local_lights_quality,
        AtmosphereQuality::Performance
    );
    assert_eq!(settings.lighting_debug_view(), 8);
    assert!(settings.requires_depth());
    assert!(settings.requires_world_color());

    let choices = source
        .options
        .iter()
        .find(|option| option.key == "debug_view")
        .and_then(|option| option.choices.as_ref())
        .expect("lighting debug choices");
    assert_eq!(choices.len(), 9);
    assert_eq!(choices[1], "Shaft mask");
    assert_eq!(choices[5], "Combined acceptance");
    assert_eq!(choices[6], "Local-light bounds");
    assert_eq!(choices[7], "Local attenuation");
    assert_eq!(choices[8], "Local scattering");
}

#[test]
fn local_lights_are_independent_from_directional_sun_lighting() {
    let mut config = EmbeddedEffectsConfig::default();
    config.volumetric_fog.enabled = false;
    config.volumetric_lighting.enabled = false;
    config.volumetric_lighting.local_lights_enabled = true;
    config.volumetric_lighting.local_lights_intensity = 1.0;
    let settings =
        AtmosphereSettings::from_config(config.volumetric_fog, config.volumetric_lighting);

    assert!(!settings.lighting_enabled);
    assert!(settings.local_lights_enabled);
    assert!(settings.requires_depth());
    assert!(settings.requires_world_color());
    assert_eq!(
        fog_integration_gate(valid_frame(), settings, false),
        FogIntegrationGate::NoReadyContribution,
    );
    assert_eq!(
        fog_integration_gate(valid_frame(), settings, true),
        FogIntegrationGate::Ready,
    );
}

#[test]
fn local_only_base_pass_preserves_identity_transmittance() {
    let mut local = settings();
    local.fog_enabled = false;
    local.lighting_enabled = false;
    local.local_lights_enabled = true;
    let contributions = resolve_contributions(valid_frame(), local);

    assert!(!contributions.fog);
    assert!(!contributions.lighting_ready());
    assert_eq!(base_medium_density(local, contributions), 0.0);
}

#[test]
fn lighting_debug_selection_has_explicit_precedence() {
    assert_eq!(selected_debug_view(0, 0), 0);
    assert_eq!(selected_debug_view(7, 0), 7);
    assert_eq!(selected_debug_view(7, 2), 10);
    assert_eq!(selected_debug_view(99, 99), 16);
}

#[test]
fn henyey_greenstein_is_normalized_finite_and_directional() {
    let isotropic = 1.0 / (4.0 * core::f32::consts::PI);
    assert!((henyey_greenstein(-0.75, 0.0) - isotropic).abs() < 0.000001);
    assert!(henyey_greenstein(1.0, 0.65) > henyey_greenstein(0.0, 0.65));
    assert!(henyey_greenstein(0.0, 0.65) > henyey_greenstein(-1.0, 0.65));
    assert!((henyey_greenstein(0.6, -0.7) - henyey_greenstein(-0.6, 0.7)).abs() < 0.000001);
    assert!((directional_phase_response(0.25, 0.0) - 1.0).abs() < 0.000001);
    assert!(directional_phase_response(1.0, 0.65) > 10.0);

    let steps = 20_000;
    let delta_mu = 2.0 / steps as f32;
    for anisotropy in [-0.8, -0.4, 0.0, 0.65, 0.9] {
        let mut integral = 0.0;
        for index in 0..steps {
            let mu = -1.0 + (index as f32 + 0.5) * delta_mu;
            let phase = henyey_greenstein(mu, anisotropy);
            assert!(phase.is_finite() && phase >= 0.0);
            integral += phase * 2.0 * core::f32::consts::PI * delta_mu;
        }
        assert!((integral - 1.0).abs() < 0.001, "g={anisotropy}: {integral}");
    }
}

#[test]
fn captured_camera_projection_handles_rotation_jitter_and_visibility() {
    let frame = valid_frame();
    let center = project_sun_from_captured_camera(frame.camera, [1.0, 0.0, 0.0]);
    assert_eq!(center.uv, [0.5, 0.5]);
    assert_eq!(center.facing, 1.0);
    assert_eq!(center.projection_fade, 1.0);

    let mut rotated = frame.camera;
    rotated.world_transform.rotation = [[0.0, -1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, 1.0]];
    let rotated_center = project_sun_from_captured_camera(rotated, [0.0, 1.0, 0.0]);
    assert_eq!(rotated_center.uv, [0.5, 0.5]);
    assert_eq!(rotated_center.projection_fade, 1.0);

    let mut asymmetric = frame.camera;
    asymmetric.frustum_left = -0.9;
    asymmetric.frustum_right = 1.1;
    let shifted = project_sun_from_captured_camera(asymmetric, [1.0, 0.0, 0.0]);
    assert!((shifted.uv[0] - 0.45).abs() < 0.000001);
    asymmetric.frustum_left += 0.02;
    asymmetric.frustum_right += 0.02;
    let jittered = project_sun_from_captured_camera(asymmetric, [1.0, 0.0, 0.0]);
    assert!((jittered.uv[0] - 0.44).abs() < 0.000001);

    let behind = project_sun_from_captured_camera(frame.camera, [-1.0, 0.0, 0.0]);
    assert_eq!(behind.facing, -1.0);
    assert_eq!(behind.projection_fade, 0.0);
    let off_screen = project_sun_from_captured_camera(frame.camera, [1.0, 0.0, 2.0]);
    assert!(off_screen.facing > 0.0);
    assert!(off_screen.uv[0] > 1.0);
    assert_eq!(off_screen.projection_fade, 1.0);
}

#[test]
fn projected_shafts_keep_full_influence_beyond_the_viewport() {
    // Offsets are in units of the fixture's frustum half-extent, so values
    // above one lie beyond that edge. Only the approach to the projection
    // singularity (facing below 0.12, about 83 degrees) fades.
    let mut frame = valid_frame();
    for [up, right] in [[1.0, 0.0], [-1.0, 0.0], [0.0, 1.0], [0.0, -1.0], [1.0, 1.0]] {
        let mut weights = Vec::new();
        for offset in [0.98, 1.0, 1.3, 2.0, 4.0, 20.0, 120.0] {
            let direction = [
                1.0,
                up * offset * frame.camera.frustum_top,
                right * offset * frame.camera.frustum_right,
            ];
            let length = super::dot3(direction, direction).sqrt();
            frame.sky = Some(valid_sky(direction.map(|value| value / length)));
            let light = resolve_directional_light(frame);
            weights.push(light.map_or(0.0, |source| source.projection.projection_fade));
        }
        assert!(
            weights[..5].iter().all(|weight| *weight == 1.0),
            "offscreen forward sun lost ray influence: {weights:?}"
        );
        assert!(
            weights[4] > weights[5] && weights[5] > weights[6] && weights[6] > 0.0,
            "singularity transition: {weights:?}"
        );
    }
    let behind = [-1.0, 0.0, 0.0];
    frame.sky = Some(valid_sky(behind));
    assert!(resolve_directional_light(frame).is_none());
}

#[test]
fn base_directional_scattering_survives_projection_boundaries() {
    let mut frame = valid_frame();
    let mut lighting = settings();
    lighting.fog_enabled = false;
    lighting.lighting_enabled = true;

    for (direction, projected) in [([1.0, 0.0, 2.0], true), ([-1.0, 0.0, 0.0], false)] {
        let length = direction
            .into_iter()
            .map(|component| component * component)
            .sum::<f32>()
            .sqrt();
        let direction = direction.map(|component| component / length);
        frame.sky = Some(valid_sky(direction));
        let base = resolve_contributions(frame, lighting)
            .light
            .expect("valid world-space directional scattering");
        // An offscreen forward sun keeps its visible-blocker shaft field; a
        // sun behind the camera has no forward projection.
        assert_eq!(resolve_projected_shaft_light(base).is_some(), projected);
    }
}

#[test]
fn directional_scattering_survives_an_invalid_optional_sun_candidate() {
    let mut frame = valid_frame();
    let mut lighting = settings();
    lighting.fog_enabled = false;
    lighting.lighting_enabled = true;

    // Sky +0x6C/+0x78 are non-authoritative Reloaded-derived candidates.
    // A transiently uninitialized candidate must not remove the shared sun
    // color; the resolver has disk/horizon/sky fallbacks for exactly this.
    let mut sky = valid_sky([0.0, 0.0, 1.0]);
    sky.sun_light = [f32::NAN, 0.0, 0.0];
    frame.sky = Some(sky);
    let light = resolve_contributions(frame, lighting)
        .light
        .expect("an invalid candidate sun color removed the directional light");
    assert!(light.linear_color.into_iter().all(f32::is_finite));

    let mut sky = valid_sky([0.0, 0.0, 1.0]);
    sky.sun_light = [f32::INFINITY, 0.0, 0.0];
    sky.sun_disk = [f32::NAN, 0.0, 0.0];
    frame.sky = Some(sky);
    assert!(
        resolve_contributions(frame, lighting).light.is_some(),
        "invalid candidate colors removed the directional light instead of using the horizon fallback"
    );
}

fn directional_light_fixture() -> DirectionalLight {
    DirectionalLight {
        world_direction: [0.0, 0.0, 1.0],
        linear_color: [1.0, 0.9, 0.8],
        linear_disk_delta: [0.0; 3],
        radiance_scale: 1.0,
        projection: crate::backend::SunProjectionFrame::default(),
    }
}

#[test]
fn retained_directional_source_survives_a_transient_outage_and_clears_on_a_valid_state() {
    let light = directional_light_fixture();

    let (drawn, state) = retain_directional_light(None, Some(light), false);
    assert!(drawn.is_some());
    assert!(state.is_some());

    // A transient outdoor outage reuses the source with no timer, so a
    // sustained native outage cannot hard-switch the light off.
    let (drawn, state) = retain_directional_light(Some(light), None, true);
    assert!(drawn.is_some());
    assert!(state.is_some());

    // A proven non-contributing state (interior/night/underwater) clears it
    // immediately.
    let (drawn, state) = retain_directional_light(Some(light), None, false);
    assert!(drawn.is_none());
    assert!(state.is_none());

    // With no previously valid source there is nothing to retain.
    let (drawn, state) = retain_directional_light(None, None, true);
    assert!(drawn.is_none());
    assert!(state.is_none());
}

#[test]
fn directional_transient_detection_ignores_valid_interior_and_night_states() {
    let mut frame = valid_frame();
    frame.sky = None;
    assert!(directional_source_transient(frame));

    frame.material_state.is_exterior = false;
    assert!(!directional_source_transient(frame));

    let mut frame = valid_frame();
    let mut sky = valid_sky([0.0, 0.0, 1.0]);
    sky.daylight = 0.0;
    frame.sky = Some(sky);
    assert!(!directional_source_transient(frame));

    let mut frame = valid_frame();
    frame.sky = Some(valid_sky([0.0, 0.0, 1.0]));
    assert!(directional_source_transient(frame));

    // A transient sky/material disagreement is not a proven interior.
    let mut frame = valid_frame();
    let mut sky = valid_sky([0.0, 0.0, 1.0]);
    sky.is_exterior = false;
    frame.sky = Some(sky);
    assert!(directional_source_transient(frame));

    let mut frame = valid_frame();
    frame.sky = None;
    frame.underwater.underwater = true;
    assert!(!directional_source_transient(frame));
}

#[test]
fn shaft_modulation_and_disk_boost_are_bounded_and_local() {
    for strength in [0.0, 0.25, 0.5, 1.0] {
        for field in [0.0, 0.3, 1.0] {
            let visibility = bounded_shaft_visibility(field, 0.8, strength);
            assert!((0.0..=1.0).contains(&visibility));
            if strength == 0.0 {
                assert_eq!(visibility, 1.0);
            }
        }
    }
    assert_eq!(bounded_shaft_visibility(0.0, 0.0, 1.0), 1.0);
    let one_blocker_in_forty = shaft_visibility_from_blocked_fraction(1.0 / 40.0, 1.0, 1.0);
    assert!((0.73..0.75).contains(&one_blocker_in_forty));
    assert_eq!(shaft_visibility_from_blocked_fraction(1.0, 1.0, 0.0), 1.0);
    assert!(shaft_visibility_from_blocked_fraction(0.1, 1.0, 1.0) < 0.31);

    let base = [2.0, 1.5, 1.0];
    let delta = [3.0, 1.0, 0.5];
    assert_eq!(directional_radiance(base, delta, 8.0, 0.0), base);
    assert_eq!(directional_radiance(base, delta, 0.0, 1.0), base);
    let boosted = directional_radiance(base, delta, 8.0, 1.0);
    assert_eq!(boosted, [26.0, 9.5, 5.0]);
    assert!(
        boosted
            .into_iter()
            .all(|value| value.is_finite() && value >= 0.0)
    );
}

#[test]
fn calibrated_default_produces_visible_directional_scattering() {
    let density = 0.000002_f32;
    let distance = 10_000.0_f32;
    let scatter_amount = 1.0 - (-density * distance).exp();
    let forward = directional_phase_response(1.0, 0.65) * scatter_amount;
    let side = directional_phase_response(0.0, 0.65) * scatter_amount;

    assert!(forward > 0.25);
    assert!(side > 0.005);
    assert!(forward > side * 30.0);
    assert!(forward * 8.0 > forward);
}

#[test]
fn native_twilight_sun_color_reaches_the_integrator_once() {
    let mut frame = valid_frame();
    let mut sky = valid_sky([1.0, 0.0, 0.0]);
    // This is the daylight value from the rejected installed frame. The
    // native Sky update has already interpolated color slot four across
    // time and weather before publishing Sky +0x6C; applying the climate
    // transition again makes the delivered radiance fade twice.
    sky.daylight = 0.4252;
    sky.sun_disk = sky.sun_light;
    frame.sky = Some(sky);

    let mut lighting = settings();
    lighting.fog_enabled = false;
    lighting.lighting_enabled = true;
    lighting.anisotropy = 0.0;
    lighting.lighting_intensity = 1.0;
    let light = resolve_contributions(frame, lighting)
        .light
        .expect("valid exterior directional light");
    let scatter = directional_scatter_amount(1.0, 1.0, lighting.lighting_medium_density, 10_000.0);
    let delivered = light.linear_color[0]
        * light.radiance_scale
        * directional_phase_response(1.0, lighting.anisotropy)
        * scatter;
    let native_once = linearize_native_color(sky.sun_light)
        .expect("finite native directional color")[0]
        * directional_phase_response(1.0, lighting.anisotropy)
        * scatter;

    assert!(native_once > 0.0);
    assert!(
        (delivered - native_once).abs() < 0.000001,
        "native={native_once}, delivered={delivered}"
    );
}

#[test]
fn rejected_twilight_frame_changes_composed_reference_pixels() {
    let mut frame = valid_frame();
    let mut sky = valid_sky([1.0, 0.0, 0.0]);
    sky.daylight = 0.4252;
    sky.sun_disk = sky.sun_light;
    frame.sky = Some(sky);

    let mut lighting = settings();
    lighting.fog_enabled = true;
    lighting.lighting_enabled = true;
    lighting.lighting_intensity = 0.95;
    lighting.lighting_medium_density = 0.0000025;
    lighting.anisotropy = 0.58;
    lighting.shaft_strength = 0.72;
    let contributions = resolve_contributions(frame, lighting);
    let light = contributions
        .light
        .expect("rejected frame has native directional light");

    // This is a deterministic reference pixel for the shipped integration
    // and composition shaders. It uses an exactly matched reduced-depth
    // tap, a horizontal ray at the logged camera height, and neutral fog
    // noise. Fully blocked default shafts are the weakest supported
    // directional case: their configured 0.72 influence retains 0.28 of
    // the base response. A one-code-step extended-sRGB change is the
    // minimum observable output contract.
    let source = [0.25_f32; 3];
    let source_linear = source.map(decode_extended_srgb);
    let medium =
        linearize_native_color([0.8342, 0.8342, 0.6029]).expect("logged fog color is finite");
    let density_at_origin = lighting.height_density
        * (-lighting.height_falloff * (13_894.94 - lighting.base_height)).exp();
    let shaft = shaft_visibility_from_blocked_fraction(1.0, 1.0, lighting.shaft_strength);
    let composed_delta = |distance: f32, mu: f32, radiance_scale: f32| {
        let transmittance = (-density_at_origin * distance).exp();
        let ambient_amount = (1.0 - transmittance) * lighting.scattering_albedo;
        let baseline_linear: [f32; 3] = std::array::from_fn(|channel| {
            source_linear[channel] * transmittance + medium[channel] * ambient_amount
        });
        let directional_amount = directional_scatter_amount(
            transmittance,
            lighting.scattering_albedo,
            lighting.lighting_medium_density,
            distance,
        );
        let phase = directional_phase_response(mu, lighting.anisotropy);
        let lit_linear: [f32; 3] = std::array::from_fn(|channel| {
            baseline_linear[channel]
                + light.linear_color[channel]
                    * radiance_scale
                    * lighting.lighting_intensity
                    * phase
                    * directional_amount
                    * shaft
        });
        let baseline = baseline_linear.map(encode_extended_srgb);
        let lit = lit_linear.map(encode_extended_srgb);
        lit.into_iter()
            .zip(baseline)
            .map(|(lit, baseline)| lit - baseline)
            .fold(0.0_f32, f32::max)
    };

    let cases = [
        (10_000.0, -0.5),
        (30_000.0, 0.0),
        (60_000.0, 0.5),
        (120_000.0, 0.9),
    ];
    let minimum_corrected = cases
        .into_iter()
        .map(|(distance, mu)| composed_delta(distance, mu, light.radiance_scale))
        .fold(f32::INFINITY, f32::min);
    let minimum_rejected = cases
        .into_iter()
        .map(|(distance, mu)| composed_delta(distance, mu, sky.daylight))
        .fold(f32::INFINITY, f32::min);
    let one_code_step = 1.0 / 255.0;

    assert!(
        minimum_rejected < one_code_step,
        "negative control unexpectedly visible: {minimum_rejected}"
    );
    assert!(
        minimum_corrected >= one_code_step,
        "corrected output remained invisible: {minimum_corrected}"
    );
}

#[test]
fn fog_cannot_reduce_directional_scattering() {
    let lighting_only = directional_scatter_amount(1.0, 0.9, 0.000002, 10_000.0);
    let thin_fog = directional_scatter_amount(0.98, 0.9, 0.000002, 10_000.0);
    let dense_fog = directional_scatter_amount(0.35, 0.9, 0.000002, 10_000.0);

    assert!(lighting_only > 0.0);
    assert!(thin_fog >= lighting_only);
    assert!(dense_fog > thin_fog);
}

#[test]
fn shipped_combined_and_local_medium_retains_lighting_density() {
    let fog = crate::config::VolumetricFogConfig::default();
    let lighting = crate::config::VolumetricLightingConfig::default();
    let mut combined = AtmosphereSettings::from_config(fog, lighting);
    assert_eq!(combined.effective_uniform_density(true), 0.000_002);
    combined.lighting_enabled = false;
    assert_eq!(combined.effective_uniform_density(true), 0.000_002);
    combined.local_lights_enabled = false;
    assert_eq!(combined.effective_uniform_density(true), 0.0);
    combined.density = 0.000_01;
    combined.lighting_enabled = true;
    assert_eq!(combined.effective_uniform_density(true), 0.000_01);
}

#[test]
fn fog_and_directional_lighting_contributions_are_independent() {
    let frame = valid_frame();
    let fog_only = settings();
    let contributions = resolve_contributions(frame, fog_only);
    assert!(contributions.fog);
    assert!(!contributions.lighting_ready());
    assert_eq!(
        fog_integration_gate(frame, fog_only, false),
        FogIntegrationGate::Ready
    );

    let mut lighting_only = settings();
    lighting_only.fog_enabled = false;
    lighting_only.lighting_enabled = true;
    assert_eq!(
        fog_integration_gate(frame, lighting_only, false),
        FogIntegrationGate::NoReadyContribution
    );
    let mut sun_frame = frame;
    sun_frame.sky = Some(valid_sky([1.0, 0.0, 0.0]));
    let contributions = resolve_contributions(sun_frame, lighting_only);
    assert!(!contributions.fog);
    assert!(contributions.lighting_ready());
    assert_eq!(
        fog_integration_gate(sun_frame, lighting_only, false),
        FogIntegrationGate::Ready
    );
    assert_eq!(
        lighting_only.effective_uniform_density(false),
        lighting_only.lighting_medium_density
    );
    assert_eq!(lighting_only.effective_scattering_albedo(false), 1.0);

    let mut combined = settings();
    combined.lighting_enabled = true;
    combined.lighting_medium_density = 0.0009;
    assert_eq!(
        combined.effective_uniform_density(true),
        combined.lighting_medium_density
    );
    assert_eq!(
        combined.effective_scattering_albedo(true),
        combined.scattering_albedo
    );
    let missing_sun = resolve_contributions(frame, combined);
    assert!(missing_sun.fog);
    assert!(!missing_sun.lighting_ready());
    assert_eq!(
        fog_integration_gate(frame, combined, false),
        FogIntegrationGate::Ready
    );
    let ready = resolve_contributions(sun_frame, combined);
    assert!(ready.fog && ready.lighting_ready());
}

#[test]
fn draw_outcomes_report_whether_the_atmosphere_drew() {
    assert!(!AtmosphereDrawOutcome::Skipped.drew());
    assert!(!AtmosphereDrawOutcome::NoVisibleContribution.drew());
    assert!(!AtmosphereDrawOutcome::Skipped.completes_pre_alpha());
    assert!(AtmosphereDrawOutcome::NoVisibleContribution.completes_pre_alpha());
    assert!(AtmosphereDrawOutcome::Composed.drew());
    assert!(AtmosphereDrawOutcome::ComposedWithLighting.drew());
    assert!(AtmosphereDrawOutcome::DebugDrawn.drew());
    assert!(AtmosphereDrawOutcome::LightingDebugDrawn.drew());
}

#[test]
fn integration_gate_requires_current_exterior_above_water_contract() {
    let settings = settings();
    let mut frame = valid_frame();
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::Ready
    );

    frame.underwater.frame_epoch = 6;
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::UnderwaterUnknown
    );
    frame.underwater.frame_epoch = 7;
    frame.underwater.underwater = true;
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::Underwater
    );
    frame.underwater.underwater = false;
    frame.material_state.is_exterior = false;
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::Interior
    );
}

#[test]
fn integration_gate_fails_closed_for_each_required_contract_group() {
    let mut settings = settings();
    let mut frame = valid_frame();

    settings.fog_enabled = false;
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::Disabled
    );
    settings.fog_enabled = true;
    settings.density = 0.0;
    settings.height_density = 0.0;
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::EmptyMedium
    );
    settings.height_density = 0.00002;

    frame.depth = DepthFrame::none();
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::MissingDepthContract
    );
    frame = valid_frame();
    frame.camera.world_transform.available = false;
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::MissingWorldTransform
    );
    frame = valid_frame();
    frame.material_state.exterior_known = false;
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::ExteriorUnknown
    );
    frame = valid_frame();
    frame.environment.fog_available = false;
    assert_eq!(
        fog_integration_gate(frame, settings, false),
        FogIntegrationGate::NoReadyContribution
    );
}

#[test]
fn pre_depth_admission_rejects_only_proven_no_contribution() {
    let mut frame = valid_frame();
    frame.depth = DepthFrame::none();
    frame.environment.fog_available = false;
    frame.sky = None;
    frame.sun = SunFrame::default();
    assert_eq!(
        atmosphere_admission(frame, settings(), false, false),
        AtmosphereAdmission::NoVisibleContribution,
    );

    // The depth-backed gate cannot reach the same conclusion before a
    // resolve. This is the negative control for the old ordering: it paid
    // for depth first and only then returned NoReadyContribution.
    assert_eq!(
        fog_integration_gate(frame, settings(), false),
        FogIntegrationGate::MissingDepthContract,
    );
}

#[test]
fn pre_depth_admission_preserves_uncertain_and_local_only_work() {
    let mut frame = valid_frame();
    frame.depth = DepthFrame::none();
    frame.environment.fog_available = false;
    frame.sky = None;
    frame.sun = SunFrame::default();

    let mut local = settings();
    local.fog_enabled = false;
    local.lighting_enabled = false;
    local.local_lights_enabled = true;
    assert_eq!(
        atmosphere_admission(frame, local, true, false),
        AtmosphereAdmission::RequiredOrUncertain,
    );
    assert_eq!(
        atmosphere_admission(frame, local, false, true),
        AtmosphereAdmission::RequiredOrUncertain,
    );

    frame.material_state.exterior_known = false;
    assert_eq!(
        atmosphere_admission(frame, settings(), false, false),
        AtmosphereAdmission::RequiredOrUncertain,
    );
    frame.material_state.exterior_known = true;
    frame.underwater.frame_epoch = frame.frame_epoch.wrapping_sub(1);
    assert_eq!(
        atmosphere_admission(frame, settings(), false, false),
        AtmosphereAdmission::RequiredOrUncertain,
    );
}

#[test]
fn pre_depth_admission_keeps_debug_views_and_rejects_known_underwater_frames() {
    let mut frame = valid_frame();
    frame.depth = DepthFrame::none();
    frame.underwater.underwater = true;
    assert_eq!(
        atmosphere_admission(frame, settings(), false, false),
        AtmosphereAdmission::NoVisibleContribution,
    );

    let mut debug = settings();
    debug.debug_view = 1;
    assert_eq!(
        atmosphere_admission(frame, debug, false, false),
        AtmosphereAdmission::RequiredOrUncertain,
    );
}

#[test]
fn production_composition_requires_current_fp16_color_and_alpha_contract() {
    use libpsycho::os::windows::directx9::{
        D3DFMT_A8R8G8B8, D3DFMT_A16B16G16R16F, D3DSURFACE_DESC, USAGE_RENDER_TARGET,
    };

    let mut settings = settings();
    let mut desc = D3DSURFACE_DESC {
        Format: D3DFMT_A16B16G16R16F,
        Usage: USAGE_RENDER_TARGET,
        Width: 1920,
        Height: 1080,
        ..D3DSURFACE_DESC::default()
    };
    assert_eq!(
        fog_composition_gate(
            FogIntegrationGate::Ready,
            true,
            true,
            &desc,
            settings,
            true,
            true,
        ),
        FogCompositionGate::Ready
    );

    assert_eq!(
        fog_composition_gate(
            FogIntegrationGate::Ready,
            true,
            false,
            &desc,
            settings,
            true,
            true,
        ),
        FogCompositionGate::MissingWorldColor
    );
    desc.Format = D3DFMT_A8R8G8B8;
    assert_eq!(
        fog_composition_gate(
            FogIntegrationGate::Ready,
            true,
            true,
            &desc,
            settings,
            true,
            true,
        ),
        FogCompositionGate::UnsupportedWorldTarget
    );
    desc.Format = D3DFMT_A16B16G16R16F;
    assert_eq!(
        fog_composition_gate(
            FogIntegrationGate::Ready,
            true,
            true,
            &desc,
            settings,
            true,
            false,
        ),
        FogCompositionGate::TaaAlphaUnavailable
    );
    settings.debug_view = 8;
    assert_eq!(
        fog_composition_gate(
            FogIntegrationGate::Ready,
            true,
            true,
            &desc,
            settings,
            true,
            true,
        ),
        FogCompositionGate::DebugView
    );
}

#[test]
fn medium_color_prefers_fog_and_guards_the_horizon_fallback() {
    let mut frame = valid_frame();
    frame.sky = Some(NativeSkyFrame {
        sky_upper: [0.0; 3],
        sky_lower: [0.0; 3],
        horizon: [0.8, 0.7, 0.6],
        sun_light: [0.0; 3],
        sun_disk: [0.0; 3],
        sun_direction: [0.0; 3],
        daylight: 1.0,
        game_hour: 12.0,
        is_exterior: true,
        reversed_depth: true,
    });
    let fog = resolve_medium_color(frame).expect("active fog color");
    assert_eq!(
        fog.linear_rgb,
        linearize_native_color(frame.environment.fog_color).expect("finite fog")
    );

    frame.environment.fog_available = false;
    let horizon = resolve_medium_color(frame).expect("exterior horizon fallback");
    assert_eq!(
        horizon.linear_rgb,
        linearize_native_color(frame.sky.expect("sky").horizon).expect("finite horizon")
    );

    frame.material_state.is_exterior = false;
    assert!(resolve_medium_color(frame).is_none());
}

#[test]
fn native_color_linearization_rejects_non_finite_values() {
    assert_eq!(
        linearize_native_color([0.0, 1.0, -1.0]),
        Some([0.0, 1.0, 0.0])
    );
    assert!(linearize_native_color([f32::NAN, 0.0, 0.0]).is_none());
    assert!(linearize_native_color([f32::INFINITY, 0.0, 0.0]).is_none());
    assert!(linearize_native_color([f32::MAX, 0.0, 0.0]).is_none());
    let threshold = linearize_native_color([0.04045; 3]).expect("finite color");
    assert!((threshold[0] - 0.003130805).abs() < 0.000001);
}

#[test]
fn extended_srgb_round_trips_signed_nominal_and_overbright_values() {
    for value in [-0.25, -0.01, 0.0, 0.0031308, 0.04045, 0.5, 1.0, 4.0] {
        let encoded = encode_extended_srgb(value);
        let decoded = decode_extended_srgb(encoded);
        assert!(
            (decoded - value).abs() <= 0.00001 * value.abs().max(1.0),
            "{value} -> {encoded} -> {decoded}",
        );
    }
}

#[test]
fn layered_key_keeps_foreground_and_background_inside_a_mixed_interval() {
    assert_eq!(layered_tap_weight(100.0, 100.0, 100.0, 2), 1.0);
    assert_eq!(layered_tap_weight(100.0, 100.0, 10_000.0, 2), 1.0);
    assert_eq!(layered_tap_weight(10_000.0, 100.0, 10_000.0, 2), 1.0);
    assert_eq!(layered_tap_weight(5_050.0, 5_000.0, 5_100.0, 2), 1.0);
    assert!(layered_tap_weight(7_000.0, 5_000.0, 5_100.0, 4) <= f32::EPSILON);
}

#[test]
fn mixed_foreground_sky_cell_cannot_toggle_sky_fog_off() {
    let foreground = 100.0;
    let sky = 10_000.0;
    assert_eq!(layered_tap_weight(sky, foreground, sky, 2), 1.0);
    assert_eq!(atmosphere_layer_blend(sky, foreground, sky), 1.0);
    assert_eq!(layered_tap_weight(sky, sky, sky, 2), 1.0);
    assert_eq!(atmosphere_layer_blend(sky, sky, sky), 0.0);
}

#[test]
fn deterministic_noise_has_stable_dimensions_and_content() {
    let first = density_noise_pixels();
    let second = density_noise_pixels();
    assert_eq!(first.len(), 64 * 64);
    assert_eq!(first, second);
    assert!(first.windows(2).any(|window| window[0] != window[1]));
}

#[test]
fn option_component_uses_register_relative_storage() {
    let constants = [[1.0, 2.0, 3.0, 4.0], [5.0, 6.0, 7.0, 8.0]];
    assert_eq!(option_component(Some(&constants), 1, 2, 9.0), 7.0);
    assert_eq!(option_component(Some(&constants), 3, 0, 9.0), 9.0);
}

#[test]
fn local_ray_sphere_interval_handles_miss_inside_behind_and_clipping_edges() {
    let origin = [0.0, 0.0, 0.0];
    let forward = [1.0, 0.0, 0.0];
    assert_eq!(
        ray_sphere_interval(origin, forward, [100.0, 0.0, 0.0], 10.0, 1_000.0, 1_000.0),
        Some((90.0, 110.0)),
    );
    assert_eq!(
        ray_sphere_interval(origin, forward, [0.0, 0.0, 0.0], 10.0, 1_000.0, 1_000.0),
        Some((0.0, 10.0)),
    );
    assert!(
        ray_sphere_interval(origin, forward, [-100.0, 0.0, 0.0], 10.0, 1_000.0, 1_000.0).is_none()
    );
    assert!(
        ray_sphere_interval(origin, forward, [100.0, 20.0, 0.0], 10.0, 1_000.0, 1_000.0).is_none()
    );
    assert_eq!(
        ray_sphere_interval(origin, forward, [100.0, 0.0, 0.0], 10.0, 95.0, 1_000.0),
        Some((90.0, 95.0)),
    );
    assert!(
        ray_sphere_interval(origin, forward, [100.0, 0.0, 0.0], 0.0, 1_000.0, 1_000.0).is_none()
    );
}

#[test]
fn local_scissor_is_conservative_and_fails_closed_offscreen() {
    let camera = valid_frame().camera;
    let centered = local_light_scissor(camera, 960, 540, [100.0, 0.0, 0.0], 10.0, 10_000.0)
        .expect("centered sphere");
    assert!(centered.left < 480 && centered.right > 480);
    assert!(centered.top < 270 && centered.bottom > 270);

    let near = local_light_scissor(camera, 960, 540, [5.0, 0.0, 0.0], 10.0, 10_000.0)
        .expect("near-plane sphere");
    assert_eq!(
        (near.left, near.top, near.right, near.bottom),
        (0, 0, 960, 540)
    );
    assert!(local_light_scissor(camera, 960, 540, [-100.0, 0.0, 0.0], 10.0, 10_000.0).is_none());
    assert!(local_light_scissor(camera, 960, 540, [100.0, 0.0, 500.0], 10.0, 10_000.0).is_none());
    assert!(local_light_scissor(camera, 960, 540, [20_000.0, 0.0, 0.0], 10.0, 1_000.0).is_none());
}

#[test]
fn local_light_draw_upper_bound_admits_unprofitable_splits() {
    assert_eq!(local_light_draw_count(0, 0), 0);
    assert_eq!(local_light_draw_count(1, 0), 2);
    assert_eq!(local_light_draw_count(2, 0), 4);
    assert_eq!(local_light_draw_count(4, 0), 8);
    assert_eq!(local_light_draw_count(1, 1), 4);
    assert_eq!(local_light_draw_count(1, 3), 8);
    assert_eq!(local_light_draw_count(0, 4), 8);
}

#[test]
fn batched_scissor_conservatively_contains_every_light_rectangle() {
    let first = super::ScissorRect {
        left: 100,
        top: 40,
        right: 300,
        bottom: 240,
    };
    let second = super::ScissorRect {
        left: 20,
        top: 80,
        right: 220,
        bottom: 400,
    };
    assert_eq!(
        union_scissor(Some(first), second),
        super::ScissorRect {
            left: 20,
            top: 40,
            right: 300,
            bottom: 400,
        }
    );
    assert_eq!(union_scissor(None, first), first);
}

#[test]
fn batched_light_constants_match_the_fixed_shader_register_abi() {
    let mut constants = [[0.0; 4]; 22];
    for index in 0..4 {
        write_batched_light_constants(
            &mut constants,
            index,
            crate::fnv_local_lights::LocalLightValues {
                position: [index as f32 + 1.0, 2.0, 3.0],
                color: [4.0, index as f32 + 5.0, 6.0],
                radius: 7.0,
            },
            1.5,
        );
        assert_eq!(constants[8 + index], [index as f32 + 1.0, 2.0, 3.0, 7.0]);
        assert_eq!(constants[12 + index], [4.0, index as f32 + 5.0, 6.0, 1.5]);
    }
    assert_eq!(constants[16], [0.0; 4]);
}

#[test]
fn native_shadow_projection_preserves_row_dots_y_flip_and_compare_direction() {
    let matrix = [
        [1.0, 0.0, 0.0, 0.0],
        [0.0, 1.0, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 0.0, 0.0, 2.0],
    ];
    let (uv, depth) = project_native_shadow(matrix, [0.5, -0.5, 0.25]).expect("projection");
    assert_eq!(uv, [0.625, 0.625]);
    assert_eq!(depth, 0.25);
    let r32_bias = crate::fnv_local_lights::ShadowTextureFormat::R32F.bias();
    let a8_bias = crate::fnv_local_lights::ShadowTextureFormat::A8R8G8B8.bias();
    assert!(depth < (depth - r32_bias * 0.5) + r32_bias);
    assert!(!(depth < (depth - r32_bias * 2.0) + r32_bias));
    assert!(a8_bias >= 1.0 / 255.0);
    assert!(project_native_shadow(matrix, [f32::NAN, 0.0, 0.0]).is_none());
    let behind = [matrix[0], matrix[1], matrix[2], [0.0, 0.0, 0.0, -1.0]];
    assert!(project_native_shadow(behind, [0.0; 3]).is_none());
}

#[test]
fn deterministic_local_integration_is_energy_stable_across_quality_tiers() {
    let analytic = 1.0 - (-0.0002_f32 * 2_000.0).exp();
    for samples in [4, 6, 10] {
        let integrated = integrated_uniform_scatter(0.0002, 2_000.0, samples);
        assert!((integrated - analytic).abs() < 0.00001, "samples={samples}");
        assert!(integrated.is_finite() && integrated >= 0.0 && integrated <= 1.0);
    }
}

#[test]
fn interior_medium_is_enabled_only_by_a_ready_local_light() {
    let mut frame = valid_frame();
    frame.material_state.is_exterior = false;
    frame.environment.fog_available = false;
    frame.sky = None;
    let mut local = settings();
    local.fog_enabled = false;
    local.lighting_enabled = false;
    local.local_lights_enabled = true;
    assert_eq!(
        fog_integration_gate(frame, local, false),
        FogIntegrationGate::Interior,
    );
    assert_eq!(
        fog_integration_gate(frame, local, true),
        FogIntegrationGate::Ready,
    );
    frame.underwater.underwater = true;
    assert_eq!(
        fog_integration_gate(frame, local, true),
        FogIntegrationGate::Underwater,
    );
}
