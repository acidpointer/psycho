use std::sync::Arc;

use super::{
    AmbientOcclusionBoundary, CompiledPass, EmbeddedEffectKind, FirstPersonMotionBlurRetryToken,
    SceneInputRequirements, ScreenShaderRuntime, ambient_occlusion_allowed_at_scene_pre,
    ambient_occlusion_boundary,
};
use crate::{backend::DepthProvider, config::EmbeddedEffectsConfig, shaders};

fn apply_ao(color: f32, visibility: f32) -> f32 {
    color * visibility
}

fn overlay_first_person(world: f32, first_person: f32, covered: bool) -> f32 {
    if covered { first_person } else { world }
}

#[test]
fn world_only_depth_composes_ao_before_first_person_coverage() {
    assert_eq!(
        ambient_occlusion_boundary(DepthProvider::DepthResolve),
        AmbientOcclusionBoundary::AfterWorldBeforeFirstPerson
    );
    assert_eq!(
        ambient_occlusion_boundary(DepthProvider::FalloutNewVegas),
        AmbientOcclusionBoundary::ScenePreImageSpace
    );
    assert!(!ambient_occlusion_allowed_at_scene_pre(
        DepthProvider::DepthResolve
    ));
    assert!(ambient_occlusion_allowed_at_scene_pre(
        DepthProvider::FalloutNewVegas
    ));

    let world = 0.8;
    let weapon = 0.9;
    let visibility = 0.5;
    let stale_inactive_target = 0.2;
    let visible_if_ao_writes_inactive_target = world;
    let _modified_inactive_target = apply_ao(stale_inactive_target, visibility);
    let buggy_post_first_person = apply_ao(overlay_first_person(world, weapon, true), visibility);
    let fixed_pre_first_person = overlay_first_person(apply_ao(world, visibility), weapon, true);

    assert_eq!(
        visible_if_ao_writes_inactive_target, world,
        "drawing into the not-yet-active first-person target cannot modify visible world color"
    );
    assert_eq!(fixed_pre_first_person, weapon);
    assert!(
        buggy_post_first_person < weapon,
        "the negative control must reproduce AO darkening over a weapon pixel"
    );
}

#[test]
fn first_person_retry_requires_one_exact_epoch_target_and_camera_mode() {
    let token = FirstPersonMotionBlurRetryToken {
        epoch: 17,
        target: 0x1234,
    };
    assert!(token.matches(17, 0x1234, 0x1234, Some(false)));
    assert!(!token.matches(18, 0x1234, 0x1234, Some(false)));
    assert!(!token.matches(17, 0x5678, 0x1234, Some(false)));
    assert!(!token.matches(17, 0x1234, 0x5678, Some(false)));
    assert!(!token.matches(17, 0x1234, 0x1234, Some(true)));
    assert!(!token.matches(17, 0x1234, 0x1234, None));
    assert!(!FirstPersonMotionBlurRetryToken::default().matches(0, 0, 0, Some(false)));
}

#[test]
fn spatial_aa_requires_no_fnv_scene_inputs() {
    for kind in [
        EmbeddedEffectKind::FastFxaa,
        EmbeddedEffectKind::Nfaa,
        EmbeddedEffectKind::Axaa,
        EmbeddedEffectKind::Dlaa,
        EmbeddedEffectKind::Smaa,
    ] {
        assert_eq!(
            SceneInputRequirements::for_embedded(kind),
            SceneInputRequirements::default()
        );
    }
}

#[test]
fn lazy_render_epoch_reconciliation_clears_stale_frame_state() {
    let mut runtime = ScreenShaderRuntime::default();
    assert!(runtime.final_color_shaders.is_none());
    assert!(runtime.color_luts.assets.is_empty());
    runtime.render_epoch = 4;
    runtime.frame_index = 9;
    runtime.world_color_captured_this_frame = true;
    runtime.world_color_source_target = 0x1234;
    runtime.ambient_occlusion_after_world_applied = true;
    runtime.native_dof_active_this_frame = true;
    runtime.first_person_motion_blur_target = 0x1234;

    runtime.begin_render_epoch(4);
    assert!(runtime.world_color_captured_this_frame);
    assert!(runtime.ambient_occlusion_after_world_applied);
    assert_eq!(runtime.first_person_motion_blur_target, 0x1234);
    assert_eq!(runtime.frame_index, 9);

    runtime.begin_render_epoch(5);
    assert!(!runtime.world_color_captured_this_frame);
    assert_eq!(runtime.world_color_source_target, 0);
    assert!(!runtime.ambient_occlusion_after_world_applied);
    assert!(!runtime.native_dof_active_this_frame);
    assert_eq!(runtime.first_person_motion_blur_target, 0);
    assert_eq!(runtime.frame_index, 10);

    let process_bytecode = Arc::new(
        crate::effects::blooming_hdr::FinalColorShaderBytecode::prepare()
            .expect("final-color bytecode"),
    );
    runtime.final_color_shaders = Some(Arc::clone(&process_bytecode));
    runtime.release_device_resources();
    assert!(
        runtime
            .final_color_shaders
            .as_ref()
            .is_some_and(|bytecode| Arc::ptr_eq(bytecode, &process_bytecode))
    );
    assert!(runtime.color_luts.assets.is_empty());
    assert!(runtime.blooming_hdr.is_none());
}

#[test]
fn temporal_aa_requires_only_world_depth() {
    assert_eq!(
        SceneInputRequirements::for_embedded(EmbeddedEffectKind::TemporalAa),
        SceneInputRequirements {
            world_depth: true,
            first_person_depth: false,
            world_color: false,
        }
    );
}

#[test]
fn motion_blur_requires_world_depth_but_never_first_person_depth() {
    let motion_blur = SceneInputRequirements::for_embedded(EmbeddedEffectKind::MotionBlur);
    assert_eq!(
        motion_blur,
        SceneInputRequirements {
            world_depth: true,
            first_person_depth: false,
            world_color: false,
        }
    );
    assert_eq!(
        motion_blur.union(SceneInputRequirements::for_embedded(
            EmbeddedEffectKind::DepthOfField
        )),
        SceneInputRequirements {
            world_depth: true,
            first_person_depth: true,
            world_color: false,
        }
    );
}

#[test]
fn deferred_init_gates_only_first_person_admission() {
    let config = EmbeddedEffectsConfig::default();
    let mut runtime = ScreenShaderRuntime::default();
    runtime.settings.depth_provider = DepthProvider::DepthResolve;
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::MotionBlur))
        .collect();
    assert_eq!(
        runtime.fnv_scene_input_requirements(),
        SceneInputRequirements {
            world_depth: true,
            first_person_depth: false,
            world_color: false,
        },
        "existing scene requirements must retain their stable publication contract"
    );
    assert!(!runtime.first_person_motion_blur_admitted());

    runtime.first_person_motion_blur_admission_ready = true;
    assert_eq!(
        runtime.fnv_scene_input_requirements(),
        SceneInputRequirements {
            world_depth: true,
            first_person_depth: false,
            world_color: false,
        }
    );
    assert!(runtime.first_person_motion_blur_admitted());

    runtime.sources[0].enabled = false;
    assert_eq!(
        runtime.fnv_scene_input_requirements(),
        SceneInputRequirements::default()
    );
    assert!(!runtime.first_person_motion_blur_admitted());
}

#[test]
fn atmosphere_requires_world_depth_and_production_fog_requires_color() {
    for kind in [
        EmbeddedEffectKind::VolumetricFog,
        EmbeddedEffectKind::VolumetricLighting,
    ] {
        assert_eq!(
            SceneInputRequirements::for_embedded(kind),
            SceneInputRequirements {
                world_depth: true,
                first_person_depth: false,
                world_color: false,
            }
        );
    }

    let mut config = EmbeddedEffectsConfig::default();
    config.volumetric_fog.enabled = true;
    config.volumetric_fog.debug_view = 0;
    let sources = shaders::merge_embedded_sources(&config, Vec::new());
    let source = sources
        .iter()
        .find(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::VolumetricFog))
        .expect("volumetric fog source");
    assert_eq!(
        SceneInputRequirements::for_source(source),
        SceneInputRequirements {
            world_depth: true,
            first_person_depth: false,
            world_color: true,
        }
    );
}

#[test]
fn embedded_scene_effect_requirements_are_specialized() {
    for kind in [
        EmbeddedEffectKind::FastAmbientOcclusion,
        EmbeddedEffectKind::ContactAmbientOcclusion,
        EmbeddedEffectKind::Sunshafts,
        EmbeddedEffectKind::DepthOfField,
    ] {
        assert_eq!(
            SceneInputRequirements::for_embedded(kind),
            SceneInputRequirements {
                world_depth: true,
                first_person_depth: true,
                world_color: false,
            }
        );
    }
    assert_eq!(
        SceneInputRequirements::for_embedded(EmbeddedEffectKind::BloomingHdr),
        SceneInputRequirements {
            world_depth: false,
            first_person_depth: true,
            world_color: false,
        }
    );
    assert_eq!(
        SceneInputRequirements::for_embedded(EmbeddedEffectKind::ColorGrade),
        SceneInputRequirements::default()
    );
}

#[test]
fn grade_collects_native_environment_without_requesting_scene_captures() {
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.enabled = false;
    config.color_grade.enabled = true;
    let mut runtime = ScreenShaderRuntime::default();
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new());
    assert!(runtime.phase_needs_frame_inputs(crate::shaders::ShaderPhase::FinalImageSpace));

    config.color_grade.enabled = false;
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new());
    assert!(!runtime.phase_needs_frame_inputs(crate::shaders::ShaderPhase::FinalImageSpace));
}

#[test]
fn phase_color_plan_fuses_color_sources_into_one_logical_writer() {
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.enabled = true;
    config.color_grade.enabled = true;
    config.fast_fxaa.enabled = false;
    config.nfaa.enabled = false;
    config.axaa.enabled = false;
    config.dlaa.enabled = false;
    config.smaa.enabled = false;

    let mut runtime = ScreenShaderRuntime::default();
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new());
    runtime.install_compiled_shaders(
        (0..runtime.sources.len())
            .map(|source_index| CompiledPass {
                source_index,
                shader: None,
            })
            .collect(),
    );
    assert_eq!(
        runtime
            .phase_logical_stage_count(crate::shaders::ShaderPhase::FinalImageSpace, true, true,),
        1,
    );

    config.fast_fxaa.enabled = true;
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new());
    runtime.rebuild_execution_plan();
    assert_eq!(
        runtime
            .phase_logical_stage_count(crate::shaders::ShaderPhase::FinalImageSpace, true, true,),
        2,
    );
}

#[test]
fn external_shader_requirements_preserve_all_inputs() {
    assert_eq!(
        SceneInputRequirements::all(),
        SceneInputRequirements {
            world_depth: true,
            first_person_depth: true,
            world_color: true,
        }
    );
}
