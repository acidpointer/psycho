use super::{DirectionalOcclusionSource, VolumetricLightingConfig, volumetric_lighting_source};

#[test]
fn volumetric_lighting_exposes_directional_occlusion_at_its_own_register() {
    let mut source = volumetric_lighting_source(&VolumetricLightingConfig::default());
    let index = source
        .options
        .iter()
        .position(|option| option.key == "directional_occlusion")
        .expect("directional occlusion option");
    // Register 7 maps to relative option row 4; shipped default is screen
    // space, which is index 0.
    assert_eq!(source.option_constants[4][0], 0.0);
    source
        .set_option_integer(index, DirectionalOcclusionSource::Cascades.index())
        .expect("set directional occlusion");
    assert_eq!(source.option_constants[4][0], 1.0);
}

#[test]
fn volumetric_lighting_has_no_local_fade_control() {
    let source = volumetric_lighting_source(&VolumetricLightingConfig::default());
    assert!(
        source
            .options
            .iter()
            .all(|option| option.key != "local_lights_fade_seconds"),
        "the removed local-light fade is still exposed in the menu/constants"
    );
}
