use super::*;

struct PublicationPause {
    reached: SyncSender<()>,
    resume: Receiver<()>,
}
static PUBLICATION_PAUSE: std::sync::Mutex<Option<PublicationPause>> = std::sync::Mutex::new(None);

pub(super) fn set_publication_pause() -> (Receiver<()>, SyncSender<()>) {
    let (reached_sender, reached) = sync_channel(1);
    let (resume, resume_receiver) = sync_channel(1);
    *PUBLICATION_PAUSE.lock().unwrap() = Some(PublicationPause {
        reached: reached_sender,
        resume: resume_receiver,
    });
    (reached, resume)
}

pub(super) fn pause_after_publication() {
    let pause = PUBLICATION_PAUSE.lock().unwrap().take();
    if let Some(pause) = pause {
        pause.reached.send(()).unwrap();
        pause.resume.recv().unwrap();
    }
}

fn builtin_default_preset() -> Result<PresetDocument> {
    let [default, ..] = builtin_presets()?;
    Ok(default)
}

fn builtin_text() -> String {
    builtin_default_preset().unwrap().canonical_text().unwrap()
}

#[test]
fn previously_accepted_large_semantic_versions_remain_updatable() {
    let mut preset = builtin_default_preset().unwrap();
    preset.metadata.version = "18446744073709551616.0.0".to_owned();
    let loaded = parse_preset(&preset.canonical_text().unwrap()).unwrap();
    assert!(validate_newer_version(&loaded.metadata.version, "18446744073709551616.0.1").is_ok());
    assert_eq!(
        suggest_next_patch_version(&loaded.metadata.version),
        "18446744073709551616.0.1"
    );
}

#[test]
fn uuid_hex_case_cannot_split_one_preset_identity() {
    let mut lower = builtin_default_preset().unwrap();
    lower.metadata.id = "35ec76b6-366e-40af-8386-1bd333c9b502".to_owned();
    let mut upper = lower.clone();
    upper.metadata.id.make_ascii_uppercase();
    let lower = parse_preset(&lower.canonical_text().unwrap()).unwrap();
    let upper = parse_preset(&upper.canonical_text().unwrap()).unwrap();
    assert_eq!(lower.key(), upper.key());
}

#[test]
fn inert_motion_blur_data_does_not_make_a_visual_look_modified() {
    let preset = builtin_default_preset().unwrap();
    let mut luts = LutCatalog::default();
    luts.assets = crate::luts::shipped_luts_for_test()
        .into_iter()
        .map(std::sync::Arc::new)
        .collect();
    let mut menu = GraphicsMenuConfig::default();
    preset.apply(&mut menu, &mut [], &luts).unwrap();
    menu.embedded_effects.motion_blur.first_person_strength = 0.91;
    assert!(preset.matches_current(&menu, &[], &luts).unwrap());
}

#[test]
fn schema_one_legacy_sunshaft_decay_remains_loadable() {
    let mut preset = builtin_default_preset().unwrap();
    preset.settings.embedded_effects.sunshafts.decay = 1.017446;
    let text = preset.canonical_text().expect("serialize legacy decay");
    let parsed = parse_preset(&text).expect("parse legacy decay");
    assert_eq!(parsed.settings.embedded_effects.sunshafts.decay, 1.017446);
}

#[test]
fn built_in_preset_round_trips_through_strict_schema_one() {
    let text = builtin_text();
    let parsed = parse_preset(&text).expect("parse built-in preset");
    assert_eq!(parsed.metadata.id, DEFAULT_PRESET_ID);
    assert_eq!(parsed.metadata.version, "1.19.0");
    assert!(parsed.dependencies.lut.is_some());
    assert_eq!(
        parsed.payload_revision().unwrap(),
        builtin_default_preset()
            .unwrap()
            .payload_revision()
            .unwrap(),
        "strict round-trip must preserve the published visual payload"
    );
}

#[test]
fn versioned_preset_rejects_missing_unknown_and_future_settings() {
    let text = builtin_text();
    let missing = text.replace("omv_enabled = true\n", "");
    assert!(
        parse_preset(&missing)
            .unwrap_err()
            .to_string()
            .contains("missing")
    );

    let unknown = text.replace(
        "omv_enabled = true\n",
        "omv_enabled = true\nspeling_error = true\n",
    );
    assert!(
        parse_preset(&unknown)
            .unwrap_err()
            .to_string()
            .contains("unknown")
    );

    let future = text.replace("config_schema_version = 1", "config_schema_version = 999");
    assert!(
        parse_preset(&future)
            .unwrap_err()
            .to_string()
            .contains("newer")
    );
}

#[test]
fn schema_one_motion_blur_strength_round_trips_as_inert_compatibility_data() {
    let mut changed = builtin_text().parse::<toml::Value>().unwrap();
    changed["settings"]["embedded_effects"]["motion_blur"]["first_person_strength"] =
        toml::Value::Float(0.9);
    let parsed =
        parse_preset(&toml::to_string(&changed).unwrap()).expect("schema-one motion-blur preset");
    assert_eq!(
        parsed
            .settings
            .embedded_effects
            .motion_blur
            .first_person_strength,
        0.9
    );
    let canonical = parsed
        .canonical_text()
        .unwrap()
        .parse::<toml::Value>()
        .unwrap();
    assert_eq!(
        canonical["settings"]["embedded_effects"]["motion_blur"]["first_person_strength"]
            .as_float()
            .map(|value| value as f32),
        Some(0.9)
    );
}

#[test]
fn non_finite_values_are_rejected_before_runtime_application() {
    let text = builtin_text();
    let poisoned = text.replacen(
        "object_roughness_scale = ",
        "object_roughness_scale = nan # ",
        1,
    );
    assert!(
        parse_preset(&poisoned)
            .unwrap_err()
            .to_string()
            .contains("finite")
    );
}

#[test]
fn finite_values_outside_the_public_runtime_range_are_rejected() {
    let text = builtin_text();
    let mut poisoned = text.parse::<toml::Value>().unwrap();
    poisoned["settings"]["native_pbr"]["object_roughness_scale"] = toml::Value::Float(999.0);
    let poisoned = toml::to_string(&poisoned).unwrap();
    let error = parse_preset(&poisoned).unwrap_err().to_string();
    assert!(error.contains("out of range"), "{error}");

    let mut poisoned = text.parse::<toml::Value>().unwrap();
    poisoned["settings"]["embedded_effects"]["temporal_aa"]["history_weight"] =
        toml::Value::Float(-10.0);
    let poisoned = toml::to_string(&poisoned).unwrap();
    let error = parse_preset(&poisoned).unwrap_err().to_string();
    assert!(error.contains("out of range"), "{error}");
}

#[test]
fn semantic_versions_are_strict_and_independent_from_schema_versions() {
    for accepted in ["0.0.0", "1.2.3", "1.2.3-beta.1", "1.2.3+fnv"] {
        validate_semver(accepted).unwrap();
    }
    for rejected in ["1", "1.2", "01.2.3", "1.2.3-", "1.2.3+"] {
        assert!(validate_semver(rejected).is_err(), "{rejected}");
    }
}

#[test]
fn updated_preset_version_preserves_family_and_captures_current_payload() {
    let mut source = builtin_default_preset().unwrap();
    source.metadata.id = "35ec76b6-366e-40af-8386-1bd333c9b502".to_owned();
    source.metadata.version = "1.6.0".to_owned();
    let mut menu = GraphicsMenuConfig::default();
    menu.screen_space_shaders = false;
    let mut luts = LutCatalog::default();
    luts.assets = crate::luts::shipped_luts_for_test()
        .into_iter()
        .map(std::sync::Arc::new)
        .collect();

    let source_path = Path::new(PRESET_DIRECTORY).join("mojave-cinema.omvpreset.toml");
    let (updated, target) = PresetPublishRequest::capture_new_version(
        &source,
        &source_path,
        42,
        "1.6.1",
        &menu,
        &[],
        &luts,
    )
    .unwrap()
    .into_parts();

    assert_eq!(updated.metadata.id, source.metadata.id);
    assert_eq!(updated.metadata.name, source.metadata.name);
    assert_eq!(updated.metadata.version, "1.6.1");
    assert_ne!(
        updated.payload_revision().unwrap(),
        source.payload_revision().unwrap()
    );
    match target {
        PresetPublishTarget::Update {
            path,
            source_key,
            expected_content_hash,
        } => {
            assert_eq!(path, source_path);
            assert_eq!(source_key, source.key());
            assert_eq!(expected_content_hash, 42);
        }
        PresetPublishTarget::New => panic!("version update must keep its source path"),
    }
}

#[test]
fn updated_preset_version_must_advance_semantic_precedence() {
    // Published precedence examples from Semantic Versioning 2.0.0.
    let sequence = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
    ];
    for pair in sequence.windows(2) {
        assert!(validate_newer_version(pair[0], pair[1]).is_ok());
        assert!(validate_newer_version(pair[1], pair[0]).is_err());
    }
    assert!(validate_newer_version("1.2.3", "1.2.4").is_ok());
    assert!(validate_newer_version("1.2.3", "2.0.0-beta.1").is_ok());
    assert!(validate_newer_version("1.2.3", "1.2.3").is_err());
    assert!(validate_newer_version("1.2.3", "1.2.3+repacked").is_err());
    assert!(validate_newer_version("1.2.3", "1.2.2").is_err());
    assert_eq!(suggest_next_patch_version("1.2.3"), "1.2.4");
    assert_eq!(suggest_next_patch_version("not-semver"), "1.0.0");
}

#[test]
fn duplicate_identity_conflicts_never_choose_a_load_order_winner() {
    let first = builtin_default_preset().unwrap();
    let mut second = first.clone();
    second.metadata.name = "Conflicting default".to_owned();
    let mut entries = vec![
        valid_catalog_entry(first, None, true, 1),
        valid_catalog_entry(second, None, false, 2),
    ];
    mark_duplicate_conflicts(&mut entries);
    assert!(entries.iter().all(|entry| entry.document.is_none()));
    assert!(entries.iter().all(|entry| entry.error.is_some()));
}

#[test]
fn identical_duplicate_is_not_activated_twice() {
    let first = builtin_default_preset().unwrap();
    let second = first.clone();
    let mut entries = vec![
        valid_catalog_entry(first, None, true, 7),
        valid_catalog_entry(second, None, false, 7),
    ];
    mark_duplicate_conflicts(&mut entries);
    assert!(entries[0].document.is_some());
    assert!(entries[1].document.is_none());
}

#[test]
fn included_palettes_apply_with_shipped_luts_and_round_trip_full_saturation() {
    let mut luts = LutCatalog::default();
    luts.assets = crate::luts::shipped_luts_for_test()
        .into_iter()
        .map(std::sync::Arc::new)
        .collect();
    let catalog = scan_catalog().unwrap();
    for (name, lut, soft) in [
        ("Rich Blue Shadows", "20_mojave_blue_hour.cube", false),
        ("Soft Western", "02_dusty_western.cube", true),
    ] {
        let entry = catalog
            .entries
            .iter()
            .find(|entry| entry.built_in && entry.display_name == name)
            .unwrap();
        let preset = entry.document.as_ref().unwrap();
        let mut menu = GraphicsMenuConfig::default();
        preset.apply(&mut menu, &mut [], &luts).unwrap();
        let effects = menu.embedded_effects;
        assert_eq!(
            effects.color_grade.lut_file_id,
            crate::luts::stable_file_id(lut)
        );
        assert_eq!(
            effects.depth_of_field.blur_style == crate::config::DofBlurStyle::Soft,
            soft
        );
        assert_eq!(effects.depth_of_field.softness > 0.0, soft);
        assert_eq!(effects.depth_of_field.far_radius_pixels, 15.591_64);
        assert_eq!(effects.color_grade.lut_strength, 0.6);
        assert!(effects.fast_fxaa.enabled && effects.nfaa.enabled && effects.smaa.enabled);
        assert!(preset.matches_current(&menu, &[], &luts).unwrap());
        let mut copy = preset.clone();
        copy.settings.embedded_effects.color_grade.saturation = 3.0;
        let saved = parse_preset(&copy.canonical_text().unwrap()).unwrap();
        saved.apply(&mut menu, &mut [], &luts).unwrap();
        assert_eq!(menu.embedded_effects.color_grade.saturation, 3.0);
    }
}

#[test]
fn local_controls_survive_visual_preset_application() {
    let preset = builtin_default_preset().unwrap();
    let mut menu = GraphicsMenuConfig::default();
    menu.depth_provider = crate::config::DepthProviderConfig::DepthResolve;
    menu.menu_toggle_key = 0x41;
    menu.shader_scan_interval_ms = 777;
    menu.debug_log = true;
    menu.native_pbr.debug_log_draws = true;
    menu.adaptive_tone = crate::config::AdaptiveToneConfig::legacy_disabled();
    menu.embedded_effects.sunshafts.enabled = false;
    menu.embedded_effects.sunshafts.intensity = 0.0;
    menu.embedded_effects.volumetric_lighting.enabled = false;
    menu.embedded_effects
        .volumetric_lighting
        .local_lights_enabled = false;
    menu.embedded_effects.volumetric_lighting.medium_density = 0.0;
    let mut sources = Vec::new();
    menu.embedded_effects.color_grade.lut_file_id =
        crate::luts::stable_file_id(crate::luts::MOJAVE_LIGHT_FILE);
    let lut_text = include_str!("../../luts/01_mojave_natural.cube");
    let mut catalog = LutCatalog::default();
    let shipped = crate::luts::shipped_luts_for_test();
    catalog.assets = shipped.into_iter().map(std::sync::Arc::new).collect();
    preset.apply(&mut menu, &mut sources, &catalog).unwrap();
    assert_eq!(menu.native_pbr.object_roughness_scale, 1.0);
    assert_eq!(menu.native_pbr.object_light_scale, 1.202_632);
    assert_eq!(menu.native_pbr.object_ambient_scale, 1.108_241);
    let effects = menu.embedded_effects;
    assert_eq!(
        effects.color_grade.lut_file_id,
        crate::luts::stable_file_id("01_mojave_natural.cube")
    );
    assert!(effects.temporal_aa.enabled);
    assert!(!effects.fast_fxaa.enabled && !effects.nfaa.enabled && !effects.smaa.enabled);
    assert!(!effects.axaa.enabled && !effects.dlaa.enabled);
    assert!(!effects.motion_blur.enabled);
    let dof = effects.depth_of_field;
    assert!(dof.enabled && dof.respect_vanilla_dof);
    assert_eq!(dof.near_radius_pixels, 2.0);
    assert_eq!(dof.far_radius_pixels, 4.0);
    assert_eq!(dof.far_strength, 0.5);
    assert_eq!(dof.sky_blur_strength, 0.0);
    assert!(dof.distant_blur_end > dof.distant_blur_start);
    let shafts = menu.embedded_effects.sunshafts;
    assert!(shafts.enabled);
    assert_eq!(shafts.intensity, 0.02);
    assert_eq!(shafts.exposure, 0.85);
    assert_eq!(shafts.force, 2.05);
    assert_eq!(shafts.decay, 1.0);
    let lighting = menu.embedded_effects.volumetric_lighting;
    assert!(lighting.enabled && lighting.local_lights_enabled);
    assert_eq!(effects.volumetric_fog.height_density, 0.000_002);
    assert_eq!(lighting.intensity, 0.60);
    assert_eq!(lighting.medium_density, 0.000_002);
    assert_eq!(lighting.anisotropy, 0.58);
    assert_eq!(menu.native_sky.sky_multiplier, 1.0);
    assert_eq!(menu.native_sky.star_strength, 1.45);
    assert_eq!(menu.native_sky.sun_strength, 1.0);
    assert_eq!(menu.native_sky.atmosphere_thickness, 0.47);
    assert_eq!(menu.native_sky.sun_influence, 0.25);
    assert_eq!(menu.native_sky.glare_strength, 0.13);
    assert_eq!(menu.native_sky.cloud_brightness, 1.0);
    assert!(preset.matches_current(&menu, &sources, &catalog).unwrap());
    assert_eq!(menu.menu_toggle_key, 0x41);
    assert_eq!(
        menu.depth_provider,
        crate::config::DepthProviderConfig::DepthResolve
    );
    assert_eq!(menu.shader_scan_interval_ms, 777);
    assert!(menu.debug_log);
    assert!(menu.native_pbr.debug_log_draws);
    assert_eq!(
        menu.adaptive_tone,
        crate::config::AdaptiveToneConfig::legacy_disabled()
    );
    assert_eq!(
        preset.dependencies.lut.as_ref().unwrap().revision,
        format!("{:016x}", fingerprint(lut_text.as_bytes()))
    );
}

#[test]
fn active_state_keeps_preset_identity_separate_from_payload_revision() {
    let preset = builtin_default_preset().unwrap();
    let state = PresetActiveState::new(&preset.key(), preset.payload_revision().unwrap());
    let text = toml::to_string(&state).unwrap();
    let decoded: PresetActiveState = toml::from_str(&text).unwrap();
    assert_eq!(decoded.key(), preset.key());
    assert_eq!(
        decoded.payload_revision().unwrap(),
        preset.payload_revision().unwrap()
    );
    assert_eq!(decoded.state_format_version, 1);
}

#[test]
fn missing_dependency_rejects_the_complete_activation_transaction() {
    let preset = builtin_default_preset().unwrap();
    let mut menu = GraphicsMenuConfig::default();
    menu.screen_space_shaders = false;
    let before = toml::Value::try_from(PresetVisualSettingsV1::capture(&menu)).unwrap();
    let mut sources = Vec::new();
    let error = preset
        .apply(&mut menu, &mut sources, &LutCatalog::default())
        .expect_err("missing LUT must reject activation");
    let after = toml::Value::try_from(PresetVisualSettingsV1::capture(&menu)).unwrap();
    assert!(error.to_string().contains("required LUT"));
    assert_eq!(after, before);
    assert!(sources.is_empty());
}

#[test]
fn slug_never_turns_user_text_into_a_path() {
    assert_eq!(preset_slug("../../My Preset"), "my-preset");
    assert_eq!(preset_slug("  "), "preset");
}

#[test]
fn generated_filename_is_version_free_and_keeps_uuid_inside_the_document() {
    let mut preset = builtin_default_preset().unwrap();
    preset.metadata.name = "Mojave Cinema".to_owned();
    preset.metadata.version = "1.2.3-beta.1".to_owned();
    preset.metadata.id = "35ec76b6-366e-40af-8386-1bd333c9b502".to_owned();
    assert_eq!(
        preset_file_name(&preset.metadata, 0),
        "mojave-cinema.omvpreset.toml"
    );
    assert_eq!(
        preset_file_name(&preset.metadata, 1),
        "mojave-cinema-2.omvpreset.toml"
    );
    assert!(!preset_file_name(&preset.metadata, 0).contains("1.2.3"));
    assert!(!preset_file_name(&preset.metadata, 0).contains("35ec76b6"));
    assert!(
        preset
            .canonical_text()
            .unwrap()
            .contains(&preset.metadata.id)
    );
}

#[test]
fn created_with_metadata_identifies_the_build_without_guessing_a_tag() {
    let provenance = PresetBuildProvenance::current();
    validate_build_provenance(&provenance).unwrap();
    assert_eq!(provenance.omv_version, env!("CARGO_PKG_VERSION"));
    let text = builtin_text();
    assert!(text.contains("[preset.created_with]"));
    assert!(text.contains("git_commit = "));
    assert!(text.contains("git_tag = "));
    assert!(text.contains("git_branch = "));
}
