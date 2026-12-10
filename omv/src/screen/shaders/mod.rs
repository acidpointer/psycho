//! Live screen-space shader loading, compilation, and cache ownership.
//!
//! Shader bytecode caches are reconstructible performance data rather than
//! durable user data. Writers publish a complete envelope through a temporary
//! file and atomic rename, then reopen and validate the published bytes before
//! reporting success. A process or power interruption may therefore discard a
//! recent cache entry, but it cannot make unchecked bytecode ready: the next
//! reader verifies the source hash, payload checksum, stage, size, and terminal
//! token before accepting it. Avoiding a physical disk flush for every shader
//! is important because PBR can prepare many independent entries concurrently.
//!
//! Embedded final-color menu metadata is also assembled here. Adaptive display
//! values are projected from top-level Current Look configuration into the
//! fused source, but synchronization remains separate from creative preset
//! fields so the released preset payload cannot acquire session preferences.

mod cache;
use cache::fnv1a_hash_bytes;
pub(crate) use cache::{
    commit_hlsl_cache, compile_hlsl_uncached, load_cached_hlsl, load_or_compile_hlsl_cached,
    start_shader_cache_maintenance,
};
#[cfg(test)]
use cache::{
    decode_cached_hlsl, encode_cached_hlsl, hlsl_cache_hash, hlsl_cache_path,
    sanitize_cache_component,
};

pub(crate) use crate::shader_phases::{EmbeddedEffectKind, ShaderPhase};

use crate::hlsl::compile_hlsl_bytes;
pub(crate) use crate::hlsl::compile_hlsl_source_target;

use std::{
    collections::HashMap,
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::{
        LazyLock, Once,
        atomic::{AtomicU32, Ordering},
    },
    time::SystemTime,
};

use anyhow::{Context, Result};
use libpsycho::os::windows::directx9::{HLSL_COMPILER_FLAGS, dword_aligned_shader_bytecode};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::config::{
    AdaptiveToneConfig, AtmosphereQuality, AxaaConfig, BloomingHdrConfig, ColorGradeConfig,
    ContactAoConfig, DepthOfFieldConfig, DirectionalOcclusionSource, DlaaConfig,
    EmbeddedEffectsConfig, FastAoConfig, FastFxaaConfig, MotionBlurConfig, NfaaConfig, SmaaConfig,
    SunshaftsConfig, TemporalAaConfig, ToneMapperMode, VolumetricFogConfig,
    VolumetricLightingConfig,
};

mod embedded_sources;
pub(crate) use embedded_sources::reset_volumetric_fog_defaults;
use embedded_sources::{
    axaa_source, blooming_hdr_source, color_grade_source, contact_ao_source, depth_of_field_source,
    dlaa_source, fast_ao_source, fast_fxaa_source, motion_blur_source, nfaa_source, smaa_source,
    sunshafts_source, temporal_aa_source, volumetric_fog_source, volumetric_lighting_source,
};

pub(crate) const SHADER_DIR: &str = "./Data/NVSE/plugins/omv/shaders";
const FIRST_OPTION_REGISTER: u32 = 3;
const ENVIRONMENT_REGISTER: u32 = 6;
const SUN_REGISTER: u32 = 8;
const MAX_OPTION_REGISTER: u32 = 31;
const MIN_SHADER_PASSES: u32 = 1;
const MAX_SHADER_PASSES: u32 = 8;
const HLSL_CACHE_REVISION: &[u8] = b"omv-hlsl-cache-v1-entry-main";
const HLSL_CACHE_MAGIC: &[u8; 8] = b"OMVHLSL\0";
const HLSL_CACHE_FORMAT: u32 = 1;
const HLSL_CACHE_HEADER_BYTES: usize = 40;
const HLSL_CACHE_MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
const HLSL_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;
const HLSL_CACHE_RETAIN_BYTES: u64 = 48 * 1024 * 1024;
const HLSL_CACHE_STALE_TEMP_SECONDS: u64 = 10 * 60;
static HLSL_CACHE_CLEANUP: Once = Once::new();
static HLSL_CACHE_TEMP_ID: AtomicU32 = AtomicU32::new(0);
static HLSL_CACHE_IO: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Origin of a verified HLSL bytecode payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HlslCacheOrigin {
    /// Restored from a content-addressed cache entry.
    Cache,
    /// Produced by the local HLSL compiler in this process.
    Compiler,
}

impl HlslCacheOrigin {
    /// Return the stable diagnostic label for this payload origin.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Compiler => "compiler",
        }
    }
}

/// Complete identity and diagnostic metadata for one HLSL cache entry.
///
/// Every field contributes to the content-addressed path. Source bytes are
/// supplied separately so callers do not duplicate storage in this value.
#[derive(Clone, Copy)]
pub(crate) struct HlslCacheSpec<'a> {
    /// Top-level cache owner, such as `native_pbr` or `embedded`.
    pub(crate) namespace: &'a str,
    /// Optional shader family used to partition related entries.
    pub(crate) family: Option<&'a str>,
    /// Stable logical identity included in the cache hash and file name.
    pub(crate) cache_label: &'a str,
    /// Human-readable compiler diagnostic source name.
    pub(crate) source_name: &'a str,
    /// D3D shader-model target passed to the HLSL compiler.
    pub(crate) target: &'a str,
    /// File suffix distinguishing pixel and vertex shader artifacts.
    pub(crate) cache_tag: &'a str,
    /// Owner-controlled revision for non-source compiler contracts.
    pub(crate) contract_revision: &'a [u8],
}

/// Verified HLSL bytecode and the path by which it was obtained.
pub(crate) struct CachedHlsl {
    /// Dword-aligned D3D shader tokens ending in the validated `END` token.
    pub(crate) bytecode: Vec<u32>,
    /// Whether `bytecode` came from cache or the local compiler.
    pub(crate) origin: HlslCacheOrigin,
}
#[derive(Clone, Debug)]
pub(crate) struct ScreenShaderSource {
    pub(crate) kind: ScreenShaderSourceKind,
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) config_path: PathBuf,
    pub(crate) shader_id: Option<String>,
    pub(crate) shader_version: Option<String>,
    pub(crate) source_revision: u64,
    pub(crate) bytecode: Option<Vec<u32>>,
    pub(crate) enabled: bool,
    pub(crate) phase: ShaderPhase,
    pub(crate) pass_count: u32,
    pub(crate) options: Vec<ShaderOption>,
    pub(crate) option_constants: Vec<[f32; 4]>,
    pub(crate) shader_error: Option<String>,
    pub(crate) config_error: Option<String>,
    shader_stamp: FileStamp,
    config_stamp: FileStamp,
}

impl ScreenShaderSource {
    pub(crate) fn is_external_file(&self) -> bool {
        matches!(self.kind, ScreenShaderSourceKind::ExternalFile)
    }

    pub(crate) fn is_embedded_effect(&self) -> bool {
        self.embedded_effect_kind().is_some()
    }

    pub(crate) fn embedded_effect_kind(&self) -> Option<EmbeddedEffectKind> {
        match self.kind {
            ScreenShaderSourceKind::ExternalFile => None,
            ScreenShaderSourceKind::EmbeddedEffect(kind) => Some(kind),
        }
    }

    pub(crate) fn bytecode(&self) -> Option<&[u32]> {
        self.bytecode.as_deref()
    }

    pub(crate) fn set_enabled(&mut self, enabled: bool) -> Result<()> {
        if self.enabled == enabled {
            return Ok(());
        }

        self.enabled = enabled;
        Ok(())
    }

    pub(crate) fn set_pass_count(&mut self, pass_count: u32) -> Result<()> {
        let pass_count = sanitize_pass_count(pass_count);
        if self.pass_count == pass_count {
            return Ok(());
        }

        self.pass_count = pass_count;
        Ok(())
    }

    pub(crate) fn phase(&self) -> ShaderPhase {
        self.phase
    }

    pub(crate) fn set_option_float(&mut self, index: usize, value: f32) -> Result<()> {
        let Some(option) = self.options.get_mut(index) else {
            return Ok(());
        };
        let ShaderOptionValue::Float(float) = &mut option.value else {
            return Ok(());
        };

        let value = value.clamp(option.min, option.max);
        if (*float - value).abs() <= f32::EPSILON {
            return Ok(());
        }

        *float = value;
        self.rebuild_option_constants();
        Ok(())
    }

    pub(crate) fn set_option_integer(&mut self, index: usize, value: i32) -> Result<()> {
        let Some(option) = self.options.get_mut(index) else {
            return Ok(());
        };
        let (min, max) = integer_bounds(option.min, option.max);
        let ShaderOptionValue::Integer(integer) = &mut option.value else {
            return Ok(());
        };

        let value = value.clamp(min, max);
        if *integer == value {
            return Ok(());
        }

        *integer = value;
        self.rebuild_option_constants();
        Ok(())
    }

    pub(crate) fn set_option_bool(&mut self, index: usize, value: bool) -> Result<()> {
        let Some(option) = self.options.get_mut(index) else {
            return Ok(());
        };
        let ShaderOptionValue::Bool(flag) = &mut option.value else {
            return Ok(());
        };

        if *flag == value {
            return Ok(());
        }

        *flag = value;
        self.rebuild_option_constants();
        Ok(())
    }

    /// Atomically publishes this external shader's current runtime settings.
    ///
    /// Embedded effects are owned by `omv.toml` and intentionally make this a
    /// no-op. Returns the published revision, or None for embedded sources.
    /// Callers must keep conflict detection outside this primitive.
    pub(crate) fn save_config_to_disk(&mut self) -> Result<Option<crate::file_io::TextRevision>> {
        if self.is_embedded_effect() {
            return Ok(None);
        }

        let config = ShaderConfigFile::from_source(self);
        let text = toml::to_string_pretty(&config).context("failed to serialize shader config")?;
        crate::file_io::atomic_write_text(&self.config_path, &text)?;
        self.config_stamp = file_stamp(&self.config_path).unwrap_or_default();
        self.config_error = None;
        Ok(Some(crate::file_io::TextRevision::of(text.as_bytes())))
    }

    fn reload_config_from_disk(&mut self) -> Result<()> {
        if self.is_embedded_effect() {
            return Ok(());
        }

        let config_stamp = shader_config_stamp(&self.config_path)?;
        let config = load_shader_config_or_default(&self.config_path)?;
        self.shader_id = config.shader.id;
        self.shader_version = config.shader.version;
        self.enabled = config.shader.enabled;
        self.phase = config.shader.phase;
        self.pass_count = sanitize_pass_count(config.shader.passes);
        self.options = config.options.into_iter().map(ShaderOption::from).collect();
        assign_missing_bindings(&mut self.options);
        self.rebuild_option_constants();
        self.config_stamp = config_stamp;
        self.config_error = None;
        Ok(())
    }

    fn rebuild_option_constants(&mut self) {
        self.option_constants.clear();

        for option in &self.options {
            let Some(binding) = option.binding else {
                continue;
            };
            let index = (binding.register - FIRST_OPTION_REGISTER) as usize;
            if self.option_constants.len() <= index {
                self.option_constants.resize(index + 1, [0.0; 4]);
            }

            self.option_constants[index][binding.component] = option.value.as_constant();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScreenShaderSourceKind {
    ExternalFile,
    EmbeddedEffect(EmbeddedEffectKind),
}

#[derive(Clone, Copy)]
pub(crate) enum DepthOfFieldPreset {
    Hybrid,
    Eye,
    SoulsSoft,
}

#[derive(Clone, Debug)]
pub(crate) struct ShaderOption {
    pub(crate) key: String,
    pub(crate) label: String,
    pub(crate) value: ShaderOptionValue,
    pub(crate) min: f32,
    pub(crate) max: f32,
    pub(crate) choices: Option<Vec<String>>,
    pub(crate) choice_ids: Option<Vec<u32>>,
    binding: Option<ConstantBinding>,
    constant: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) enum ShaderOptionValue {
    Float(f32),
    Integer(i32),
    Bool(bool),
}

impl ShaderOptionValue {
    fn as_constant(&self) -> f32 {
        match self {
            Self::Float(value) => *value,
            Self::Integer(value) => *value as f32,
            Self::Bool(value) => {
                if *value {
                    1.0
                } else {
                    0.0
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ShaderScanResult {
    pub(crate) sources: Vec<ScreenShaderSource>,
    pub(crate) shader_resources_changed: bool,
}

pub(crate) fn scan_screen_shaders(previous: &[ScreenShaderSource]) -> Result<ShaderScanResult> {
    let mut files = shader_files()?;
    files.sort();

    let previous_by_path: HashMap<&Path, &ScreenShaderSource> = previous
        .iter()
        .filter(|source| source.is_external_file())
        .map(|source| (source.path.as_path(), source))
        .collect();

    let mut shader_resources_changed = previous_by_path.len() != files.len();
    let mut sources = Vec::with_capacity(files.len());

    for path in files {
        let previous = previous_by_path.get(path.as_path()).copied();
        let shader_stamp = file_stamp(&path)?;
        let config_path = shader_config_path(&path);

        let shader_changed = previous
            .is_none_or(|source| source.shader_stamp != shader_stamp || source.path != path);
        let mut source = if shader_changed {
            shader_resources_changed = true;
            let mut loaded = load_shader_file(&path, previous)
                .unwrap_or_else(|err| failed_shader_source(&path, previous, err));
            loaded.shader_stamp = shader_stamp;
            loaded
        } else {
            match previous {
                Some(source) => source.clone(),
                None => {
                    shader_resources_changed = true;
                    let mut loaded = load_shader_file(&path, None)
                        .unwrap_or_else(|err| failed_shader_source(&path, None, err));
                    loaded.shader_stamp = shader_stamp;
                    loaded
                }
            }
        };

        if previous.is_none() || source.config_path != config_path {
            let config_stamp = shader_config_stamp(&config_path)?;
            apply_config(&mut source, &config_path, config_stamp);
        }

        sources.push(source);
    }

    Ok(ShaderScanResult {
        sources,
        shader_resources_changed,
    })
}

pub(crate) fn preserve_external_runtime_config(
    current: &[ScreenShaderSource],
    scanned: &mut [ScreenShaderSource],
) {
    let current_by_path: HashMap<&Path, &ScreenShaderSource> = current
        .iter()
        .filter(|source| source.is_external_file())
        .map(|source| (source.path.as_path(), source))
        .collect();

    for source in scanned {
        let Some(current) = current_by_path.get(source.path.as_path()).copied() else {
            continue;
        };
        source.enabled = current.enabled;
        source.phase = current.phase;
        source.pass_count = current.pass_count;
        source.options.clone_from(&current.options);
        source
            .option_constants
            .clone_from(&current.option_constants);
        source.config_error.clone_from(&current.config_error);
    }
}

pub(crate) fn reload_external_shader_configs(sources: &mut [ScreenShaderSource]) -> Result<()> {
    for source in sources {
        source.reload_config_from_disk()?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn merge_embedded_sources(
    embedded_config: &EmbeddedEffectsConfig,
    external_sources: Vec<ScreenShaderSource>,
) -> Vec<ScreenShaderSource> {
    merge_embedded_sources_with_luts(embedded_config, &[], &[], external_sources)
}

pub(crate) fn merge_embedded_sources_with_luts(
    embedded_config: &EmbeddedEffectsConfig,
    lut_names: &[String],
    lut_ids: &[u32],
    external_sources: Vec<ScreenShaderSource>,
) -> Vec<ScreenShaderSource> {
    merge_embedded_sources_with_luts_and_adaptive(
        embedded_config,
        &AdaptiveToneConfig::legacy_disabled(),
        lut_names,
        lut_ids,
        external_sources,
    )
}

/// Build the live shader catalog with the non-preset adaptive display policy.
///
/// Preset parsing deliberately uses [`merge_embedded_sources_with_luts`],
/// which supplies the legacy disabled policy and therefore cannot mutate the
/// frozen schema-1 payload. Runtime and Current Look use this entry point.
pub(crate) fn merge_embedded_sources_with_luts_and_adaptive(
    embedded_config: &EmbeddedEffectsConfig,
    adaptive_tone: &AdaptiveToneConfig,
    lut_names: &[String],
    lut_ids: &[u32],
    external_sources: Vec<ScreenShaderSource>,
) -> Vec<ScreenShaderSource> {
    let mut sources =
        embedded_effect_sources_with_luts(embedded_config, adaptive_tone, lut_names, lut_ids);
    sources.extend(external_sources);
    sources
}

/// Copy live final-color menu values into the non-preset adaptive config.
///
/// This is separate from [`sync_embedded_effect_config`] so creating or
/// applying a shareable preset cannot capture camera/display preferences.
pub(crate) fn sync_adaptive_tone_config(
    sources: &[ScreenShaderSource],
    config: &mut AdaptiveToneConfig,
) {
    let Some(source) = sources
        .iter()
        .find(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
    else {
        return;
    };
    for option in &source.options {
        match option.key.as_str() {
            "auto_exposure_enabled" => config.auto_exposure_enabled = option_bool(option),
            "exposure_range_ev" => config.exposure_range_ev = option_float(option),
            "adaptation_speed" => config.adaptation_speed = option_float(option),
            "tone_mapper_mode" => {
                config.tone_mapper_mode = ToneMapperMode::from_index(option_integer(option));
            }
            "tone_mapper_strength" => config.tone_mapper_strength = option_float(option),
            _ => {}
        }
    }
    *config = config.sanitized();
}

pub(crate) fn sync_embedded_effect_config(
    sources: &[ScreenShaderSource],
    config: &mut EmbeddedEffectsConfig,
) {
    for source in sources {
        match source.embedded_effect_kind() {
            Some(EmbeddedEffectKind::FastAmbientOcclusion) => {
                sync_fast_ao_config(source, &mut config.fast_ao);
            }
            Some(EmbeddedEffectKind::ContactAmbientOcclusion) => {
                sync_contact_ao_config(source, &mut config.contact_ao);
            }
            Some(EmbeddedEffectKind::VolumetricFog) => {
                sync_volumetric_fog_config(source, &mut config.volumetric_fog);
            }
            Some(EmbeddedEffectKind::VolumetricLighting) => {
                sync_volumetric_lighting_config(source, &mut config.volumetric_lighting);
            }
            Some(EmbeddedEffectKind::BloomingHdr) => {
                sync_blooming_hdr_config(source, &mut config.blooming_hdr);
            }
            Some(EmbeddedEffectKind::ColorGrade) => {
                sync_color_grade_config(source, &mut config.color_grade);
            }
            Some(EmbeddedEffectKind::Sunshafts) => {
                sync_sunshafts_config(source, &mut config.sunshafts);
            }
            Some(EmbeddedEffectKind::DepthOfField) => {
                sync_depth_of_field_config(source, &mut config.depth_of_field);
            }
            Some(EmbeddedEffectKind::MotionBlur) => {
                sync_motion_blur_config(source, &mut config.motion_blur);
            }
            Some(EmbeddedEffectKind::FastFxaa) => {
                sync_fast_fxaa_config(source, &mut config.fast_fxaa);
            }
            Some(EmbeddedEffectKind::Nfaa) => sync_nfaa_config(source, &mut config.nfaa),
            Some(EmbeddedEffectKind::Axaa) => config.axaa.enabled = source.enabled,
            Some(EmbeddedEffectKind::Dlaa) => sync_dlaa_config(source, &mut config.dlaa),
            Some(EmbeddedEffectKind::Smaa) => sync_smaa_config(source, &mut config.smaa),
            Some(EmbeddedEffectKind::TemporalAa) => {
                sync_temporal_aa_config(source, &mut config.temporal_aa);
            }
            None => {}
        }
    }
}

#[cfg(test)]
fn embedded_effect_sources(config: &EmbeddedEffectsConfig) -> Vec<ScreenShaderSource> {
    embedded_effect_sources_with_luts(config, &AdaptiveToneConfig::legacy_disabled(), &[], &[])
}

fn embedded_effect_sources_with_luts(
    config: &EmbeddedEffectsConfig,
    adaptive_tone: &AdaptiveToneConfig,
    lut_names: &[String],
    lut_ids: &[u32],
) -> Vec<ScreenShaderSource> {
    vec![
        fast_ao_source(&config.fast_ao),
        contact_ao_source(&config.contact_ao),
        volumetric_fog_source(&config.volumetric_fog),
        volumetric_lighting_source(&config.volumetric_lighting),
        // Resolve geometry before finishing adds lens displacement and noise.
        // External sources still append in their existing relative order.
        fast_fxaa_source(&config.fast_fxaa),
        nfaa_source(&config.nfaa),
        axaa_source(&config.axaa),
        dlaa_source(&config.dlaa),
        smaa_source(&config.smaa),
        blooming_hdr_source(&config.blooming_hdr),
        color_grade_source(&config.color_grade, adaptive_tone, lut_names, lut_ids),
        temporal_aa_source(&config.temporal_aa),
        sunshafts_source(&config.sunshafts),
        depth_of_field_source(&config.depth_of_field),
        motion_blur_source(&config.motion_blur),
    ]
}

fn sync_fast_ao_config(source: &ScreenShaderSource, config: &mut FastAoConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "strength" => config.strength = option_float(option),
            "radius_scale" => config.radius_scale = option_float(option),
            "max_radius_pixels" => config.max_radius_pixels = option_float(option),
            "range_scale" => config.range_scale = option_float(option),
            "debug_depth" => config.debug_depth = option_bool(option),
            "depth_reversed" => config.depth_reversed = option_bool(option),
            "min_ambient" => config.min_ambient = option_float(option),
            "luminance_protection" => config.luminance_protection = option_float(option),
            "stability" => config.stability = option_float(option),
            "first_person_mask" => config.first_person_mask = option_float(option),
            "fog_fade" => config.fog_fade = option_float(option),
            _ => {}
        }
    }
}

fn sync_volumetric_fog_config(source: &ScreenShaderSource, config: &mut VolumetricFogConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "density" => config.density = option_float(option),
            "height_density" => config.height_density = option_float(option),
            "height_falloff" => config.height_falloff = option_float(option),
            "base_height" => config.base_height = option_float(option),
            "max_distance" => config.max_distance = option_float(option),
            "scattering_albedo" => config.scattering_albedo = option_float(option),
            "noise_amount" => config.noise_amount = option_float(option),
            "noise_scale" => config.noise_scale = option_float(option),
            "noise_speed" => config.noise_speed = option_float(option),
            "temporal_stability" => config.temporal_stability = option_float(option),
            "quality" => config.quality = AtmosphereQuality::from_index(option_integer(option)),
            "debug_view" => config.debug_view = option_integer(option),
            _ => {}
        }
    }
}

fn sync_volumetric_lighting_config(
    source: &ScreenShaderSource,
    config: &mut VolumetricLightingConfig,
) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "intensity" => config.intensity = option_float(option),
            "medium_density" => config.medium_density = option_float(option),
            "max_distance" => config.max_distance = option_float(option),
            "anisotropy" => config.anisotropy = option_float(option),
            "shaft_strength" => config.shaft_strength = option_float(option),
            "sun_disk_boost" => config.sun_disk_boost = option_float(option),
            "shaft_quality" => {
                config.shaft_quality = AtmosphereQuality::from_index(option_integer(option));
            }
            "directional_occlusion" => {
                config.directional_occlusion =
                    DirectionalOcclusionSource::from_index(option_integer(option));
            }
            "local_lights_enabled" => config.local_lights_enabled = option_bool(option),
            "local_lights_intensity" => config.local_lights_intensity = option_float(option),
            "local_lights_quality" => {
                config.local_lights_quality = AtmosphereQuality::from_index(option_integer(option));
            }
            "debug_view" => config.debug_view = option_integer(option),
            _ => {}
        }
    }
}

fn sync_fast_fxaa_config(source: &ScreenShaderSource, config: &mut FastFxaaConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "edge_threshold" => config.edge_threshold = option_float(option),
            "reduce" => config.reduce = option_float(option),
            "span" => config.span = option_float(option),
            "blend" => config.blend = option_float(option),
            _ => {}
        }
    }
}

fn sync_temporal_aa_config(source: &ScreenShaderSource, config: &mut TemporalAaConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "history_weight" => config.history_weight = option_float(option),
            "clamp_strength" => config.clamp_strength = option_float(option),
            "sharpness" => config.sharpness = option_float(option),
            "jitter_scale" => config.jitter_scale = option_float(option),
            _ => {}
        }
    }
}

fn sync_nfaa_config(source: &ScreenShaderSource, config: &mut NfaaConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "aa_power" => config.aa_power = option_float(option),
            "mask_adjust" => config.mask_adjust = option_float(option),
            "debug_view" => config.debug_view = option_integer(option),
            _ => {}
        }
    }
}

fn sync_dlaa_config(source: &ScreenShaderSource, config: &mut DlaaConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        if option.key == "debug_view" {
            config.debug_view = option_integer(option);
        }
    }
}

fn sync_smaa_config(source: &ScreenShaderSource, config: &mut SmaaConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "edge_detection" => config.edge_detection = option_integer(option),
            "threshold" => config.threshold = option_float(option),
            "corner_rounding" => config.corner_rounding = option_float(option),
            "debug_view" => config.debug_view = option_integer(option),
            _ => {}
        }
    }
}

fn sync_contact_ao_config(source: &ScreenShaderSource, config: &mut ContactAoConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "strength" => config.strength = option_float(option),
            "radius_pixels" => config.radius_pixels = option_float(option),
            "range_scale" => config.range_scale = option_float(option),
            "bias_scale" => config.bias_scale = option_float(option),
            "depth_reversed" => config.depth_reversed = option_bool(option),
            "min_ambient" => config.min_ambient = option_float(option),
            "stability" => config.stability = option_float(option),
            "first_person_mask" => config.first_person_mask = option_float(option),
            "fog_fade" => config.fog_fade = option_float(option),
            _ => {}
        }
    }
}

fn sync_blooming_hdr_config(source: &ScreenShaderSource, config: &mut BloomingHdrConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "bloom_intensity" => config.bloom_intensity = option_float(option),
            "bright_threshold" => config.bright_threshold = option_float(option),
            "radius_pixels" => config.radius_pixels = option_float(option),
            "soft_knee" => config.soft_knee = option_float(option),
            "exposure_bias" => config.exposure_bias = option_float(option),
            "highlight_shoulder" => config.highlight_shoulder = option_float(option),
            "saturation" => config.saturation = option_float(option),
            "warmth" => config.warmth = option_float(option),
            "shadow_lift" => config.shadow_lift = option_float(option),
            "dither" => config.dither = option_float(option),
            "debug_bloom" => config.debug_bloom = option_bool(option),
            "atmosphere" => config.atmosphere = option_float(option),
            "multiscale" => config.multiscale = option_bool(option),
            _ => {}
        }
    }
}

fn sync_color_grade_config(source: &ScreenShaderSource, config: &mut ColorGradeConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "strength" => config.strength = option_float(option),
            "color_grading_enabled" => config.color_grading_enabled = option_bool(option),
            "exposure" => config.exposure = option_float(option),
            "contrast" => config.contrast = option_float(option),
            "saturation" => config.saturation = option_float(option),
            "vibrance" => config.vibrance = option_float(option),
            "temperature" => config.temperature = option_float(option),
            "tint" => config.tint = option_float(option),
            "black_fade" => config.black_fade = option_float(option),
            "highlight_rolloff" => config.highlight_rolloff = option_float(option),
            "lut_enabled" => config.lut_enabled = option_bool(option),
            "lut_file" => {
                let index = option_integer(option).max(0) as usize;
                if let Some(id) = option.choice_ids.as_ref().and_then(|ids| ids.get(index)) {
                    config.lut_file_id = *id;
                }
            }
            "lut_strength" => config.lut_strength = option_float(option),
            "environment_response" => config.environment_response = option_float(option),
            "deband_enabled" => config.deband_enabled = option_bool(option),
            "deband" => config.deband = option_float(option),
            "film_grain_enabled" => config.film_grain_enabled = option_bool(option),
            "film_grain" => config.film_grain = option_float(option),
            "film_grain_size" => config.film_grain_size = option_float(option),
            "vignette_enabled" => config.vignette_enabled = option_bool(option),
            "vignette" => config.vignette = option_float(option),
            "halation_enabled" => config.halation_enabled = option_bool(option),
            "halation" => config.halation = option_float(option),
            "chromatic_aberration_enabled" => {
                config.chromatic_aberration_enabled = option_bool(option);
            }
            "chromatic_aberration" => config.chromatic_aberration = option_float(option),
            "debug_split" => config.debug_split = option_bool(option),
            _ => {}
        }
    }
}

fn sync_sunshafts_config(source: &ScreenShaderSource, config: &mut SunshaftsConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "intensity" => config.intensity = option_float(option),
            "exposure" => config.exposure = option_float(option),
            "decay" => config.decay = option_float(option),
            "density" => config.density = option_float(option),
            "force" => config.force = option_float(option),
            "bright_threshold" => config.bright_threshold = option_float(option),
            "warmth" => config.warmth = option_float(option),
            "first_person_occlusion" => config.first_person_occlusion = option_float(option),
            "sun_falloff" => config.sun_falloff = option_float(option),
            "depth_reversed" => config.depth_reversed = option_bool(option),
            "debug_mask" => config.debug_mask = option_bool(option),
            "sun_sample_px" => config.sun_sample_px = option_integer(option),
            "glare_radius" => config.glare_radius = option_float(option),
            "medium_response" => config.medium_response = option_float(option),
            "occlusion_softness" => config.occlusion_softness = option_float(option),
            _ => {}
        }
    }
}

fn sync_depth_of_field_config(source: &ScreenShaderSource, config: &mut DepthOfFieldConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "respect_vanilla_dof" => config.respect_vanilla_dof = option_bool(option),
            "focus_mode" => {
                config.focus_mode = crate::config::DofFocusMode::from_index(option_integer(option));
            }
            "quality" => {
                config.quality = crate::config::DofQuality::from_index(option_integer(option));
            }
            "blur_style" => {
                config.blur_style = crate::config::DofBlurStyle::from_index(option_integer(option));
            }
            "manual_focus_distance" => config.manual_focus_distance = option_float(option),
            "focus_sample_radius" => config.focus_sample_radius = option_float(option),
            "focus_cluster_tolerance" => config.focus_cluster_tolerance = option_float(option),
            "focus_deadband" => config.focus_deadband = option_float(option),
            "focus_near_seconds" => config.focus_near_seconds = option_float(option),
            "focus_far_seconds" => config.focus_far_seconds = option_float(option),
            "focus_range" => config.focus_range = option_float(option),
            "far_focus_range" => config.far_focus_range = option_float(option),
            "near_strength" => config.near_strength = option_float(option),
            "far_strength" => config.far_strength = option_float(option),
            "near_radius_pixels" => config.near_radius_pixels = option_float(option),
            "far_radius_pixels" => config.far_radius_pixels = option_float(option),
            "first_person_strength" => config.first_person_strength = option_float(option),
            "distant_blur_strength" => config.distant_blur_strength = option_float(option),
            "distant_blur_start" => config.distant_blur_start = option_float(option),
            "distant_blur_end" => config.distant_blur_end = option_float(option),
            "sky_blur_strength" => config.sky_blur_strength = option_float(option),
            "softness" => config.softness = option_float(option),
            _ => {}
        }
    }
}

fn sync_motion_blur_config(source: &ScreenShaderSource, config: &mut MotionBlurConfig) {
    config.enabled = source.enabled;
    for option in &source.options {
        match option.key.as_str() {
            "quality" => {
                config.quality =
                    crate::config::MotionBlurQuality::from_index(option_integer(option));
            }
            "shutter_angle" => config.shutter_angle = option_float(option),
            "max_blur_pixels" => config.max_blur_pixels = option_float(option),
            "minimum_velocity_pixels" => {
                config.minimum_velocity_pixels = option_float(option);
            }
            _ => {}
        }
    }
}

pub(crate) fn apply_depth_of_field_preset(
    source: &mut ScreenShaderSource,
    preset: DepthOfFieldPreset,
) -> bool {
    if source.embedded_effect_kind() != Some(EmbeddedEffectKind::DepthOfField) {
        return false;
    }

    let mut config = DepthOfFieldConfig::default();
    match preset {
        DepthOfFieldPreset::Hybrid => {}
        DepthOfFieldPreset::Eye => {
            config.blur_style = crate::config::DofBlurStyle::Round;
            config.focus_range = 0.30;
            config.far_focus_range = 0.38;
            config.near_strength = 1.0;
            config.far_strength = 1.0;
            config.near_radius_pixels = 14.0;
            config.far_radius_pixels = 20.0;
            config.first_person_strength = 0.5;
            config.distant_blur_strength = 0.0;
            config.softness = 0.0;
        }
        DepthOfFieldPreset::SoulsSoft => {
            config.blur_style = crate::config::DofBlurStyle::Soft;
            config.focus_range = 0.55;
            config.far_focus_range = 0.70;
            config.near_strength = 0.35;
            config.far_strength = 0.35;
            config.near_radius_pixels = 10.0;
            config.far_radius_pixels = 48.0;
            config.first_person_strength = 0.2;
            config.distant_blur_strength = 0.9;
            config.softness = 0.9;
        }
    }

    let values = [
        (
            "focus_mode",
            ShaderOptionValue::Integer(config.focus_mode.index()),
        ),
        (
            "quality",
            ShaderOptionValue::Integer(config.quality.index()),
        ),
        (
            "blur_style",
            ShaderOptionValue::Integer(config.blur_style.index()),
        ),
        (
            "manual_focus_distance",
            ShaderOptionValue::Float(config.manual_focus_distance),
        ),
        (
            "focus_sample_radius",
            ShaderOptionValue::Float(config.focus_sample_radius),
        ),
        (
            "focus_cluster_tolerance",
            ShaderOptionValue::Float(config.focus_cluster_tolerance),
        ),
        (
            "focus_deadband",
            ShaderOptionValue::Float(config.focus_deadband),
        ),
        (
            "focus_near_seconds",
            ShaderOptionValue::Float(config.focus_near_seconds),
        ),
        (
            "focus_far_seconds",
            ShaderOptionValue::Float(config.focus_far_seconds),
        ),
        ("focus_range", ShaderOptionValue::Float(config.focus_range)),
        (
            "far_focus_range",
            ShaderOptionValue::Float(config.far_focus_range),
        ),
        (
            "near_strength",
            ShaderOptionValue::Float(config.near_strength),
        ),
        (
            "far_strength",
            ShaderOptionValue::Float(config.far_strength),
        ),
        (
            "near_radius_pixels",
            ShaderOptionValue::Float(config.near_radius_pixels),
        ),
        (
            "far_radius_pixels",
            ShaderOptionValue::Float(config.far_radius_pixels),
        ),
        (
            "first_person_strength",
            ShaderOptionValue::Float(config.first_person_strength),
        ),
        (
            "distant_blur_strength",
            ShaderOptionValue::Float(config.distant_blur_strength),
        ),
        (
            "distant_blur_start",
            ShaderOptionValue::Float(config.distant_blur_start),
        ),
        (
            "distant_blur_end",
            ShaderOptionValue::Float(config.distant_blur_end),
        ),
        (
            "sky_blur_strength",
            ShaderOptionValue::Float(config.sky_blur_strength),
        ),
        ("softness", ShaderOptionValue::Float(config.softness)),
    ];

    let mut changed = false;
    for (key, value) in values {
        let Some(option) = source.options.iter_mut().find(|option| option.key == key) else {
            continue;
        };
        if !option_values_equal(&option.value, &value) {
            option.value = value;
            changed = true;
        }
    }
    if changed {
        source.rebuild_option_constants();
    }
    changed
}

fn option_values_equal(left: &ShaderOptionValue, right: &ShaderOptionValue) -> bool {
    match (left, right) {
        (ShaderOptionValue::Float(left), ShaderOptionValue::Float(right)) => {
            (*left - *right).abs() <= f32::EPSILON
        }
        (ShaderOptionValue::Integer(left), ShaderOptionValue::Integer(right)) => left == right,
        (ShaderOptionValue::Bool(left), ShaderOptionValue::Bool(right)) => left == right,
        _ => false,
    }
}

fn option_float(option: &ShaderOption) -> f32 {
    match option.value {
        ShaderOptionValue::Float(value) => value,
        ShaderOptionValue::Integer(value) => value as f32,
        ShaderOptionValue::Bool(value) => value as u8 as f32,
    }
}

fn option_integer(option: &ShaderOption) -> i32 {
    match option.value {
        ShaderOptionValue::Integer(value) => value,
        ShaderOptionValue::Float(value) => value.round() as i32,
        ShaderOptionValue::Bool(value) => value as i32,
    }
}

fn option_bool(option: &ShaderOption) -> bool {
    match option.value {
        ShaderOptionValue::Bool(value) => value,
        ShaderOptionValue::Float(value) => value > 0.5,
        ShaderOptionValue::Integer(value) => value != 0,
    }
}

fn shader_files() -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();

    let path = Path::new(SHADER_DIR);
    if !path.exists() {
        return Ok(files);
    }

    let entries = fs::read_dir(path)
        .with_context(|| format!("failed to read shader directory {}", path.display()))?;

    for entry in entries {
        let entry = entry.with_context(|| format!("failed to read entry in {}", path.display()))?;
        let path = entry.path();
        if path.is_file() && is_shader_file(&path) {
            files.push(path);
        }
    }

    Ok(files)
}

fn is_shader_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("pso")
                || ext.eq_ignore_ascii_case("cso")
                || ext.eq_ignore_ascii_case("hlsl")
        })
}

fn shader_config_path(path: &Path) -> PathBuf {
    path.with_extension("toml")
}

fn shader_config_stamp(path: &Path) -> Result<FileStamp> {
    if path.exists() {
        file_stamp(path)
    } else {
        Ok(FileStamp::default())
    }
}

fn load_shader_file(
    path: &Path,
    previous: Option<&ScreenShaderSource>,
) -> Result<ScreenShaderSource> {
    let source_revision = file_content_revision(path)?;
    let bytecode = if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("hlsl"))
    {
        compile_hlsl_shader(path)?
    } else {
        let bytes = fs::read(path)
            .with_context(|| format!("failed to read shader file {}", path.display()))?;
        dword_aligned_shader_bytecode(&bytes)?
    };

    Ok(ScreenShaderSource {
        kind: ScreenShaderSourceKind::ExternalFile,
        name: shader_name(path),
        path: path.to_owned(),
        config_path: shader_config_path(path),
        shader_id: previous.and_then(|source| source.shader_id.clone()),
        shader_version: previous.and_then(|source| source.shader_version.clone()),
        source_revision,
        bytecode: Some(bytecode),
        enabled: previous.is_none_or(|source| source.enabled),
        phase: previous.map_or(ShaderPhase::default(), |source| source.phase),
        pass_count: previous.map_or(MIN_SHADER_PASSES, |source| source.pass_count),
        options: previous.map_or_else(Vec::new, |source| source.options.clone()),
        option_constants: previous.map_or_else(Vec::new, |source| source.option_constants.clone()),
        shader_error: None,
        config_error: previous.and_then(|source| source.config_error.clone()),
        shader_stamp: FileStamp::default(),
        config_stamp: previous.map_or_else(FileStamp::default, |source| source.config_stamp),
    })
}

fn failed_shader_source(
    path: &Path,
    previous: Option<&ScreenShaderSource>,
    err: anyhow::Error,
) -> ScreenShaderSource {
    let message = format!("{err:#}");
    log::warn!("[SHADERS] Failed to load {}: {message}", path.display());

    if let Some(previous) = previous {
        let mut source = previous.clone();
        source.shader_error = Some(message);
        return source;
    }

    ScreenShaderSource {
        kind: ScreenShaderSourceKind::ExternalFile,
        name: shader_name(path),
        path: path.to_owned(),
        config_path: shader_config_path(path),
        shader_id: previous.and_then(|source| source.shader_id.clone()),
        shader_version: previous.and_then(|source| source.shader_version.clone()),
        source_revision: previous.map_or_else(
            || file_content_revision(path).unwrap_or(0),
            |source| source.source_revision,
        ),
        bytecode: None,
        enabled: true,
        phase: previous.map_or(ShaderPhase::default(), |source| source.phase),
        pass_count: MIN_SHADER_PASSES,
        options: Vec::new(),
        option_constants: Vec::new(),
        shader_error: Some(message),
        config_error: None,
        shader_stamp: FileStamp::default(),
        config_stamp: FileStamp::default(),
    }
}

fn apply_config(source: &mut ScreenShaderSource, config_path: &Path, config_stamp: FileStamp) {
    source.config_path = config_path.to_owned();
    source.config_stamp = config_stamp;

    match load_shader_config_or_default(config_path) {
        Ok(config) => {
            source.shader_id = config.shader.id;
            source.shader_version = config.shader.version;
            source.enabled = config.shader.enabled;
            source.phase = config.shader.phase;
            source.pass_count = sanitize_pass_count(config.shader.passes);
            source.options = config.options.into_iter().map(ShaderOption::from).collect();
            assign_missing_bindings(&mut source.options);
            source.rebuild_option_constants();
            source.config_error = None;
            log::debug!("[SHADERS] Loaded shader config '{}'", config_path.display());
        }
        Err(err) => {
            let message = format!("{err:#}");
            source.config_error = Some(message.clone());
            log::warn!(
                "[SHADERS] Failed to load shader config {}: {message}",
                config_path.display()
            );
        }
    }
}

fn file_content_revision(path: &Path) -> Result<u64> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to fingerprint {}", path.display()))?;
    Ok(fnv1a_hash_bytes(0xcbf2_9ce4_8422_2325, &bytes))
}

fn sanitize_pass_count(pass_count: u32) -> u32 {
    pass_count.clamp(MIN_SHADER_PASSES, MAX_SHADER_PASSES)
}

fn load_shader_config(path: &Path) -> Result<ShaderConfigFile> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read shader config {}", path.display()))?;
    toml::from_str(&text)
        .with_context(|| format!("failed to parse shader config {}", path.display()))
}

fn load_shader_config_or_default(path: &Path) -> Result<ShaderConfigFile> {
    if path.exists() {
        load_shader_config(path)
    } else {
        Ok(ShaderConfigFile::default())
    }
}

fn assign_missing_bindings(options: &mut [ShaderOption]) {
    let mut next_register = FIRST_OPTION_REGISTER;
    let mut next_component = 0usize;

    for option in options {
        if option.binding.is_none() {
            option.binding = Some(ConstantBinding {
                register: next_register,
                component: next_component,
            });
            option.constant = Some(format!(
                "c{}.{}",
                next_register,
                component_name(next_component)
            ));
        }

        next_component += 1;
        if next_component == 4 {
            next_component = 0;
            next_register = next_option_register(next_register);
        }
    }
}

fn next_option_register(register: u32) -> u32 {
    let mut next = register + 1;
    while is_reserved_register(next) {
        next += 1;
    }
    next
}

fn is_reserved_register(register: u32) -> bool {
    register == ENVIRONMENT_REGISTER || register == SUN_REGISTER
}

fn compile_hlsl_shader(path: &Path) -> Result<Vec<u32>> {
    let source = fs::read(path)
        .with_context(|| format!("failed to read shader source {}", path.display()))?;
    let source_name = path.to_string_lossy();
    let cache_label = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("external_shader");
    let cached = load_or_compile_hlsl_cached(
        HlslCacheSpec {
            namespace: "external",
            family: None,
            cache_label,
            source_name: &source_name,
            target: "ps_3_0",
            cache_tag: "pso",
            contract_revision: b"external-screen-shader-v1",
        },
        &source,
    )?;
    log::debug!(
        "[SHADERS] Prepared HLSL shader '{}' from {}",
        path.display(),
        cached.origin.label()
    );
    Ok(cached.bytecode)
}

pub(crate) fn compile_hlsl_source(source_name: &str, source: &[u8]) -> Result<Vec<u32>> {
    Ok(load_or_compile_hlsl_cached(
        HlslCacheSpec {
            namespace: "embedded",
            family: None,
            cache_label: source_name,
            source_name,
            target: "ps_3_0",
            cache_tag: "pso",
            contract_revision: b"embedded-effect-v1",
        },
        source,
    )?
    .bytecode)
}

#[cfg(test)]
#[track_caller]
pub(crate) fn assert_hlsl_compiles(source_name: &str, source: &[u8], target: &str) {
    let bytecode = compile_hlsl_source_target(source_name, source, target)
        .unwrap_or_else(|error| panic!("{source_name} ({target}) failed to compile: {error:#}"));
    let expected_version = if target.starts_with("vs_") {
        0xFFFE_0300
    } else {
        0xFFFF_0300
    };
    assert_eq!(
        bytecode.first().copied(),
        Some(expected_version),
        "{source_name} produced bytecode for the wrong shader stage"
    );
}

/// Compile a production pixel variant and enforce its measured static budget.
/// Instruction tokens and texture instructions bound bytecode, not image quality
/// or dynamic GPU execution time. Used only by shader qualification tests.
#[cfg(test)]
pub(crate) fn assert_pixel_shader_budget(
    name: &str,
    source: &[u8],
    instructions: usize,
    textures: usize,
    bytes: usize,
) {
    let code = compile_hlsl_source_target(name, source, "ps_3_0").expect("production pixel shader");
    assert_eq!(code[0], 0xFFFF_0300, "{name}: shader model");
    let mut offset = 1;
    let mut count = 0;
    let mut fetches = 0;
    while offset < code.len() && code[offset] as u16 != 0xffff {
        let token = code[offset];
        let opcode = token as u16;
        if opcode == 0xfffe {
            offset += 1 + ((token >> 16) & 0x7fff) as usize;
        } else {
            count += 1;
            fetches += usize::from(matches!(opcode, 66 | 93 | 95));
            offset += 1 + ((token >> 24) & 0x0f) as usize;
        }
    }
    assert!(offset < code.len(), "{name}: missing END");
    assert!(
        count <= instructions,
        "{name}: {count} instruction tokens, limit {instructions}"
    );
    assert_eq!(fetches, textures, "{name}: static texture instructions");
    assert!(code.len() * 4 <= bytes, "{name}: bytecode budget");
}

#[cfg(test)]
mod embedded_color_grade_tests;

#[cfg(test)]
mod shader_compile_tests;

fn shader_name(path: &Path) -> String {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("unnamed")
        .to_owned()
}

fn file_stamp(path: &Path) -> Result<FileStamp> {
    let metadata =
        fs::metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    Ok(FileStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

#[derive(Clone, Copy, Debug)]
struct ConstantBinding {
    register: u32,
    component: usize,
}

impl ConstantBinding {
    fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let rest = text.strip_prefix('c')?;
        let (register, component) = rest.split_once('.')?;
        let register = register.parse::<u32>().ok()?;
        if !(FIRST_OPTION_REGISTER..=MAX_OPTION_REGISTER).contains(&register)
            || is_reserved_register(register)
        {
            return None;
        }

        let component = match component {
            "x" | "X" => 0,
            "y" | "Y" => 1,
            "z" | "Z" => 2,
            "w" | "W" => 3,
            _ => return None,
        };

        Some(Self {
            register,
            component,
        })
    }
}

fn component_name(component: usize) -> &'static str {
    match component {
        0 => "x",
        1 => "y",
        2 => "z",
        3 => "w",
        _ => "x",
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
struct ShaderConfigFile {
    shader: ShaderConfigHeader,
    options: Vec<ShaderOptionConfig>,
}

impl Default for ShaderConfigFile {
    fn default() -> Self {
        Self {
            shader: ShaderConfigHeader::default(),
            options: Vec::new(),
        }
    }
}

impl ShaderConfigFile {
    fn from_source(source: &ScreenShaderSource) -> Self {
        Self {
            shader: ShaderConfigHeader {
                id: source.shader_id.clone(),
                version: source.shader_version.clone(),
                enabled: source.enabled,
                phase: source.phase,
                passes: source.pass_count,
            },
            options: source
                .options
                .iter()
                .map(ShaderOptionConfig::from_option)
                .collect(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
struct ShaderConfigHeader {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    enabled: bool,
    phase: ShaderPhase,
    passes: u32,
}

impl Default for ShaderConfigHeader {
    fn default() -> Self {
        Self {
            id: None,
            version: None,
            enabled: true,
            phase: ShaderPhase::default(),
            passes: MIN_SHADER_PASSES,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
struct ShaderOptionConfig {
    key: String,
    label: String,
    kind: ShaderOptionKind,
    value: ShaderOptionConfigValue,
    min: f32,
    max: f32,
    constant: Option<String>,
}

impl Default for ShaderOptionConfig {
    fn default() -> Self {
        Self {
            key: String::new(),
            label: String::new(),
            kind: ShaderOptionKind::Float,
            value: ShaderOptionConfigValue::Float(0.0),
            min: 0.0,
            max: 1.0,
            constant: None,
        }
    }
}

impl ShaderOptionConfig {
    fn from_option(option: &ShaderOption) -> Self {
        let (kind, value) = match option.value {
            ShaderOptionValue::Float(value) => (
                ShaderOptionKind::Float,
                ShaderOptionConfigValue::Float(value),
            ),
            ShaderOptionValue::Integer(value) => (
                ShaderOptionKind::Integer,
                ShaderOptionConfigValue::Integer(value as i64),
            ),
            ShaderOptionValue::Bool(value) => {
                (ShaderOptionKind::Bool, ShaderOptionConfigValue::Bool(value))
            }
        };

        Self {
            key: option.key.clone(),
            label: option.label.clone(),
            kind,
            value,
            min: option.min,
            max: option.max,
            constant: option.constant.clone(),
        }
    }
}

impl From<ShaderOptionConfig> for ShaderOption {
    fn from(config: ShaderOptionConfig) -> Self {
        let key = if config.key.is_empty() {
            "option".to_owned()
        } else {
            config.key
        };
        let label = if config.label.is_empty() {
            key.clone()
        } else {
            config.label
        };

        let (min, max) = sanitize_float_bounds(config.min, config.max);
        let value = match config.kind {
            ShaderOptionKind::Float => {
                ShaderOptionValue::Float(sanitize_float_value(config.value.as_float(), min, max))
            }
            ShaderOptionKind::Integer => ShaderOptionValue::Integer(sanitize_integer_value(
                config.value.as_integer(),
                min,
                max,
            )),
            ShaderOptionKind::Bool => ShaderOptionValue::Bool(config.value.as_bool()),
        };
        let binding = config.constant.as_deref().and_then(ConstantBinding::parse);

        Self {
            key,
            label,
            value,
            min,
            max,
            choices: None,
            choice_ids: None,
            binding,
            constant: config.constant,
        }
    }
}

fn sanitize_float_bounds(min: f32, max: f32) -> (f32, f32) {
    let min = if min.is_finite() { min } else { 0.0 };
    let max = if max.is_finite() { max } else { min.max(1.0) };
    if min <= max { (min, max) } else { (max, min) }
}

fn sanitize_float_value(value: f32, min: f32, max: f32) -> f32 {
    if value.is_finite() {
        value.clamp(min, max)
    } else {
        min
    }
}

fn sanitize_integer_value(value: i32, min: f32, max: f32) -> i32 {
    let (min, max) = integer_bounds(min, max);
    value.clamp(min, max)
}

fn integer_bounds(min: f32, max: f32) -> (i32, i32) {
    let (min, max) = sanitize_float_bounds(min, max);
    let min = finite_i32(min.round());
    let max = finite_i32(max.round());
    if min <= max { (min, max) } else { (max, min) }
}

fn finite_i32(value: f32) -> i32 {
    if !value.is_finite() {
        return 0;
    }

    value.clamp(i32::MIN as f32, i32::MAX as f32) as i32
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ShaderOptionKind {
    Float,
    Integer,
    Bool,
}

impl Default for ShaderOptionKind {
    fn default() -> Self {
        Self::Float
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum ShaderOptionConfigValue {
    Float(f32),
    Bool(bool),
    Integer(i64),
}

impl Default for ShaderOptionConfigValue {
    fn default() -> Self {
        Self::Float(0.0)
    }
}

impl ShaderOptionConfigValue {
    fn as_float(self) -> f32 {
        match self {
            Self::Float(value) => value,
            Self::Bool(value) => {
                if value {
                    1.0
                } else {
                    0.0
                }
            }
            Self::Integer(value) => value as f32,
        }
    }

    fn as_integer(self) -> i32 {
        match self {
            Self::Float(value) => finite_i32(value.round()),
            Self::Bool(value) => {
                if value {
                    1
                } else {
                    0
                }
            }
            Self::Integer(value) => value.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        }
    }

    fn as_bool(self) -> bool {
        match self {
            Self::Float(value) => value != 0.0,
            Self::Bool(value) => value,
            Self::Integer(value) => value != 0,
        }
    }
}

#[cfg(test)]
mod option_abi_tests;
