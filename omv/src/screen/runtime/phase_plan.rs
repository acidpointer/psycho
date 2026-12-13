//! Plan admitted shader phases and own scene-color capture and ping-pong targets.

use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct SceneInputRequirements {
    pub(super) world_depth: bool,
    pub(super) first_person_depth: bool,
    pub(super) world_color: bool,
}

impl SceneInputRequirements {
    pub(super) const fn all() -> Self {
        Self {
            world_depth: true,
            first_person_depth: true,
            world_color: true,
        }
    }

    pub(super) const fn for_embedded(kind: EmbeddedEffectKind) -> Self {
        match kind {
            EmbeddedEffectKind::FastAmbientOcclusion
            | EmbeddedEffectKind::ContactAmbientOcclusion
            | EmbeddedEffectKind::Sunshafts
            | EmbeddedEffectKind::DepthOfField => Self {
                world_depth: true,
                first_person_depth: true,
                world_color: false,
            },
            EmbeddedEffectKind::MotionBlur => Self {
                world_depth: true,
                first_person_depth: false,
                world_color: false,
            },
            EmbeddedEffectKind::BloomingHdr => Self {
                world_depth: false,
                first_person_depth: true,
                world_color: false,
            },
            EmbeddedEffectKind::ColorGrade => Self {
                world_depth: false,
                first_person_depth: false,
                world_color: false,
            },
            EmbeddedEffectKind::TemporalAa => Self {
                world_depth: true,
                first_person_depth: false,
                world_color: false,
            },
            EmbeddedEffectKind::VolumetricFog | EmbeddedEffectKind::VolumetricLighting => Self {
                world_depth: true,
                first_person_depth: false,
                world_color: false,
            },
            EmbeddedEffectKind::FastFxaa
            | EmbeddedEffectKind::Nfaa
            | EmbeddedEffectKind::Axaa
            | EmbeddedEffectKind::Dlaa
            | EmbeddedEffectKind::Smaa => Self {
                world_depth: false,
                first_person_depth: false,
                world_color: false,
            },
        }
    }

    pub(super) fn for_source(source: &ScreenShaderSource) -> Self {
        let Some(kind) = source.embedded_effect_kind() else {
            return Self::all();
        };
        let mut requirements = Self::for_embedded(kind);
        if kind.is_atmosphere() {
            let settings = if kind == EmbeddedEffectKind::VolumetricFog {
                atmosphere::AtmosphereSettings::from_sources(Some(source), None)
            } else {
                atmosphere::AtmosphereSettings::from_sources(None, Some(source))
            };
            requirements.world_depth = settings.requires_depth();
            requirements.world_color = settings.requires_world_color();
        }
        requirements
    }

    /// Drop captures only when the draw's own settings reject every frame.
    /// Other consumers, including external shaders, still union their inputs.
    pub(super) fn for_live_source(
        source: &ScreenShaderSource,
        effects: &crate::config::EmbeddedEffectsConfig,
    ) -> Self {
        use EmbeddedEffectKind::*;
        let active = match source.embedded_effect_kind() {
            None => {
                // Loose shaders can observe depth availability through constants
                // even without sampling depth. Only s3 exposes world color.
                return Self {
                    world_color: source.bytecode().is_none_or(uses_world_color_sampler),
                    ..Self::all()
                };
            }
            Some(FastAmbientOcclusion) => ambient_occlusion::family_selected(Some(source), None),
            Some(ContactAmbientOcclusion) => ambient_occlusion::family_selected(None, Some(source)),
            Some(DepthOfField) => depth_of_field::requires_depth(effects.depth_of_field),
            Some(MotionBlur) => motion_blur::requires_depth(effects.motion_blur),
            Some(Sunshafts) => {
                let (world_depth, first_person_depth) = sunshafts::depth_requirements(source);
                return Self {
                    world_depth,
                    first_person_depth,
                    world_color: false,
                };
            }
            _ => true,
        };
        if active {
            Self::for_source(source)
        } else {
            Self::default()
        }
    }

    pub(super) const fn union(self, other: Self) -> Self {
        Self {
            world_depth: self.world_depth || other.world_depth,
            first_person_depth: self.first_person_depth || other.first_person_depth,
            world_color: self.world_color || other.world_color,
        }
    }
}

/// Test the loose shader ABI once at publication, never in a draw callback.
fn uses_world_color_sampler(code: &[u32]) -> bool {
    if code.first() != Some(&0xFFFF_0300) || code.last() != Some(&0x0000_FFFF) {
        return true;
    }
    // D3D9 parameter tokens encode D3DSPR_SAMPLER (10) across the two
    // D3DSP_REGTYPE fields and s3 in D3DSP_REGNUM. Include declarations
    // and all operands. A matching literal or comment can only retain a copy.
    const REGISTER_MASK: u32 = 0x7000_0000 | 0x0000_1800 | 0x0000_07FF;
    const SAMPLER_3: u32 = 0x2000_0800 | 3;
    code.iter().any(|token| token & REGISTER_MASK == SAMPLER_3)
}

#[cfg(test)]
#[path = "tests/scene_input_requirement_tests.rs"]
mod scene_input_requirement_tests;

pub(super) fn update_native_dof_query_needed(config: &GraphicsMenuConfig) {
    let dof = config.embedded_effects.depth_of_field;
    let dof_active = config.screen_space_shaders && dof.enabled;
    NATIVE_DOF_QUERY_NEEDED.store(dof_active && dof.respect_vanilla_dof, Ordering::Release);
    PRESENT_FRAME_TIMING_NEEDED.store(dof_active, Ordering::Release);
}

pub(super) fn update_temporal_present_services_needed(config: &GraphicsMenuConfig) {
    let dof = config.embedded_effects.depth_of_field;
    let dof_active = config.screen_space_shaders && dof.enabled;
    let adaptive_tone_active = adaptive_tone_timing_needed(config);
    NATIVE_DOF_QUERY_NEEDED.store(dof_active && dof.respect_vanilla_dof, Ordering::Release);
    // The existing Present clock is the only production frame-time owner.
    // Reusing it avoids a second timer, static, or lock in the sensitive
    // plugin-load interval; adaptive color only consumes it after DeferredInit.
    PRESENT_FRAME_TIMING_NEEDED.store(dof_active || adaptive_tone_active, Ordering::Release);
}

pub(super) fn adaptive_tone_timing_needed(config: &GraphicsMenuConfig) -> bool {
    let grade = config.embedded_effects.color_grade;
    let adaptive = config.adaptive_tone;
    config.screen_space_shaders
        && grade.enabled
        && ((adaptive.auto_exposure_enabled && adaptive.exposure_range_ev > 1.0e-5)
            || (adaptive.tone_mapper_mode == crate::config::ToneMapperMode::Automatic
                && adaptive.tone_mapper_strength > 1.0e-5))
}

pub(super) struct CompiledPass {
    pub(super) source_index: usize,
    pub(super) shader: Option<PixelShader9>,
}

/// Immutable render-thread schedule derived from compiled sources.
///
/// The two pass arrays differ only by AO admission. DepthResolve supplies
/// world-only depth, so AO moves to the post-world transaction and must
/// be absent from the later scene-pre transaction. Keeping both arrays avoids
/// rebuilding or filtering a pass list in either render callback.
#[derive(Clone)]
pub(super) struct PhaseExecutionPlan {
    passes_with_ao: Arc<[PlannedPass]>,
    passes_without_ao: Arc<[PlannedPass]>,
    logical_stages_with_ao: u32,
    logical_stages_without_ao: u32,
    source_passes_with_ao: u32,
    source_passes_without_ao: u32,
    pub(super) fast_ao_source: Option<Arc<ScreenShaderSource>>,
    pub(super) contact_ao_source: Option<Arc<ScreenShaderSource>>,
    pub(super) bloom_source: Option<Arc<ScreenShaderSource>>,
    pub(super) color_grade_source: Option<Arc<ScreenShaderSource>>,
    pub(super) motion_blur_source: Option<Arc<ScreenShaderSource>>,
    pub(super) depth_of_field_source: Option<Arc<ScreenShaderSource>>,
    pub(super) needs_frame_inputs: bool,
}

#[derive(Clone)]
pub(super) struct PlannedPass {
    pub(super) compiled_position: usize,
    pub(super) source: Arc<ScreenShaderSource>,
}

impl PhaseExecutionPlan {
    pub(super) fn has_drawable_passes(&self) -> bool {
        !self.passes_with_ao.is_empty()
    }

    pub(super) fn build(
        phase: ShaderPhase,
        sources: &[ScreenShaderSource],
        passes: &[CompiledPass],
    ) -> Self {
        let mut passes_with_ao = Vec::new();
        let mut passes_without_ao = Vec::new();
        let mut fast_ao_source = None;
        let mut contact_ao_source = None;
        let mut bloom_source = None;
        let mut color_grade_source = None;
        let mut motion_blur_source = None;
        let mut depth_of_field_source = None;
        let mut needs_frame_inputs = false;

        for (pass_position, pass) in passes.iter().enumerate() {
            let source = &sources[pass.source_index];
            if !source.enabled
                || source.phase() != phase
                || source
                    .embedded_effect_kind()
                    .is_some_and(EmbeddedEffectKind::owns_world_boundary)
            {
                continue;
            }

            let kind = source.embedded_effect_kind();
            needs_frame_inputs |= !matches!(
                kind,
                Some(
                    EmbeddedEffectKind::FastFxaa
                        | EmbeddedEffectKind::Nfaa
                        | EmbeddedEffectKind::Axaa
                        | EmbeddedEffectKind::Dlaa
                        | EmbeddedEffectKind::Smaa
                )
            );
            let source = Arc::new(source.clone());
            let planned_pass = PlannedPass {
                compiled_position: pass_position,
                source: Arc::clone(&source),
            };
            passes_with_ao.push(planned_pass.clone());
            if !matches!(
                kind,
                Some(
                    EmbeddedEffectKind::FastAmbientOcclusion
                        | EmbeddedEffectKind::ContactAmbientOcclusion
                )
            ) {
                passes_without_ao.push(planned_pass);
            }
            match kind {
                Some(EmbeddedEffectKind::FastAmbientOcclusion) => {
                    fast_ao_source.get_or_insert_with(|| Arc::clone(&source));
                }
                Some(EmbeddedEffectKind::ContactAmbientOcclusion) => {
                    contact_ao_source.get_or_insert_with(|| Arc::clone(&source));
                }
                Some(EmbeddedEffectKind::BloomingHdr) => {
                    bloom_source.get_or_insert_with(|| Arc::clone(&source));
                }
                Some(EmbeddedEffectKind::ColorGrade) => {
                    color_grade_source.get_or_insert_with(|| Arc::clone(&source));
                }
                Some(EmbeddedEffectKind::MotionBlur) => {
                    motion_blur_source.get_or_insert_with(|| Arc::clone(&source));
                }
                Some(EmbeddedEffectKind::DepthOfField) => {
                    depth_of_field_source.get_or_insert_with(|| Arc::clone(&source));
                }
                _ => {}
            }
        }

        let (logical_stages_with_ao, source_passes_with_ao) = planned_phase_work(&passes_with_ao);
        let (logical_stages_without_ao, source_passes_without_ao) =
            planned_phase_work(&passes_without_ao);
        Self {
            passes_with_ao: Arc::from(passes_with_ao),
            passes_without_ao: Arc::from(passes_without_ao),
            logical_stages_with_ao,
            logical_stages_without_ao,
            source_passes_with_ao,
            source_passes_without_ao,
            fast_ao_source,
            contact_ao_source,
            bloom_source,
            color_grade_source,
            motion_blur_source,
            depth_of_field_source,
            needs_frame_inputs,
        }
    }

    pub(super) fn passes(&self, ambient_occlusion_allowed: bool) -> Arc<[PlannedPass]> {
        if ambient_occlusion_allowed {
            Arc::clone(&self.passes_with_ao)
        } else {
            Arc::clone(&self.passes_without_ao)
        }
    }

    pub(super) fn logical_stages(
        &self,
        ambient_occlusion_allowed: bool,
        motion_blur_allowed: bool,
    ) -> u32 {
        let stages = if ambient_occlusion_allowed {
            self.logical_stages_with_ao
        } else {
            self.logical_stages_without_ao
        };
        stages.saturating_sub((!motion_blur_allowed && self.motion_blur_source.is_some()) as u32)
    }

    pub(super) fn source_passes(
        &self,
        ambient_occlusion_allowed: bool,
        motion_blur_allowed: bool,
    ) -> u32 {
        let passes = if ambient_occlusion_allowed {
            self.source_passes_with_ao
        } else {
            self.source_passes_without_ao
        };
        let excluded = if motion_blur_allowed {
            0
        } else {
            self.motion_blur_source
                .as_ref()
                .map_or(0, |source| source.pass_count)
        };
        passes.saturating_sub(excluded)
    }
}

fn planned_phase_work(passes: &[PlannedPass]) -> (u32, u32) {
    let mut logical_stages = 0u32;
    let mut source_passes = 0u32;
    let mut ambient_occlusion_counted = false;
    let mut final_color_counted = false;
    for pass in passes {
        let source = pass.source.as_ref();
        source_passes = source_passes.saturating_add(source.pass_count);
        match source.embedded_effect_kind() {
            Some(
                EmbeddedEffectKind::FastAmbientOcclusion
                | EmbeddedEffectKind::ContactAmbientOcclusion,
            ) => {
                if !ambient_occlusion_counted {
                    logical_stages = logical_stages.saturating_add(1);
                    ambient_occlusion_counted = true;
                }
            }
            Some(kind) if kind.is_final_color() => {
                if !final_color_counted {
                    logical_stages = logical_stages.saturating_add(1);
                    final_color_counted = true;
                }
            }
            Some(_) => logical_stages = logical_stages.saturating_add(1),
            None => logical_stages = logical_stages.saturating_add(source.pass_count),
        }
    }
    (logical_stages, source_passes)
}

pub(super) struct CompiledExecutionPlan {
    pub(super) scene_pre: PhaseExecutionPlan,
    pub(super) scene_post: PhaseExecutionPlan,
    pub(super) final_image: PhaseExecutionPlan,
}

impl CompiledExecutionPlan {
    pub(super) fn build(sources: &[ScreenShaderSource], passes: &[CompiledPass]) -> Self {
        Self {
            scene_pre: PhaseExecutionPlan::build(ShaderPhase::ScenePreImageSpace, sources, passes),
            scene_post: PhaseExecutionPlan::build(
                ShaderPhase::ScenePostImageSpace,
                sources,
                passes,
            ),
            final_image: PhaseExecutionPlan::build(ShaderPhase::FinalImageSpace, sources, passes),
        }
    }

    pub(super) const fn phase(&self, phase: ShaderPhase) -> &PhaseExecutionPlan {
        match phase {
            ShaderPhase::ScenePreImageSpace => &self.scene_pre,
            ShaderPhase::ScenePostImageSpace => &self.scene_post,
            ShaderPhase::FinalImageSpace => &self.final_image,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum ScenePhaseTarget {
    CurrentRenderTarget,
    RenderedTextureSource(*mut c_void),
}

pub(super) enum PreparedScenePhaseTarget {
    Current {
        surface: Surface9,
        desc: D3DSURFACE_DESC,
    },
    RenderedTexture {
        surface: *mut c_void,
        desc: D3DSURFACE_DESC,
    },
}

impl PreparedScenePhaseTarget {
    /// Resolve geometry before an OMV target bind can reset the native viewport.
    pub(super) fn image_viewport(&self) -> Direct3DResult<D3DVIEWPORT9> {
        match self {
            Self::Current { surface, desc } => {
                backend::fnv_image_space_viewport(surface.as_raw().cast(), desc)
                    .map_err(runtime_error)
            }
            Self::RenderedTexture { desc, .. } => Ok(D3DVIEWPORT9 {
                X: 0,
                Y: 0,
                Width: desc.Width,
                Height: desc.Height,
                MinZ: 0.0,
                MaxZ: 1.0,
            }),
        }
    }

    pub(super) fn desc(&self) -> &D3DSURFACE_DESC {
        match self {
            Self::Current { desc, .. } | Self::RenderedTexture { desc, .. } => desc,
        }
    }

    /// Bind the validated target and return an owned surface reference.
    ///
    /// # Safety
    ///
    /// A `RenderedTexture` pointer must remain owned by the engine for the
    /// duration of the image-space callback.
    pub(super) unsafe fn bind(&self, device: &Device9Ref<'_>) -> Direct3DResult<Surface9> {
        match self {
            Self::Current { surface, .. } => Ok(surface.clone()),
            Self::RenderedTexture { surface, .. } => {
                unsafe { device.set_raw_render_target(0, *surface)? };
                device.render_target(0)
            }
        }
    }
}

/// Describe image-local shader inputs while retaining native format/sample data.
pub(super) fn image_description(desc: &D3DSURFACE_DESC, image: &D3DVIEWPORT9) -> D3DSURFACE_DESC {
    let mut result = *desc;
    result.Width = image.Width;
    result.Height = image.Height;
    result
}

#[derive(Default)]
pub(super) struct AppliedShaderPhases {
    scene_pre_image_space: bool,
    scene_post_image_space: bool,
    final_image_space: bool,
}

impl AppliedShaderPhases {
    pub(super) fn is_applied(&self, phase: ShaderPhase) -> bool {
        match phase {
            ShaderPhase::ScenePreImageSpace => self.scene_pre_image_space,
            ShaderPhase::ScenePostImageSpace => self.scene_post_image_space,
            ShaderPhase::FinalImageSpace => self.final_image_space,
        }
    }

    pub(super) fn mark_applied(&mut self, phase: ShaderPhase) {
        match phase {
            ShaderPhase::ScenePreImageSpace => self.scene_pre_image_space = true,
            ShaderPhase::ScenePostImageSpace => self.scene_post_image_space = true,
            ShaderPhase::FinalImageSpace => self.final_image_space = true,
        }
    }
}

#[derive(Clone)]
pub(super) struct BackbufferCopy {
    pub(super) width: u32,
    pub(super) height: u32,
    format: D3DFORMAT,
    texture: Texture9,
    surface: Surface9,
}

impl BackbufferCopy {
    pub(super) fn capture(&self, device: &Device9Ref<'_>, source: &Surface9) -> Direct3DResult<()> {
        crate::render_state::copy_exact_color_surface(device, source, &self.surface)
    }

    pub(super) fn capture_for_sampling(
        &self,
        device: &Device9Ref<'_>,
        source: &Surface9,
        rect: Option<&libpsycho::os::windows::directx9::RECT>,
        sampler3: &Texture9,
    ) -> Direct3DResult<()> {
        if let Some(rect) = rect {
            crate::render_state::copy_scene_color_region_for_sampling(
                device,
                source,
                Some(rect),
                &self.surface,
                None,
                sampler3,
            )
        } else {
            copy_scene_color_for_sampling(device, source, &self.surface, sampler3)
        }
    }

    fn write_to_engine(
        &self,
        device: &Device9Ref<'_>,
        engine_target: &Surface9,
        rect: Option<&libpsycho::os::windows::directx9::RECT>,
    ) -> Direct3DResult<()> {
        if let Some(rect) = rect {
            crate::render_state::copy_scene_color_region_for_sampling(
                device,
                &self.surface,
                None,
                engine_target,
                Some(rect),
                &self.texture,
            )
        } else {
            copy_scene_color_for_sampling(device, &self.surface, engine_target, &self.texture)
        }
    }

    pub(super) fn sampleable(&self) -> &Texture9 {
        &self.texture
    }

    fn retain_sampleable(&self) -> Texture9 {
        self.texture.clone()
    }

    #[cfg(test)]
    pub(super) fn readback_into(
        &self,
        device: &Device9Ref<'_>,
        readback: &Surface9,
    ) -> Direct3DResult<()> {
        device.copy_render_target_data(&self.surface, readback)
    }

    fn pass_target(&self) -> Surface9 {
        self.surface.clone()
    }

    pub(super) fn create(device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> Direct3DResult<Self> {
        let texture = device.create_render_target_texture(desc.Width, desc.Height, desc.Format)?;
        let surface = texture.surface_level(0)?;

        Ok(Self {
            width: desc.Width,
            height: desc.Height,
            format: desc.Format,
            texture,
            surface,
        })
    }

    pub(super) fn matches(&self, desc: &D3DSURFACE_DESC) -> bool {
        self.width == desc.Width && self.height == desc.Height && self.format == desc.Format
    }
}

/// Two-texture color graph for one native image-space phase.
///
/// The engine target is copied into `primary` exactly once. Intermediate
/// full-resolution stages alternate between `primary` and `scratch`, while the
/// final planned stage writes directly to the engine target. If dynamic
/// admission rejects later planned stages, [`Self::finish`] commits the last
/// produced texture once; this safety path preserves output without restoring
/// the old copy-before-every-effect behavior.
pub(super) struct PhaseColorGraph {
    primary: BackbufferCopy,
    scratch: BackbufferCopy,
    pub(super) current: PhaseColorLocation,
    any_draw: bool,
    // A cropped image must finish through one exact rectangle copy. Individual
    // effects always bind zero-origin targets and cannot overwrite native bars.
    image_rect: Option<libpsycho::os::windows::directx9::RECT>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PhaseColorLocation {
    Primary,
    Scratch,
    Engine,
}

pub(super) const fn next_phase_color_location(
    current: PhaseColorLocation,
    later_stage_planned: bool,
) -> PhaseColorLocation {
    if !later_stage_planned {
        return PhaseColorLocation::Engine;
    }
    match current {
        PhaseColorLocation::Primary => PhaseColorLocation::Scratch,
        PhaseColorLocation::Scratch => PhaseColorLocation::Primary,
        PhaseColorLocation::Engine => PhaseColorLocation::Scratch,
    }
}

impl PhaseColorGraph {
    pub(super) fn new(
        primary: BackbufferCopy,
        scratch: BackbufferCopy,
        image_rect: Option<libpsycho::os::windows::directx9::RECT>,
    ) -> Self {
        Self {
            primary,
            scratch,
            current: PhaseColorLocation::Primary,
            any_draw: false,
            image_rect,
        }
    }

    pub(super) fn input_texture(&self) -> Texture9 {
        match self.current {
            PhaseColorLocation::Primary => self.primary.retain_sampleable(),
            PhaseColorLocation::Scratch => self.scratch.retain_sampleable(),
            PhaseColorLocation::Engine => {
                // The scheduler writes the engine only for its final planned
                // stage, so this state cannot feed another stage.
                debug_assert!(false, "engine color cannot be sampled as a graph texture");
                self.primary.retain_sampleable()
            }
        }
    }

    pub(super) fn output(
        &self,
        engine_target: &Surface9,
        later_stage_planned: bool,
    ) -> (Surface9, PhaseColorLocation) {
        let output = next_phase_color_location(
            self.current,
            later_stage_planned || self.image_rect.is_some(),
        );
        match output {
            PhaseColorLocation::Engine => (engine_target.clone(), output),
            PhaseColorLocation::Scratch => {
                (self.scratch.pass_target(), PhaseColorLocation::Scratch)
            }
            PhaseColorLocation::Primary => {
                (self.primary.pass_target(), PhaseColorLocation::Primary)
            }
        }
    }

    pub(super) fn commit(&mut self, output: PhaseColorLocation, drew: bool) {
        if drew {
            self.current = output;
            self.any_draw = true;
        }
    }

    pub(super) fn finish(
        &self,
        device: &Device9Ref<'_>,
        engine_target: &Surface9,
    ) -> Direct3DResult<()> {
        if !self.any_draw || self.current == PhaseColorLocation::Engine {
            return Ok(());
        }
        let target = match self.current {
            PhaseColorLocation::Primary => &self.primary,
            PhaseColorLocation::Scratch => &self.scratch,
            PhaseColorLocation::Engine => unreachable!(),
        };
        PHASE_FALLBACK_COLOR_COMMITS.fetch_add(1, Ordering::Relaxed);
        crate::graphics_diagnostics::add(
            crate::graphics_diagnostics::Counter::PhaseFallbackCommit,
            1,
        );
        target.write_to_engine(device, engine_target, self.image_rect.as_ref())
    }
}
