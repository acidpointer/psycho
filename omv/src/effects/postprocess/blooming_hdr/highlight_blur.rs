//! Own the optional highlight branches and their reduced-resolution targets.
//! These render-only allocations feed the final-color compose and meter.

use super::*;

impl BloomingHdrEffect {
    pub(super) fn draw_highlight_fields(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &FrameInputs,
        bloom_source: Option<&ScreenShaderSource>,
        scene_color: &Texture9,
        frame_index: u32,
        work: FinalColorWorkPlan,
    ) -> Direct3DResult<FinalColorWorkPlan> {
        let mut multiscale_ready = false;
        let mut bloom_ready = false;
        if work.bloom {
            let pyramid = self
                .blur_resources
                .prepare_pyramid(work.multiscale, device, desc);
            if let (Some(pyramid), Some(source)) = (pyramid, bloom_source) {
                self.targets = None;
                pyramid.draw(
                    device,
                    self.render_target_slots,
                    frame_inputs,
                    source,
                    scene_color,
                )?;
                multiscale_ready = true;
                bloom_ready = true;
            } else {
                bloom_ready = self
                    .blur_resources
                    .prepare_legacy(&mut self.targets, device, desc);
                if let Some(targets) = self.targets.as_ref().filter(|_| bloom_ready) {
                    self.draw_highlight_blur(
                        device,
                        targets,
                        desc,
                        frame_inputs,
                        bloom_source,
                        scene_color,
                        frame_index,
                    )?;
                }
            }
        }
        let mut halation_ready = false;
        if work.halation && !(work.bloom_debug && bloom_ready) {
            halation_ready = self.blur_resources.prepare_halation(device, desc);
            if let Some(targets) = self.blur_resources.halation_targets(halation_ready) {
                self.draw_highlight_blur(
                    device,
                    targets,
                    desc,
                    frame_inputs,
                    None,
                    scene_color,
                    frame_index,
                )?;
            }
        }
        Ok(work.with_highlights(bloom_ready, multiscale_ready, halation_ready))
    }

    fn draw_highlight_blur(
        &self,
        device: &Device9Ref<'_>,
        targets: &BloomTargets,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &FrameInputs,
        source: Option<&ScreenShaderSource>,
        scene_color: &Texture9,
        frame_index: u32,
    ) -> Direct3DResult<()> {
        self.draw_extract(
            device,
            targets,
            desc,
            frame_inputs,
            source,
            scene_color,
            frame_index,
        )?;
        self.draw_blur(device, targets, [targets.inv_width, 0.0])?;
        self.draw_blur(device, targets, [0.0, targets.inv_height])
    }

    fn draw_extract(
        &self,
        device: &Device9Ref<'_>,
        targets: &BloomTargets,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &FrameInputs,
        source: Option<&ScreenShaderSource>,
        scene_color: &Texture9,
        frame_index: u32,
    ) -> Direct3DResult<()> {
        targets.bind_extract_output(device, self.render_target_slots)?;
        device.set_texture(0, scene_color)?;
        bind_common_constants(device, desc, frame_inputs, source, frame_index, 0.0)?;
        bind_bloom_depth_viewport(device, frame_inputs)?;
        device.set_pixel_shader_constant_f(
            EFFECT_CONSTANT_REGISTER,
            &[[
                targets.width as f32,
                targets.height as f32,
                desc.Width as f32 / targets.width as f32,
                desc.Height as f32 / targets.height as f32,
            ]],
        )?;
        device.set_pixel_shader(&self.extract_shader)?;
        draw_quad(device, targets.width, targets.height)
    }

    fn draw_blur(
        &self,
        device: &Device9Ref<'_>,
        targets: &BloomTargets,
        direction: [f32; 2],
    ) -> Direct3DResult<()> {
        targets.bind_blur_pass(device, self.render_target_slots, direction[0] != 0.0)?;
        device.set_pixel_shader_constant_f(
            EFFECT_CONSTANT_REGISTER,
            &[[direction[0], direction[1], 0.0, 0.0]],
        )?;
        device.set_pixel_shader(&self.blur_shader)?;
        draw_quad(device, targets.width, targets.height)
    }
}

fn bind_common_constants(
    device: &Device9Ref<'_>,
    desc: &D3DSURFACE_DESC,
    frame_inputs: &FrameInputs,
    source: Option<&ScreenShaderSource>,
    frame_index: u32,
    pass_index: f32,
) -> Direct3DResult<()> {
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                desc.Width as f32,
                desc.Height as f32,
                1.0 / desc.Width as f32,
                1.0 / desc.Height as f32,
            ],
            [
                frame_index as f32,
                pass_index,
                4.0,
                first_person_depth_available(frame_inputs) as u8 as f32,
            ],
            [
                frame_inputs.camera.near_z,
                frame_inputs.camera.far_z,
                frame_inputs.camera.aspect_ratio,
                frame_inputs.depth.provider_id(),
            ],
        ],
    )?;
    bind_bloom_effect_constants(device, frame_inputs, source)
}

pub(super) struct BloomTargets {
    width: u32,
    height: u32,
    inv_width: f32,
    inv_height: f32,
    format: D3DFORMAT,
    extract: EffectTarget,
    blur: EffectTarget,
}

pub(super) struct BlurResources {
    neutral: Texture9,
    bloom_failed: Option<(u32, u32, D3DFORMAT)>,
    halation: Option<BloomTargets>,
    halation_failed: Option<(u32, u32, D3DFORMAT)>,
    pyramid: Option<BloomPyramid>,
}

impl BlurResources {
    pub(super) fn create(
        device: &Device9Ref<'_>,
        pyramid: Option<BloomPyramid>,
    ) -> Direct3DResult<Self> {
        Ok(Self {
            neutral: create_argb_texture(device, 1, 1, &[0xFF00_0000])?,
            bloom_failed: None,
            halation: None,
            halation_failed: None,
            pyramid,
        })
    }

    pub(super) fn halation_texture(&self, active: bool) -> Option<&Texture9> {
        self.halation_targets(active)
            .map(BloomTargets::blurred_texture)
    }

    fn halation_targets(&self, active: bool) -> Option<&BloomTargets> {
        self.halation.as_ref().filter(|_| active)
    }

    fn prepare_pyramid(
        &mut self,
        requested: bool,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
    ) -> Option<&BloomPyramid> {
        let pyramid = self.pyramid.as_mut()?;
        if !requested {
            pyramid.release_targets();
            return None;
        }
        pyramid.prepare_frame(device, desc).then_some(pyramid)
    }

    fn prepare_legacy(
        &mut self,
        targets: &mut Option<BloomTargets>,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
    ) -> bool {
        let (width, height) = bloom_target_dimensions(desc.Width, desc.Height);
        BloomTargets::ensure(
            targets,
            &mut self.bloom_failed,
            device,
            width,
            height,
            desc.Format,
        )
    }

    fn prepare_halation(&mut self, device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> bool {
        BloomTargets::ensure(
            &mut self.halation,
            &mut self.halation_failed,
            device,
            (desc.Width / 8).max(1),
            (desc.Height / 8).max(1),
            desc.Format,
        )
    }

    pub(super) fn bloom_texture<'a>(
        &'a self,
        legacy: &'a Option<BloomTargets>,
        work: FinalColorWorkPlan,
    ) -> &'a Texture9 {
        if work.multiscale {
            self.pyramid.as_ref().and_then(BloomPyramid::texture)
        } else if work.bloom {
            legacy.as_ref().map(BloomTargets::blurred_texture)
        } else {
            None
        }
        .unwrap_or(&self.neutral)
    }
}

impl BloomTargets {
    /// Cache capability or allocation failure for this device and extent.
    /// Changing size/format or resetting the device qualifies the branch again.
    fn ensure(
        targets: &mut Option<Self>,
        failed: &mut Option<(u32, u32, D3DFORMAT)>,
        device: &Device9Ref<'_>,
        width: u32,
        height: u32,
        format: D3DFORMAT,
    ) -> bool {
        let key = (width, height, format);
        if *failed == Some(key) {
            return false;
        }
        if targets
            .as_ref()
            .is_some_and(|t| t.matches(width, height, format))
        {
            return true;
        }
        *targets = None;
        *failed = None;
        match device.supports_linearly_filtered_render_target_texture(format) {
            Ok(true) => match BloomTargets::create(device, width, height, format) {
                Ok(new_targets) => {
                    *targets = Some(new_targets);
                    return true;
                }
                Err(err) => log::warn!(
                    "[FINAL_COLOR] Blur targets unavailable; continuing final color without this blur: {err}"
                ),
            },
            _ => log::warn!(
                "[FINAL_COLOR] Filterable blur targets unsupported; continuing final color without this blur"
            ),
        }
        *failed = Some(key);
        false
    }

    fn blurred_texture(&self) -> &Texture9 {
        // The second blur pass writes back into the original extract target.
        &self.extract.texture
    }

    fn bind_extract_output(
        &self,
        device: &Device9Ref<'_>,
        slots: RenderTargetSlots,
    ) -> Direct3DResult<()> {
        bind_target(
            device,
            &self.extract.surface,
            self.width,
            self.height,
            slots,
        )
    }

    fn bind_blur_pass(
        &self,
        device: &Device9Ref<'_>,
        slots: RenderTargetSlots,
        horizontal: bool,
    ) -> Direct3DResult<()> {
        let (input, output) = if horizontal {
            (&self.extract, &self.blur)
        } else {
            (&self.blur, &self.extract)
        };
        bind_target(device, &output.surface, self.width, self.height, slots)?;
        device.set_texture(0, &input.texture)
    }

    fn create(
        device: &Device9Ref<'_>,
        width: u32,
        height: u32,
        format: D3DFORMAT,
    ) -> Direct3DResult<Self> {
        Ok(Self {
            width,
            height,
            inv_width: 1.0 / width as f32,
            inv_height: 1.0 / height as f32,
            format,
            extract: EffectTarget::create(device, width, height, format)?,
            blur: EffectTarget::create(device, width, height, format)?,
        })
    }

    fn matches(&self, width: u32, height: u32, format: D3DFORMAT) -> bool {
        self.width == width && self.height == height && self.format == format
    }
}
