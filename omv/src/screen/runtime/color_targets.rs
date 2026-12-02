//! Allocate reusable phase color targets and select the current scene-color sample.

use super::*;

impl ScreenShaderRuntime {
    pub(super) fn ensure_phase_color_copy(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
        phase: ShaderPhase,
    ) -> Direct3DResult<()> {
        let (copy_slot, scratch_slot) = match phase {
            ShaderPhase::ScenePreImageSpace => (
                &mut self.scene_pre_color_copy,
                &mut self.scene_pre_color_scratch,
            ),
            ShaderPhase::ScenePostImageSpace => (
                &mut self.scene_post_color_copy,
                &mut self.scene_post_color_scratch,
            ),
            ShaderPhase::FinalImageSpace => {
                (&mut self.final_color_copy, &mut self.final_color_scratch)
            }
        };
        let needs_copy = copy_slot.as_ref().is_none_or(|copy| !copy.matches(desc));
        let needs_scratch = scratch_slot.as_ref().is_none_or(|copy| !copy.matches(desc));

        if needs_copy {
            *copy_slot = Some(BackbufferCopy::create(device, desc)?);
        }
        if needs_scratch {
            *scratch_slot = Some(BackbufferCopy::create(device, desc)?);
        }
        if needs_copy || needs_scratch {
            log::debug!(
                "[SHADERS] Color graph targets: phase={}, size={}x{}, format=0x{:08X}",
                phase.label(),
                desc.Width,
                desc.Height,
                desc.Format.0
            );
        }

        Ok(())
    }

    pub(super) fn ensure_first_person_motion_blur_color_copy(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
    ) -> Direct3DResult<()> {
        let needs_copy = self
            .world_color_copy
            .as_ref()
            .is_none_or(|copy| !copy.matches(desc));
        if needs_copy {
            // This is the already-established world-only color owner. It has
            // the same lifetime and FP16 format as the pre-first-person target.
            // Sharing scene-post's LDR graph slot instead made the two phases
            // observe incompatible formats and recreate a 3440x1440 texture on
            // every frame. No new runtime/static owner is needed here.
            self.world_color_copy = Some(BackbufferCopy::create(device, desc)?);
            log::debug!(
                "[MOTION_BLUR] Post-world color target: {}x{}, format=0x{:08X}",
                desc.Width,
                desc.Height,
                desc.Format.0
            );
        }
        Ok(())
    }

    pub(super) fn phase_color_copy(&self, phase: ShaderPhase) -> Option<&BackbufferCopy> {
        match phase {
            ShaderPhase::ScenePreImageSpace => self.scene_pre_color_copy.as_ref(),
            ShaderPhase::ScenePostImageSpace => self.scene_post_color_copy.as_ref(),
            ShaderPhase::FinalImageSpace => self.final_color_copy.as_ref(),
        }
    }

    pub(super) fn phase_color_scratch(&self, phase: ShaderPhase) -> Option<&BackbufferCopy> {
        match phase {
            ShaderPhase::ScenePreImageSpace => self.scene_pre_color_scratch.as_ref(),
            ShaderPhase::ScenePostImageSpace => self.scene_post_color_scratch.as_ref(),
            ShaderPhase::FinalImageSpace => self.final_color_scratch.as_ref(),
        }
    }

    pub(super) fn ensure_world_color_copy(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
    ) -> Direct3DResult<()> {
        let needs_copy = self
            .world_color_copy
            .as_ref()
            .is_none_or(|copy| !copy.matches(desc));

        if needs_copy {
            self.world_color_copy = Some(BackbufferCopy::create(device, desc)?);
            log::debug!(
                "[SHADERS] FNV world color copy target: {}x{}",
                desc.Width,
                desc.Height
            );
        }

        Ok(())
    }

    pub(super) fn render_target_slots(
        &mut self,
        device: &Device9Ref<'_>,
    ) -> Direct3DResult<RenderTargetSlots> {
        if let Some(slots) = self.render_target_slots {
            return Ok(slots);
        }

        let slots = RenderTargetSlots::query(device)?;
        self.render_target_slots = Some(slots);
        Ok(slots)
    }

    pub(super) fn copy_phase_color_for_sampling(
        &self,
        device: &Device9Ref<'_>,
        source: &Surface9,
        copy: &BackbufferCopy,
    ) -> Direct3DResult<()> {
        copy.capture_for_sampling(
            device,
            source,
            None,
            self.sampler3_scene_color(copy.sampleable()),
        )
    }

    pub(super) fn sampler3_scene_color<'a>(&'a self, fallback: &'a Texture9) -> &'a Texture9 {
        if self.world_color_captured_this_frame {
            self.world_color_copy
                .as_ref()
                .map_or(fallback, BackbufferCopy::sampleable)
        } else {
            fallback
        }
    }
}
