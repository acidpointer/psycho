//! Device-owned display-linear bloom pyramid. Targets are qualified together
//! per visible image extent. Unsupported devices use the legacy branch.

use super::*;

const REFERENCE_HEIGHT: f32 = 1080.0;

pub(super) struct PyramidBytecode {
    extract: Vec<u32>,
    filter: Vec<u32>,
}

impl PyramidBytecode {
    pub(super) fn prepare() -> anyhow::Result<Self> {
        Ok(Self {
            extract: prepare_shader("bloom_hdr_pyramid_extract.hlsl", PYRAMID_EXTRACT_SHADER)?,
            filter: prepare_shader("bloom_hdr_pyramid_filter.hlsl", PYRAMID_FILTER_SHADER)?,
        })
    }
}

pub(super) struct BloomPyramid {
    extract: PixelShader9,
    filter: PixelShader9,
    targets: Option<PyramidTargets>,
    failed_extent: Option<[u32; 2]>,
}

impl BloomPyramid {
    pub(super) fn create(
        device: &Device9Ref<'_>,
        bytecode: &PyramidBytecode,
    ) -> Direct3DResult<Self> {
        Ok(Self {
            extract: device.create_pixel_shader(&bytecode.extract)?,
            filter: device.create_pixel_shader(&bytecode.filter)?,
            targets: None,
            failed_extent: None,
        })
    }

    pub(super) fn prepare_frame(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
    ) -> bool {
        let extent = [desc.Width, desc.Height];
        if self.failed_extent == Some(extent) {
            return false;
        }
        if self.targets.as_ref().is_some_and(|t| t.extent == extent) {
            return true;
        }
        self.failed_extent = None;
        self.targets = None;
        match PyramidTargets::create(device, extent) {
            Ok(targets) => {
                self.targets = Some(targets);
                true
            }
            Err(err) => {
                self.failed_extent = Some(extent);
                log::warn!(
                    "[FINAL_COLOR] Multiscale targets unavailable; using legacy Bloom: {err}"
                );
                false
            }
        }
    }

    pub(super) fn release_targets(&mut self) {
        self.targets = None;
    }

    pub(super) fn texture(&self) -> Option<&Texture9> {
        self.targets
            .as_ref()
            .map(|targets| &targets.output.target.texture)
    }

    pub(super) fn draw(
        &self,
        device: &Device9Ref<'_>,
        slots: RenderTargetSlots,
        inputs: &FrameInputs,
        source: &ScreenShaderSource,
        scene: &Texture9,
    ) -> Direct3DResult<()> {
        let Some(targets) = self.targets.as_ref() else {
            return Ok(());
        };
        let [width, height] = targets.extent.map(|size| size as f32);
        let threshold = source_option_float(source, "bright_threshold", 0.62).clamp(0.25, 0.95);
        let knee = source_option_float(source, "soft_knee", 0.28).clamp(0.02, 0.65);
        let radius = source_option_float(source, "radius_pixels", 2.8).clamp(0.5, 7.0);
        let wide = source_option_float(source, "atmosphere", 0.24).clamp(0.0, 1.0);
        // At full daylight start the soft transition at the configured
        // threshold, keeping diffuse sky out of the strongest bloom band.
        let threshold = (threshold + knee * exterior_daylight(inputs).unwrap_or(0.0)).min(0.95);
        let linear_threshold = threshold.powf(2.2);
        let linear_knee = linear_threshold - (threshold - knee).max(0.0).powf(2.2);
        let footprint = targets.core.extent.map(|size| size as f32);

        targets.core.bind(device, slots)?;
        device.set_texture(0, scene)?;
        configure_adaptive_sampler(device, 0, true)?;
        device.set_pixel_shader_constant_f(
            0,
            &[
                [width, height, width.recip(), height.recip()],
                [
                    0.0,
                    0.0,
                    0.0,
                    first_person_depth_available(inputs) as u8 as f32,
                ],
            ],
        )?;
        bind_bloom_depth_viewport(device, inputs)?;
        device.set_pixel_shader_constant_f(
            EFFECT_CONSTANT_REGISTER,
            &[[footprint[0], footprint[1], linear_threshold, linear_knee]],
        )?;
        device.set_pixel_shader(&self.extract)?;
        draw_quad(device, targets.core.extent[0], targets.core.extent[1])?;

        configure_adaptive_sampler(device, 0, false)?;
        device.set_pixel_shader(&self.filter)?;
        let spacing = 0.5 * (radius / 2.8) * (height / REFERENCE_HEIGHT);
        self.filter(
            device,
            slots,
            &targets.core,
            None,
            &targets.middle,
            0.0,
            -1.0,
        )?;
        let middle = if wide > 0.0 {
            self.filter(
                device,
                slots,
                &targets.middle,
                None,
                &targets.wide,
                0.0,
                -1.0,
            )?;
            self.filter(
                device,
                slots,
                &targets.wide,
                Some(&targets.middle),
                &targets.middle_mix,
                spacing,
                wide,
            )?;
            &targets.middle_mix
        } else {
            &targets.middle
        };
        self.filter(
            device,
            slots,
            middle,
            Some(&targets.core),
            &targets.output,
            spacing,
            0.45 + 0.35 * wide,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn filter(
        &self,
        device: &Device9Ref<'_>,
        slots: RenderTargetSlots,
        coarse: &Level,
        fine: Option<&Level>,
        output: &Level,
        spacing: f32,
        mix_amount: f32,
    ) -> Direct3DResult<()> {
        output.bind(device, slots)?;
        device.set_texture(0, &coarse.target.texture)?;
        if let Some(fine) = fine {
            device.set_texture(4, &fine.target.texture)?;
        }
        let [width, height] = coarse.extent.map(|size| size as f32);
        device.set_pixel_shader_constant_f(0, &[[width, height, width.recip(), height.recip()]])?;
        device.set_pixel_shader_constant_f(
            EFFECT_CONSTANT_REGISTER,
            &[[
                output.extent[0] as f32,
                output.extent[1] as f32,
                spacing,
                mix_amount,
            ]],
        )?;
        draw_quad(device, output.extent[0], output.extent[1])
    }
}

struct Level {
    target: EffectTarget,
    extent: [u32; 2],
}

impl Level {
    fn create(device: &Device9Ref<'_>, extent: [u32; 2]) -> Direct3DResult<Self> {
        let [width, height] = extent;
        Ok(Self {
            target: EffectTarget::create(device, width, height, D3DFMT_A16B16G16R16F)?,
            extent,
        })
    }

    fn bind(&self, device: &Device9Ref<'_>, slots: RenderTargetSlots) -> Direct3DResult<()> {
        bind_target(
            device,
            &self.target.surface,
            self.extent[0],
            self.extent[1],
            slots,
        )
    }
}

struct PyramidTargets {
    extent: [u32; 2],
    core: Level,
    middle: Level,
    wide: Level,
    middle_mix: Level,
    output: Level,
}

impl PyramidTargets {
    fn create(device: &Device9Ref<'_>, extent: [u32; 2]) -> Direct3DResult<Self> {
        let quarter = extent.map(|size| size.div_ceil(4).max(1));
        let eighth = quarter.map(|size| size.div_ceil(2));
        let sixteenth = eighth.map(|size| size.div_ceil(2));
        Ok(Self {
            extent,
            core: Level::create(device, quarter)?,
            middle: Level::create(device, eighth)?,
            wide: Level::create(device, sixteenth)?,
            middle_mix: Level::create(device, eighth)?,
            output: Level::create(device, quarter)?,
        })
    }
}
