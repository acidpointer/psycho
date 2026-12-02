//! Own the scene copy, contact target, and local-light accumulation buffers.

use super::*;

pub(super) struct ConsumerTargets {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) format: libpsycho::os::windows::directx9::D3DFORMAT,
    source: Texture9,
    source_surface: Surface9,
    local_lights: Option<LocalLightConsumerTargets>,
    contact: Option<ContactConsumerTargets>,
}

/// Full-resolution exact RGB local-light ownership and occlusion estimates.
pub(super) struct LocalLightConsumerTargets {
    pub(super) deficit: Texture9,
    pub(super) deficit_surface: Surface9,
    pub(super) total: Texture9,
    pub(super) total_surface: Surface9,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) initialized: Cell<bool>,
    pub(super) previous_coverage: Cell<Option<super::super::contract::LightScissorRect>>,
}

/// Full-resolution current-frame contact evidence and bilateral resolve.
pub(super) struct ContactConsumerTargets {
    pub(super) raw: Texture9,
    pub(super) raw_surface: Surface9,
    pub(super) width: u32,
    pub(super) height: u32,
}

impl ConsumerTargets {
    fn point_accumulation(&self) -> Direct3DResult<&LocalLightConsumerTargets> {
        self.local_lights.as_ref().ok_or_else(direct3d_failure)
    }

    pub(super) fn invalidate_point_accumulation(&self) {
        if let Some(local_lights) = self.local_lights.as_ref() {
            // The accumulation targets persist across frames but D3D writes
            // are not transactional. A failure after one scissored batch may
            // leave data outside the last successfully published coverage.
            // Force the next admitted frame through a full clear instead of
            // allowing that unknown prefix to survive as a rectangular island.
            local_lights.invalidate();
        }
    }

    pub(super) fn bind_point_outputs(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let local_lights = self.point_accumulation()?;
        device.set_render_target(0, &local_lights.deficit_surface)?;
        device.set_render_target(1, &local_lights.total_surface)?;
        set_viewport(device, 0, 0, local_lights.width, local_lights.height)
    }

    pub(super) fn prepare_point_accumulation(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        prepare_local_light_accumulation(device, self.point_accumulation()?)
    }

    pub(super) fn draw_point_batch(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let local_lights = self.point_accumulation()?;
        draw_quad(device, 0, 0, local_lights.width, local_lights.height)
    }

    pub(super) fn finish_point_accumulation(
        &self,
        device: &Device9Ref<'_>,
        current_coverage: Option<super::super::contract::LightScissorRect>,
    ) -> Direct3DResult<()> {
        let local_lights = self.point_accumulation()?;
        device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
        device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
        local_lights.previous_coverage.set(current_coverage);
        // Subsequent contact and composition targets are single-output.
        // D3D9 requires every attached MRT to match the active viewport,
        // so detach the full-resolution auxiliary target immediately.
        device.clear_render_target(1)
    }

    pub(super) fn contact_available(&self, enabled: bool) -> bool {
        enabled && self.contact.is_some()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn draw_contact(
        &self,
        device: &Device9Ref<'_>,
        shader: &PixelShader9,
        camera: CameraFrame,
        sun: [f32; 3],
        depth: DepthFrame,
        depth_texture: *mut c_void,
        common: &[[f32; 4]],
        contact_distance: f32,
        ray_distance: f32,
    ) -> Direct3DResult<()> {
        let contact = self.contact.as_ref().ok_or_else(direct3d_failure)?;
        let view = shadow_camera(camera).ok_or_else(direct3d_failure)?;
        let view_sun = [
            dot3(sun, view.right),
            dot3(sun, view.up),
            dot3(sun, view.forward),
            0.0,
        ];
        device.set_render_target(0, &contact.raw_surface)?;
        set_viewport(device, 0, 0, contact.width, contact.height)?;
        device.set_pixel_shader(shader)?;
        unsafe { device.set_raw_base_texture(0, depth_texture)? };
        set_point_clamp_sampler(device, 0)?;
        device.set_pixel_shader_constant_f(0, common)?;
        device.set_pixel_shader_constant_f(
            6,
            &[[
                depth.world_projection.reversed_depth_f32(),
                contact_distance,
                ray_distance,
                20.0,
            ]],
        )?;
        device.set_pixel_shader_constant_f(7, &[view_sun])?;
        device.set_pixel_shader_constant_f(8, &[nvr_contact_sample_offsets()])?;
        device.set_pixel_shader_constant_f(
            9,
            &[[
                1.0 / depth.world_projection.sampled_depth_levels(),
                0.0,
                0.0,
                0.0,
            ]],
        )?;
        draw_quad(device, 0, 0, contact.width, contact.height)
    }

    pub(super) fn capture_source(
        &self,
        device: &Device9Ref<'_>,
        source: &Surface9,
        coverage: Option<super::super::contract::LightScissorRect>,
    ) -> Direct3DResult<()> {
        copy_consumer_source(device, source, &self.source_surface, coverage)
    }

    pub(super) fn bind_source(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        device.set_texture(0, &self.source)
    }

    pub(super) fn bind_point_inputs(
        &self,
        device: &Device9Ref<'_>,
        directional: bool,
    ) -> Direct3DResult<()> {
        let local_lights = self.point_accumulation()?;
        let deficit_sampler = if directional { 5 } else { 3 };
        device.set_texture(deficit_sampler, &local_lights.deficit)?;
        device.set_texture(6, &local_lights.total)?;
        set_point_clamp_sampler(device, deficit_sampler)?;
        set_point_clamp_sampler(device, 6)
    }

    pub(super) fn bind_contact_input(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let contact = self.contact.as_ref().ok_or_else(direct3d_failure)?;
        device.set_texture(7, &contact.raw)?;
        // Linear filtering avoids exposing the contact buffer's texel steps.
        set_linear_clamp_sampler(device, 7)
    }

    pub(super) fn create(device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> Direct3DResult<Self> {
        // Direct scene multiplication is legal only for formats which expose
        // post-pixel-shader blending. Fail transactionally so the established
        // native fallback remains available on an unusual D3D9 device.
        device.check_render_target_blending_support(desc.Format)?;
        let source = device.create_render_target_texture(desc.Width, desc.Height, desc.Format)?;
        let source_surface = source.surface_level(0)?;
        Ok(Self {
            width: desc.Width,
            height: desc.Height,
            format: desc.Format,
            source,
            source_surface,
            local_lights: None,
            contact: None,
        })
    }

    pub(super) fn ensure_branch(
        &mut self,
        device: &Device9Ref<'_>,
        point_lights: bool,
        contact_shadows: bool,
        desc: &D3DSURFACE_DESC,
    ) -> Direct3DResult<()> {
        if point_lights && self.local_lights.is_none() {
            self.local_lights = Some(LocalLightConsumerTargets::create(device, desc)?);
        }
        if contact_shadows && self.contact.is_none() {
            self.contact = Some(ContactConsumerTargets::create(device, desc)?);
        }
        Ok(())
    }

    pub(super) fn matches(&self, desc: &D3DSURFACE_DESC) -> bool {
        self.width == desc.Width && self.height == desc.Height && self.format == desc.Format
    }
}

impl LocalLightConsumerTargets {
    pub(super) fn create(device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> Direct3DResult<Self> {
        if device.simultaneous_render_target_count()? < 2 {
            return Err(direct3d_failure());
        }
        device.check_render_target_blending_support(D3DFMT_A16B16G16R16F)?;
        // The same scissored draw emits exact RGB totals and exact RGB
        // deficits. Keeping these in equal-format MRTs avoids both a second
        // fullscreen pass and cross-channel artifacts between colored lights.
        let width = desc.Width.max(1);
        let height = desc.Height.max(1);
        let deficit = device.create_render_target_texture(width, height, D3DFMT_A16B16G16R16F)?;
        let total = device.create_render_target_texture(width, height, D3DFMT_A16B16G16R16F)?;
        Ok(Self {
            deficit_surface: deficit.surface_level(0)?,
            deficit,
            total_surface: total.surface_level(0)?,
            total,
            width,
            height,
            initialized: Cell::new(false),
            previous_coverage: Cell::new(None),
        })
    }

    /// Mark persistent accumulation contents unknown after an interrupted draw.
    pub(super) fn invalidate(&self) {
        self.initialized.set(false);
        self.previous_coverage.set(None);
    }
}

/// Clear both MRTs over the last successful batch footprint. The initial
/// full clear and scissored writes leave all other texels at zero, including
/// newly entered coverage. Interrupted draws invalidate both targets.
pub(super) fn prepare_local_light_accumulation(
    device: &Device9Ref<'_>,
    targets: &LocalLightConsumerTargets,
) -> Direct3DResult<()> {
    if !targets.initialized.get() {
        // Allocation and failed transactions both leave target contents unknown.
        device.clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)?;
        targets.initialized.set(true);
        return Ok(());
    }
    let Some(clear) = targets.previous_coverage.get() else {
        return Ok(());
    };
    device.clear_attachment_rect(
        &RECT {
            left: clear.left as i32,
            top: clear.top as i32,
            right: clear.right as i32,
            bottom: clear.bottom as i32,
        },
        D3DCLEAR_TARGET as u32,
        0,
        1.0,
        0,
    )
}

impl ContactConsumerTargets {
    /// Half-resolution contact march.
    ///
    /// Contact evidence is a short-ray visibility field filtered by a
    /// depth-tolerance gate before composition; halving both dimensions cuts
    /// the per-pixel ray march fourfold while the consumer's depth-key
    /// comparison keeps foreign samples rejected exactly as before. The
    /// consumer samples this target with a linear filter so the composition
    /// blends adjacent evidence instead of showing texel steps.
    pub(super) fn create(device: &Device9Ref<'_>, desc: &D3DSURFACE_DESC) -> Direct3DResult<Self> {
        let width = (desc.Width / 2).max(1);
        let height = (desc.Height / 2).max(1);
        let raw = device.create_render_target_texture(width, height, D3DFMT_G16R16F)?;
        Ok(Self {
            raw_surface: raw.surface_level(0)?,
            raw,
            width,
            height,
        })
    }
}
