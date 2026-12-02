//! Render-state capture and restoration for depth resolves and shadow draws.

use super::directx9::Device9Ref;
use super::directx9_abi::{D3DERR_NOTFOUND, Direct3DResult, direct3d_failure};
use windows::Win32::Foundation::{E_POINTER, RECT};
use windows::Win32::Graphics::Direct3D9::{
    D3DRENDERSTATETYPE, D3DRS_ADAPTIVETESS_Y, D3DRS_ALPHABLENDENABLE, D3DRS_ALPHAFUNC,
    D3DRS_ALPHAREF, D3DRS_ALPHATESTENABLE, D3DRS_BLENDOP, D3DRS_CLIPPLANEENABLE,
    D3DRS_COLORWRITEENABLE, D3DRS_COLORWRITEENABLE1, D3DRS_CULLMODE, D3DRS_DEPTHBIAS,
    D3DRS_DESTBLEND, D3DRS_FOGENABLE, D3DRS_MULTISAMPLEANTIALIAS, D3DRS_MULTISAMPLEMASK,
    D3DRS_POINTSIZE, D3DRS_SCISSORTESTENABLE, D3DRS_SLOPESCALEDEPTHBIAS, D3DRS_SRCBLEND,
    D3DRS_SRGBWRITEENABLE, D3DRS_STENCILENABLE, D3DRS_ZENABLE, D3DRS_ZFUNC, D3DRS_ZWRITEENABLE,
    D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV, D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER, D3DSAMP_MIPFILTER,
    D3DSAMP_SRGBTEXTURE, D3DSAMPLERSTATETYPE, D3DSTATEBLOCKTYPE, D3DTEXTURESTAGESTATETYPE,
    D3DTSS_ALPHAARG1, D3DTSS_ALPHAOP, D3DTSS_COLORARG1, D3DTSS_COLOROP, D3DVIEWPORT9,
    IDirect3DBaseTexture9, IDirect3DIndexBuffer9, IDirect3DPixelShader9, IDirect3DStateBlock9,
    IDirect3DVertexBuffer9, IDirect3DVertexDeclaration9, IDirect3DVertexShader9,
};

/// Owned snapshot of the exact D3D9 state changed by a RESZ marker draw.
pub struct ReszState9 {
    fvf: u32,
    declaration: Option<IDirect3DVertexDeclaration9>,
    texture0: Option<IDirect3DBaseTexture9>,
    vertex_shader: Option<IDirect3DVertexShader9>,
    pixel_shader: Option<IDirect3DPixelShader9>,
    stream0: Option<IDirect3DVertexBuffer9>,
    stream0_offset: u32,
    stream0_stride: u32,
    z_enable: u32,
    z_write: u32,
    color_write: u32,
    point_size: u32,
}

const SHADOW_RENDER_STATES: [D3DRENDERSTATETYPE; 22] = [
    D3DRS_ZENABLE,
    D3DRS_ZWRITEENABLE,
    D3DRS_ZFUNC,
    D3DRS_CULLMODE,
    D3DRS_ALPHABLENDENABLE,
    D3DRS_ALPHATESTENABLE,
    D3DRS_ALPHAREF,
    D3DRS_ALPHAFUNC,
    D3DRS_STENCILENABLE,
    D3DRS_COLORWRITEENABLE,
    D3DRS_COLORWRITEENABLE1,
    D3DRS_MULTISAMPLEANTIALIAS,
    D3DRS_MULTISAMPLEMASK,
    D3DRS_ADAPTIVETESS_Y,
    D3DRS_POINTSIZE,
    D3DRS_DEPTHBIAS,
    D3DRS_SLOPESCALEDEPTHBIAS,
    D3DRS_SCISSORTESTENABLE,
    D3DRS_SRGBWRITEENABLE,
    D3DRS_SRCBLEND,
    D3DRS_DESTBLEND,
    D3DRS_BLENDOP,
];

const SHADOW_SAMPLER_STATES: [D3DSAMPLERSTATETYPE; 6] = [
    D3DSAMP_ADDRESSU,
    D3DSAMP_ADDRESSV,
    D3DSAMP_MINFILTER,
    D3DSAMP_MAGFILTER,
    D3DSAMP_MIPFILTER,
    D3DSAMP_SRGBTEXTURE,
];

struct DrawStreamState9 {
    buffer: Option<IDirect3DVertexBuffer9>,
    offset: u32,
    stride: u32,
}

/// Owned snapshot of the bounded D3D9 state changed by OMV shadow rendering.
///
/// The const parameters are deliberately private behind the producer and
/// consumer wrappers below. They describe the exact prefixes of texture
/// stages, vertex streams, and shader constants mutated by those paths. This
/// avoids `D3DSBT_ALL`, whose driver-defined capture walks unrelated lights,
/// transforms, clip planes, and constants on every frame.
struct ShadowDrawState9<
    const TEXTURE_STAGES: usize,
    const SAMPLERS: usize,
    const STREAMS: usize,
    const VERTEX_CONSTANTS: usize,
    const PIXEL_CONSTANTS: usize,
> {
    fvf: u32,
    declaration: Option<IDirect3DVertexDeclaration9>,
    textures: [Option<IDirect3DBaseTexture9>; TEXTURE_STAGES],
    vertex_shader: Option<IDirect3DVertexShader9>,
    pixel_shader: Option<IDirect3DPixelShader9>,
    streams: [DrawStreamState9; STREAMS],
    indices: Option<IDirect3DIndexBuffer9>,
    viewport: D3DVIEWPORT9,
    scissor: RECT,
    render_states: [u32; SHADOW_RENDER_STATES.len()],
    sampler_states: [[u32; SHADOW_SAMPLER_STATES.len()]; SAMPLERS],
    vertex_constants: [[f32; 4]; VERTEX_CONSTANTS],
    pixel_constants: [[f32; 4]; PIXEL_CONSTANTS],
}

impl<
    const TEXTURE_STAGES: usize,
    const SAMPLERS: usize,
    const STREAMS: usize,
    const VERTEX_CONSTANTS: usize,
    const PIXEL_CONSTANTS: usize,
> ShadowDrawState9<TEXTURE_STAGES, SAMPLERS, STREAMS, VERTEX_CONSTANTS, PIXEL_CONSTANTS>
{
    fn capture(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        if TEXTURE_STAGES > 16
            || SAMPLERS > 16
            || STREAMS > 16
            || VERTEX_CONSTANTS > 256
            || PIXEL_CONSTANTS > 224
        {
            return Err(direct3d_failure());
        }

        let fvf = device.fvf()?;
        let declaration = optional_binding(unsafe { device.as_inner().GetVertexDeclaration() })?;
        let mut textures = std::array::from_fn(|_| None);
        for (stage, texture) in textures.iter_mut().enumerate() {
            *texture = optional_binding(unsafe { device.as_inner().GetTexture(stage as u32) })?;
        }
        let vertex_shader = optional_binding(unsafe { device.as_inner().GetVertexShader() })?;
        let pixel_shader = optional_binding(unsafe { device.as_inner().GetPixelShader() })?;
        let mut streams = std::array::from_fn(|_| DrawStreamState9 {
            buffer: None,
            offset: 0,
            stride: 0,
        });
        for (stream, snapshot) in streams.iter_mut().enumerate() {
            unsafe {
                device.as_inner().GetStreamSource(
                    stream as u32,
                    &mut snapshot.buffer,
                    &mut snapshot.offset,
                    &mut snapshot.stride,
                )?
            };
        }
        let indices = optional_binding(unsafe { device.as_inner().GetIndices() })?;
        let viewport = device.viewport()?;
        let mut scissor = RECT::default();
        unsafe { device.as_inner().GetScissorRect(&mut scissor)? };

        let mut render_states = [0; SHADOW_RENDER_STATES.len()];
        for (state, value) in SHADOW_RENDER_STATES
            .into_iter()
            .zip(render_states.iter_mut())
        {
            *value = device.render_state(state)?;
        }
        let mut sampler_states = [[0; SHADOW_SAMPLER_STATES.len()]; SAMPLERS];
        for (sampler, values) in sampler_states.iter_mut().enumerate() {
            for (state, value) in SHADOW_SAMPLER_STATES.into_iter().zip(values.iter_mut()) {
                *value = device.sampler_state(sampler as u32, state)?;
            }
        }
        let mut vertex_constants = [[0.0; 4]; VERTEX_CONSTANTS];
        if !vertex_constants.is_empty() {
            device.vertex_shader_constant_f(0, &mut vertex_constants)?;
        }
        let mut pixel_constants = [[0.0; 4]; PIXEL_CONSTANTS];
        if !pixel_constants.is_empty() {
            device.pixel_shader_constant_f(0, &mut pixel_constants)?;
        }

        Ok(Self {
            fvf,
            declaration,
            textures,
            vertex_shader,
            pixel_shader,
            streams,
            indices,
            viewport,
            scissor,
            render_states,
            sampler_states,
            vertex_constants,
            pixel_constants,
        })
    }

    fn restore(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let mut result = Ok(());
        for (state, value) in SHADOW_RENDER_STATES
            .into_iter()
            .zip(self.render_states.iter().copied())
        {
            keep_first_error(&mut result, device.set_render_state(state, value));
        }
        for (sampler, values) in self.sampler_states.iter().enumerate() {
            for (state, value) in SHADOW_SAMPLER_STATES
                .into_iter()
                .zip(values.iter().copied())
            {
                keep_first_error(
                    &mut result,
                    device.set_sampler_state(sampler as u32, state, value),
                );
            }
        }
        for (stage, texture) in self.textures.iter().enumerate() {
            keep_first_error(&mut result, unsafe {
                device.as_inner().SetTexture(stage as u32, texture.as_ref())
            });
        }
        if !self.vertex_constants.is_empty() {
            keep_first_error(
                &mut result,
                device.set_vertex_shader_constant_f(0, &self.vertex_constants),
            );
        }
        if !self.pixel_constants.is_empty() {
            keep_first_error(
                &mut result,
                device.set_pixel_shader_constant_f(0, &self.pixel_constants),
            );
        }
        keep_first_error(&mut result, unsafe {
            device
                .as_inner()
                .SetVertexShader(self.vertex_shader.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetPixelShader(self.pixel_shader.as_ref())
        });
        for (stream, snapshot) in self.streams.iter().enumerate() {
            keep_first_error(&mut result, unsafe {
                device.as_inner().SetStreamSource(
                    stream as u32,
                    snapshot.buffer.as_ref(),
                    snapshot.offset,
                    snapshot.stride,
                )
            });
        }
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetIndices(self.indices.as_ref())
        });
        // FVF and programmable-declaration bindings are mutually exclusive
        // device modes. SetVertexDeclaration after SetFVF would reproduce the
        // generated declaration but change GetFVF from its captured nonzero
        // value to zero. Select exactly one route from the captured FVF value;
        // zero is not a valid SetFVF input and identifies declaration mode.
        if self.fvf != 0 {
            keep_first_error(&mut result, device.set_fvf(self.fvf));
        } else {
            keep_first_error(&mut result, unsafe {
                device
                    .as_inner()
                    .SetVertexDeclaration(self.declaration.as_ref())
            });
        }
        keep_first_error(&mut result, device.set_viewport(&self.viewport));
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetScissorRect(&self.scissor)
        });
        result
    }
}

/// Call-local journal for one OMV screen-space transaction.
///
/// Covers the exact state OMV's screen passes mutate: shader bindings, FVF or
/// declaration mode, stream zero and its frequency, viewport/scissor, the 15
/// render states of the snapshot list, sampler states zero through eight, all
/// nine pixel texture bindings, and the four texture-stage states stage zero.
/// Constants are not journaled: every screen pass publishes its own constants
/// per draw and the engine rebinds its own before the next native draw. This
/// replaces the driver `D3DSBT_ALL` capture (which additionally walks
/// unrelated lights, transforms and constants; measured ~104 us per
/// capture+apply under DXVK versus ~4 us for the bounded families) with
/// a fixed set of device calls. Capture uses only call-local storage; query errors abort
/// capture and release partial COM ownership. Use on the serialized device
/// owner thread; restore after attachments because SetRenderTarget resets
/// viewport/scissor.
pub struct ScreenTransactionState9 {
    fvf: u32,
    declaration: Option<IDirect3DVertexDeclaration9>,
    vertex_shader: Option<IDirect3DVertexShader9>,
    pixel_shader: Option<IDirect3DPixelShader9>,
    stream: DrawStreamState9,
    frequency: u32,
    viewport: D3DVIEWPORT9,
    scissor: RECT,
    render_states: [u32; DEPTH_SNAPSHOT_RENDER_STATES.len()],
    sampler_states: [[u32; SHADOW_SAMPLER_STATES.len()]; 9],
    textures: [Option<IDirect3DBaseTexture9>; 9],
    texture_stage_states: [u32; 4],
}

const SCREEN_TEXTURE_STAGE_STATES: [D3DTEXTURESTAGESTATETYPE; 4] = [
    D3DTSS_COLOROP,
    D3DTSS_COLORARG1,
    D3DTSS_ALPHAOP,
    D3DTSS_ALPHAARG1,
];

impl ScreenTransactionState9 {
    /// Capture every state the following screen transaction may mutate.
    pub fn capture(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        let fvf = device.fvf()?;
        let declaration = optional_binding(unsafe { device.as_inner().GetVertexDeclaration() })?;
        let vertex_shader = optional_binding(unsafe { device.as_inner().GetVertexShader() })?;
        let pixel_shader = optional_binding(unsafe { device.as_inner().GetPixelShader() })?;
        let mut stream = DrawStreamState9 {
            buffer: None,
            offset: 0,
            stride: 0,
        };
        let mut frequency = 0;
        unsafe {
            device.as_inner().GetStreamSource(
                0,
                &mut stream.buffer,
                &mut stream.offset,
                &mut stream.stride,
            )?;
            device.as_inner().GetStreamSourceFreq(0, &mut frequency)?;
        }
        let viewport = device.viewport()?;
        let scissor = device.scissor_rect()?;
        let mut render_states = [0; DEPTH_SNAPSHOT_RENDER_STATES.len()];
        for (state, value) in DEPTH_SNAPSHOT_RENDER_STATES
            .into_iter()
            .zip(&mut render_states)
        {
            *value = device.render_state(state)?;
        }
        let mut sampler_states = [[0; SHADOW_SAMPLER_STATES.len()]; 9];
        for (stage, states) in sampler_states.iter_mut().enumerate() {
            for (state, value) in SHADOW_SAMPLER_STATES.into_iter().zip(states) {
                *value = device.sampler_state(stage as u32, state)?;
            }
        }
        let mut textures = std::array::from_fn(|_| None);
        for (stage, texture) in textures.iter_mut().enumerate() {
            *texture = optional_binding(unsafe { device.as_inner().GetTexture(stage as u32) })?;
        }
        let mut texture_stage_states = [0; SCREEN_TEXTURE_STAGE_STATES.len()];
        for (state, value) in SCREEN_TEXTURE_STAGE_STATES
            .into_iter()
            .zip(&mut texture_stage_states)
        {
            *value = device.texture_stage_state(0, state)?;
        }
        Ok(Self {
            fvf,
            declaration,
            vertex_shader,
            pixel_shader,
            stream,
            frequency,
            viewport,
            scissor,
            render_states,
            sampler_states,
            textures,
            texture_stage_states,
        })
    }

    /// Attempt all state restores, returning the first device error.
    /// The journal retains each COM binding until the caller drops it.
    pub fn restore(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let mut result = Ok(());
        for (state, value) in DEPTH_SNAPSHOT_RENDER_STATES
            .into_iter()
            .zip(self.render_states)
        {
            keep_first_error(&mut result, device.set_render_state(state, value));
        }
        for (stage, states) in self.sampler_states.iter().enumerate() {
            for (state, value) in SHADOW_SAMPLER_STATES
                .into_iter()
                .zip(states.iter().copied())
            {
                keep_first_error(
                    &mut result,
                    device.set_sampler_state(stage as u32, state, value),
                );
            }
        }
        for (stage, texture) in self.textures.iter().enumerate() {
            // An empty native slot can have been populated by any screen
            // pass. Restore null exactly as well as retained COM bindings.
            keep_first_error(&mut result, unsafe {
                device.as_inner().SetTexture(stage as u32, texture.as_ref())
            });
        }
        for (state, value) in SCREEN_TEXTURE_STAGE_STATES
            .into_iter()
            .zip(self.texture_stage_states)
        {
            keep_first_error(&mut result, device.set_texture_stage_state(0, state, value));
        }
        keep_first_error(&mut result, unsafe {
            device
                .as_inner()
                .SetVertexShader(self.vertex_shader.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetPixelShader(self.pixel_shader.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetStreamSource(
                0,
                self.stream.buffer.as_ref(),
                self.stream.offset,
                self.stream.stride,
            )
        });
        keep_first_error(
            &mut result,
            device.set_stream_source_frequency(0, self.frequency),
        );
        // FVF and explicit declaration are different modes; restoring both
        // would change GetFVF to zero on a previously fixed-function draw.
        if self.fvf != 0 {
            keep_first_error(&mut result, device.set_fvf(self.fvf));
        } else {
            keep_first_error(&mut result, unsafe {
                device
                    .as_inner()
                    .SetVertexDeclaration(self.declaration.as_ref())
            });
        }
        keep_first_error(&mut result, device.set_viewport(&self.viewport));
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetScissorRect(&self.scissor)
        });
        result
    }
}

/// Exact D3D9 state journal for OMV shadow-map generation.
///
/// It owns all 16 pixel texture bindings, sampler state for stages zero and
/// one, all vertex streams, VS constants `c0..c145`, PS constant `c0`, and the
/// fixed render-state set changed by directional, actor, and point-map
/// submission. Capture allocates nothing.
pub struct ShadowProducerState9(ShadowDrawState9<16, 2, 16, 146, 1>);

impl ShadowProducerState9 {
    /// Number of pixel texture/sampler stages owned by the producer journal.
    pub const TEXTURE_STAGE_COUNT: usize = 16;
    /// Number of pixel sampler-state stages owned by the producer journal.
    pub const SAMPLER_COUNT: usize = 2;
    /// Number of vertex streams owned by the producer journal.
    pub const STREAM_COUNT: usize = 16;
    /// Vertex constant rows captured from `c0`.
    pub const VERTEX_CONSTANT_COUNT: usize = 146;
    /// Pixel constant rows captured from `c0`.
    pub const PIXEL_CONSTANT_COUNT: usize = 1;

    /// Capture every D3D state slot that shadow-map generation may mutate.
    pub fn capture(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        ShadowDrawState9::capture(device).map(Self)
    }

    /// Restore the exact producer state while preserving owned COM bindings.
    pub fn restore(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        self.0.restore(device)
    }
}

/// Exact D3D9 state journal for OMV's fullscreen shadow consumer.
///
/// Only texture/sampler stages `0..12`, stream zero, PS constants `c0..c42`,
/// and the fixed draw-state set are captured. Stage twelve is the last cube
/// sampler in the twelve-light batch. This avoids unrelated device state.
pub struct ShadowConsumerState9(ShadowDrawState9<13, 13, 1, 0, 43>);

impl ShadowConsumerState9 {
    /// Number of pixel texture/sampler stages owned by the consumer journal.
    pub const TEXTURE_STAGE_COUNT: usize = 13;
    /// Number of pixel sampler-state stages owned by the consumer journal.
    pub const SAMPLER_COUNT: usize = 13;
    /// Number of vertex streams owned by the consumer journal.
    pub const STREAM_COUNT: usize = 1;
    /// Vertex constant rows captured from `c0`.
    pub const VERTEX_CONSTANT_COUNT: usize = 0;
    /// Pixel constant rows captured from `c0`.
    pub const PIXEL_CONSTANT_COUNT: usize = 43;

    /// Capture every D3D state slot that shadow composition may mutate.
    pub fn capture(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        ShadowDrawState9::capture(device).map(Self)
    }

    /// Restore the exact consumer state while preserving owned COM bindings.
    pub fn restore(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        self.0.restore(device)
    }
}

impl ReszState9 {
    fn capture(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        let mut fvf = 0;
        unsafe { device.as_inner().GetFVF(&mut fvf)? };
        let declaration = optional_binding(unsafe { device.as_inner().GetVertexDeclaration() })?;
        let texture0 = optional_binding(unsafe { device.as_inner().GetTexture(0) })?;
        let vertex_shader = optional_binding(unsafe { device.as_inner().GetVertexShader() })?;
        let pixel_shader = optional_binding(unsafe { device.as_inner().GetPixelShader() })?;
        let mut stream0 = None;
        let mut stream0_offset = 0;
        let mut stream0_stride = 0;
        unsafe {
            device.as_inner().GetStreamSource(
                0,
                &mut stream0,
                &mut stream0_offset,
                &mut stream0_stride,
            )?;
        }

        Ok(Self {
            fvf,
            declaration,
            texture0,
            vertex_shader,
            pixel_shader,
            stream0,
            stream0_offset,
            stream0_stride,
            z_enable: device.render_state(D3DRS_ZENABLE)?,
            z_write: device.render_state(D3DRS_ZWRITEENABLE)?,
            color_write: device.render_state(D3DRS_COLORWRITEENABLE)?,
            point_size: device.render_state(D3DRS_POINTSIZE)?,
        })
    }

    /// Restore render states before issuing the RESZ marker.
    pub fn restore_render_states(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let mut result = device.set_render_state(D3DRS_ZENABLE, self.z_enable);
        keep_first_error(
            &mut result,
            device.set_render_state(D3DRS_ZWRITEENABLE, self.z_write),
        );
        keep_first_error(
            &mut result,
            device.set_render_state(D3DRS_COLORWRITEENABLE, self.color_write),
        );
        result
    }

    /// Restore point size and every binding changed by the marker draw.
    pub fn restore_bindings(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let mut result = device.set_render_state(D3DRS_POINTSIZE, self.point_size);
        keep_first_error(&mut result, unsafe { device.as_inner().SetFVF(self.fvf) });
        keep_first_error(&mut result, unsafe {
            device
                .as_inner()
                .SetVertexDeclaration(self.declaration.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetTexture(0, self.texture0.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device
                .as_inner()
                .SetVertexShader(self.vertex_shader.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetPixelShader(self.pixel_shader.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetStreamSource(
                0,
                self.stream0.as_ref(),
                self.stream0_offset,
                self.stream0_stride,
            )
        });
        result
    }
}

fn optional_binding<T>(result: Direct3DResult<T>) -> Direct3DResult<Option<T>> {
    match result {
        Ok(binding) => Ok(Some(binding)),
        // The windows projection returns `Err(Error(HRESULT(0)))` when a COM
        // getter succeeds but its interface out-pointer is null. This is a
        // valid unbound D3D slot, not a failed device query. Preserve genuine
        // failing HRESULTs while accepting both projection and driver forms of
        // an absent optional binding.
        Err(err)
            if err.code().is_ok() || err.code() == E_POINTER || err.code() == D3DERR_NOTFOUND =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod optional_binding_tests {
    use super::{D3DERR_NOTFOUND, Direct3DResult, E_POINTER, optional_binding};
    use windows::Win32::Foundation::E_FAIL;
    use windows::core::{Error as WindowsError, HRESULT};

    #[test]
    fn every_documented_null_binding_result_is_absent_not_a_capture_failure() {
        for code in [HRESULT(0), HRESULT(1), E_POINTER, D3DERR_NOTFOUND] {
            let absent: Direct3DResult<u32> = Err(WindowsError::from_hresult(code));

            assert_eq!(
                optional_binding(absent).expect("a null COM out-pointer is an empty binding"),
                None,
                "optional binding HRESULT {code:?}"
            );
        }
    }

    #[test]
    fn genuine_binding_failure_remains_an_error() {
        let failure: Direct3DResult<u32> = Err(WindowsError::from_hresult(E_FAIL));

        assert!(optional_binding(failure).is_err());
    }
}

fn keep_first_error(result: &mut Direct3DResult<()>, next: Direct3DResult<()>) {
    if result.is_ok() && next.is_err() {
        *result = next;
    }
}

const DEPTH_SNAPSHOT_RENDER_STATES: [D3DRENDERSTATETYPE; 15] = [
    D3DRS_ZENABLE,
    D3DRS_ZWRITEENABLE,
    D3DRS_STENCILENABLE,
    D3DRS_ALPHATESTENABLE,
    D3DRS_ALPHABLENDENABLE,
    D3DRS_CULLMODE,
    D3DRS_SCISSORTESTENABLE,
    D3DRS_FOGENABLE,
    D3DRS_CLIPPLANEENABLE,
    D3DRS_SRGBWRITEENABLE,
    D3DRS_COLORWRITEENABLE,
    D3DRS_MULTISAMPLEANTIALIAS,
    D3DRS_MULTISAMPLEMASK,
    D3DRS_ADAPTIVETESS_Y,
    D3DRS_POINTSIZE,
];

/// Call-local journal for OMV's raw depth snapshot draw.
///
/// Owns shader/FVF/declaration bindings, stream zero and its frequency,
/// viewport/scissor, the 15 render states above, six sampler-zero states,
/// and all pixel/available vertex texture bindings cleared to avoid feedback.
/// The snapshot changes no constants, transforms, lights, index binding, other
/// streams or texture-stage state, so these are never captured or reapplied.
/// This avoids broad state-block work and releases retained native bindings
/// when the draw transaction ends instead of retaining them between frames.
/// Capture allocates no storage. Use on the serialized device owner thread;
/// restore after attachments because SetRenderTarget resets viewport/scissor.
pub struct DepthSnapshotState9 {
    fvf: u32,
    declaration: Option<IDirect3DVertexDeclaration9>,
    vertex_shader: Option<IDirect3DVertexShader9>,
    pixel_shader: Option<IDirect3DPixelShader9>,
    stream: DrawStreamState9,
    frequency: u32,
    viewport: D3DVIEWPORT9,
    scissor: RECT,
    render_states: [u32; DEPTH_SNAPSHOT_RENDER_STATES.len()],
    sampler_states: [u32; SHADOW_SAMPLER_STATES.len()],
    textures: [Option<IDirect3DBaseTexture9>; 20],
    vertex_textures: bool,
}

impl DepthSnapshotState9 {
    /// Capture every state mutated by the depth snapshot before any mutation.
    /// `vertex_textures` must match the device capability used by the draw.
    /// Query errors abort capture and release partial COM ownership.
    pub fn capture(device: &Device9Ref<'_>, vertex_textures: bool) -> Direct3DResult<Self> {
        let fvf = device.fvf()?;
        let declaration = optional_binding(unsafe { device.as_inner().GetVertexDeclaration() })?;
        let vertex_shader = optional_binding(unsafe { device.as_inner().GetVertexShader() })?;
        let pixel_shader = optional_binding(unsafe { device.as_inner().GetPixelShader() })?;
        let mut stream = DrawStreamState9 {
            buffer: None,
            offset: 0,
            stride: 0,
        };
        let mut frequency = 0;
        unsafe {
            device.as_inner().GetStreamSource(
                0,
                &mut stream.buffer,
                &mut stream.offset,
                &mut stream.stride,
            )?;
            device.as_inner().GetStreamSourceFreq(0, &mut frequency)?;
        }
        let viewport = device.viewport()?;
        let scissor = device.scissor_rect()?;
        let mut render_states = [0; DEPTH_SNAPSHOT_RENDER_STATES.len()];
        for (state, value) in DEPTH_SNAPSHOT_RENDER_STATES
            .into_iter()
            .zip(&mut render_states)
        {
            *value = device.render_state(state)?;
        }
        let mut sampler_states = [0; SHADOW_SAMPLER_STATES.len()];
        for (state, value) in SHADOW_SAMPLER_STATES.into_iter().zip(&mut sampler_states) {
            *value = device.sampler_state(0, state)?;
        }
        let mut textures = std::array::from_fn(|_| None);
        for (index, texture) in
            textures
                .iter_mut()
                .enumerate()
                .take(if vertex_textures { 20 } else { 16 })
        {
            let sampler = if index < 16 {
                index as u32
            } else {
                257 + (index - 16) as u32
            };
            *texture = optional_binding(unsafe { device.as_inner().GetTexture(sampler) })?;
        }
        Ok(Self {
            fvf,
            declaration,
            vertex_shader,
            pixel_shader,
            stream,
            frequency,
            viewport,
            scissor,
            render_states,
            sampler_states,
            textures,
            vertex_textures,
        })
    }

    /// Unbind only captured occupied pixel/vertex samplers before a target
    /// transition. Call on the same serialized device immediately after capture.
    /// Returns the executed unbind count; errors leave restoration to the
    /// caller's transaction, which must run even after partial failure.
    pub fn unbind_textures(&self, device: &Device9Ref<'_>) -> Direct3DResult<u32> {
        let mut count = 0;
        for (index, texture) in self
            .textures
            .iter()
            .enumerate()
            .take(if self.vertex_textures { 20 } else { 16 })
        {
            if texture.is_some() {
                let sampler = if index < 16 {
                    index as u32
                } else {
                    257 + (index - 16) as u32
                };
                device.clear_texture(sampler)?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// Attempt all state restores, returning the first device error.
    /// The journal retains each COM binding until the caller drops it.
    pub fn restore(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        let mut result = Ok(());
        for (state, value) in DEPTH_SNAPSHOT_RENDER_STATES
            .into_iter()
            .zip(self.render_states)
        {
            keep_first_error(&mut result, device.set_render_state(state, value));
        }
        for (state, value) in SHADOW_SAMPLER_STATES.into_iter().zip(self.sampler_states) {
            keep_first_error(&mut result, device.set_sampler_state(0, state, value));
        }
        for (index, texture) in self
            .textures
            .iter()
            .enumerate()
            .take(if self.vertex_textures { 20 } else { 16 })
        {
            let sampler = if index < 16 {
                index as u32
            } else {
                257 + (index - 16) as u32
            };
            // Only sampler zero is populated by the snapshot draw. It must
            // restore None as well; other empty bindings remain untouched.
            if index != 0 && texture.is_none() {
                continue;
            }
            keep_first_error(&mut result, unsafe {
                device.as_inner().SetTexture(sampler, texture.as_ref())
            });
        }
        keep_first_error(&mut result, unsafe {
            device
                .as_inner()
                .SetVertexShader(self.vertex_shader.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetPixelShader(self.pixel_shader.as_ref())
        });
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetStreamSource(
                0,
                self.stream.buffer.as_ref(),
                self.stream.offset,
                self.stream.stride,
            )
        });
        keep_first_error(
            &mut result,
            device.set_stream_source_frequency(0, self.frequency),
        );
        // FVF and explicit declaration are different modes; restoring both
        // would change GetFVF to zero on a previously fixed-function draw.
        if self.fvf != 0 {
            keep_first_error(&mut result, device.set_fvf(self.fvf));
        } else {
            keep_first_error(&mut result, unsafe {
                device
                    .as_inner()
                    .SetVertexDeclaration(self.declaration.as_ref())
            });
        }
        keep_first_error(&mut result, device.set_viewport(&self.viewport));
        keep_first_error(&mut result, unsafe {
            device.as_inner().SetScissorRect(&self.scissor)
        });
        result
    }
}

/// Owned `IDirect3DStateBlock9` reference.
#[derive(Clone, Debug)]
pub struct StateBlock9 {
    inner: IDirect3DStateBlock9,
}

// Safety: this wrapper only owns a COM reference. Callers must still obey the
// D3D device threading contract for actual resource use.
unsafe impl Send for StateBlock9 {}

impl StateBlock9 {
    fn new(inner: IDirect3DStateBlock9) -> Self {
        Self { inner }
    }

    /// Capture the current device state into this state block.
    pub fn capture(&self) -> Direct3DResult<()> {
        unsafe { self.inner.Capture() }
    }

    /// Apply the previously captured device state.
    pub fn apply(&self) -> Direct3DResult<()> {
        unsafe { self.inner.Apply() }
    }

    /// Return the wrapped Windows binding interface.
    pub fn as_inner(&self) -> &IDirect3DStateBlock9 {
        &self.inner
    }

    /// Consume the wrapper and return the owned Windows binding interface.
    pub fn into_inner(self) -> IDirect3DStateBlock9 {
        self.inner
    }
}

impl Device9Ref<'_> {
    /// Create a reusable D3D state block.
    pub fn create_state_block(&self, kind: D3DSTATEBLOCKTYPE) -> Direct3DResult<StateBlock9> {
        unsafe { self.as_inner().CreateStateBlock(kind).map(StateBlock9::new) }
    }

    /// Capture the bounded D3D9 state changed by a RESZ marker transaction.
    ///
    /// Unlike `D3DSBT_ALL`, this retains only the bindings and render states
    /// required by the documented RESZ point-draw sequence.
    pub fn capture_resz_state(&self) -> Direct3DResult<ReszState9> {
        ReszState9::capture(self)
    }
}
