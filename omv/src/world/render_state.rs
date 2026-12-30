//! Direct3D 9 state transactions shared by OMV screen-space pipelines.
//!
//! D3D9 all-state blocks do not capture render targets or the depth-stencil
//! attachment. OMV therefore snapshots those attachments separately and
//! restores them before applying the state block. That ordering is mandatory:
//! `SetRenderTarget` resets viewport and scissor state, so applying the state
//! block last makes the engine's raster state authoritative again.
//!
//! The module also owns the phase-color copy contract. The current phase copy
//! may be bound at both `s0` and fallback world-color sampler `s3`; every write
//! unbinds both aliases before `StretchRect` to avoid driver-dependent feedback
//! corruption.

use libpsycho::os::windows::directx9::{
    D3DFORMAT, D3DMULTISAMPLE_NONE, D3DPRIMITIVETYPE, D3DPT_TRIANGLESTRIP, D3DTEXF_NONE,
    Device9Ref, Direct3DResult, RECT, ScreenVertex, StateBlock9, Surface9, Texture9, VertexBuffer9,
};
use parking_lot::Mutex;

const MAX_D3D9_RENDER_TARGETS: u32 = 4;
const SCENE_COPY_SAMPLERS: [u32; 2] = [0, 3];

/// Capability-bounded render-target slots used by one D3D9 device.
///
/// D3D9 exposes at most four simultaneous targets. Keeping the normalized count
/// in the runtime avoids querying device capabilities in each render pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RenderTargetSlots {
    count: u32,
}

impl RenderTargetSlots {
    /// Query and normalize the render-target count for `device`.
    pub(crate) fn query(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        Ok(Self::from_reported_count(
            device.simultaneous_render_target_count()?,
        ))
    }

    /// Normalize an already queried D3D capability for repeated transactions.
    pub(crate) fn from_reported_count(count: u32) -> Self {
        Self {
            count: count.clamp(1, MAX_D3D9_RENDER_TARGETS),
        }
    }

    /// Unbind every supported auxiliary render target without touching RT0.
    pub(crate) fn clear_auxiliary(self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        for index in self.auxiliary_indices() {
            device.clear_render_target(index)?;
        }
        Ok(())
    }

    /// Detach attachments that can make a subsequent RT0 binding incompatible.
    pub(crate) fn prepare_target_change(self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        device.set_depth_stencil_surface(None)?;
        self.clear_auxiliary(device)
    }

    fn auxiliary_indices(self) -> std::ops::Range<u32> {
        1..self.count
    }
}

/// Snapshot of attachments omitted from a D3D9 `D3DSBT_ALL` state block.
pub(crate) struct RenderAttachments {
    targets: [Option<Surface9>; MAX_D3D9_RENDER_TARGETS as usize],
    depth: Option<Surface9>,
    slots: RenderTargetSlots,
    /// The captured depth attachment already satisfies D3D9's attachment rule
    /// for the transaction's target, so it stays bound throughout. Restore
    /// must then skip both the detach and the rebind: that binding pair is
    /// what splits the driver render pass around the transaction's draw.
    retain_depth: bool,
}

/// One successful immutable depth/target compatibility proof. The retained
/// surface prevents pointer reuse; the device-owned caller drops it on reset.
pub(crate) struct DepthCompatibility {
    surface: Surface9,
    width: u32,
    height: u32,
    format: D3DFORMAT,
}

impl RenderAttachments {
    /// Capture all render-target slots supported by the device and optional depth.
    pub(crate) fn capture(
        device: &Device9Ref<'_>,
        slots: RenderTargetSlots,
    ) -> Direct3DResult<Self> {
        let mut targets = std::array::from_fn(|_| None);
        targets[0] = Some(device.render_target(0)?);
        for index in slots.auxiliary_indices() {
            targets[index as usize] = device.optional_render_target(index)?;
        }
        Ok(Self {
            targets,
            depth: device.depth_stencil_surface()?,
            slots,
            retain_depth: false,
        })
    }

    /// Retain the captured depth when it already satisfies D3D9's rule for a
    /// render target of the given size and format: the depth must be at least
    /// as large as the target with the same multisample mode, and the driver
    /// must accept the target/depth format pairing. Every check is the same
    /// validation `SetRenderTarget` performs with depth bound; failing any
    /// check leaves retention off and the detach/rebind transaction intact.
    /// Call before the draw; [`Self::restore`] then leaves the depth binding
    /// untouched.
    pub(crate) fn retain_compatible_depth(
        &mut self,
        device: &Device9Ref<'_>,
        width: u32,
        height: u32,
        format: D3DFORMAT,
    ) {
        if self.retain_depth {
            return;
        }
        let Some(depth) = self.depth.as_ref().and_then(|depth| depth.desc().ok()) else {
            return;
        };
        if depth.MultiSampleType != D3DMULTISAMPLE_NONE
            || depth.Width < width
            || depth.Height < height
            || device
                .check_depth_stencil_match(format, depth.Format)
                .is_err()
        {
            return;
        }
        self.retain_depth = true;
    }

    /// Whether the depth attachment is retained for this transaction.
    pub(crate) fn depth_retained(&self) -> bool {
        self.retain_depth
    }

    /// Reuse a successful proof only for the same retained surface and exact
    /// target domain. A live attachment capture still runs every transaction.
    /// Returns whether a full driver validation was needed. Failed admission
    /// preserves the detach/rebind fallback and is never cached.
    pub(crate) fn retain_compatible_depth_cached(
        &mut self,
        device: &Device9Ref<'_>,
        width: u32,
        height: u32,
        format: D3DFORMAT,
        cache: &mut Option<DepthCompatibility>,
    ) -> bool {
        if cache.as_ref().is_some_and(|proof| {
            self.depth
                .as_ref()
                .is_some_and(|depth| depth.as_raw() == proof.surface.as_raw())
                && proof.width == width
                && proof.height == height
                && proof.format == format
        }) {
            self.retain_depth = true;
            return false;
        }
        self.retain_compatible_depth(device, width, height, format);
        *cache = if self.retain_depth {
            self.depth.as_ref().map(|surface| DepthCompatibility {
                surface: surface.clone(),
                width,
                height,
                format,
            })
        } else {
            None
        };
        true
    }

    /// Restore every captured attachment while preserving the first D3D failure.
    pub(crate) fn restore(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        // Depth and auxiliary targets can be incompatible with RT0's dimensions
        // or multisample mode. Detach them before changing RT0, then rebuild the
        // exact engine attachment set in dependency order. A retained depth was
        // never detached and already satisfies the new RT0, so both depth
        // calls are redundant driver traffic and render-pass splits.
        let mut result = if self.retain_depth {
            Ok(())
        } else {
            device.set_depth_stencil_surface(None)
        };
        for index in self.slots.auxiliary_indices() {
            keep_first_error(&mut result, device.clear_render_target(index));
        }
        if let Some(target0) = self.targets[0].as_ref() {
            keep_first_error(&mut result, device.set_render_target(0, target0));
        }
        for index in self.slots.auxiliary_indices() {
            keep_first_error(
                &mut result,
                restore_target(device, index, self.targets[index as usize].as_ref()),
            );
        }
        if !self.retain_depth {
            keep_first_error(
                &mut result,
                device.set_depth_stencil_surface(self.depth.as_ref()),
            );
        }
        result
    }
}

/// Finish a transaction whose caller owns a bounded state journal.
///
/// Attachment restoration still precedes draw-state restoration because
/// `SetRenderTarget` resets viewport and scissor state. `restore_state` must
/// restore every non-attachment D3D slot mutated by the transaction.
pub(crate) fn finish_exact_render_transaction(
    device: &Device9Ref<'_>,
    attachments: &RenderAttachments,
    mut draw_result: Direct3DResult<()>,
    restore_state: impl FnOnce() -> Direct3DResult<()>,
) -> Direct3DResult<()> {
    keep_first_error(&mut draw_result, attachments.restore(device));
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::StateApply, 1);
    let _span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::StateApply);
    keep_first_error(&mut draw_result, restore_state());
    draw_result
}

/// Capture one broad D3D state owner for a named OMV transaction.
///
/// The sampled attribution is compiled out of normal builds. Keeping capture
/// behind this function makes the one-capture budget auditable across world
/// and image-space owners.
pub(crate) fn capture_state_block(state_block: &StateBlock9) -> Direct3DResult<()> {
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::StateCapture, 1);
    let _span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::StateCapture);
    state_block.capture()
}

/// Capture one caller-defined bounded D3D state journal with attribution.
pub(crate) fn capture_exact_render_state<T>(
    capture: impl FnOnce() -> Direct3DResult<T>,
) -> Direct3DResult<T> {
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::StateCapture, 1);
    let _span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::StateCapture);
    capture()
}

/// Apply one captured D3D state owner after attachments are restored.
pub(crate) fn apply_state_block(state_block: &StateBlock9) -> Direct3DResult<()> {
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::StateApply, 1);
    let _span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::StateApply);
    state_block.apply()
}

/// Unbind one sampler texture through `clear_texture`, counting the call.
///
/// Every OMV sampler unbind routes through here so the performance
/// investigation can attribute per-frame clear work. The clear itself is
/// unchanged.
pub(crate) fn clear_sampler(device: &Device9Ref<'_>, sampler: u32) -> Direct3DResult<()> {
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::TargetClear, 1);
    device.clear_texture(sampler)
}

/// Copy a screen-color surface into a texture that will be sampled by OMV.
///
/// The phase copy participates in two shader ABIs: `s0` is the current effect
/// input and `s3` is the fallback world-color input. Both bindings must be
/// cleared before the texture's surface becomes a `StretchRect` destination.
/// `sampler3_texture` is rebound only after the write completes so downstream
/// loose shaders retain their world-color contract.
pub(crate) fn copy_scene_color_for_sampling(
    device: &Device9Ref<'_>,
    source: &Surface9,
    destination: &Surface9,
    sampler3_texture: &Texture9,
) -> Direct3DResult<()> {
    for sampler in SCENE_COPY_SAMPLERS {
        clear_sampler(device, sampler)?;
    }
    // Source and destination have identical phase dimensions, so NONE performs
    // an exact copy without requiring optional StretchRect filtering support.
    copy_exact_color_surface(device, source, destination)?;
    // s3 remains part of the public loose-shader ABI. Rebind only after the
    // destination is no longer writable so downstream shaders retain either
    // the captured world color or the documented current-color fallback.
    device.set_texture(3, sampler3_texture)
}

/// Copy an image between independently positioned rectangles without filtering.
/// Rectangle extents must agree. The caller owns the outer state transaction;
/// this removes phase-input aliases and restores the public s3 color binding.
pub(crate) fn copy_scene_color_region_for_sampling(
    device: &Device9Ref<'_>,
    source: &Surface9,
    source_rect: Option<&RECT>,
    destination: &Surface9,
    destination_rect: Option<&RECT>,
    sampler3_texture: &Texture9,
) -> Direct3DResult<()> {
    for sampler in SCENE_COPY_SAMPLERS {
        clear_sampler(device, sampler)?;
    }
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::ColorCopy, 1);
    let _span = crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::ColorCopy);
    device.stretch_rect(
        source,
        source_rect,
        destination,
        destination_rect,
        D3DTEXF_NONE,
    )?;
    device.set_texture(3, sampler3_texture)
}

/// Copy equal-description color surfaces without filtering or conversion.
///
/// Callers must have removed every sampler alias of `destination`. The helper
/// is the single attribution point for semantic world and phase color copies.
pub(crate) fn copy_exact_color_surface(
    device: &Device9Ref<'_>,
    source: &Surface9,
    destination: &Surface9,
) -> Direct3DResult<()> {
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::ColorCopy, 1);
    let _span = crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::ColorCopy);
    device.stretch_rect(source, None, destination, None, D3DTEXF_NONE)
}

/// Copy one equal-coordinate color region without filtering or conversion.
///
/// `region` applies to both surfaces, whose dimensions and format must match.
/// Callers must have removed every sampler alias of `destination`.
pub(crate) fn copy_exact_color_surface_region(
    device: &Device9Ref<'_>,
    source: &Surface9,
    destination: &Surface9,
    region: Option<&RECT>,
) -> Direct3DResult<()> {
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::ColorCopy, 1);
    let _span = crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::ColorCopy);
    device.stretch_rect(source, region, destination, region, D3DTEXF_NONE)
}

/// Capture the exact bounded state one OMV screen transaction mutates.
///
/// This replaces the driver `D3DSBT_ALL` capture with the
/// [`libpsycho::os::windows::directx9::ScreenTransactionState9`] journal:
/// same restoration contract, bounded device calls instead of the broad
/// driver-defined capture measured at ~104 us per capture+apply under DXVK.
/// Use on the serialized render thread only.
pub(crate) fn capture_screen_transaction(
    device: &Device9Ref<'_>,
) -> Direct3DResult<libpsycho::os::windows::directx9::ScreenTransactionState9> {
    crate::render_state::capture_exact_render_state(|| {
        libpsycho::os::windows::directx9::ScreenTransactionState9::capture(device)
    })
}

/// Finish a screen transaction: restore attachments first, then the journal,
/// because SetRenderTarget resets viewport and scissor state.
pub(crate) fn finish_screen_transaction(
    device: &Device9Ref<'_>,
    attachments: &RenderAttachments,
    draw_result: Direct3DResult<()>,
    state: &libpsycho::os::windows::directx9::ScreenTransactionState9,
) -> Direct3DResult<()> {
    let mut draw_result = draw_result;
    keep_first_error(&mut draw_result, attachments.restore(device));
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::StateApply, 1);
    let _span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::StateApply);
    keep_first_error(&mut draw_result, state.restore(device));
    draw_result
}

fn restore_target(
    device: &Device9Ref<'_>,
    index: u32,
    target: Option<&Surface9>,
) -> Direct3DResult<()> {
    match target {
        Some(target) => device.set_render_target(index, target),
        None => device.clear_render_target(index),
    }
}

/// Default-pool geometry is private to one device generation. Allocate the
/// slots on first draw and retire them together before Reset.
static FULLSCREEN_STREAM: Mutex<Option<FullscreenStream>> = Mutex::new(None);

const SCREEN_VERTEX_BYTES: usize = size_of::<ScreenVertex>();
const _: () = assert!(SCREEN_VERTEX_BYTES == 6 * size_of::<f32>());

// Keep the recurring fullscreen triangles and strips across resolution changes
// within a frame. Variable point-light batches use one separate growing buffer.
const FULLSCREEN_SHAPES: usize = 16;

struct FullscreenStream {
    device: usize,
    generation: u32,
    next: usize,
    slots: Box<[Option<ScreenGeometry>; FULLSCREEN_SHAPES + 1]>,
}

/// A private stream and its last successful upload, owned by the caller's
/// device resources. Drop before Reset and on device changes.
pub(crate) struct ScreenGeometry {
    buffer: VertexBuffer9,
    bytes: Box<[u8]>,
}

#[cfg(test)]
pub(crate) static VERTEX_UPLOADS: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

impl FullscreenStream {
    fn select(&mut self, vertices: &[ScreenVertex]) -> usize {
        let bytes = vertex_bytes(vertices);
        if bytes.len() > 4 * SCREEN_VERTEX_BYTES {
            return FULLSCREEN_SHAPES;
        }
        let shapes = &self.slots[..FULLSCREEN_SHAPES];
        if let Some(index) = shapes.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|geometry| geometry.bytes.starts_with(bytes))
        }) {
            return index;
        }
        let index = self.next;
        self.next = (index + 1) % FULLSCREEN_SHAPES;
        index
    }
}

/// Submit the current primitive range, reusing only identical vertex bytes.
/// Each draw still binds stream zero. The enclosing transaction restores it.
/// Contention or buffer creation failure falls back to one immediate draw.
///
/// # Safety
///
/// The FVF must accept ScreenVertex and the primitive range must fit vertices.
pub(crate) unsafe fn draw_fullscreen_vertices(
    device: &Device9Ref<'_>,
    vertices: &[ScreenVertex],
    primitive_type: D3DPRIMITIVETYPE,
    primitive_count: u32,
) -> Direct3DResult<()> {
    if let Some(mut owner) = FULLSCREEN_STREAM.try_lock() {
        let generation = crate::lifecycle::d3d_device_generation();
        let identity = device.as_raw() as usize;
        if owner
            .as_ref()
            .is_some_and(|s| s.device != identity || s.generation != generation)
        {
            *owner = None;
        }
        let stream = owner.get_or_insert_with(|| FullscreenStream {
            device: identity,
            generation,
            next: 0,
            slots: Box::new(std::array::from_fn(|_| None)),
        });
        let index = stream.select(vertices);
        return unsafe {
            draw_cached_vertices(
                &mut stream.slots[index],
                device,
                vertices,
                primitive_type,
                primitive_count,
            )
        };
    }
    unsafe { draw_immediate(device, vertices, primitive_type, primitive_count) }
}

fn vertex_bytes(vertices: &[ScreenVertex]) -> &[u8] {
    // SAFETY: ScreenVertex is six repr(C) floats with no padding.
    unsafe { std::slice::from_raw_parts(vertices.as_ptr().cast::<u8>(), size_of_val(vertices)) }
}

/// Bind and draw one geometry slot, replacing the upload only on a miss.
/// The caller owns stream restoration and the slot's device lifetime.
///
/// # Safety
///
/// The FVF must accept ScreenVertex and the primitive range must fit vertices.
pub(crate) unsafe fn draw_cached_vertices(
    slot: &mut Option<ScreenGeometry>,
    device: &Device9Ref<'_>,
    vertices: &[ScreenVertex],
    primitive_type: D3DPRIMITIVETYPE,
    primitive_count: u32,
) -> Direct3DResult<()> {
    let bytes = vertex_bytes(vertices);
    let mut upload = true;
    if slot.as_ref().is_none_or(|g| g.bytes.len() < bytes.len()) {
        *slot = device
            .create_dynamic_vertex_buffer(bytes.len() as u32, ScreenVertex::FVF)
            .ok()
            .map(|buffer| ScreenGeometry {
                buffer,
                bytes: bytes.into(),
            });
    } else if let Some(geometry) = slot {
        // A shorter batch only reads the prefix. Keep the CPU mirror of
        // the entire allocation exact even across shorter discard writes.
        upload = !geometry.bytes.starts_with(bytes);
        if upload {
            geometry.bytes[..bytes.len()].copy_from_slice(bytes);
        }
    }
    if let Some(geometry) = slot {
        let submission = (|| {
            if upload {
                #[cfg(test)]
                VERTEX_UPLOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                geometry.buffer.replace_discard(&geometry.bytes)?;
            }
            // SAFETY: the owning slot holds this buffer throughout the draw.
            unsafe {
                device.set_raw_stream_source(
                    0,
                    geometry.buffer.as_raw(),
                    0,
                    SCREEN_VERTEX_BYTES as u32,
                )?;
            }
            device.draw_primitive(primitive_type, 0, primitive_count)
        })();
        if submission.is_err() {
            // A failed upload invalidates the mirror as well as the handle.
            *slot = None;
        }
        return submission;
    }
    unsafe { draw_immediate(device, vertices, primitive_type, primitive_count) }
}

unsafe fn draw_immediate(
    device: &Device9Ref<'_>,
    vertices: &[ScreenVertex],
    primitive_type: D3DPRIMITIVETYPE,
    primitive_count: u32,
) -> Direct3DResult<()> {
    #[cfg(test)]
    VERTEX_UPLOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    unsafe { device.draw_primitive_up(primitive_type, primitive_count, vertices) }
}

/// Submit one fullscreen strip through the persistent stream.
///
/// `quad` is the exact four-vertex geometry the caller's shader expects, in
/// `ScreenVertex` layout. The stream source is rebound to this buffer for
/// the submission; the caller's state transaction restores the native
/// binding. Contentions fall back to the caller-owned single `UP` draw
/// instead of blocking.
///
/// # Safety
///
/// The FVF/declaration at submission time must accept `ScreenVertex`.
pub(crate) unsafe fn draw_fullscreen_quad(
    device: &Device9Ref<'_>,
    quad: &[ScreenVertex; 4],
) -> Direct3DResult<()> {
    unsafe { draw_fullscreen_vertices(device, quad, D3DPT_TRIANGLESTRIP, 2) }
}

/// Release the persistent fullscreen stream before a device reset.
pub(crate) fn release_fullscreen_stream() {
    if let Some(mut slot) = FULLSCREEN_STREAM.try_lock() {
        *slot = None;
    }
}

fn keep_first_error(result: &mut Direct3DResult<()>, next: Direct3DResult<()>) {
    if result.is_ok() && next.is_err() {
        *result = next;
    }
}

#[cfg(test)]
mod tests {
    use super::{RenderTargetSlots, SCENE_COPY_SAMPLERS, copy_scene_color_for_sampling};
    use libpsycho::os::windows::{
        directx9::{
            D3DCLEAR_TARGET, D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_A8R8G8B8, create_direct3d9,
        },
        winapi::get_desktop_window,
    };

    #[test]
    fn render_target_slots_are_bounded_to_the_d3d9_contract() {
        assert_eq!(RenderTargetSlots::from_reported_count(0).count, 1);
        assert_eq!(RenderTargetSlots::from_reported_count(1).count, 1);
        assert_eq!(RenderTargetSlots::from_reported_count(2).count, 2);
        assert_eq!(RenderTargetSlots::from_reported_count(4).count, 4);
        assert_eq!(RenderTargetSlots::from_reported_count(8).count, 4);
        assert_eq!(
            RenderTargetSlots::from_reported_count(1)
                .auxiliary_indices()
                .collect::<Vec<_>>(),
            []
        );
        assert_eq!(
            RenderTargetSlots::from_reported_count(4)
                .auxiliary_indices()
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
    }

    #[test]
    fn phase_copy_unbinds_primary_and_fallback_aliases() {
        fn alias_remains_after(unbound: &[u32]) -> bool {
            let mut aliases = [false; 4];
            aliases[0] = true;
            aliases[3] = true;
            for &sampler in unbound {
                aliases[sampler as usize] = false;
            }
            aliases.into_iter().any(|alias| alias)
        }

        // This negative control models the reported implementation: clearing
        // only s0 leaves the same destination texture live at fallback s3.
        assert!(alias_remains_after(&[0]));
        assert!(!alias_remains_after(&SCENE_COPY_SAMPLERS));
    }

    /// The phase copy is an exact copy between equal-description surfaces
    /// with both shader-visible aliases (s0, s3) unbound while the destination
    /// is writable, and the caller's world-color binding restored to s3
    /// afterwards. This executes the real helper on a device with hostile
    /// sampler bindings and verifies the copied pixels bit-exactly.
    #[test]
    fn phase_copy_uses_an_exact_unfiltered_stretch() {
        let window = get_desktop_window().unwrap();
        let owner = create_direct3d9()
            .unwrap()
            .create_windowed_device(window, 8, 8, D3DDEVTYPE_HAL)
            .or_else(|_| {
                create_direct3d9()
                    .unwrap()
                    .create_windowed_device(window, 8, 8, D3DDEVTYPE_NULLREF)
            })
            .unwrap();
        let device = owner.as_ref();

        let source_texture = device
            .create_render_target_texture(8, 8, D3DFMT_A8R8G8B8)
            .unwrap();
        let source = source_texture.surface_level(0).unwrap();
        let destination_texture = device
            .create_render_target_texture(8, 8, D3DFMT_A8R8G8B8)
            .unwrap();
        let destination = destination_texture.surface_level(0).unwrap();

        device.begin_scene().unwrap();
        // Distinct non-default color: a regression that clears or garbles the
        // destination instead of copying becomes observable.
        let source_color = 0xFF7F_3F1F;
        device.set_render_target(0, &source).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, source_color, 1.0, 0)
            .unwrap();
        device.set_render_target(0, &destination).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF000000, 1.0, 0)
            .unwrap();

        // Bind the destination at both shader-visible alias points so a
        // regression reading the destination while writing it becomes real
        // render-target feedback inside this transaction.
        device.set_texture(0, &destination_texture).unwrap();
        device.set_texture(3, &destination_texture).unwrap();
        assert!(device.texture_bound(0));
        assert!(device.texture_bound(3));

        let fallback = device
            .create_render_target_texture(8, 8, D3DFMT_A8R8G8B8)
            .unwrap();
        copy_scene_color_for_sampling(&device, &source, &destination, &fallback).unwrap();

        let readback = device
            .create_system_memory_surface(8, 8, D3DFMT_A8R8G8B8)
            .unwrap();
        device
            .copy_render_target_data(&destination, &readback)
            .unwrap();
        let expected = vec![
            [
                0x7F as f32 / 255.0,
                0x3F as f32 / 255.0,
                0x1F as f32 / 255.0,
                1.0
            ];
            64
        ];
        assert_eq!(
            readback.read_rgba8().unwrap(),
            expected,
            "phase copy did not reproduce the source pixels exactly"
        );
        for sampler in SCENE_COPY_SAMPLERS {
            if sampler == 3 {
                assert!(
                    device.texture_bound(sampler),
                    "s3 world-color fallback binding was not restored"
                );
                assert_eq!(
                    device.texture_raw(sampler),
                    Some(fallback.as_raw()),
                    "s3 must keep the caller's world-color binding"
                );
            } else {
                assert!(
                    !device.texture_bound(sampler),
                    "phase copy left sampler {sampler} aliasing the destination"
                );
            }
        }
        device.end_scene().unwrap();
    }

    #[test]
    fn missing_depth_surface_uses_the_documented_hresult() {
        let window = get_desktop_window().unwrap();
        let owner = create_direct3d9()
            .unwrap()
            .create_windowed_device(window, 8, 8, D3DDEVTYPE_HAL)
            .or_else(|_| {
                create_direct3d9()
                    .unwrap()
                    .create_windowed_device(window, 8, 8, D3DDEVTYPE_NULLREF)
            })
            .unwrap();
        let device = owner.as_ref();
        device.set_depth_stencil_surface(None).unwrap();
        // No bound depth-stencil surfaces as an observed Ok(None) on the
        // wrapper boundary; D3DERR_NOTFOUND only reaches the raw COM result.
        assert!(
            device.depth_stencil_surface().unwrap().is_none(),
            "an unbound depth-stencil surface must report absence"
        );
    }
}
