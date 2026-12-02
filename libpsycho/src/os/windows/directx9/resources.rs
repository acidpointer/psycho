//! COM resource ownership, mapped access, and texture uploads.

use super::directx9_abi::{
    D3DERR_NOTFOUND, D3DFMT_A16B16G16R16F, D3DFMT_X8R8G8B8, Direct3DResult, direct3d_failure,
};
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{NonNull, null, null_mut};
use windows::Win32::Foundation::{E_NOINTERFACE, E_POINTER};
use windows::Win32::Graphics::Direct3D9::{
    D3DCUBEMAP_FACES, D3DFMT_A8R8G8B8, D3DFMT_R32F, D3DLOCK_DISCARD, D3DLOCK_READONLY,
    D3DLOCKED_RECT, D3DPOOL_SYSTEMMEM, D3DRTYPE_TEXTURE, D3DSURFACE_DESC, IDirect3DBaseTexture9,
    IDirect3DCubeTexture9, IDirect3DDevice9, IDirect3DPixelShader9, IDirect3DSurface9,
    IDirect3DTexture9, IDirect3DVertexBuffer9, IDirect3DVertexDeclaration9, IDirect3DVertexShader9,
};
use windows::core::{Error as WindowsError, Interface, InterfaceRef};

/// Description of a borrowed raw two-dimensional D3D texture.
#[derive(Clone, Copy, Debug)]
pub struct RawTexture9Description {
    pub level_zero: D3DSURFACE_DESC,
    pub level_count: u32,
    pub device_identity: usize,
}

/// Inspect an engine-owned `IDirect3DBaseTexture9` without retaining it.
///
/// # Safety
///
/// `texture` must remain a live COM object for the duration of this call.
pub unsafe fn raw_texture_2d_description(
    texture: *mut c_void,
) -> Direct3DResult<RawTexture9Description> {
    let ptr = NonNull::new(texture).ok_or_else(|| WindowsError::from_hresult(E_POINTER))?;
    let base = unsafe { InterfaceRef::<IDirect3DBaseTexture9>::from_raw(ptr) };
    if unsafe { base.GetType() } != D3DRTYPE_TEXTURE {
        return Err(direct3d_failure());
    }
    let texture = unsafe { InterfaceRef::<IDirect3DTexture9>::from_raw(ptr) };
    let mut level_zero = D3DSURFACE_DESC::default();
    unsafe { texture.GetLevelDesc(0, &mut level_zero)? };
    let device = unsafe { texture.GetDevice()? };
    Ok(RawTexture9Description {
        level_zero,
        level_count: unsafe { texture.GetLevelCount() },
        device_identity: device.as_raw() as usize,
    })
}

/// Owned `IDirect3DSurface9` reference.
#[derive(Clone, Debug)]
pub struct Surface9 {
    inner: IDirect3DSurface9,
}

/// Owned dynamic vertex buffer for repeated small OMV submissions.
pub struct VertexBuffer9 {
    inner: IDirect3DVertexBuffer9,
}

// Safety: this wrapper only owns a COM reference. Callers must still obey the
// D3D device threading contract for actual resource use.
unsafe impl Send for VertexBuffer9 {}

impl VertexBuffer9 {
    pub(super) fn new(inner: IDirect3DVertexBuffer9) -> Self {
        Self { inner }
    }

    /// As-lifetime `IDirect3DVertexBuffer9*` for `SetStreamSource` interop.
    pub fn as_raw(&self) -> *mut c_void {
        self.inner.as_raw()
    }

    /// Replace the whole buffer with exactly `bytes` under a discard lock.
    ///
    /// `bytes.len()` must equal the buffer's creation size; the caller owns
    /// the upload on its render thread.
    pub fn replace_discard(&self, bytes: &[u8]) -> Direct3DResult<()> {
        let mut pointer = null_mut::<c_void>();
        unsafe {
            self.inner
                .Lock(0, 0, &mut pointer, D3DLOCK_DISCARD as u32)?
        };
        // SAFETY: the locked range covers the created buffer size and the
        // caller supplied exactly that many bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), pointer as *mut u8, bytes.len());
        }
        unsafe { self.inner.Unlock() }
    }
}

struct SurfaceLockGuard<'a> {
    surface: &'a IDirect3DSurface9,
    active: bool,
}

impl SurfaceLockGuard<'_> {
    fn unlock(mut self) -> Direct3DResult<()> {
        let result = unsafe { self.surface.UnlockRect() };
        self.active = false;
        result
    }
}

impl Drop for SurfaceLockGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = unsafe { self.surface.UnlockRect() };
        }
    }
}

// Safety: this wrapper only owns a COM reference. Callers must still obey the
// D3D device threading contract for actual resource use.
unsafe impl Send for Surface9 {}

impl Surface9 {
    pub(super) fn new(inner: IDirect3DSurface9) -> Self {
        Self { inner }
    }

    /// Return the wrapped Windows binding interface.
    pub fn as_inner(&self) -> &IDirect3DSurface9 {
        &self.inner
    }

    /// Return the raw `IDirect3DSurface9*` pointer.
    pub fn as_raw(&self) -> *mut c_void {
        self.inner.as_raw()
    }

    /// Consume the wrapper and return the owned Windows binding interface.
    pub fn into_inner(self) -> IDirect3DSurface9 {
        self.inner
    }

    /// Transfer this owned COM reference to a native owner, without releasing it.
    /// The recipient must eventually call Release exactly once.
    pub fn into_raw(self) -> *mut c_void {
        self.inner.into_raw()
    }

    /// Take ownership of one existing surface reference without adding a reference.
    ///
    /// # Safety
    /// `surface` must be a live IDirect3DSurface9 pointer whose owned reference
    /// is transferred exclusively to this wrapper. Null is rejected.
    pub unsafe fn from_owned_raw(surface: *mut c_void) -> Direct3DResult<Self> {
        if surface.is_null() {
            return Err(WindowsError::from_hresult(E_POINTER));
        }
        Ok(Self::new(unsafe { IDirect3DSurface9::from_raw(surface) }))
    }

    /// Return surface description.
    pub fn desc(&self) -> Direct3DResult<D3DSURFACE_DESC> {
        let mut desc = D3DSURFACE_DESC::default();
        unsafe { self.inner.GetDesc(&mut desc)? };
        Ok(desc)
    }

    /// Copy every pixel from a system-memory `R32F` surface.
    ///
    /// Row pitch is validated independently from logical width, and each float
    /// is read unaligned because D3D guarantees byte addressing rather than a
    /// Rust alignment contract. Other formats or non-system-memory surfaces
    /// are rejected.
    pub fn read_r32f(&self) -> Direct3DResult<Vec<f32>> {
        let desc = self.desc()?;
        if desc.Format != D3DFMT_R32F || desc.Pool != D3DPOOL_SYSTEMMEM {
            return Err(direct3d_failure());
        }
        let row_bytes = usize::try_from(desc.Width)
            .ok()
            .and_then(|width| width.checked_mul(size_of::<f32>()))
            .ok_or_else(direct3d_failure)?;
        let pixel_count = usize::try_from(desc.Width)
            .ok()
            .and_then(|width| {
                usize::try_from(desc.Height)
                    .ok()
                    .and_then(|height| width.checked_mul(height))
            })
            .ok_or_else(direct3d_failure)?;
        let mut locked = D3DLOCKED_RECT::default();
        unsafe {
            self.inner
                .LockRect(&mut locked, null(), D3DLOCK_READONLY as u32)?;
        }
        let guard = SurfaceLockGuard {
            surface: &self.inner,
            active: true,
        };
        let pitch = usize::try_from(locked.Pitch).map_err(|_| direct3d_failure())?;
        let addressed_bytes = usize::try_from(desc.Height)
            .ok()
            .and_then(|height| height.checked_sub(1))
            .and_then(|last_row| last_row.checked_mul(pitch))
            .and_then(|last_offset| last_offset.checked_add(row_bytes));
        if locked.pBits.is_null()
            || pitch < row_bytes
            || addressed_bytes.is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return Err(direct3d_failure());
        }
        let mut pixels = Vec::with_capacity(pixel_count);
        let base = locked.pBits.cast::<u8>();
        for row in 0..desc.Height as usize {
            let row = unsafe { base.add(row * pitch) };
            for column in 0..desc.Width as usize {
                pixels.push(unsafe {
                    row.add(column * size_of::<f32>())
                        .cast::<f32>()
                        .read_unaligned()
                });
            }
        }
        guard.unlock()?;
        Ok(pixels)
    }

    /// Copy every pixel from a system-memory `A16B16G16R16F` surface.
    ///
    /// Components are returned in logical RGBA order. Row pitch and format are
    /// validated exactly as for [`Self::read_r32f`]; this is a synchronized
    /// diagnostic/readback operation and must not be used in a render hot path.
    pub fn read_rgba16f(&self) -> Direct3DResult<Vec<[f32; 4]>> {
        let desc = self.desc()?;
        if desc.Format != D3DFMT_A16B16G16R16F || desc.Pool != D3DPOOL_SYSTEMMEM {
            return Err(direct3d_failure());
        }
        let pixel_bytes = size_of::<u16>() * 4;
        let row_bytes = usize::try_from(desc.Width)
            .ok()
            .and_then(|width| width.checked_mul(pixel_bytes))
            .ok_or_else(direct3d_failure)?;
        let pixel_count = usize::try_from(desc.Width)
            .ok()
            .and_then(|width| {
                usize::try_from(desc.Height)
                    .ok()
                    .and_then(|height| width.checked_mul(height))
            })
            .ok_or_else(direct3d_failure)?;
        let mut locked = D3DLOCKED_RECT::default();
        unsafe {
            self.inner
                .LockRect(&mut locked, null(), D3DLOCK_READONLY as u32)?;
        }
        let guard = SurfaceLockGuard {
            surface: &self.inner,
            active: true,
        };
        let pitch = usize::try_from(locked.Pitch).map_err(|_| direct3d_failure())?;
        let addressed_bytes = usize::try_from(desc.Height)
            .ok()
            .and_then(|height| height.checked_sub(1))
            .and_then(|last_row| last_row.checked_mul(pitch))
            .and_then(|last_offset| last_offset.checked_add(row_bytes));
        if locked.pBits.is_null()
            || pitch < row_bytes
            || addressed_bytes.is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return Err(direct3d_failure());
        }
        let mut pixels = Vec::with_capacity(pixel_count);
        let base = locked.pBits.cast::<u8>();
        for row in 0..desc.Height as usize {
            let row = unsafe { base.add(row * pitch) };
            for column in 0..desc.Width as usize {
                let pixel = unsafe { row.add(column * pixel_bytes) };
                pixels.push(std::array::from_fn(|component| {
                    let bits = unsafe {
                        pixel
                            .add(component * size_of::<u16>())
                            .cast::<u16>()
                            .read_unaligned()
                    };
                    decode_binary16(bits)
                }));
            }
        }
        guard.unlock()?;
        Ok(pixels)
    }

    /// Copy every pixel from a system-memory `A8R8G8B8` or `X8R8G8B8` surface.
    ///
    /// Components are returned in logical RGBA order normalized to `0..1`.
    /// The unused X channel is reported as opaque. This synchronized helper is
    /// intended for exact behavior-test readback, never a render hot path.
    pub fn read_rgba8(&self) -> Direct3DResult<Vec<[f32; 4]>> {
        let desc = self.desc()?;
        if !matches!(desc.Format, D3DFMT_A8R8G8B8 | D3DFMT_X8R8G8B8)
            || desc.Pool != D3DPOOL_SYSTEMMEM
        {
            return Err(direct3d_failure());
        }
        let pixel_bytes = size_of::<u32>();
        let row_bytes = usize::try_from(desc.Width)
            .ok()
            .and_then(|width| width.checked_mul(pixel_bytes))
            .ok_or_else(direct3d_failure)?;
        let pixel_count = usize::try_from(desc.Width)
            .ok()
            .and_then(|width| {
                usize::try_from(desc.Height)
                    .ok()
                    .and_then(|height| width.checked_mul(height))
            })
            .ok_or_else(direct3d_failure)?;
        let mut locked = D3DLOCKED_RECT::default();
        unsafe {
            self.inner
                .LockRect(&mut locked, null(), D3DLOCK_READONLY as u32)?;
        }
        let guard = SurfaceLockGuard {
            surface: &self.inner,
            active: true,
        };
        let pitch = usize::try_from(locked.Pitch).map_err(|_| direct3d_failure())?;
        let addressed_bytes = usize::try_from(desc.Height)
            .ok()
            .and_then(|height| height.checked_sub(1))
            .and_then(|last_row| last_row.checked_mul(pitch))
            .and_then(|last_offset| last_offset.checked_add(row_bytes));
        if locked.pBits.is_null()
            || pitch < row_bytes
            || addressed_bytes.is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return Err(direct3d_failure());
        }
        let has_alpha = desc.Format == D3DFMT_A8R8G8B8;
        let mut pixels = Vec::with_capacity(pixel_count);
        let base = locked.pBits.cast::<u8>();
        for row in 0..desc.Height as usize {
            let row = unsafe { base.add(row * pitch) };
            for column in 0..desc.Width as usize {
                let pixel = unsafe { row.add(column * pixel_bytes) };
                let blue = (unsafe { pixel.read() }) as f32 / 255.0;
                let green = (unsafe { pixel.add(1).read() }) as f32 / 255.0;
                let red = (unsafe { pixel.add(2).read() }) as f32 / 255.0;
                let alpha = if has_alpha {
                    (unsafe { pixel.add(3).read() }) as f32 / 255.0
                } else {
                    1.0
                };
                pixels.push([red, green, blue, alpha]);
            }
        }
        guard.unlock()?;
        Ok(pixels)
    }

    /// Read a description from a borrowed raw `IDirect3DSurface9`.
    ///
    /// # Safety
    ///
    /// `surface` must be a live `IDirect3DSurface9*` for the duration of the call.
    /// This does not call `AddRef`; it is for engine-owned surfaces.
    pub unsafe fn raw_desc(surface: *mut c_void) -> Direct3DResult<D3DSURFACE_DESC> {
        let ptr = NonNull::new(surface).ok_or_else(|| WindowsError::from_hresult(E_POINTER))?;
        let surface = unsafe { InterfaceRef::<IDirect3DSurface9>::from_raw(ptr) };
        let mut desc = D3DSURFACE_DESC::default();
        unsafe { surface.GetDesc(&mut desc)? };
        Ok(desc)
    }

    /// Retain an engine-owned raw surface as an owned COM reference.
    ///
    /// # Safety
    ///
    /// `surface` must be a live `IDirect3DSurface9*`.
    pub unsafe fn retain_raw(surface: *mut c_void) -> Direct3DResult<Self> {
        let ptr = NonNull::new(surface).ok_or_else(|| WindowsError::from_hresult(E_POINTER))?;
        let surface = unsafe { InterfaceRef::<IDirect3DSurface9>::from_raw(ptr) };
        surface.cast::<IDirect3DSurface9>().map(Self::new)
    }

    /// Return the owning texture when this surface is a texture level.
    pub fn texture_container(&self) -> Direct3DResult<Option<Texture9>> {
        let mut container = null_mut();
        match unsafe {
            self.inner
                .GetContainer(&IDirect3DTexture9::IID, &mut container)
        } {
            Ok(()) if container.is_null() => Ok(None),
            Ok(()) => {
                let texture = unsafe { IDirect3DTexture9::from_raw(container) };
                Texture9::new(texture).map(Some)
            }
            Err(err) if err.code() == D3DERR_NOTFOUND || err.code() == E_NOINTERFACE => Ok(None),
            Err(err) => Err(err),
        }
    }
}

fn decode_binary16(bits: u16) -> f32 {
    let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
    let exponent = (bits >> 10) & 0x1f;
    let significand = bits & 0x03ff;
    match exponent {
        0 if significand == 0 => sign * 0.0,
        0 => sign * (significand as f32 / 1024.0) * 2.0f32.powi(-14),
        0x1f if significand == 0 => sign * f32::INFINITY,
        0x1f => f32::NAN,
        _ => sign * (1.0 + significand as f32 / 1024.0) * 2.0f32.powi(exponent as i32 - 15),
    }
}

/// Owned type-erased D3D9 texture reference accepted by `SetTexture`.
#[derive(Clone, Debug)]
pub struct BaseTexture9 {
    inner: IDirect3DBaseTexture9,
}

// Safety: this wrapper only owns a COM reference. Actual resource access must
// still remain on the host renderer's serialized D3D thread.
unsafe impl Send for BaseTexture9 {}

impl BaseTexture9 {
    /// Return the borrowed raw base-texture pointer without transferring ownership.
    pub fn as_raw(&self) -> *mut c_void {
        self.inner.as_raw()
    }
}

/// Owned `IDirect3DCubeTexture9` reference with a cached sampler interface.
#[derive(Clone, Debug)]
pub struct CubeTexture9 {
    inner: IDirect3DCubeTexture9,
    base: IDirect3DBaseTexture9,
}

// Safety: this wrapper only owns COM references. Actual resource access must
// still remain on the host renderer's serialized D3D thread.
unsafe impl Send for CubeTexture9 {}

impl CubeTexture9 {
    pub(super) fn new(inner: IDirect3DCubeTexture9) -> Direct3DResult<Self> {
        let base = inner.cast::<IDirect3DBaseTexture9>()?;
        Ok(Self { inner, base })
    }

    /// Return the wrapped cube-texture interface.
    pub fn as_inner(&self) -> &IDirect3DCubeTexture9 {
        &self.inner
    }

    /// Return the cached base-texture interface accepted by `SetTexture`.
    pub fn as_base_texture(&self) -> &IDirect3DBaseTexture9 {
        &self.base
    }

    pub(super) fn bind(&self, device: &IDirect3DDevice9, stage: u32) -> Direct3DResult<()> {
        unsafe { device.SetTexture(stage, &self.base) }
    }

    /// Return the cached base-texture pointer without transferring ownership.
    pub fn as_raw_base_texture(&self) -> *mut c_void {
        self.base.as_raw()
    }

    /// Retain a type-erased sampler reference to this cube texture.
    pub fn retain_base_texture(&self) -> BaseTexture9 {
        BaseTexture9 {
            inner: self.base.clone(),
        }
    }

    /// Acquire one owned render-target surface for `face` and mip `level`.
    pub fn surface(&self, face: D3DCUBEMAP_FACES, level: u32) -> Direct3DResult<Surface9> {
        unsafe { self.inner.GetCubeMapSurface(face, level).map(Surface9::new) }
    }
}

/// Owned `IDirect3DTexture9` reference.
#[derive(Clone, Debug)]
pub struct Texture9 {
    inner: IDirect3DTexture9,
    base: IDirect3DBaseTexture9,
}

// Safety: this wrapper only owns COM references. Callers must still obey the
// D3D device threading contract for actual resource use.
unsafe impl Send for Texture9 {}

impl Texture9 {
    pub(super) fn new(inner: IDirect3DTexture9) -> Direct3DResult<Self> {
        let base = inner.cast::<IDirect3DBaseTexture9>()?;
        Ok(Self { inner, base })
    }

    /// Adopt one owned `IDirect3DTexture9` reference returned through a raw out pointer.
    ///
    /// This is for COM APIs that transfer a successful result reference to the
    /// caller. Unlike [`Self::retain_raw`], it does not first retain the raw
    /// texture pointer. Construction obtains the wrapper's separate base-
    /// texture interface reference through `QueryInterface`; both owned
    /// references are released normally when the wrapper is dropped.
    ///
    /// # Safety
    ///
    /// `texture` must be a live `IDirect3DTexture9` pointer for which the
    /// caller owns one reference. The pointer must not be used to construct a
    /// second owner after this call succeeds.
    pub unsafe fn adopt_raw(texture: *mut c_void) -> Direct3DResult<Self> {
        let texture = NonNull::new(texture).ok_or_else(|| WindowsError::from_hresult(E_POINTER))?;
        let inner = unsafe { IDirect3DTexture9::from_raw(texture.as_ptr()) };
        Self::new(inner)
    }

    /// Retain an engine-owned raw texture as an owned COM reference.
    ///
    /// The returned wrapper calls `AddRef` through `QueryInterface`, so it may
    /// outlive the borrowed pointer used to create it. This is intended for
    /// validated renderer resources exposed by the host or another graphics
    /// provider.
    ///
    /// # Safety
    ///
    /// `texture` must point to a live `IDirect3DBaseTexture9` whose concrete
    /// resource is a two-dimensional `IDirect3DTexture9`. This accepts the
    /// base-interface pointer commonly stored by game renderers.
    pub unsafe fn retain_raw(texture: *mut c_void) -> Direct3DResult<Self> {
        let ptr = NonNull::new(texture).ok_or_else(|| WindowsError::from_hresult(E_POINTER))?;
        let borrowed = unsafe { InterfaceRef::<IDirect3DBaseTexture9>::from_raw(ptr) };
        borrowed.cast::<IDirect3DTexture9>().and_then(Self::new)
    }

    /// Return the wrapped Windows binding interface.
    pub fn as_inner(&self) -> &IDirect3DTexture9 {
        &self.inner
    }

    /// Return the cached base texture interface used by `SetTexture`.
    pub fn as_base_texture(&self) -> &IDirect3DBaseTexture9 {
        &self.base
    }

    /// Return the underlying `IDirect3DTexture9` resource pointer.
    pub fn as_raw(&self) -> *mut c_void {
        self.inner.as_raw()
    }

    /// Return the cached base texture raw pointer.
    pub fn as_raw_base_texture(&self) -> *mut c_void {
        self.base.as_raw()
    }

    /// Retain a type-erased sampler reference to this two-dimensional texture.
    pub fn retain_base_texture(&self) -> BaseTexture9 {
        BaseTexture9 {
            inner: self.base.clone(),
        }
    }

    /// Consume the wrapper and return the owned Windows binding interface.
    pub fn into_inner(self) -> IDirect3DTexture9 {
        self.inner
    }

    /// Return the number of mip levels.
    pub fn level_count(&self) -> u32 {
        unsafe { self.inner.GetLevelCount() }
    }

    /// Get a surface level. The returned wrapper owns that COM reference.
    pub fn surface_level(&self, level: u32) -> Direct3DResult<Surface9> {
        unsafe { self.inner.GetSurfaceLevel(level).map(Surface9::new) }
    }

    /// Write a tightly packed ARGB image into a matching lockable level-0 texture.
    pub fn write_level0_argb(&self, width: u32, height: u32, pixels: &[u32]) -> Direct3DResult<()> {
        let desc = self.surface_level(0)?.desc()?;
        let pixel_count = width
            .checked_mul(height)
            .and_then(|count| usize::try_from(count).ok())
            .ok_or_else(direct3d_failure)?;
        if desc.Width != width
            || desc.Height != height
            || desc.Format != D3DFMT_A8R8G8B8
            || width == 0
            || height == 0
            || pixels.len() != pixel_count
        {
            return Err(direct3d_failure());
        }
        let row_bytes = usize::try_from(width)
            .ok()
            .and_then(|width| width.checked_mul(size_of::<u32>()))
            .ok_or_else(direct3d_failure)?;

        let mut locked = D3DLOCKED_RECT::default();
        unsafe { self.inner.LockRect(0, &mut locked, null(), 0)? };
        let copy_result = (|| {
            let pitch = usize::try_from(locked.Pitch).map_err(|_| direct3d_failure())?;
            if locked.pBits.is_null() || pitch < row_bytes {
                return Err(direct3d_failure());
            }
            let row_count = height as usize;
            let _destination_span = row_count
                .checked_sub(1)
                .and_then(|last_row| last_row.checked_mul(pitch))
                .and_then(|offset| offset.checked_add(row_bytes))
                .ok_or_else(direct3d_failure)?;
            for (row, source) in pixels.chunks_exact(width as usize).enumerate() {
                let destination_offset = row.checked_mul(pitch).ok_or_else(direct3d_failure)?;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        source.as_ptr().cast::<u8>(),
                        locked.pBits.cast::<u8>().add(destination_offset),
                        row_bytes,
                    );
                }
            }
            Ok(())
        })();
        let unlock_result = unsafe { self.inner.UnlockRect(0) };
        copy_result?;
        unlock_result
    }

    /// Write one ARGB texel into a lockable 1x1 level-0 texture.
    pub fn write_level0_argb_pixel(&self, pixel: u32) -> Direct3DResult<()> {
        self.write_level0_argb(1, 1, &[pixel])
    }
}

/// Owned one-level dynamic RGBA32F texture with query-free discard uploads.
///
/// This wrapper is intentionally narrower than [`Texture9`]. It can only be
/// constructed by [`Device9Ref::create_dynamic_rgba32f_texture`], which fixes
/// its format, usage, pool, mip count, and dimensions. That construction
/// contract makes [`Self::write_discard`] safe without a per-write descriptor
/// query on the render thread.
#[derive(Clone, Debug)]
pub struct DynamicRgba32fTexture9 {
    texture: Texture9,
    width: u32,
    height: u32,
}

impl DynamicRgba32fTexture9 {
    pub(super) fn new(texture: Texture9, width: u32, height: u32) -> Self {
        Self {
            texture,
            width,
            height,
        }
    }

    /// Borrow the underlying texture for a D3D sampler binding.
    pub fn texture(&self) -> &Texture9 {
        &self.texture
    }

    /// Replace level zero with one tightly packed RGBA32F payload.
    ///
    /// `D3DLOCK_DISCARD` allows the driver to rename storage instead of
    /// waiting for prior draws that still consume the previous payload. The
    /// input must contain exactly `width * height` texels from construction.
    pub fn write_discard(&self, pixels: &[[f32; 4]]) -> Direct3DResult<()> {
        let pixel_count = self
            .width
            .checked_mul(self.height)
            .and_then(|count| usize::try_from(count).ok())
            .ok_or_else(direct3d_failure)?;
        if pixels.len() != pixel_count {
            return Err(direct3d_failure());
        }
        let row_bytes = usize::try_from(self.width)
            .ok()
            .and_then(|width| width.checked_mul(size_of::<[f32; 4]>()))
            .ok_or_else(direct3d_failure)?;

        let mut locked = D3DLOCKED_RECT::default();
        unsafe {
            self.texture
                .inner
                .LockRect(0, &mut locked, null(), D3DLOCK_DISCARD as u32)?
        };
        let copy_result = (|| {
            let pitch = usize::try_from(locked.Pitch).map_err(|_| direct3d_failure())?;
            if locked.pBits.is_null() || pitch < row_bytes {
                return Err(direct3d_failure());
            }
            let _destination_span = (self.height as usize)
                .checked_sub(1)
                .and_then(|last_row| last_row.checked_mul(pitch))
                .and_then(|offset| offset.checked_add(row_bytes))
                .ok_or_else(direct3d_failure)?;
            for (row, source) in pixels.chunks_exact(self.width as usize).enumerate() {
                let destination_offset = row.checked_mul(pitch).ok_or_else(direct3d_failure)?;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        source.as_ptr().cast::<u8>(),
                        locked.pBits.cast::<u8>().add(destination_offset),
                        row_bytes,
                    );
                }
            }
            Ok(())
        })();
        let unlock_result = unsafe { self.texture.inner.UnlockRect(0) };
        copy_result?;
        unlock_result
    }
}

/// Owned `IDirect3DPixelShader9` reference.
#[derive(Clone, Debug)]
pub struct PixelShader9 {
    inner: IDirect3DPixelShader9,
}

// Safety: this wrapper only owns a COM reference. Callers must still obey the
// D3D device threading contract for actual resource use.
unsafe impl Send for PixelShader9 {}

impl PixelShader9 {
    pub(super) fn new(inner: IDirect3DPixelShader9) -> Self {
        Self { inner }
    }

    /// Retain a live host pixel shader through QueryInterface/AddRef.
    ///
    /// # Safety
    /// `shader` must be a live IDirect3DPixelShader9 on its device's permitted
    /// thread. The returned owner releases only the added reference.
    pub unsafe fn retain_raw(shader: *mut c_void) -> Direct3DResult<Self> {
        let ptr = NonNull::new(shader).ok_or_else(|| WindowsError::from_hresult(E_POINTER))?;
        let borrowed = unsafe { InterfaceRef::<IDirect3DPixelShader9>::from_raw(ptr) };
        borrowed.cast::<IDirect3DPixelShader9>().map(Self::new)
    }

    /// Read this shader's original DWORD bytecode during resource preparation.
    ///
    /// Allocates once; never call from a draw callback. Rejects empty,
    /// unaligned, oversized or inconsistently sized driver responses.
    pub fn function(&self) -> Direct3DResult<Vec<u32>> {
        let mut bytes = 0;
        unsafe { self.inner.GetFunction(null_mut(), &mut bytes)? };
        // Shader model 2/3 programs fit well below this defensive read bound.
        if bytes == 0 || bytes % 4 != 0 || bytes > 1024 * 1024 {
            return Err(direct3d_failure());
        }
        let mut code = vec![0; bytes as usize / 4];
        let mut actual = bytes;
        unsafe {
            self.inner
                .GetFunction(code.as_mut_ptr().cast(), &mut actual)?
        };
        if actual != bytes {
            return Err(direct3d_failure());
        }
        Ok(code)
    }

    /// Return the wrapped Windows binding interface.
    pub fn as_inner(&self) -> &IDirect3DPixelShader9 {
        &self.inner
    }

    /// Return the raw `IDirect3DPixelShader9*` pointer.
    pub fn as_raw(&self) -> *mut c_void {
        self.inner.as_raw()
    }

    /// Consume the wrapper and return the owned Windows binding interface.
    pub fn into_inner(self) -> IDirect3DPixelShader9 {
        self.inner
    }
}

/// Owned programmable vertex declaration, released when its last owner drops.
/// Creation and binding stay behind Device9Ref; native COM ownership is private.
#[derive(Clone, Debug)]
pub struct VertexDeclaration9 {
    inner: IDirect3DVertexDeclaration9,
}

impl VertexDeclaration9 {
    pub(super) fn new(inner: IDirect3DVertexDeclaration9) -> Self {
        Self { inner }
    }

    pub(super) fn bind(&self, device: &IDirect3DDevice9) -> Direct3DResult<()> {
        unsafe { device.SetVertexDeclaration(&self.inner) }
    }
}

/// Owned `IDirect3DVertexShader9` reference.
#[derive(Clone, Debug)]
pub struct VertexShader9 {
    inner: IDirect3DVertexShader9,
}

// Safety: this wrapper only owns a COM reference. Callers must still obey the
// D3D device threading contract for actual resource use.
unsafe impl Send for VertexShader9 {}

impl VertexShader9 {
    pub(super) fn new(inner: IDirect3DVertexShader9) -> Self {
        Self { inner }
    }

    /// Return the wrapped Windows binding interface.
    pub fn as_inner(&self) -> &IDirect3DVertexShader9 {
        &self.inner
    }

    /// Return the raw `IDirect3DVertexShader9*` pointer.
    pub fn as_raw(&self) -> *mut c_void {
        self.inner.as_raw()
    }

    /// Consume the wrapper and return the owned Windows binding interface.
    pub fn into_inner(self) -> IDirect3DVertexShader9 {
        self.inner
    }
}
