//! What a cached result depends on.
//!
//! `D3DXCreateTextureFromFileInMemory` receives only the device and the
//! source bytes. Its documented defaults derive the result's size, mip count,
//! and format from the file and the device, and its filters are fixed. An
//! entry is therefore keyed by:
//!
//! - the source bytes (128-bit XXH3 plus length), after the engine's own
//!   texture-quality header rewrite, so that setting is part of the key;
//! - the calling thread's floating-point control state (`fpu`), which
//!   changes D3DX's filtered texels;
//! - a fingerprint of everything outside the bytes that can change the
//!   result: the D3DX and D3D9 module files actually executing, the creation
//!   adapter's identity and driver version, the device capabilities, the
//!   adapter display format, and the key version.
//!
//! A changed D3DX, D3D9 runtime or wrapper, driver, GPU, or device
//! capability yields a new fingerprint and an empty cache, so stale results
//! are never reused. Module files are read once, when the cache opens.

use core::ffi::c_void;
use core::mem::size_of;
use std::io::Read;

use anyhow::{Context, Result, ensure};
use libpsycho::os::windows::winapi::{HModule, get_module_file_name_w, virtual_query};
use windows::Win32::Graphics::Direct3D9::{
    D3DADAPTER_IDENTIFIER9, D3DCAPS9, D3DDEVICE_CREATION_PARAMETERS, D3DDISPLAYMODE,
    IDirect3DDevice9,
};
use windows::core::Interface;
use xxhash_rust::xxh3::Xxh3;

use super::fpu::FloatState;

/// Version the key separately so encoding upgrades can reuse verified entries.
const KEY_VERSION: u32 = 2;
/// `D3DXIFF_DDS`.
const FILE_FORMAT_DDS: u32 = 4;
/// `D3DRTYPE_TEXTURE`.
const RESOURCE_TEXTURE: u32 = 3;

/// `D3DXIMAGE_INFO`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ImageInfo {
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub mip_levels: u32,
    pub format: u32,
    pub resource_type: u32,
    pub file_format: u32,
}

impl ImageInfo {
    /// Whether D3DX generates texels for this source: a 2D DDS that is not
    /// power-of-two sized or lacks part of the complete mip chain D3DX
    /// creates by default. Other sources are loaded level for level and
    /// gain nothing from a cache.
    pub fn generates_texels(&self) -> bool {
        let square = |value: u32| value.is_power_of_two();
        let full_chain = 32 - self.width.max(self.height).leading_zeros();
        self.file_format == FILE_FORMAT_DDS
            && self.resource_type == RESOURCE_TEXTURE
            && self.width != 0
            && self.height != 0
            && (!square(self.width) || !square(self.height) || self.mip_levels < full_chain)
    }
}

/// Key of one source buffer created under `state`.
pub(super) fn source_hash(source: &[u8], state: FloatState) -> u128 {
    let mut hasher = Xxh3::new();
    hasher.update(&state.key_bytes());
    hasher.update(source);
    hasher.digest128()
}

/// Fingerprint of the D3DX module containing `d3dx_function` and of `device`.
///
/// # Safety
/// `device` is a live `IDirect3DDevice9`; `d3dx_function` is code inside a
/// loaded module.
pub(super) unsafe fn fingerprint(
    device: *mut c_void,
    d3dx_function: *const c_void,
) -> Result<u128> {
    let device = unsafe { IDirect3DDevice9::from_raw_borrowed(&device) }.context("null device")?;
    let mut hasher = Xxh3::new();
    hasher.update(&KEY_VERSION.to_le_bytes());

    hash_module(&mut hasher, d3dx_function).context("D3DX module")?;
    // The device's vtable lives in the D3D9 runtime (or a wrapper) that
    // answers every capability and format query D3DX makes.
    let vtable = unsafe { *(device.as_raw() as *const *const c_void) };
    hash_module(&mut hasher, vtable).context("D3D9 module")?;

    let mut parameters = D3DDEVICE_CREATION_PARAMETERS::default();
    unsafe { device.GetCreationParameters(&mut parameters) }.context("creation parameters")?;
    hasher.update(&parameters.DeviceType.0.to_le_bytes());
    let direct3d = unsafe { device.GetDirect3D() }.context("Direct3D")?;
    let mut identifier = D3DADAPTER_IDENTIFIER9::default();
    unsafe { direct3d.GetAdapterIdentifier(parameters.AdapterOrdinal, 0, &mut identifier) }
        .context("adapter identifier")?;
    for text in [&identifier.Driver[..], &identifier.Description[..]] {
        let text = text.iter().take_while(|&&byte| byte != 0);
        hasher.update(&text.map(|&byte| byte as u8).collect::<Vec<_>>());
        hasher.update(&[0]);
    }
    hasher.update(&identifier.DriverVersion.to_le_bytes());
    for value in [
        identifier.VendorId,
        identifier.DeviceId,
        identifier.SubSysId,
        identifier.Revision,
    ] {
        hasher.update(&value.to_le_bytes());
    }

    let mut caps = D3DCAPS9::default();
    unsafe { device.GetDeviceCaps(&mut caps) }.context("device caps")?;
    // D3DCAPS9 is made only of 32-bit fields, so it has no padding bytes.
    hasher.update(unsafe {
        core::slice::from_raw_parts((&raw const caps).cast::<u8>(), size_of::<D3DCAPS9>())
    });
    let mut mode = D3DDISPLAYMODE::default();
    unsafe { direct3d.GetAdapterDisplayMode(parameters.AdapterOrdinal, &mut mode) }
        .context("display mode")?;
    hasher.update(&mode.Format.0.to_le_bytes());
    Ok(hasher.digest128())
}

/// Hash the file of the module that contains `address`.
fn hash_module(hasher: &mut Xxh3, address: *const c_void) -> Result<()> {
    let region = virtual_query(address.cast_mut())?;
    ensure!(!region.allocation_base.is_null(), "address is not mapped");
    let module = unsafe { HModule::new(region.allocation_base) }?;
    let path = get_module_file_name_w(Some(module))?;
    // Keep the same length-prefixed digest without requiring a contiguous
    // allocation for each graphics DLL during the first texture load.
    let mut file = std::fs::File::open(&path).with_context(|| path.clone())?;
    let len = file.metadata()?.len();
    hasher.update(&len.to_le_bytes());
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(64 << 10)?;
    buffer.resize(64 << 10, 0);
    let mut remaining = len;
    while remaining > 0 {
        let chunk = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..chunk])?;
        hasher.update(&buffer[..chunk]);
        remaining -= chunk as u64;
    }
    ensure!(
        file.read(&mut buffer[..1])? == 0,
        "module grew during fingerprinting"
    );
    Ok(())
}
