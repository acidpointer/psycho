//! Shared D3D9 result types, native status codes, and vendor format values.

use windows::Win32::Graphics::Direct3D9::D3DFORMAT;
use windows::core::{Error as Direct3DError, HRESULT, Result as WindowsResult};

/// Result type returned by Direct3D wrapper calls.
pub type Direct3DResult<T> = WindowsResult<T>;

/// ABI value returned when a D3D hook cannot call its original function.
pub const D3D_FAILURE_CODE: i32 = windows::Win32::Foundation::E_FAIL.0;
/// ABI value returned when a nonblocking Reset preflight must be retried.
pub const D3D_DEVICE_LOST_CODE: i32 = 0x8876_0868u32 as i32;
pub(super) const D3DERR_NOTFOUND: HRESULT = HRESULT(0x8876_0866u32 as i32);
pub(super) const D3DERR_NOTAVAILABLE: HRESULT = HRESULT(0x8876_086au32 as i32);

/// Construct a generic Direct3D failure for higher-level validation errors.
pub fn direct3d_failure() -> Direct3DError {
    Direct3DError::from_hresult(windows::Win32::Foundation::E_FAIL)
}

/// D3D9 INTZ depth texture format used for shader-readable depth.
pub const D3DFMT_INTZ: D3DFORMAT = D3DFORMAT(make_fourcc(b'I', b'N', b'T', b'Z'));

/// 32-bit depth surface.
pub const D3DFMT_D32: D3DFORMAT = D3DFORMAT(71);

/// 15-bit depth and 1-bit stencil surface.
pub const D3DFMT_D15S1: D3DFORMAT = D3DFORMAT(73);

/// 24-bit depth and 8-bit stencil surface.
pub const D3DFMT_D24S8: D3DFORMAT = D3DFORMAT(75);

/// 24-bit depth surface stored in 32 bits.
pub const D3DFMT_D24X8: D3DFORMAT = D3DFORMAT(77);

/// 24-bit depth and 4-bit stencil surface.
pub const D3DFMT_D24X4S4: D3DFORMAT = D3DFORMAT(79);

/// 16-bit depth surface.
pub const D3DFMT_D16: D3DFORMAT = D3DFORMAT(80);

/// Lockable 32-bit floating-point depth surface.
pub const D3DFMT_D32F_LOCKABLE: D3DFORMAT = D3DFORMAT(82);

/// 24-bit floating-point depth and 8-bit stencil surface.
pub const D3DFMT_D24FS8: D3DFORMAT = D3DFORMAT(83);

/// Two-channel 16-bit float render target used for compact intermediate buffers.
pub const D3DFMT_G16R16F: D3DFORMAT = D3DFORMAT(112);

/// Single-channel 16-bit float render target used for scalar intermediate buffers.
pub const D3DFMT_R16F: D3DFORMAT = D3DFORMAT(111);

/// Four-channel 16-bit float render target used for high-quality color intermediates.
pub const D3DFMT_A16B16G16R16F: D3DFORMAT = D3DFORMAT(113);
/// 32-bit RGB color with an unused high byte.
pub const D3DFMT_X8R8G8B8: D3DFORMAT = D3DFORMAT(22);

/// Four-channel 32-bit float texture format used for exact shader data payloads.
pub const D3DFMT_A32B32G32R32F: D3DFORMAT = D3DFORMAT(116);

/// Magic render-state value that triggers RESZ depth resolve on supported D3D9 drivers.
pub const D3DRESZ_POINT_SIZE: u32 = 0x7FA0_5000;

/// Vendor extension render-target format with no color storage.
///
/// Depth-only passes bind it as render target zero so the viewport can match
/// a large depth texture without allocating an unused color surface.
pub const D3DFMT_NULL: D3DFORMAT = D3DFORMAT(make_fourcc(b'N', b'U', b'L', b'L'));

/// Vendor extension format used to query RESZ depth-resolve support.
pub const D3DFMT_RESZ: D3DFORMAT = D3DFORMAT(make_fourcc(b'R', b'E', b'S', b'Z'));

const fn make_fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    a as u32 | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}
