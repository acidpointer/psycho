//! Direct3D 9 boundary: describe a created texture and copy its levels.
//!
//! `describe` reads only level descriptions, which every pool supports.
//! `capture` locks each level read-only, which only lockable pools (managed,
//! system memory, scratch) support; a default-pool texture is refused with
//! `Refusal::Lock`. Both run while the texture is still private to the
//! calling thread, so no other thread can observe a partial read.

use core::ffi::c_void;
use core::ptr::null;

use windows::Win32::Graphics::Direct3D9::{
    D3DLOCK_READONLY, D3DLOCKED_RECT, D3DSURFACE_DESC, IDirect3DTexture9,
};
use windows::core::Interface;

use super::entry::{Entry, Layout, Rows, payload_len};

/// Why a texture's levels were not copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The format, size, or level count cannot be stored or replayed.
    Layout,
    /// A level's description differs from the texture's.
    Level,
    /// A level could not be locked and read (for example, the default pool).
    Lock,
}

/// Layout of `texture`, read from its level-0 description and level count.
///
/// # Safety
/// `texture` is a live `IDirect3DTexture9`.
pub(super) unsafe fn describe(texture: *mut c_void) -> Option<Layout> {
    let texture = unsafe { IDirect3DTexture9::from_raw_borrowed(&texture) }?;
    let mut desc = D3DSURFACE_DESC::default();
    unsafe { texture.GetLevelDesc(0, &mut desc) }.ok()?;
    Some(Layout {
        format: desc.Format.0,
        width: desc.Width,
        height: desc.Height,
        levels: unsafe { texture.GetLevelCount() },
    })
}

/// Copy every level of `texture` if its layout can be replayed.
///
/// # Safety
/// `texture` is a live `IDirect3DTexture9` that no other thread uses.
pub(super) unsafe fn capture(texture: *mut c_void) -> Result<Entry, Refusal> {
    let layout = unsafe { describe(texture) }.ok_or(Refusal::Level)?;
    if !layout.replayable() {
        return Err(Refusal::Layout);
    }
    let texture =
        unsafe { IDirect3DTexture9::from_raw_borrowed(&texture) }.ok_or(Refusal::Level)?;
    let rows = layout.rows().ok_or(Refusal::Layout)?;
    let mut payload = Vec::with_capacity(payload_len(&rows).ok_or(Refusal::Layout)?);
    let mut desc = D3DSURFACE_DESC::default();
    for (level, level_rows) in (0..layout.levels).zip(&rows) {
        unsafe { texture.GetLevelDesc(level, &mut desc) }.map_err(|_| Refusal::Level)?;
        if desc.Format.0 != layout.format || (desc.Width, desc.Height) != layout.level_size(level) {
            return Err(Refusal::Level);
        }
        let mut locked = D3DLOCKED_RECT::default();
        unsafe { texture.LockRect(level, &mut locked, null(), D3DLOCK_READONLY as u32) }
            .map_err(|_| Refusal::Lock)?;
        let copied = unsafe { read_rows(&locked, level_rows, &mut payload) };
        let unlocked = unsafe { texture.UnlockRect(level) };
        if copied.is_none() || unlocked.is_err() {
            return Err(Refusal::Lock);
        }
    }
    Ok(Entry { layout, payload })
}

/// Append one locked level's rows to `payload`.
///
/// # Safety
/// `locked` describes a locked level of at least `rows.count` rows.
unsafe fn read_rows(locked: &D3DLOCKED_RECT, rows: &Rows, payload: &mut Vec<u8>) -> Option<()> {
    let pitch = usize::try_from(locked.Pitch).ok()?;
    if locked.pBits.is_null() || pitch < rows.bytes {
        return None;
    }
    for row in 0..rows.count {
        let start = unsafe { locked.pBits.cast::<u8>().add(row * pitch) };
        payload.extend_from_slice(unsafe { core::slice::from_raw_parts(start, rows.bytes) });
    }
    Some(())
}
