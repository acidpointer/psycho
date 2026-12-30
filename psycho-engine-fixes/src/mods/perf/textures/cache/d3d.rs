//! Direct3D 9 boundary: describe a created texture and copy its levels.
//!
//! `describe` reads only level descriptions, which every pool supports.
//! `capture` and `matches` lock levels read-only. Only lockable pools (managed,
//! system memory, scratch) support this. A default-pool texture is refused with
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
    /// A complete packed copy does not fit in the available address space.
    Memory,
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
    let rows = layout.rows().ok_or(Refusal::Layout)?;
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(payload_len(&rows).ok_or(Refusal::Layout)?)
        .map_err(|_| Refusal::Memory)?;
    // SAFETY: the caller owns the private texture. The reservation covers
    // every packed row, so appending cannot allocate while locked.
    unsafe {
        read_levels(texture, layout, &rows, |row| {
            payload.extend_from_slice(row);
            true
        })?;
    }
    Ok(Entry { layout, payload })
}

/// Verify the regenerated levels directly, without a second texture-sized
/// allocation. The original packed payload remains owned by the caller.
///
/// # Safety
/// `texture` is a live, private D3D9 texture for the duration of the check.
pub(super) unsafe fn matches(texture: *mut c_void, expected: &Entry) -> bool {
    if unsafe { describe(texture) } != Some(expected.layout) {
        return false;
    }
    let Some(rows) = expected.layout.rows() else {
        return false;
    };
    let mut remaining = expected.payload.as_slice();
    // SAFETY: the private texture has the verified layout. No row escapes.
    let result = unsafe {
        read_levels(texture, expected.layout, &rows, |row| {
            let Some(rest) = remaining.strip_prefix(row) else {
                return false;
            };
            remaining = rest;
            true
        })
    };
    result.is_ok() && remaining.is_empty()
}

/// # Safety
/// The private texture must have this layout. Only the two nonallocating
/// row operations above run between a successful lock and its unlock.
unsafe fn read_levels(
    texture: *mut c_void,
    layout: Layout,
    rows: &[Rows],
    mut visit: impl FnMut(&[u8]) -> bool,
) -> Result<(), Refusal> {
    let texture =
        unsafe { IDirect3DTexture9::from_raw_borrowed(&texture) }.ok_or(Refusal::Level)?;
    let mut desc = D3DSURFACE_DESC::default();
    for (level, level_rows) in (0..layout.levels).zip(rows) {
        unsafe { texture.GetLevelDesc(level, &mut desc) }.map_err(|_| Refusal::Level)?;
        if desc.Format.0 != layout.format || (desc.Width, desc.Height) != layout.level_size(level) {
            return Err(Refusal::Level);
        }
        let mut locked = D3DLOCKED_RECT::default();
        unsafe { texture.LockRect(level, &mut locked, null(), D3DLOCK_READONLY as u32) }
            .map_err(|_| Refusal::Lock)?;
        let accepted = unsafe { read_rows(&locked, level_rows, &mut visit) };
        let unlocked = unsafe { texture.UnlockRect(level) };
        if accepted.is_none() || unlocked.is_err() {
            return Err(Refusal::Lock);
        }
    }
    Ok(())
}

/// Visit packed rows without exposing the pitch padding.
///
/// # Safety
/// `locked` describes a locked level of at least `rows.count` rows.
unsafe fn read_rows(
    locked: &D3DLOCKED_RECT,
    rows: &Rows,
    visit: &mut impl FnMut(&[u8]) -> bool,
) -> Option<()> {
    let pitch = usize::try_from(locked.Pitch).ok()?;
    if locked.pBits.is_null() || pitch < rows.bytes {
        return None;
    }
    // Check the last row before pointer arithmetic, including pitch padding.
    let span = (rows.count.checked_sub(1)?)
        .checked_mul(pitch)?
        .checked_add(rows.bytes)?;
    if span > isize::MAX as usize || (locked.pBits as usize).checked_add(span).is_none() {
        return None;
    }
    for row in 0..rows.count {
        let start = unsafe { locked.pBits.cast::<u8>().add(row * pitch) };
        if !visit(unsafe { core::slice::from_raw_parts(start, rows.bytes) }) {
            return None;
        }
    }
    Some(())
}
