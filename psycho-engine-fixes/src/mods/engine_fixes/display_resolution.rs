//! Native-resolution rendering for borderless windowed mode.
//!
//! Purpose: a borderless window must cover its monitor and render one game
//! pixel per window pixel. FalloutNV.exe sizes the back buffer, the render
//! child (`0x004DA89C`) and the windowed parent placement (`0x004DA951`) from
//! the `iSize W`/`iSize H` prefs settings. Scaling a smaller back buffer would
//! make the window client larger than the back buffer, which breaks overlays
//! that size or map input from the client rectangle. Psycho therefore renders
//! at the monitor size: [`super::display`] calls [`apply_monitor_size`] from
//! the audited bootstrap `CreateWindowExA` boundary, before `TESMain_InitRenderer`
//! (`0x0086B028`) reaches `Renderer_Init` (`0x004DA670`), the first reader.
//!
//! Ownership: the engine owns both setting objects. Their value is the dword at
//! `+4` (`0x0043D4DF..0x0043D4E2`, read by accessor `0x004503F0`). Psycho
//! writes only that value and verifies the write through the native accessor.
//! Other plugins reading the setting by name see the true render size.
//!
//! Persistence: `SettingCollection::WriteSettingsToFile` (`0x005E01B0`,
//! thiscall `(collection, path) -> bool`, `ret 4`) writes every prefs setting.
//! It is the only bulk prefs writer: `WinMain` shutdown (`0x0086B94A`),
//! `StartMenu::SaveSettings` (`0x007D6DA0`) and `Script::SaveIniFiles`
//! (`0x005B6C80`). Its detour restores the configured values for the
//! duration of a prefs-collection write and reapplies the override after it.
//! A value changed by the game since the override was applied is left alone.
//! The detour is installed at `EngineEvent::Ready`, which precedes every
//! caller; when installation fails, the configured values are restored at
//! once so nothing is persisted, and the session keeps rendering at the size
//! the renderer already read.
//!
//! Threading: the bootstrap and every prefs write run on the main thread.
//! Setting values are aligned dwords accessed atomically.
//!
//! Cost: two dword writes at startup and three compares per INI file save.
//! No per-frame work.
//!
//! Evidence: `analysis/radare2/output/display_native_resolution_20261220.txt`.

use std::{
    ffi::{c_char, c_void},
    sync::{
        LazyLock,
        atomic::{AtomicBool, AtomicI32, Ordering},
    },
};

use anyhow::ensure;
use libpsycho::os::windows::hook::{
    inline::inlinehook::InlineHookContainer, transaction::ModificationTransaction,
};

use super::patching::{relative_call_target, verify_bytes};
use crate::events::EngineEvent;

/// `iSize W:Display` and `iSize H:Display` setting objects.
const SIZE_WIDTH_SETTING: usize = 0x011C_73DC;
const SIZE_HEIGHT_SETTING: usize = 0x011C_718C;
/// Offset of the dword value inside a native setting object.
const SETTING_VALUE: usize = 4;
/// `INIPrefSettingCollection` singleton, filled by `0x004DE4A0`.
const PREF_COLLECTION: usize = 0x011F_35A0;
/// `SettingCollection::WriteSettingsToFile`.
const WRITE_SETTINGS: usize = 0x005E_01B0;
/// Its `OpenHandle(path, write)` call and target.
const OPEN_CALL: usize = 0x005E_01C2;
const OPEN_TARGET: usize = 0x005E_0830;
/// Bytes before the open call: frame, `this` spill, `push 1`, path push.
const WRITE_SETTINGS_PREFIX: [u8; 18] = [
    0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08, 0x89, 0x4D, 0xF8, 0x6A, 0x01, 0x8B, 0x45, 0x08, 0x50, 0x8B,
    0x4D, 0xF8,
];
/// Bytes after the open call through `ret 4`: write-all slot `+0x20`, close
/// slot `+0x1C`, and the boolean result.
const WRITE_SETTINGS_SUFFIX: [u8; 50] = [
    0x88, 0x45, 0xFF, 0x0F, 0xB6, 0x4D, 0xFF, 0x85, 0xC9, 0x74, 0x1D, 0x8B, 0x55, 0xF8, 0x8B, 0x02,
    0x8B, 0x4D, 0xF8, 0x8B, 0x50, 0x20, 0xFF, 0xD2, 0x88, 0x45, 0xFF, 0x8B, 0x45, 0xF8, 0x8B, 0x10,
    0x8B, 0x4D, 0xF8, 0x8B, 0x42, 0x1C, 0xFF, 0xD0, 0x8A, 0x45, 0xFF, 0x8B, 0xE5, 0x5D, 0xC2, 0x04,
    0x00, 0xCC,
];

type WriteSettingsFn = unsafe extern "thiscall" fn(*mut c_void, *const c_char) -> u8;

static WRITE_HOOK: LazyLock<InlineHookContainer<WriteSettingsFn>> =
    LazyLock::new(InlineHookContainer::new);
/// True while the override is applied and owned by Psycho.
static OVERRIDE_ACTIVE: AtomicBool = AtomicBool::new(false);
/// True once the save detour may restore and reapply values.
static SAVE_GUARD_ACTIVE: AtomicBool = AtomicBool::new(false);
static INSTALL_ATTEMPTED: AtomicBool = AtomicBool::new(false);
static CONFIGURED_WIDTH: AtomicI32 = AtomicI32::new(0);
static CONFIGURED_HEIGHT: AtomicI32 = AtomicI32::new(0);
static OVERRIDE_WIDTH: AtomicI32 = AtomicI32::new(0);
static OVERRIDE_HEIGHT: AtomicI32 = AtomicI32::new(0);

/// The pair of values a prefs write must see, and what follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SizePair {
    width: i32,
    height: i32,
}

/// Decide whether a prefs write should see the configured size.
///
/// Only an unchanged override is swapped. If the game changed either value
/// after the override, that change is the user's or the engine's and is
/// written as it stands.
fn write_view(current: SizePair, applied: SizePair, configured: SizePair) -> Option<SizePair> {
    (current == applied && applied != configured).then_some(configured)
}

/// Make the renderer read `width` x `height` for this session.
///
/// Called once from the audited bootstrap creation, before the renderer reads
/// the settings. `read` is the native setting accessor the caller already
/// verified. Returns true when the settings now hold the requested size.
pub(super) fn apply_monitor_size(width: i32, height: i32, read: impl Fn(usize) -> i32) -> bool {
    if OVERRIDE_ACTIVE.load(Ordering::Acquire) {
        return read(SIZE_WIDTH_SETTING) == width && read(SIZE_HEIGHT_SETTING) == height;
    }
    let configured = SizePair {
        width: read(SIZE_WIDTH_SETTING),
        height: read(SIZE_HEIGHT_SETTING),
    };
    let target = SizePair { width, height };
    if configured == target {
        return true;
    }
    CONFIGURED_WIDTH.store(configured.width, Ordering::Relaxed);
    CONFIGURED_HEIGHT.store(configured.height, Ordering::Relaxed);
    OVERRIDE_WIDTH.store(width, Ordering::Relaxed);
    OVERRIDE_HEIGHT.store(height, Ordering::Relaxed);
    store_size(target);
    // The value offset comes from 0x0043D4D0; the native accessor confirms it.
    if read(SIZE_WIDTH_SETTING) != width || read(SIZE_HEIGHT_SETTING) != height {
        store_size(configured);
        log::warn!(
            "[DISPLAY] Borderless native resolution unavailable: the render-size setting did not accept {width}x{height}; rendering at {}x{}",
            configured.width,
            configured.height
        );
        return false;
    }
    OVERRIDE_ACTIVE.store(true, Ordering::Release);
    log::info!(
        "[DISPLAY] Borderless renders at the monitor resolution {width}x{height} (FalloutPrefs.ini keeps {}x{})",
        configured.width,
        configured.height
    );
    true
}

/// Install the prefs-save guard once the engine is ready.
pub(super) fn observe_event(event: EngineEvent) {
    if event != EngineEvent::Ready
        || !OVERRIDE_ACTIVE.load(Ordering::Acquire)
        || INSTALL_ATTEMPTED.swap(true, Ordering::AcqRel)
    {
        return;
    }
    if let Err(error) = install_save_guard() {
        // Without the guard the next prefs write would persist the monitor
        // size. Restore the configured values now; the renderer has already
        // consumed the override for this session.
        if let Some(configured) = write_view(current_size(), override_size(), configured_size()) {
            store_size(configured);
        }
        OVERRIDE_ACTIVE.store(false, Ordering::Release);
        log::warn!(
            "[DISPLAY] Prefs save guard unavailable ({error:#}); restored the configured render size so it is not overwritten"
        );
    }
}

fn install_save_guard() -> anyhow::Result<()> {
    unsafe {
        verify_bytes(WRITE_SETTINGS, &WRITE_SETTINGS_PREFIX)?;
        let open = relative_call_target(OPEN_CALL)?;
        ensure!(
            open == OPEN_TARGET,
            "prefs open call targets 0x{open:08X}, expected 0x{OPEN_TARGET:08X}"
        );
        verify_bytes(OPEN_CALL + 5, &WRITE_SETTINGS_SUFFIX)?;
        WRITE_HOOK.init(
            "display_prefs_render_size",
            WRITE_SETTINGS as *mut c_void,
            write_settings,
        )?;
    }
    let mut tx = ModificationTransaction::new();
    tx.enable_inline(&WRITE_HOOK)?;
    tx.commit();
    SAVE_GUARD_ACTIVE.store(true, Ordering::Release);
    log::info!("[DISPLAY] Prefs saves keep the configured render size");
    Ok(())
}

unsafe extern "thiscall" fn write_settings(collection: *mut c_void, path: *const c_char) -> u8 {
    // Safety: init publishes the trampoline before enable can route here.
    let original = unsafe { WRITE_HOOK.original().unwrap_unchecked() };
    let prefs = unsafe { (PREF_COLLECTION as *const usize).read_volatile() };
    if !SAVE_GUARD_ACTIVE.load(Ordering::Acquire)
        || !OVERRIDE_ACTIVE.load(Ordering::Acquire)
        || collection.is_null()
        || collection as usize != prefs
    {
        return unsafe { original(collection, path) };
    }
    let Some(configured) = write_view(current_size(), override_size(), configured_size()) else {
        return unsafe { original(collection, path) };
    };
    store_size(configured);
    let result = unsafe { original(collection, path) };
    // The writer only reads settings, so the configured pair is still present.
    store_size(override_size());
    result
}

fn configured_size() -> SizePair {
    SizePair {
        width: CONFIGURED_WIDTH.load(Ordering::Relaxed),
        height: CONFIGURED_HEIGHT.load(Ordering::Relaxed),
    }
}

fn override_size() -> SizePair {
    SizePair {
        width: OVERRIDE_WIDTH.load(Ordering::Relaxed),
        height: OVERRIDE_HEIGHT.load(Ordering::Relaxed),
    }
}

fn current_size() -> SizePair {
    SizePair {
        width: setting_value(SIZE_WIDTH_SETTING).load(Ordering::Relaxed),
        height: setting_value(SIZE_HEIGHT_SETTING).load(Ordering::Relaxed),
    }
}

fn store_size(size: SizePair) {
    setting_value(SIZE_WIDTH_SETTING).store(size.width, Ordering::Relaxed);
    setting_value(SIZE_HEIGHT_SETTING).store(size.height, Ordering::Relaxed);
}

fn setting_value(setting: usize) -> &'static AtomicI32 {
    // Safety: both settings are static objects in FalloutNV.exe's writable
    // data section for the process lifetime; `+4` is 4-byte aligned. Callers
    // reach this only after the bootstrap verified the setting accessor.
    unsafe { AtomicI32::from_ptr((setting + SETTING_VALUE) as *mut i32) }
}

#[cfg(test)]
mod tests {
    use super::{SizePair, write_view};

    const CONFIGURED: SizePair = SizePair {
        width: 1920,
        height: 1080,
    };
    const MONITOR: SizePair = SizePair {
        width: 2560,
        height: 1440,
    };

    #[test]
    fn prefs_write_sees_configured_size_only_for_an_unchanged_override() {
        assert_eq!(write_view(MONITOR, MONITOR, CONFIGURED), Some(CONFIGURED));
        // A size the game set after the override is written as it stands.
        let changed = SizePair {
            width: 1280,
            height: 720,
        };
        assert_eq!(write_view(changed, MONITOR, CONFIGURED), None);
        assert_eq!(write_view(CONFIGURED, CONFIGURED, CONFIGURED), None);
    }
}
