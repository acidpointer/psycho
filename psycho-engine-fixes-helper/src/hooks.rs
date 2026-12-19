//! Process-lifetime hooks needed by the helper-owned dashboard.
//!
//! This module owns installation and chaining only. Every decision belongs to
//! the dashboard, which registers its `HookHandlers` before it installs any
//! hook. Until then, and on any failure, each detour forwards to the
//! predecessor unchanged. Hooks stay installed for the process lifetime.
//!
//! The WndProc subclass is attempted once. A failure is latched and logged
//! once, so a refused bridge never costs a `SetWindowLongA` call or a log line
//! per frame.

use std::sync::{
    LazyLock, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use anyhow::Result;
use core::{ffi::c_void, mem::size_of};
use libpsycho::{
    ffi::fnptr::FnPtr,
    hook::traits::Hook,
    os::windows::{
        directx9::DEVICE9_VTBL_RESET,
        hook::vmt::vmthook::VmtHook,
        winapi::{call_window_proc_a, set_window_long_a},
    },
};
use parking_lot::Mutex;

const GWL_WNDPROC: i32 = -4;
const RESET_INDEX: usize = DEVICE9_VTBL_RESET / size_of::<*mut c_void>();

/// Dashboard policy called from the detours.
#[derive(Clone, Copy)]
pub(crate) struct HookHandlers {
    /// Returns `Some(result)` to consume a window message, `None` to forward it.
    pub window_message: fn(*mut c_void, u32, usize, isize) -> Option<isize>,
    /// Runs before `IDirect3DDevice9::Reset` on that device.
    pub before_reset: fn(*mut c_void),
    /// Runs after `Reset`; the flag reports whether it succeeded.
    pub after_reset: fn(*mut c_void, bool),
}

type ResetFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;

static ORIGINAL_RESET: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_WNDPROC: AtomicUsize = AtomicUsize::new(0);
static WNDPROC_HWND: AtomicUsize = AtomicUsize::new(0);
static RESET_HOOK: LazyLock<Mutex<Option<VmtHook<ResetFn>>>> = LazyLock::new(|| Mutex::new(None));
static WNDPROC_REFUSED: AtomicBool = AtomicBool::new(false);
static HANDLERS: OnceLock<HookHandlers> = OnceLock::new();

/// Register the dashboard policy. The first registration wins.
pub(crate) fn set_handlers(handlers: HookHandlers) {
    let _ = HANDLERS.set(handlers);
}

pub(crate) fn window_proc_installed() -> bool {
    WNDPROC_HWND.load(Ordering::Acquire) != 0
}

/// Subclass `hwnd` once. Returns whether the bridge serves `hwnd`.
///
/// The dashboard calls this only from its owner thread, which runs the game
/// window's WndProc. A refused subclass or a different HWND is logged once and
/// then answered from the latch.
pub(crate) fn ensure_window_proc(hwnd: *mut c_void) -> bool {
    let installed = WNDPROC_HWND.load(Ordering::Acquire);
    if installed != 0 {
        if installed != hwnd as usize && !WNDPROC_REFUSED.swap(true, Ordering::AcqRel) {
            log::warn!(
                "[DASHBOARD] Game window changed after the input bridge was installed; dashboard unavailable"
            );
        }
        return installed == hwnd as usize;
    }
    if hwnd.is_null() || WNDPROC_REFUSED.load(Ordering::Acquire) {
        return false;
    }

    // A live window always has a non-null WndProc, so a zero predecessor
    // means the call failed and nothing was replaced.
    let previous = set_window_long_a(
        hwnd,
        GWL_WNDPROC,
        wndproc_detour as *const () as usize as i32,
    );
    if previous == 0 {
        WNDPROC_REFUSED.store(true, Ordering::Release);
        log::warn!("[DASHBOARD] Windows refused the input bridge; dashboard unavailable");
        return false;
    }
    ORIGINAL_WNDPROC.store(previous as usize, Ordering::Release);
    WNDPROC_HWND.store(hwnd as usize, Ordering::Release);
    log::info!("[DASHBOARD] Win32 input bridge installed");
    true
}

pub(crate) fn ensure_reset_hook(device: *mut c_void) -> Result<()> {
    let mut slot = RESET_HOOK.lock();
    if slot.is_some() {
        return Ok(());
    }

    let hook = unsafe {
        VmtHook::new(
            "dashboard IDirect3DDevice9::Reset",
            device,
            RESET_INDEX,
            reset_detour as ResetFn,
        )
    }?;
    ORIGINAL_RESET.store(hook.original() as usize, Ordering::Release);
    hook.enable()?;
    *slot = Some(hook);
    log::info!("[DASHBOARD] Direct3D9 reset bridge installed");
    Ok(())
}

unsafe extern "system" fn reset_detour(device: *mut c_void, params: *mut c_void) -> i32 {
    let handlers = HANDLERS.get();
    if let Some(handlers) = handlers {
        (handlers.before_reset)(device);
    }
    let result = unsafe { call_original_reset(device, params) };
    if let Some(handlers) = handlers {
        (handlers.after_reset)(device, result >= 0);
    }
    result
}

unsafe fn call_original_reset(device: *mut c_void, params: *mut c_void) -> i32 {
    let original = ORIGINAL_RESET.load(Ordering::Acquire);
    let Ok(original) = (unsafe { FnPtr::<ResetFn>::from_raw(original as *mut c_void) }) else {
        return -1;
    };
    unsafe { original.as_fn()(device, params) }
}

unsafe extern "system" fn wndproc_detour(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if let Some(handlers) = HANDLERS.get()
        && let Some(result) = (handlers.window_message)(hwnd, msg, wparam, lparam)
    {
        return result;
    }

    let original = ORIGINAL_WNDPROC.load(Ordering::Acquire);
    if original == 0 {
        return 0;
    }
    unsafe { call_window_proc_a(original as *mut c_void, hwnd, msg, wparam, lparam) }
}
