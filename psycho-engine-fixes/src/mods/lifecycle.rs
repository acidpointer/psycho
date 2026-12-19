//! Native engine lifecycle source for the core DLL.
//!
//! Purpose: give every core subsystem its startup, frame and world-transition
//! events without xNVSE or `psycho-engine-fixes-helper`. The core owns four
//! direct `CALL rel32` sites in FalloutNV 1.4.0.525 and turns them into
//! [`EngineEvent`]s for the `engine_fixes` and `perf` routers.
//!
//! | Site | Native call | Event |
//! |---|---|---|
//! | `0x008705DA` | `Main::PostSwapProcess` -> `0x0086F640`, its first call | `Ready` once, then `WorldFrame` |
//! | `0x00713FED` | `MenuMgr::RenderMenu` -> `BSRenderedTexture::QOutsideFrame` | `StandaloneMenuFrame` when it returns true |
//! | `0x00850846` | sole call to `BGSSaveLoadGame::LoadGame` (`0x00847DF0`) | `WorldUnload` |
//! | `0x0086B664` | sole call to `Main::PerformGameReset` (`0x008774A0`) | `WorldUnload` |
//!
//! Ownership: the sites avoid every address that xNVSE overwrites without
//! chaining (`0x0086B386`, `0x0087055E`, `0x007147C4`, `0x00847FD9`,
//! `0x00848C3C`, `0x007D0B17`, `0x007D33CE`). They also avoid `0x0086EDE8`,
//! whose return address OMV uses for render classification. Inline hooks that
//! other modules own on these functions' entries are left alone: gheap on
//! `0x008705D0` and save integrity on `0x00847DF0`. OMV chains `0x0086EDF0`,
//! the call into `PostSwapProcess`. Each hook captures the current call target
//! and calls it exactly once, so earlier owners stay in the chain.
//!
//! Ordering: `Main::OnIdle` (`0x0086E650`) has one caller, `0x0086B3E3`. That
//! call follows xNVSE's main-loop hook at `0x0086B386` in the same loop pass,
//! so `Ready` is always after xNVSE `DeferredInit`. `PostSwapProcess` has one
//! caller, `0x0086EDF0`, right after `Main::Swap` returns at `0x0086EDE8`.
//! `RenderMenu` presents (`0x007147C4`) only when `QOutsideFrame` is true at
//! entry, which is the same condition xNVSE reports as a loading present. This
//! hook also fires when the menu root is missing and no present follows.
//! Evidence: `analysis/radare2/output/core_lifecycle_*`.
//!
//! Lifecycle: `install` runs once at the pre-CRT barrier and enables all four
//! sites in one transaction, or none of them. On failure no event is ever
//! emitted, and every gated subsystem keeps its native path.
//!
//! Performance: the frame path costs one atomic swap and the routers' constant
//! checks. Detours do not allocate or lock; only the one-time `Ready` logs.

use core::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use libpsycho::os::windows::hook::{
    callsite::Rel32CallHookContainer, transaction::ModificationTransaction,
};

use super::{engine_fixes, perf};
use crate::events::EngineEvent;

const POST_SWAP_FIRST_CALL: usize = 0x0087_05DA;
const RENDER_MENU_OUTSIDE_FRAME_CALL: usize = 0x0071_3FED;
const SAVE_LOAD_CALL: usize = 0x0085_0846;
const GAME_RESET_CALL: usize = 0x0086_B664;

/// `0x0086F640`: thiscall on `Main`, no stack arguments, plain `ret`.
type PostSwapFirstFn = unsafe extern "thiscall" fn(*mut c_void);
/// `0x004E9510`: cdecl, no arguments; the caller zero-extends `al`.
type OutsideFrameFn = unsafe extern "C" fn() -> u8;
/// `0x00847DF0`: thiscall(owner, file, mode), `ret 8`; the caller stores `al`.
type SaveLoadFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, u8) -> u8;
/// `0x008774A0`: thiscall(main, create_main_menu), `ret 4`. The pushed dword
/// is forwarded unchanged.
type GameResetFn = unsafe extern "thiscall" fn(*mut c_void, u32);

static POST_SWAP_HOOK: Rel32CallHookContainer<PostSwapFirstFn> = Rel32CallHookContainer::new();
static OUTSIDE_FRAME_HOOK: Rel32CallHookContainer<OutsideFrameFn> = Rel32CallHookContainer::new();
static SAVE_LOAD_HOOK: Rel32CallHookContainer<SaveLoadFn> = Rel32CallHookContainer::new();
static GAME_RESET_HOOK: Rel32CallHookContainer<GameResetFn> = Rel32CallHookContainer::new();

/// Set by the first post-swap call. Only the main thread runs that site.
static READY_EMITTED: AtomicBool = AtomicBool::new(false);

/// Prepare and enable every lifecycle site, or none of them.
///
/// The caller must run at the core's pre-CRT barrier, before the main loop can
/// reach any site. The entry refuses activation without that barrier.
pub(crate) fn install() -> anyhow::Result<()> {
    // SAFETY: each address is a verified five-byte `E8 rel32` in the supported
    // executable, and each detour has the callee's exact ABI (see the types).
    // `init` checks the opcode and captures the current target without writing.
    unsafe {
        POST_SWAP_HOOK
            .init(
                "lifecycle_post_swap",
                POST_SWAP_FIRST_CALL as *mut c_void,
                post_swap_first_call,
            )
            .context("prepare post-swap frame site")?;
        OUTSIDE_FRAME_HOOK
            .init(
                "lifecycle_render_menu_outside_frame",
                RENDER_MENU_OUTSIDE_FRAME_CALL as *mut c_void,
                render_menu_outside_frame,
            )
            .context("prepare standalone menu site")?;
        SAVE_LOAD_HOOK
            .init(
                "lifecycle_save_load",
                SAVE_LOAD_CALL as *mut c_void,
                save_load,
            )
            .context("prepare save-load site")?;
        GAME_RESET_HOOK
            .init(
                "lifecycle_game_reset",
                GAME_RESET_CALL as *mut c_void,
                game_reset,
            )
            .context("prepare game-reset site")?;
    }

    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&POST_SWAP_HOOK)?;
    transaction.enable_callsite(&OUTSIDE_FRAME_HOOK)?;
    transaction.enable_callsite(&SAVE_LOAD_HOOK)?;
    transaction.enable_callsite(&GAME_RESET_HOOK)?;
    transaction.commit();
    log::info!("[LIFECYCLE] Native engine lifecycle active; no xNVSE event source is required");
    Ok(())
}

fn dispatch(event: EngineEvent) {
    engine_fixes::observe_event(event);
    perf::observe_event(event);
}

unsafe extern "thiscall" fn post_swap_first_call(main: *mut c_void) {
    if !READY_EMITTED.swap(true, Ordering::AcqRel) {
        log::info!("[LIFECYCLE] Game engine ready");
        dispatch(EngineEvent::Ready);
    }
    dispatch(EngineEvent::WorldFrame);
    // The container captured its predecessor in `init`, before enabling.
    if let Ok(original) = POST_SWAP_HOOK.original() {
        unsafe { original(main) };
    }
}

unsafe extern "C" fn render_menu_outside_frame() -> u8 {
    // See `post_swap_first_call`: the predecessor exists once enabled.
    let Ok(original) = OUTSIDE_FRAME_HOOK.original() else {
        return 0;
    };
    let outside_frame = unsafe { original() };
    if outside_frame != 0 {
        dispatch(EngineEvent::StandaloneMenuFrame);
    }
    outside_frame
}

unsafe extern "thiscall" fn save_load(owner: *mut c_void, file: *mut c_void, mode: u8) -> u8 {
    dispatch(EngineEvent::WorldUnload);
    // See `post_swap_first_call`: the predecessor exists once enabled.
    let Ok(original) = SAVE_LOAD_HOOK.original() else {
        return 0;
    };
    unsafe { original(owner, file, mode) }
}

unsafe extern "thiscall" fn game_reset(main: *mut c_void, create_main_menu: u32) {
    dispatch(EngineEvent::WorldUnload);
    // See `post_swap_first_call`: the predecessor exists once enabled.
    if let Ok(original) = GAME_RESET_HOOK.original() {
        unsafe { original(main, create_main_menu) };
    }
}
