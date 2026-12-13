//! Exact per-bracket signalling for the render-task worker.
//!
//! Purpose: the worker culls stages 1 through 23 of every frame bracket
//! (`StartThreads` `0x00BA2F30` .. `WaitForThreads` `0x00BA2FA0`). It waits
//! for one semaphore token per stage (`WaitOnThreadStage(0, i)` at
//! `0x00BA31D7`) and releases one completion per stage (`0x00BA3355`). Tokens
//! are counted, not labelled (`SetThreadStage` `0x00BA30F0` ignores its stage
//! argument), and both semaphores keep their counts across brackets. The PC
//! build does not keep that count exact:
//!
//! - `Main::Swap` skips the world and every stage up to `0x16` when the player
//!   has no scene node (`0x00870294`), yet still waits on stage `0x17` and on
//!   the whole bracket. `DrawInterface_Screen` `0x007134D0` signals `0x17` only
//!   when `bUseImageSpaceMenuFX:InterfaceFX` and `bUsePipboyMode:Pipboy` are
//!   both set; it waits on `0x17` while a stale `InterfaceManager+0x148` says
//!   the interface was accumulated. Each of these deadlocks the bracket.
//! - Save screenshots signal `0x17` after `DrawWorld_ImageSpace` may already
//!   have (`0x008791B5`, `0x00713FA7`). The modal message pump
//!   (`0x00704114`) and `StartMenu::ChooseExitGame` (`0x007D0C33`) render the
//!   interface, and signal `0x17`, outside any bracket. Each surplus token
//!   starts the next bracket's worker one stage early, so it culls slots that
//!   the main thread has not written yet, or is still writing, while the main
//!   thread renders the accumulators involved.
//!
//! Behavior: for the bracket's owner, a signal for stage `s` releases exactly
//! the tokens still missing through `s`; a duplicate or out-of-bracket signal
//! releases none. A main-thread wait (`thread` 1) first releases the tokens
//! through its stage, because no producer can signal a stage while its own
//! thread blocks. Outside a bracket that wait returns at once: the worker
//! runs only inside brackets. `WaitForThreads` releases the remaining tokens,
//! waits for the worker natively, and then consumes the remaining completions,
//! so every bracket ends with both semaphores at zero.
//!
//! Ownership: inline hooks on the four functions; each calls its native
//! trampoline for every semaphore operation. Worker waits (`thread` 0) pass
//! through unchanged. Native callers always signal stages in increasing order,
//! so for them the ledger releases the native token sequence.
//!
//! Invariants: tokens per bracket equal [`STAGE_COUNT`]; a worker slot is
//! released only after its producer signalled it or a later stage was
//! requested. Brackets are entered by one thread at a time (the main thread,
//! or the loading-menu thread for `LoadingMenu::ShowChanges` `0x0078D080`).
//!
//! Lifecycle: installed in the same pre-CRT transaction that forces the flag,
//! before the worker exists. Never removed.
//!
//! Failure: any signature mismatch or hook error rolls the whole
//! transaction back, leaving native rendering single-threaded.
//!
//! Performance: about 50 detour calls per frame, each a few atomic operations;
//! semaphore operations are the native ones, except that surplus tokens are
//! no longer released.

use std::{
    ffi::c_void,
    sync::{
        LazyLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use anyhow::{Context, Result};
use libpsycho::os::windows::{
    hook::{inline::inlinehook::InlineHookContainer, transaction::ModificationTransaction},
    patch::CodeSignature,
};

/// Worker stages per bracket: the callback walks slots `0x012000F0` through
/// `0x012003D0` in `0x20` steps (`0x00BA31C2`, `0x00BA336A`).
const STAGE_COUNT: u8 = 0x17;
/// `thread` argument naming the semaphore the worker waits on.
const WORKER_TOKENS: i32 = 0;
/// `thread` argument naming the semaphore the main thread waits on.
const MAIN_COMPLETIONS: i32 = 1;

type StageFn = unsafe extern "thiscall" fn(*mut c_void, i32, i32);
type BracketFn = unsafe extern "thiscall" fn(*mut c_void);

const START_THREADS: CodeSignature = CodeSignature::new(
    "MTRenderingSystem::StartThreads",
    0x00BA_2F30,
    &[
        0x51, 0x80, 0x3D, 0xB4, 0x94, 0x1F, 0x01, 0x00, 0x8B, 0xD1, 0x89, 0x14, 0x24, 0x74, 0x56,
        0x8D, 0x42, 0x0C, 0xB9, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x07, 0x8D, 0xA4, 0x24, 0x00, 0x00,
        0x00, 0x00, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x83, 0xC0, 0x04, 0x83, 0xE9, 0x01, 0x75,
        0xF2, 0x53, 0x8B, 0x1D, 0xB4, 0xF1, 0xFD, 0x00, 0x55, 0x8B, 0x2D, 0xC0, 0xF1, 0xFD, 0x00,
        0x56, 0x57, 0x33, 0xFF, 0x8B, 0x04, 0xBA, 0x85, 0xC0, 0x74, 0x14, 0x8D, 0x70, 0x30, 0x8B,
        0x46, 0x04, 0x6A, 0x00, 0x6A, 0x01, 0x50, 0xFF, 0xD3, 0x56, 0xFF, 0xD5, 0x8B, 0x54, 0x24,
        0x10, 0x47, 0x83, 0xFF, 0x02, 0x72, 0xDF, 0x5F, 0x5E, 0x5D, 0x5B, 0x59, 0xC3,
    ],
);

const WAIT_FOR_THREADS: CodeSignature = CodeSignature::new(
    "MTRenderingSystem::WaitForThreads",
    0x00BA_2FA0,
    &[
        0x51, 0x80, 0x3D, 0xB4, 0x94, 0x1F, 0x01, 0x00, 0x89, 0x0C, 0x24, 0x74, 0x36, 0x53, 0x8B,
        0x1D, 0xC8, 0xF1, 0xFD, 0x00, 0x55, 0x8B, 0x2D, 0xC4, 0xF1, 0xFD, 0x00, 0x56, 0x57, 0x33,
        0xFF, 0x90, 0x8B, 0x44, 0x24, 0x10, 0x8B, 0x04, 0xB8, 0x85, 0xC0, 0x74, 0x0E, 0x8B, 0x48,
        0x40, 0x8D, 0x70, 0x3C, 0x6A, 0xFF, 0x51, 0xFF, 0xD3, 0x56, 0xFF, 0xD5, 0x47, 0x83, 0xFF,
        0x02, 0x72, 0xE1, 0x5F, 0x5E, 0x5D, 0x5B, 0x59, 0xC3,
    ],
);

const SET_THREAD_STAGE: CodeSignature = CodeSignature::new(
    "MTRenderingSystem::SetThreadStage",
    0x00BA_30F0,
    &[
        0x80, 0x3D, 0xB4, 0x94, 0x1F, 0x01, 0x00, 0x74, 0x27, 0x8B, 0x44, 0x24, 0x04, 0x83, 0xF8,
        0x02, 0x7D, 0x1E, 0x56, 0x8D, 0x44, 0x40, 0x06, 0x8D, 0x34, 0x81, 0x8B, 0x4E, 0x04, 0x6A,
        0x00, 0x6A, 0x01, 0x51, 0xFF, 0x15, 0xB4, 0xF1, 0xFD, 0x00, 0x56, 0xFF, 0x15, 0xC0, 0xF1,
        0xFD, 0x00, 0x5E, 0xC2, 0x08, 0x00,
    ],
);

const WAIT_ON_THREAD_STAGE: CodeSignature = CodeSignature::new(
    "MTRenderingSystem::WaitOnThreadStage",
    0x00BA_3130,
    &[
        0x80, 0x3D, 0xB4, 0x94, 0x1F, 0x01, 0x00, 0x57, 0x8B, 0xF9, 0x74, 0x44, 0x56, 0x8B, 0x74,
        0x24, 0x0C, 0x8B, 0x44, 0xB7, 0x0C, 0x3B, 0x44, 0x24, 0x10, 0x7D, 0x34, 0x53, 0x8D, 0x4C,
        0x76, 0x06, 0x55, 0x8B, 0x2D, 0xC8, 0xF1, 0xFD, 0x00, 0x8D, 0x1C, 0x8F, 0x8D, 0x9B, 0x00,
        0x00, 0x00, 0x00, 0x8B, 0x53, 0x04, 0x6A, 0xFF, 0x52, 0xFF, 0xD5, 0x53, 0xFF, 0x15, 0xC4,
        0xF1, 0xFD, 0x00, 0xFF, 0x44, 0xB7, 0x0C, 0x8B, 0x44, 0xB7, 0x0C, 0x3B, 0x44, 0x24, 0x18,
        0x7C, 0xE3, 0x5D, 0x5B, 0x5E, 0x5F, 0xC2, 0x08, 0x00,
    ],
);

static START_HOOK: LazyLock<InlineHookContainer<BracketFn>> =
    LazyLock::new(InlineHookContainer::new);
static FINISH_HOOK: LazyLock<InlineHookContainer<BracketFn>> =
    LazyLock::new(InlineHookContainer::new);
static SIGNAL_HOOK: LazyLock<InlineHookContainer<StageFn>> =
    LazyLock::new(InlineHookContainer::new);
static WAIT_HOOK: LazyLock<InlineHookContainer<StageFn>> = LazyLock::new(InlineHookContainer::new);

static LEDGER: Ledger = Ledger::new();

/// Token accounting for the open bracket. Every method returns how many
/// worker tokens the caller must release; the ledger never touches a
/// semaphore itself.
struct Ledger {
    open: AtomicBool,
    issued: AtomicU8,
}

impl Ledger {
    const fn new() -> Self {
        Self {
            open: AtomicBool::new(false),
            issued: AtomicU8::new(0),
        }
    }

    /// A bracket begins; `StartThreads` resets the native counters with it.
    fn open(&self) {
        self.issued.store(0, Ordering::Relaxed);
        self.open.store(true, Ordering::Release);
    }

    /// Tokens that make stage `stage` available to the worker, or `None`
    /// outside a bracket. Stages are clamped to the worker's range.
    fn release_through(&self, stage: i32) -> Option<u8> {
        if !self.open.load(Ordering::Acquire) {
            return None;
        }
        // Lossless: the clamp bounds the value to 0..=STAGE_COUNT.
        let target = stage.clamp(0, i32::from(STAGE_COUNT)) as u8;
        let previous = self.issued.fetch_max(target, Ordering::AcqRel);
        Some(target.saturating_sub(previous))
    }

    /// Tokens still owed before the bracket's final wait, or `None` outside
    /// a bracket. The bracket stays open until [`Self::close`].
    fn finish(&self) -> Option<u8> {
        self.release_through(i32::from(STAGE_COUNT))
    }

    fn close(&self) {
        self.open.store(false, Ordering::Release);
    }
}

/// Install the four hooks into `transaction`. Called at the pre-CRT barrier,
/// before the worker thread exists.
pub(super) fn install(transaction: &mut ModificationTransaction) -> Result<()> {
    for signature in [
        START_THREADS,
        WAIT_FOR_THREADS,
        SET_THREAD_STAGE,
        WAIT_ON_THREAD_STAGE,
    ] {
        signature.verify().context(signature.name())?;
    }
    // Safety: each signature above proves the target is the native function
    // with the detour's thiscall signature and `ret` size.
    unsafe {
        START_HOOK.init(
            "mt_rendering_start",
            START_THREADS.address() as *mut c_void,
            start_detour,
        )?;
        FINISH_HOOK.init(
            "mt_rendering_finish",
            WAIT_FOR_THREADS.address() as *mut c_void,
            finish_detour,
        )?;
        SIGNAL_HOOK.init(
            "mt_rendering_signal",
            SET_THREAD_STAGE.address() as *mut c_void,
            signal_detour,
        )?;
        WAIT_HOOK.init(
            "mt_rendering_wait",
            WAIT_ON_THREAD_STAGE.address() as *mut c_void,
            wait_detour,
        )?;
    }
    transaction.enable_inline(&START_HOOK)?;
    transaction.enable_inline(&FINISH_HOOK)?;
    transaction.enable_inline(&SIGNAL_HOOK)?;
    transaction.enable_inline(&WAIT_HOOK)?;
    Ok(())
}

/// Release `count` worker tokens through the native signal.
///
/// # Safety
/// `system` is the engine's `MTRenderingSystem` passed to a hooked function.
unsafe fn release_tokens(signal: StageFn, system: *mut c_void, count: u8) {
    for _ in 0..count {
        unsafe { signal(system, WORKER_TOKENS, 0) };
    }
}

unsafe extern "thiscall" fn start_detour(system: *mut c_void) {
    let Ok(start) = START_HOOK.original() else {
        return;
    };
    LEDGER.open();
    unsafe { start(system) };
}

unsafe extern "thiscall" fn finish_detour(system: *mut c_void) {
    let (Ok(finish), Ok(signal), Ok(wait)) = (
        FINISH_HOOK.original(),
        SIGNAL_HOOK.original(),
        WAIT_HOOK.original(),
    ) else {
        return;
    };
    let Some(owed) = LEDGER.finish() else {
        unsafe { finish(system) };
        return;
    };
    unsafe {
        release_tokens(signal, system, owed);
        finish(system);
        // The worker released all STAGE_COUNT completions before signalling
        // the end of its frame; consume the ones nobody waited for.
        wait(system, MAIN_COMPLETIONS, i32::from(STAGE_COUNT));
    }
    LEDGER.close();
}

unsafe extern "thiscall" fn signal_detour(system: *mut c_void, thread: i32, stage: i32) {
    let Ok(signal) = SIGNAL_HOOK.original() else {
        return;
    };
    if thread != WORKER_TOKENS {
        unsafe { signal(system, thread, stage) };
        return;
    }
    if let Some(count) = LEDGER.release_through(stage) {
        unsafe { release_tokens(signal, system, count) };
    }
}

unsafe extern "thiscall" fn wait_detour(system: *mut c_void, thread: i32, stage: i32) {
    let (Ok(wait), Ok(signal)) = (WAIT_HOOK.original(), SIGNAL_HOOK.original()) else {
        return;
    };
    if thread != MAIN_COMPLETIONS {
        unsafe { wait(system, thread, stage) };
        return;
    }
    let Some(count) = LEDGER.release_through(stage) else {
        return;
    };
    unsafe {
        release_tokens(signal, system, count);
        wait(system, thread, stage.min(i32::from(STAGE_COUNT)));
    }
}

#[cfg(test)]
mod tests {
    use super::{Ledger, STAGE_COUNT};

    /// Drive `ledger` with one bracket's calls in native order and return
    /// the tokens released inside it and outside it.
    fn bracket(ledger: &Ledger, calls: &[Call]) -> (u32, u32) {
        let (mut inside, mut outside) = (0, 0);
        for call in calls {
            let released = match *call {
                Call::Start => {
                    ledger.open();
                    None
                }
                Call::Signal(stage) | Call::Wait(stage) => ledger.release_through(stage),
                Call::Finish => {
                    let owed = ledger.finish();
                    ledger.close();
                    owed
                }
            };
            match released {
                Some(count) => inside += u32::from(count),
                None if matches!(call, Call::Signal(_)) => outside += 1,
                None => {}
            }
        }
        (inside, outside)
    }

    #[derive(Clone, Copy)]
    enum Call {
        Start,
        Signal(i32),
        Wait(i32),
        Finish,
    }

    use Call::{Finish, Signal, Start, Wait};

    #[test]
    fn swap_without_player_node_releases_every_stage() {
        // Main::Swap 0x00870294 -> Interface render 0x007136CA/0x007136DA.
        let ledger = Ledger::new();
        let calls = [Start, Signal(0x17), Wait(0x17), Finish];
        assert_eq!(bracket(&ledger, &calls), (u32::from(STAGE_COUNT), 0));
    }

    #[test]
    fn interface_wait_on_stale_flag_releases_its_stage() {
        // LoadingMenu::ShowChanges pads 1..0x16 (0x0078D166), then
        // DrawInterface_Screen waits on 0x17 without signalling (0x0071353A).
        let ledger = Ledger::new();
        let mut calls = vec![Start];
        for stage in 1..0x17 {
            calls.extend([Signal(stage), Wait(stage)]);
        }
        calls.extend([Wait(0x17), Finish]);
        assert_eq!(bracket(&ledger, &calls), (u32::from(STAGE_COUNT), 0));
    }

    #[test]
    fn screenshot_duplicate_interface_signal_is_dropped() {
        // DrawWorld_ImageSpace's interface signal (0x00713FA7), then the
        // screenshot's own (0x008791B5).
        let ledger = Ledger::new();
        let mut calls = vec![Start];
        for stage in 1..0x17 {
            calls.extend([Signal(stage), Wait(stage)]);
        }
        calls.extend([Signal(0x17), Signal(0x17), Wait(0x17), Finish]);
        assert_eq!(bracket(&ledger, &calls), (u32::from(STAGE_COUNT), 0));
    }

    #[test]
    fn signals_outside_a_bracket_release_nothing() {
        // Modal message pump 0x00704114 between two frames.
        let ledger = Ledger::new();
        let (inside, outside) = bracket(&ledger, &[Signal(0x17), Wait(0x17), Signal(0x17)]);
        assert_eq!((inside, outside), (0, 2));
        let calls = [Start, Signal(0x15), Signal(0x16), Signal(0x17), Finish];
        assert_eq!(bracket(&ledger, &calls), (u32::from(STAGE_COUNT), 0));
    }
}
