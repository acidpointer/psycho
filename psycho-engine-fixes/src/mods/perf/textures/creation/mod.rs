//! Out-of-lock 2D texture creation for FalloutNV 1.4.0.525.
//!
//! Every renderer-data creation runs inside the renderer's source-data
//! critical section (`renderer + 0x180`). The dominant work in that region is
//! Create's fast path: `LoadFromFilename` reads the file and calls
//! `D3DXCreateTextureFromFileInMemory`. Main, IO, loading-menu, and NIF threads
//! therefore build textures one at a time. This module lets the fast path of
//! different textures run concurrently on those existing threads. It adds no
//! thread, no queue, and no asset-specific policy.
//!
//! A caller that holds the lock exactly once and whose texture meets the
//! fast-path predicates claims it, leaves the lock, and runs native Create.
//! The native bridges (`native.rs`) keep the converter path under the lock:
//!
//! - On fast-path success, the native epilogue publishes `+0x24`. The claim is
//!   freed and the lock re-entered; the caller returns the native result.
//! - On abort, the unpublished object is deleted and the claim stays
//!   `ABORTED`. The next thread to hold the lock reruns Create. The rerun
//!   restores the four fields the failed fast path wrote and enters the
//!   converter, the same continuation as vanilla's failure branch.
//!
//! Ordering and ownership:
//!
//! - A same-texture caller re-checks `+0x24` under the lock. If the texture is
//!   claimed, it releases the lock, waits for the claim, and re-checks. A
//!   claimant frees its claim before re-entering the lock. Its out-of-lock work
//!   never needs `+0x180`, so a waiter that cannot release a recursively held
//!   lock still cannot deadlock on it.
//! - A waiter can return a renderer data object another thread published.
//!   Vanilla callers check `+0x24` first and then skip creation. The Prepare
//!   caller's changed flag is never read (see the plan's P1 record).
//! - Ineligible textures, recursive lock holders, and a full claim table take
//!   the unchanged native path under the lock.
//!
//! Every request's outcome, including each native fallback reason, is
//! counted and logged at milestones by `outcomes.rs`.
//!
//! Failure and cost: preflight covers every native body that the contract
//! relies on. A mismatch or a write error rolls back and leaves vanilla
//! creation. Per creation, the added work is one thread-id read, a 16-slot
//! scan, and two lock transitions. Same-texture waits spin briefly, then
//! block until the claim changes. The one external assumption is that concurrent
//! `D3DXCreateTextureFromFileInMemory` calls on the multithreaded device are
//! safe. User runtime acceptance gates it, and
//! `performance.parallel_texture_creation = false` restores native locked
//! creation. The contract is in `docs/fnv_parallel_texture_loading_plan.md`.

mod claims;
mod native;
mod outcomes;
mod signatures;

use std::{ffi::c_void, ptr};

use anyhow::{Result, ensure};
use libpsycho::os::windows::{
    hook::transaction::ModificationTransaction,
    winapi::{BorrowedCriticalSection, get_current_thread_id},
};

use claims::{Claim, ClaimTable, Mode, SavedFields, Ticket};
use native::CallSite;
use outcomes::{Event, Outcome};

static CLAIMS: ClaimTable = ClaimTable::new();

// NiSourceTexture fields read by the native fast-path predicates.
const RENDERER_DATA: usize = 0x24;
const PERSISTENT_SOURCE_DATA: usize = 0x38;
const SOURCE_PIXEL_DATA: usize = 0x3C;
const LOAD_DIRECT_HINT: usize = 0x41;

// Texture-data fields written by a failed fast path (signatures.rs).
const SAVED_FIELDS: [usize; 3] = [0x0C, 0x10, 0x68];
const SAVED_BYTE: usize = 0x6D;

/// Install the three creation-call redirects and two Create bridges.
///
/// Runs once at the quiescent pre-CRT activation barrier. Any contract
/// mismatch or write error leaves native creation in place.
pub(crate) fn install() -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary() && !crate::entry::is_initialized(),
        "Texture creation installation requires core activation at the pre-CRT barrier"
    );
    native::verify()?;
    let mut transaction = ModificationTransaction::new();
    if let Err(error) = native::apply(&mut transaction) {
        log::error!("[TEXTURE_CREATION] Installation failed; rolling back owned writes: {error:#}");
        return Err(error);
    }
    transaction.commit();
    log::info!("[TEXTURE_CREATION] Out-of-lock 2D texture creation active");
    Ok(())
}

/// Redirect target for `0x00E6DC5F` in `CreateSourceTexture`.
pub(super) unsafe extern "C" fn create_from_source_texture(
    texture: *mut c_void,
    renderer: *mut c_void,
) -> *mut c_void {
    unsafe { create(CallSite::CreateSourceTexture, texture, renderer) }
}

/// Redirect target for `0x00E90B68` (Prepare).
pub(super) unsafe extern "C" fn create_from_prepare(
    texture: *mut c_void,
    renderer: *mut c_void,
) -> *mut c_void {
    unsafe { create(CallSite::Prepare, texture, renderer) }
}

/// Redirect target for `0x00E90CB3` (Precache).
pub(super) unsafe extern "C" fn create_from_precache(
    texture: *mut c_void,
    renderer: *mut c_void,
) -> *mut c_void {
    unsafe { create(CallSite::Precache, texture, renderer) }
}

/// Claim-aware replacement for one native creation call.
///
/// # Safety
/// Native call-site contract: `texture` is a live `NiSourceTexture` (or NULL),
/// and the caller holds the source-data lock of `site`.
unsafe fn create(site: CallSite, texture: *mut c_void, renderer: *mut c_void) -> *mut c_void {
    let (outcome, data) = unsafe { create_counted(site, texture, renderer) };
    outcomes::record(outcome);
    data
}

/// `create` without accounting: the result and how it was reached.
///
/// # Safety
/// Same contract as `create`.
unsafe fn create_counted(
    site: CallSite,
    texture: *mut c_void,
    renderer: *mut c_void,
) -> (Outcome, *mut c_void) {
    let native = |outcome| (outcome, unsafe { native::create(texture, renderer) });
    let Some(lock) = (!texture.is_null())
        .then(|| held_lock(site, renderer))
        .flatten()
    else {
        return native(Outcome::NoLock);
    };
    let depth = match lock.owned_recursion() {
        Some(depth) if depth > 0 => depth,
        rejected => return native(Outcome::lock_rejection(site, rejected.is_some())),
    };
    let caller = get_current_thread_id();
    let key = texture as usize;
    let mut waited = false;
    let mut aborted = false;
    loop {
        let published = unsafe { renderer_data(texture) };
        if !published.is_null() {
            return (Outcome::Published, published);
        }
        match CLAIMS.find(key, caller) {
            // Another lock holder already reran this caller's aborted claim
            // and published nothing; that is this creation's result.
            None if aborted => return (Outcome::RerunElsewhere, ptr::null_mut()),
            None if waited => return native(Outcome::AfterWait),
            None if depth > 1 => return native(Outcome::Recursive),
            None => {
                if let Some(reason) = unsafe { ineligibility(texture, renderer) } {
                    return native(reason);
                }
                let Some(ticket) = CLAIMS.claim(key, caller) else {
                    return native(Outcome::TableFull);
                };
                match unsafe { create_out_of_lock(lock, ticket, caller, texture, renderer) } {
                    Some(data) => return (Outcome::Parallel, data),
                    None => aborted = true,
                }
            }
            Some(Claim::OutOfLock(ticket)) => {
                waited = true;
                if depth == 1 {
                    outcomes::observe(Event::Wait);
                    // SAFETY: owned exactly once; nothing protected by the
                    // lock is touched until the guard re-enters it.
                    let _released = unsafe { lock.suspend_ownership() };
                    CLAIMS.wait(ticket);
                } else {
                    // A recursive holder cannot release the lock. The claimant
                    // never needs it: its fast path aborts at the converter.
                    observe_nested_wait();
                    CLAIMS.wait(ticket);
                }
            }
            Some(Claim::Aborted(index)) => {
                CLAIMS.begin_rerun(index, caller);
                let data = unsafe { native::create(texture, renderer) };
                CLAIMS.release(index);
                return (Outcome::Rerun, data);
            }
            Some(Claim::OwnedByCaller(index)) => {
                // Same-texture creation nested inside this thread's own
                // out-of-lock Create or rerun. Hide the outer claim so the
                // bridges treat the nested Create as a native one under the
                // lock, as vanilla's recursive lock would run it.
                let _hidden = CLAIMS.hide_owner(index, caller);
                return native(Outcome::Nested);
            }
        }
    }
}

/// Run native Create for a claimed texture with the lock released.
/// Returns `None` when its fast path aborted. The claim then belongs to the
/// next lock holder, which may already be rerunning or have finished it.
///
/// # Safety
/// The caller holds `lock` exactly once and owns `ticket` on `texture`.
unsafe fn create_out_of_lock(
    lock: BorrowedCriticalSection,
    ticket: Ticket,
    caller: u32,
    texture: *mut c_void,
    renderer: *mut c_void,
) -> Option<*mut c_void> {
    let released = unsafe { lock.suspend_ownership() };
    let data = unsafe { native::create(texture, renderer) };
    // Frees a completed claim before re-entering: a recursive holder may be
    // waiting on it while it owns the lock.
    let completed = CLAIMS.finish(ticket, caller);
    drop(released);
    completed.then_some(data)
}

/// The source-data lock the native caller of `site` holds.
fn held_lock(site: CallSite, renderer: *mut c_void) -> Option<BorrowedCriticalSection> {
    let renderer = match site {
        CallSite::CreateSourceTexture => renderer as usize,
        // SAFETY: fixed renderer-singleton slot in the supported image.
        CallSite::Prepare | CallSite::Precache => unsafe {
            ptr::read_volatile(native::RENDERER_SINGLETON as *const usize)
        },
    };
    if renderer == 0 {
        return None;
    }
    let lock = renderer.checked_add(native::SOURCE_DATA_LOCK_OFFSET)?;
    // SAFETY: the live renderer embeds its source-data critical section.
    unsafe { BorrowedCriticalSection::from_raw(lock as *mut c_void) }.ok()
}

/// The first native fast-path predicate of Create (`0x00E68EFF`..
/// `0x00E68FAC`) that `texture` fails, or `None` when it may run out of lock.
/// `held_lock` already rejected a null renderer.
///
/// # Safety
/// `texture` is a live `NiSourceTexture`; the caller holds the source lock.
unsafe fn ineligibility(texture: *mut c_void, renderer: *mut c_void) -> Option<Outcome> {
    let base = texture.cast::<u8>();
    let reason = unsafe {
        if renderer.is_null() {
            Outcome::NoLock
        } else if ptr::read_volatile(native::FAST_PATH_ENABLED as *const u8) == 0 {
            Outcome::FastPathOff
        } else if ptr::read_volatile(base.add(PERSISTENT_SOURCE_DATA).cast::<usize>()) != 0 {
            Outcome::PersistentData
        } else if ptr::read_volatile(base.add(SOURCE_PIXEL_DATA).cast::<usize>()) != 0 {
            Outcome::PixelData
        } else if ptr::read_volatile(base.add(LOAD_DIRECT_HINT)) == 0 {
            Outcome::NoDirectHint
        } else if native::is_cube_map(texture) {
            Outcome::CubeMap
        } else {
            return None;
        }
    };
    Some(reason)
}

/// # Safety
/// `texture` is a live `NiSourceTexture`.
unsafe fn renderer_data(texture: *mut c_void) -> *mut c_void {
    unsafe {
        ptr::read_volatile(
            texture
                .cast::<u8>()
                .add(RENDERER_DATA)
                .cast::<*mut c_void>(),
        )
    }
}

/// Create claim gate query (`native::claim_gate_bridge`): 0 native,
/// 1 out-of-lock owner, 2 rerun owner after restoring the saved fields.
pub(super) extern "C" fn bridge_mode(texture: *mut c_void, data: *mut c_void) -> u32 {
    match CLAIMS.mode(texture as usize, get_current_thread_id()) {
        Mode::Native => 0,
        Mode::OutOfLock(_) => 1,
        Mode::Rerun(saved) => {
            // SAFETY: `data` is this Create's freshly constructed object.
            unsafe { restore_fields(data, saved) };
            2
        }
    }
}

/// Claim gate abort (`native::claim_gate_bridge`), reached only by an
/// out-of-lock owner whose `+0x38`/`+0x3C` is set.
pub(super) extern "C" fn bridge_abort_at_gate(texture: *mut c_void, data: *mut c_void) -> u32 {
    bridge_abort(texture, data, Event::GateAbort)
}

/// Converter entry (`native::converter_entry_bridge`): aborts an out-of-lock
/// owner whose fast path failed; 0 lets every other creation convert.
pub(super) extern "C" fn bridge_abort_at_converter(texture: *mut c_void, data: *mut c_void) -> u32 {
    bridge_abort(texture, data, Event::ConverterAbort)
}

/// Abort an out-of-lock owner: delete its unpublished object, mark the claim
/// aborted, return 1. Returns 0 for every other creation.
fn bridge_abort(texture: *mut c_void, data: *mut c_void, event: Event) -> u32 {
    let Mode::OutOfLock(index) = CLAIMS.mode(texture as usize, get_current_thread_id()) else {
        return 0;
    };
    outcomes::observe(event);
    // SAFETY: bridges call this at 0x00E68F81 or 0x00E68FD0 with `data` the
    // Create frame's constructed, unpublished object (EBP). It holds no D3D
    // texture or palette there (SetD3DTexture writes +0x64 only on success).
    let saved = unsafe { saved_fields(data) };
    unsafe { native::delete_texture_data(data) };
    CLAIMS.abort(index, saved);
    1
}

unsafe fn saved_fields(data: *mut c_void) -> SavedFields {
    let base = data.cast::<u8>();
    let [first, second, third] =
        SAVED_FIELDS.map(|offset| unsafe { ptr::read_volatile(base.add(offset).cast::<u32>()) });
    let byte = unsafe { ptr::read_volatile(base.add(SAVED_BYTE)) };
    [first, second, third, u32::from(byte)]
}

unsafe fn restore_fields(data: *mut c_void, saved: SavedFields) {
    let base = data.cast::<u8>();
    for (offset, value) in SAVED_FIELDS.into_iter().zip(saved) {
        unsafe { ptr::write_volatile(base.add(offset).cast::<u32>(), value) };
    }
    // The fourth slot was widened from this byte by `saved_fields`.
    unsafe { ptr::write_volatile(base.add(SAVED_BYTE), saved[3] as u8) };
}

fn observe_nested_wait() {
    let count = outcomes::observe(Event::NestedWait);
    if count.is_power_of_two() {
        log::warn!(
            "[TEXTURE_CREATION] Recursive source-lock holder waited on a claim (total={count})"
        );
    }
}

/// Live out-of-lock creation and the creations it handled.
pub(crate) fn evidence() -> crate::mods::feature_probe::Evidence {
    crate::mods::feature_probe::Evidence::counted(native::calls_are_live(), outcomes::requests())
}
