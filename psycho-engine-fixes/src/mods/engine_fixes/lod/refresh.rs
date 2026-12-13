//! Coalesced native LOD manager refresh after handoff verdict changes.
//!
//! The native manager attaches finished blocks and re-runs object segment and
//! leaf selection only inside `BGSTerrainManager::Update`. Its per-frame caller,
//! `PlayerCharacter::UpdateCamera`, runs that update when the camera has moved
//! more than 512 units or when the manager's needs-update byte at `+0x28` is
//! set. Native code sets that byte when a block load finishes, when an ordinary
//! fade completes, and when tree references change. Two hide-verdict changes
//! set no flag: a Psycho handoff veto that starts or ends without a
//! native flag write, and `TESObjectCELL::FadeToLowDetail` during cell detach.
//! Either one left the previous selection on screen until the camera moved
//! 512 units: stale LOD drawn over attached geometry, or a hole in the grid.
//!
//! Publishers set one process-wide atomic request from any thread. The single
//! per-frame getter call at `0x0094C1BD` consumes it on the main thread and
//! reports the manager update as needed. The native update then clears its own
//! byte. Requests made within one frame produce one update. This module writes
//! no native memory and holds no engine pointer. It allocates nothing, takes no
//! locks, and calls into the engine only through the getter provider it chains.
//! Rolling back the shared handoff transaction removes the getter site, which
//! leaves any outstanding request unused.

use super::native::Site;
use libpsycho::{ffi::fnptr::FnPtr, os::windows::hook::transaction::ModificationTransaction};
use std::{
    ffi::c_void,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

static REQUESTED: AtomicBool = AtomicBool::new(false);
static REQUESTS: AtomicU64 = AtomicU64::new(0);
static SERVED: AtomicU64 = AtomicU64::new(0);

/// `PlayerCharacter::UpdateCamera`: `call BGSTerrainManager::GetNeedsImmediateUpdate`
/// with the active worldspace manager in ECX; AL selects `Update(pos, 15)`.
static GATE: Site = Site::new(
    "lod_refresh_gate",
    0x94C1BD,
    &[0xE8, 0xCE, 0x8B, 0x02, 0x00],
    true,
);

/// Ask for one native manager update at the next per-frame camera update.
pub(super) fn request() {
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    REQUESTED.store(true, Ordering::Release);
}

/// Install the getter site in the handoff transaction that owns the verdicts.
pub(super) fn install(tx: &mut ModificationTransaction) -> anyhow::Result<()> {
    GATE.install(tx, gate as *const () as usize)
}

/// Append refresh counts without touching native state.
pub(super) fn append_report(out: &mut String) {
    use std::fmt::Write;
    let _ = writeln!(
        out,
        "LOD refresh requests={} served={}",
        REQUESTS.load(Ordering::Relaxed),
        SERVED.load(Ordering::Relaxed)
    );
}

/// Combine the native needs-update byte with a pending Psycho request.
///
/// A native update also covers a pending request because the request was
/// published before this frame's manager update.
fn consume(native: u8) -> u8 {
    if !REQUESTED.swap(false, Ordering::AcqRel) {
        return native;
    }
    if native == 0 {
        SERVED.fetch_add(1, Ordering::Relaxed);
    }
    1
}

unsafe extern "thiscall" fn gate(manager: *mut c_void) -> u8 {
    // Only the installed site calls this; installation captured the original
    // executable E8 target before activation.
    let provider = unsafe {
        FnPtr::<unsafe extern "thiscall" fn(*mut c_void) -> u8>::from_address_unchecked(
            GATE.provider(),
        )
    }
    .as_fn();
    consume(unsafe { provider(manager) })
}

#[cfg(test)]
pub(super) fn take_for_test() -> bool {
    REQUESTED.swap(false, Ordering::AcqRel)
}

/// Serialize tests that observe the process-wide request or publication table.
#[cfg(test)]
pub(super) fn test_lock() -> parking_lot::MutexGuard<'static, ()> {
    static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    LOCK.lock()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_frame_consumes_coalesced_requests_and_native_update_covers_them() {
        let _guard = test_lock();
        take_for_test();
        assert_eq!(consume(0), 0);
        request();
        request();
        assert_eq!(consume(0), 1);
        assert_eq!(consume(0), 0, "coalesced requests produced a second update");
        request();
        assert_eq!(consume(1), 1);
        assert_eq!(consume(0), 0, "native update did not cover the request");
        assert_eq!(consume(1), 1, "native request was dropped");
    }
}
