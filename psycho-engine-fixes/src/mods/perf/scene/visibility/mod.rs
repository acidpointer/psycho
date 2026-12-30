//! Own ordinary sphere tests and direct fade traversal at the startup
//! barrier. Publish aligned EXE slots at Ready. After the render join,
//! allow one recovery per slot if a later initializer replaces it.
//! Keep custom cullers, shape callbacks and exterior admission intact.
//! Failure rolls back only acquired writes. Successful patches last to exit.

use crate::mods::perf::native::direct_calls::{DirectCalls, Entry, continuations};
use anyhow::{Result, ensure};
use core::arch::naked_asm;
use core::{
    ffi::c_void,
    sync::atomic::{AtomicBool, AtomicU16, Ordering},
};
use libpsycho::os::windows::{
    hook::{pointer::PointerSlotHookContainer, transaction::ModificationTransaction},
    memory::validate_memory_access,
    winapi::{PointerExchange, compare_exchange_pointer, load_pointer},
};
use traversal::on_visible;

#[cfg(test)]
mod tests;
mod traversal;
mod windows;

static CALLS: DirectCalls<5> = DirectCalls::new(windows::ENTRIES);

continuations! {
    AFTER_SCENE = 0xc4ef8a,
    AFTER_BASE = 0xa69682,
    ADMIT_BASE = 0xa6965b,
    NATIVE_NODE = 0xa5dbe0,
    AFTER_FIRST = 0xb4e55e,
    AFTER_MIDDLE = 0xb4e9e4,
    AFTER_LAST = 0xb4ea0f,
}

static INSTALLED: AtomicBool = AtomicBool::new(false);
const SLOTS: [usize; 14] = [
    0x109b680, 0x1017df8, 0x10c3278, 0x1017990, 0x1083c30, 0x10c1a30, 0x10c1c00, 0x10c1f88,
    0x10c2098, 0x10c21a8, 0x10c24d0, 0x10c27e8, 0x10c3088, 0x10c1de8,
];
// Ready and WorldFrame run serially on the main thread. Zero also covers
// a disabled switch, failed publication and exhausted recovery attempts.
const ALL_SLOTS: u16 = (1 << SLOTS.len()) - 1;
static RECOVERABLE: AtomicU16 = AtomicU16::new(0);
type Visit = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);
type Hooks = [PointerSlotHookContainer<Visit>; SLOTS.len()];
static NODES: Hooks = [const { PointerSlotHookContainer::new() }; SLOTS.len()];

fn visitor(site: usize) -> Visit {
    if site == 0x10c1de8 {
        traversal::multi_bound
    } else {
        on_visible
    }
}

// EXE addresses and the methods on either side identify the virtual.
// Its current destination is an ownership choice, never an ABI oracle.
fn verify_slot(site: usize, delta: usize) -> Result<()> {
    ensure!(
        load_pointer((site + delta - 4) as *mut _)? as usize == 0xa59cf0 + delta
            && load_pointer((site + delta + 4) as *mut _)? as usize == 0xa5dc30 + delta,
        "unexpected scene slot near {site:#x}"
    );
    Ok(())
}

fn apply(delta: usize, calls: &'static DirectCalls<5>) -> Result<ModificationTransaction> {
    for site in SLOTS {
        verify_slot(site, delta)?;
    }
    crate::mods::perf::multibound::verify_plane_math(0x4b6100 + delta)?;
    let mut tx = ModificationTransaction::new();
    calls.apply(delta, windows::CONTRACTS, &mut tx)?;
    Ok(tx)
}

/// Prepare the direct branches before any renderer work.
pub(in crate::mods::perf) fn install() -> Result<()> {
    apply(0, &CALLS)?.commit();
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

fn publish(delta: usize, hooks: &'static Hooks) -> Result<ModificationTransaction> {
    for site in SLOTS {
        verify_slot(site, delta)?;
    }
    let mut tx = ModificationTransaction::new();
    for (&site, hook) in SLOTS.iter().zip(hooks) {
        // These process-lifetime, aligned EXE slots all implement the same
        // thiscall virtual. The predecessor is retained for rollback only.
        unsafe {
            hook.init("NiNode visibility", (site + delta) as *mut _, visitor(site))?;
        }
        tx.enable_pointer(hook)?;
    }
    Ok(tx)
}

/// Publish after plugin initialization. Only a committed group arms recovery.
pub(in crate::mods::perf) fn ready() {
    if INSTALLED.load(Ordering::Acquire) {
        match publish(0, &NODES) {
            Ok(tx) => {
                tx.commit();
                RECOVERABLE.store(ALL_SLOTS, Ordering::Release);
                log::info!("[NODE_VISIBILITY] 14 node visibility slots active");
            }
            Err(e) => log::warn!(
                "[NODE_VISIBILITY] Node visibility unavailable, direct optimizations remain active: {e:#}"
            ),
        }
    }
}

/// WorldFrame follows the rendering task join. No executable writes, no
/// probing other images and no page protection changes for matching slots.
pub(in crate::mods::perf) fn world_frame() {
    let pending = RECOVERABLE.load(Ordering::Acquire);
    if pending != 0 {
        let remaining = recover(0, pending);
        if remaining != pending {
            RECOVERABLE.store(remaining, Ordering::Release);
        }
    }
}

fn recover(delta: usize, mut pending: u16) -> u16 {
    for (i, site) in SLOTS.into_iter().enumerate() {
        let bit = 1 << i;
        if pending & bit == 0 {
            continue;
        }
        let slot = (site + delta) as *mut _;
        let replacement = visitor(site) as *mut c_void;
        let Ok(current) = load_pointer(slot) else {
            continue;
        };
        if current == replacement {
            continue;
        }
        // Never race a second writer or get into a per-frame write loop.
        // This is a committed process-lifetime slot, never a chained call.
        pending &= !bit;
        if verify_slot(site, delta).is_ok()
            && validate_memory_access(current).is_ok()
            && matches!(
                compare_exchange_pointer(slot, current, replacement),
                Ok(PointerExchange::Exchanged)
            )
        {
            log::info!(
                "[NODE_VISIBILITY] Recovered visibility slot {site:#x} after late replacement"
            );
        } else {
            log::warn!(
                "[NODE_VISIBILITY] Visibility slot {site:#x} changed. Recovery stopped for this slot."
            );
        }
    }
    pending
}

/// Dashboard coverage requires both stages and current ownership.
pub(in crate::mods::perf) fn is_live() -> bool {
    INSTALLED.load(Ordering::Acquire)
        && CALLS.live()
        && SLOTS
            .iter()
            .all(|&s| load_pointer(s as *mut _).is_ok_and(|v| v == visitor(s) as *mut c_void))
}
