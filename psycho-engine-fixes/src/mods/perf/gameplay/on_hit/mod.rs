//! Skip repeated clear action checks in the OnHitWith form-list branch.
//!
//! One checked GetItem call site at the pre-CRT barrier. Ready admits the
//! engine thread. Each read-only run ends before a native check. Only empty
//! scratch capacity survives a run. The native loop owns the result, hits,
//! registering misses and the decision to continue after every such check.
//! See the location performance audit for the ABI and offline measurements.

use super::super::lighting_contract::{NativeRange, branch, word};
use crate::{events::EngineEvent, mods::feature_probe::Evidence};
use anyhow::{Result, ensure};
use libpsycho::os::windows::{
    hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
    winapi::get_current_thread_id,
};
use parking_lot::Mutex;
use std::{
    arch::naked_asm,
    sync::{
        OnceLock,
        atomic::{AtomicU32, AtomicU64, Ordering::*},
    },
};

type GetItem = unsafe extern "thiscall" fn(usize) -> usize;
static GET_ITEM: Rel32CallHookContainer<GetItem> = Rel32CallHookContainer::new();
static CONTRACT: OnceLock<Contract> = OnceLock::new();
static OWNER: AtomicU32 = AtomicU32::new(0);
static SKIPPED: AtomicU64 = AtomicU64::new(0);

// Each alternative is the complete reachable code at this fixed engine
// entry. In particular, lookup includes BOTH RET 8 exits. Bytes beyond
// the last reachable instruction are not part of the operation.
const PREDICATE: usize = 0x8d0360;
const ACCESSORS: [(usize, &[u8], &[&[u8]]); 5] = [
    (PREDICATE, include_bytes!("true.bin"), &[&[0xb0, 1, 0xc3]]),
    (
        0x5a90b0,
        include_bytes!("lookup.bin"),
        &[include_bytes!("lookup_leaf.bin")],
    ),
    (
        0x8256d0,
        include_bytes!("empty.bin"),
        &[include_bytes!("empty_leaf.bin")],
    ),
    (
        0x6815c0,
        include_bytes!("item.bin"),
        // 8B C1 and 89 C8 both copy ECX into EAX. Require the plain RET.
        &[include_bytes!("item_leaf.bin"), &[0x89, 0xc8, 0xc3]],
    ),
    (
        0x726070,
        include_bytes!("next.bin"),
        &[include_bytes!("next_leaf.bin")],
    ),
];

struct Contract {
    ranges: [NativeRange; 4],
    accessors: [NativeRange; ACCESSORS.len()],
    return_pc: usize,
    predicate: usize,
    run_depth: usize,
}

impl Contract {
    // Preparation verifies every mapping before publication. The executable
    // stays mapped until exit. This never synchronizes concurrent code edits.
    fn matches(&self) -> bool {
        self.ranges
            .iter()
            .chain(&self.accessors)
            .all(|r| unsafe { r.matches() })
    }
}

/// Install the inert call bridge once, before any engine code can execute it.
pub(super) fn install() -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary() && !crate::entry::is_initialized(),
        "OnHitWith requires the core pre-CRT barrier"
    );
    prepare(|va| va)
}

// Offline tests relocate the same ranges and relative call as one image.
fn prepare(address: impl Fn(usize) -> usize) -> Result<()> {
    let site = address(0x5ca767);
    let dispatch = NativeRange::new(
        "OnHitWith list",
        address(0x5ca73e),
        include_bytes!("dispatch.bin"),
    );
    dispatch.prepare(&[(site, &branch(0xe8, site, bridge as *const () as usize))])?;
    let frame = NativeRange::new(
        "OnHitWith frame",
        address(0x5ca6e0),
        &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x14],
    );
    let flag = NativeRange::new(
        "CheckFlag",
        address(0x5ca1c0),
        include_bytes!("check_flag.bin"),
    );
    let action = NativeRange::new(
        "CheckActionFlag",
        address(0x5a8ef0),
        include_bytes!("check_action.bin"),
    );
    let accessors = ACCESSORS.map(|(va, original, leaves)| {
        NativeRange::new("OnHitWith list accessor", address(va), original).with_alternatives(leaves)
    });
    for range in [&frame, &flag, &action].into_iter().chain(&accessors) {
        range.prepare(&[])?;
    }
    // SAFETY: exact E8 in the verified frame, ECX receiver, no stack args,
    // EAX payload address. The original entry is always called, including in tests.
    unsafe { GET_ITEM.init("OnHitWith GetItem", site as *mut _, bridge) }?;
    ensure!(
        GET_ITEM.predecessor_address()? == address(0x6815c0),
        "GetItem call redirected"
    );
    let contract = Contract {
        ranges: [frame, dispatch, flag, action],
        accessors,
        return_pc: site + 5,
        predicate: address(PREDICATE),
        run_depth: address(0x11caedc),
    };
    ensure!(CONTRACT.set(contract).is_ok(), "OnHitWith already prepared");
    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&GET_ITEM)?;
    transaction.commit();
    Ok(())
}

/// Publish only after the engine has finished plugin initialization.
pub(in crate::mods::perf) fn observe_event(event: EngineEvent) {
    if event != EngineEvent::Ready || !GET_ITEM.is_enabled() {
        return;
    }
    let Some(contract) = CONTRACT.get() else {
        return;
    };
    // Ready identifies the thread once. The dashboard and each evaluation
    // check the current code independently, so a temporary mismatch cannot
    // latch the feature off after the verified implementation returns.
    OWNER.store(get_current_thread_id(), Release);
    let mut admitted = true;
    for range in contract.ranges.iter().chain(&contract.accessors) {
        // Only a rejected range needs a cold diagnostic read.
        if !unsafe { range.matches() } {
            let error = range
                .diagnose()
                .err()
                .unwrap_or_else(|| anyhow::anyhow!("engine code changed during admission"));
            log::warn!("[ON_HIT_WITH] Retaining native searches ({error:#})");
            admitted = false;
        }
    }
    if admitted {
        log::info!("[ON_HIT_WITH] Form-list action index enabled");
    }
}

/// Report actual list checks elided, including partial prefixes.
pub(in crate::mods::perf) fn evidence() -> Evidence {
    Evidence::counted(
        OWNER.load(Acquire) != 0 && CONTRACT.get().is_some_and(Contract::matches),
        SKIPPED.load(Relaxed),
    )
}

// Preserve the original caller's EBP and return PC for validation, with an
// aligned cdecl call. EBX, EBP, ESI, EDI and ESP survive the thiscall.
#[unsafe(naked)]
unsafe extern "thiscall" fn bridge(_list: usize) -> usize {
    naked_asm!(
        "push ebx", "mov ebx, esp", "and esp, -16", "sub esp, 4",
        "push dword ptr [ebx + 4]", "push ebp", "push ecx", "call {select}",
        "mov esp, ebx", "pop ebx", "ret", select = sym select,
    )
}

// SAFETY: called only by bridge. The hook publishes its predecessor before
// activation. Only the exact direct call can borrow this EBP frame.
unsafe extern "C" fn select(head: usize, frame: usize, pc: usize) -> usize {
    let Ok(get) = GET_ITEM.original() else {
        // All verified GetItem bodies return the node itself.
        return head;
    };
    let item = unsafe { get(head) };
    let Some(contract) = CONTRACT.get() else {
        return item;
    };
    let owner = OWNER.load(Acquire);
    if owner == 0
        || pc != contract.return_pc
        || item != head
        || owner != get_current_thread_id()
        || !contract.matches()
    {
        return item;
    }
    // 5CA764 loads ECX from this private cursor. 5CA771 reloads it for
    // GetNext, so the payload address and the cursor must advance together.
    let current = frame.wrapping_sub(0xc) as *mut usize;
    if unsafe { current.read_volatile() } != head {
        return head;
    }
    // 5E25C1 increments this aligned runner count, 5E2714 decrements it.
    // Reject observed overlap and nesting. The counter provides no lock.
    let depth = unsafe { AtomicU32::from_ptr(contract.run_depth as *mut u32) };
    if depth.load(Relaxed) != 1 || unsafe { word(frame, 0x10) } == 0 {
        return head;
    }
    let locals = unsafe { word(frame, 0x1c) } as usize;
    if locals == 0 || unsafe { word(head, 4) } == 0 {
        return head;
    }
    let actions = unsafe { word(locals, 8) } as usize;
    if actions == 0 {
        return head;
    }
    let (cursor, skipped) = unsafe { prefix(head, actions, contract.predicate) };
    if skipped == 0 || depth.load(Relaxed) != 1 || unsafe { word(locals, 8) } as usize != actions {
        return head;
    }
    unsafe { current.write_volatile(cursor) };
    SKIPPED.fetch_add(skipped, Relaxed);
    cursor
}

// Bucket chains store one-based indices, never engine links. Keeping the
// first occurrence preserves native duplicate handling even across growth.
struct Entry {
    form: u32,
    previous: u16,
    hit: bool,
}

// Ready admits only the owner thread. Never wait on reentry.
// The system allocator grows this buffer only at new high-water marks.
static SCRATCH: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

struct Actions<'a> {
    buckets: [u16; 512],
    entries: &'a mut Vec<Entry>,
    next: usize,
    remaining: u16,
}

impl Actions<'_> {
    fn bucket(form: u32) -> usize {
        (form.wrapping_mul(0x9e37_79b9) >> 23) as usize
    }

    fn cached(&self, form: u32) -> Option<bool> {
        let mut slot = self.buckets[Self::bucket(form)];
        while slot != 0 {
            let entry = &self.entries[slot as usize - 1];
            if entry.form == form {
                return Some(!entry.hit);
            }
            slot = entry.previous;
        }
        None
    }

    // SAFETY: same borrowed list as GetActionObject(form, false). Advance
    // only to the first match. A null payload ends the native search.
    unsafe fn is_clear(&mut self, target: u32) -> bool {
        if let Some(clear) = self.cached(target) {
            return clear;
        }
        while self.next != 0 && self.remaining != 0 {
            self.remaining -= 1;
            let record = unsafe { word(self.next, 0) } as usize;
            if record == 0 {
                return false;
            }
            self.next = unsafe { word(self.next, 4) } as usize;
            let form = unsafe { word(record, 0) };
            if form == 0 || self.cached(form).is_some() {
                continue;
            }
            if self.entries.try_reserve(1).is_err() {
                return false;
            }
            let bucket = &mut self.buckets[Self::bucket(form)];
            let hit = unsafe { word(record, 4) } & 0x100 != 0;
            self.entries.push(Entry {
                form,
                previous: *bucket,
                hit,
            });
            // At most one insert per link, limited by remaining.
            *bucket = self.entries.len() as u16;
            if form == target {
                return !hit;
            }
        }
        false
    }
}

// SAFETY: the invoking script owns its FLST and action records throughout
// this straight-line read. Both lists store payload at +0 and next at +4.
// Only the verified constant-true virtual predicate may be bypassed. No
// engine allocator, virtual call or event dispatch runs while borrowing.
#[inline(never)]
unsafe fn prefix(mut cursor: usize, actions: usize, predicate: usize) -> (usize, u64) {
    let Some(mut entries) = SCRATCH.try_lock() else {
        return (cursor, 0);
    };
    let mut index = Actions {
        buckets: [0; 512],
        entries: &mut entries,
        next: actions,
        remaining: u16::MAX,
    };
    let mut skipped = 0;
    // Bound a single run even for a cyclic form list. The next native
    // iteration can start another run with fresh action flags.
    while skipped < 512 {
        let next = unsafe { word(cursor, 4) } as usize;
        let form = unsafe { word(cursor, 0) };
        if next == 0 || form == 0 || form & 3 != 0 {
            break;
        }
        let table = unsafe { word(form as usize, 0) } as usize;
        if table == 0
            || unsafe { word(table, 0xe4) } as usize != predicate
            || !unsafe { index.is_clear(form) }
            || unsafe { word(next, 0) } == 0
        {
            break;
        }
        // Leave at least one real check. Even a sentinel-terminated list
        // writes the result through the original x87 code.
        cursor = next;
        skipped += 1;
    }
    entries.clear();
    (cursor, skipped)
}

#[cfg(test)]
mod tests;
