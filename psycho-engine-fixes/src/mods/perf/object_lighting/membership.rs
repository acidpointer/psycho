//! Fenced and unfenced acceleration of ShadowSceneLight::AddGeometry.
//!
//! Only the engine-ready thread may borrow the index. A native fence insertion
//! arms one list. Retirement, clear, a second fence, or an unexpected move
//! cancels it before another lookup. No node is retained by reference count.
//! Without a fence, only key membership matters. Frame-local sets never
//! supply a node. The original engine owns relinks, property updates and
//! cleanup. No heap work, waiting or diagnostics during a visit.

mod unfenced;

use super::super::lighting_contract::branch;
use crate::events::EngineEvent;
use anyhow::{Result, ensure};
use libpsycho::os::windows::{
    hook::transaction::ModificationTransaction,
    patch::{CodeSignature, OwnedCodePatch},
    winapi::get_current_thread_id,
};
use std::{
    arch::naked_asm,
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering::*},
    },
};

// Bound the fence table to 1 MiB, enough for a full u16 child array.
const LIMIT: usize = 1 << 16;
// Engine links are DWORD aligned. A consumed hash slot must remain occupied.
const CONSUMED: usize = 1;
const FRESH: usize = 1;
const SITES: usize = 7;
static PATCHES: OnceLock<[OwnedCodePatch; SITES]> = OnceLock::new();
static PREPARED: AtomicBool = AtomicBool::new(false);
static OWNER: AtomicU32 = AtomicU32::new(0);
// Writer bridges revoke both kinds of lookup before native recycling.
static FRAME_DIRTY: AtomicBool = AtomicBool::new(false);
static BUFFER: AtomicPtr<Scratch> = AtomicPtr::new(ptr::null_mut());
// Aligned native marker, low bit set until the first cold search. Zero
// disables all further index use until a new fence has been published.
static ARMED: AtomicUsize = AtomicUsize::new(0);
static RETIRING: AtomicU32 = AtomicU32::new(0);
static REMOVE_POS: AtomicUsize = AtomicUsize::new(0);
static REMOVE_KEY: AtomicUsize = AtomicUsize::new(0);
static HIT: AtomicUsize = AtomicUsize::new(0);
static MISS: AtomicUsize = AtomicUsize::new(0);
static CLEAR: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Default)]
struct Entry {
    key: usize,
    node: usize,
}

struct Scratch {
    fence: FenceIndex,
    frame: unfenced::FrameIndex,
}

// The unfenced hit does not use EDX. One cannot be a native node address.
const PRESENT: usize = 1;

// Safety: only the current nonempty list's live head may be read. The old
// head is compared as a scalar and never followed.
unsafe fn prepended(head: usize, old: usize) -> bool {
    let link = head as *const usize;
    head != 0
        && head != old
        && head & 3 == 0
        && unsafe { link.read() == old && link.add(1).read() == 0 }
}

struct FenceIndex {
    head: usize,
    first: usize,
    previous: usize,
    count: usize,
    rest: usize,
    remaining: usize,
    mask: usize,
    slots: [Entry; LIMIT * 2],
}

impl FenceIndex {
    fn bucket(&self, key: usize) -> usize {
        key.wrapping_mul(0x9e37_79b9) >> self.mask.leading_zeros()
    }

    fn reset(&mut self, head: usize, first: usize, previous: usize, count: usize) {
        self.head = head;
        self.previous = previous;
        self.first = first;
        self.rest = first;
        self.count = count;
        self.remaining = count - 1;
        // At most one insertion per skipped link, including duplicates.
        // Reset only the portion this fence can address.
        let size = self.remaining.next_power_of_two() * 2;
        self.mask = size - 1;
        self.slots[..size].fill(Entry::default());
    }

    // Safety: the fence, count, first remaining member and preceding move
    // still hold. Removal and clear revoke admission before unlinking.
    unsafe fn find(&mut self, target: usize) -> Option<usize> {
        let mut i = self.bucket(target);
        while self.slots[i].node != 0 {
            let entry = &mut self.slots[i];
            if entry.key == target && entry.node != CONSUMED {
                // Tombstones preserve the first-equal order of duplicates.
                return Some(std::mem::replace(&mut entry.node, CONSUMED));
            }
            i = (i + 1) & self.mask;
        }

        // Extend the prefix only through the native search's first hit.
        // Once visited, a link is either consumed or in the table. The
        // remaining budget guarantees an empty slot even on malformed cycles.
        while self.rest != 0 && self.remaining != 0 {
            let link = self.rest as *const usize;
            self.remaining -= 1;
            self.rest = unsafe { link.read() };
            let key = unsafe { link.add(2).read() };
            if key == target {
                return Some(link as usize);
            }
            let mut i = self.bucket(key);
            while self.slots[i].node != 0 {
                i = (i + 1) & self.mask;
            }
            self.slots[i] = Entry {
                key,
                node: link as usize,
            };
        }
        None
    }

    // Safety: the caller holds the scratch lease and a live current fence.
    // A miss exhausts only the suffix. Native insertion prepends before the
    // fence, so the same suffix and its first-equal ordering remain usable.
    unsafe fn select(&mut self, light: usize, marker: usize, target: usize) -> usize {
        let armed = ARMED.load(Acquire);
        let link = marker as *const usize;
        let head = unsafe { *((light + 0xe0) as *const usize) };
        let count = unsafe { *((light + 0xe8) as *const usize) };
        let first = unsafe { link.read() };
        if armed == marker {
            if first != self.first {
                return marker;
            }
            let previous = unsafe { link.add(1).read() };
            if count == self.count {
                if self.previous != previous || head != self.head {
                    return marker;
                }
            } else {
                // AddHead changes marker.prev only when the marker was head.
                // Count is a consistency check, never proof of lifetime.
                let expected = if self.head == marker {
                    head
                } else {
                    self.previous
                };
                if self.count.checked_add(1) != Some(count)
                    || previous != expected
                    || !unsafe { prepended(head, self.head) }
                {
                    return marker;
                }
                self.count = count;
                self.head = head;
                self.previous = previous;
            }
        } else {
            if armed != (marker | FRESH)
                || !(34..=LIMIT + 1).contains(&count)
                || ARMED
                    .compare_exchange(armed, marker, AcqRel, Acquire)
                    .is_err()
            {
                return marker;
            }
            self.reset(head, first, unsafe { link.add(1).read() }, count);
        }
        if let Some(node) = unsafe { self.find(target) } {
            // B702E0 moves the selected member directly before the marker.
            if head == marker {
                self.head = node;
            }
            self.previous = node;
            if first == node {
                self.first = unsafe { (node as *const usize).read() };
            }
            node
        } else if self.rest == 0 {
            // The count includes ordered hits already moved before the first
            // deep search. Null ends the suffix even with budget left. A miss
            // leaves the current predecessor in place until a native prepend.
            0
        } else {
            marker
        }
    }
}

// B9F50D, before any callback. Return an unconsumed node, PRESENT for an
// unfenced hit, zero for an exact miss, or the native start for fallback.
// Safety: the engine owns the live light and list for the whole search.
unsafe extern "C" fn select(light: usize, marker: usize, target: usize) -> usize {
    let fallback = || {
        if marker == 0 {
            unsafe { *((light + 0xe0) as *const usize) }
        } else {
            ARMED.store(0, Release);
            marker
        }
    };
    if OWNER.load(Acquire) != get_current_thread_id() || RETIRING.load(Acquire) != 0 {
        return fallback();
    }
    // Ready publishes once. Only its thread reaches this point, and writer
    // bridges never access BUFFER. Mark the lease unavailable before forming
    // a reference. No callback or allocation intervenes, so no locked swap
    // is needed. A nested lookup during the lease would see null.
    let buffer = BUFFER.load(Acquire);
    if buffer.is_null() {
        return fallback();
    }
    BUFFER.store(ptr::null_mut(), Release);
    let scratch = unsafe { &mut *buffer };
    let result = if marker == 0 {
        if FRAME_DIRTY.load(Acquire) {
            // Only this owner can clear the flag. Discard everything before
            // looking up a key, then reject any invalidation during the walk.
            FRAME_DIRTY.store(false, Release);
            scratch.frame.reset();
        }
        if RETIRING.load(Acquire) == 0 {
            unsafe { scratch.frame.contains(light, target) }
                .map(|found| if found { PRESENT } else { 0 })
        } else {
            None
        }
    } else {
        Some(unsafe { scratch.fence.select(light, marker, target) })
    };
    BUFFER.store(buffer, Release);
    if RETIRING.load(Acquire) != 0 {
        return fallback();
    }
    match result {
        Some(value) if marker == 0 && !FRAME_DIRTY.load(Acquire) => value,
        Some(value) if marker != 0 && value != marker && ARMED.load(Acquire) == marker => value,
        _ => fallback(),
    }
}

// After native AddHead, the old index is inaccessible even if this marker
// reuses the preceding marker's address. No fence may start inside removal.
#[unsafe(naked)]
unsafe extern "C" fn begin() {
    naked_asm!(
        "mov eax, [esi]", "mov [edi+0x138], eax",
        "pushfd", "push ecx", "xor ecx, ecx",
        "cmp dword ptr [{owner}], 0", "je 2f",
        "cmp dword ptr [esi+8], 33", "jbe 2f",
        "cmp dword ptr [esi+8], {max_count}", "ja 2f",
        "cmp dword ptr [{retiring}], 0", "jne 2f",
        "lea ecx, [eax+1]",
        "2:", "mov byte ptr [{dirty}], 1", "mov [{armed}], ecx", "pop ecx", "popfd", "ret",
        dirty = sym FRAME_DIRTY, owner = sym OWNER, retiring = sym RETIRING, armed = sym ARMED, max_count = const LIMIT + 1,
    );
}

#[unsafe(naked)]
unsafe extern "C" fn finish() {
    naked_asm!("mov byte ptr [{dirty}], 1", "mov dword ptr [{armed}], 0", "mov esi, [edi+0x138]", "ret", dirty = sym FRAME_DIRTY, armed = sym ARMED);
}

#[unsafe(naked)]
unsafe extern "C" fn detach() {
    naked_asm!("mov byte ptr [{dirty}], 1", "mov dword ptr [{armed}], 0", "mov esi, [ecx+0x138]", "ret", dirty = sym FRAME_DIRTY, armed = sym ARMED);
}

// The two thiscall removers take a hidden result and position/key, RET 8.
// Re-push both arguments under the writer guard. The native destructor
// callbacks may recurse. The guard never waits and never spans a frame.
macro_rules! remove_bridge {
    ($name:ident, $callee:ident) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            naked_asm!(
                "lock inc dword ptr [{retiring}]", "mov dword ptr [{armed}], 0", "mov byte ptr [{dirty}], 1",
                "push dword ptr [esp+8]", "push dword ptr [esp+8]", "call dword ptr [{callee}]",
                "pushfd", "mov dword ptr [{armed}], 0", "mov byte ptr [{dirty}], 1", "lock dec dword ptr [{retiring}]", "popfd", "ret 8",
                dirty = sym FRAME_DIRTY, armed = sym ARMED, retiring = sym RETIRING, callee = sym $callee,
            );
        }
    };
}
remove_bridge!(remove_pos, REMOVE_POS);
remove_bridge!(remove_key, REMOVE_KEY);

#[unsafe(naked)]
unsafe extern "C" fn clear() {
    naked_asm!(
        "lock inc dword ptr [{retiring}]", "mov dword ptr [{armed}], 0", "mov byte ptr [{dirty}], 1", "call dword ptr [{callee}]",
        "pushfd", "mov dword ptr [{armed}], 0", "mov byte ptr [{dirty}], 1", "lock dec dword ptr [{retiring}]", "popfd", "ret",
        dirty = sym FRAME_DIRTY, armed = sym ARMED, retiring = sym RETIRING, callee = sym CLEAR,
    );
}

// Entered by JMP. EDX holds the first equal node on fenced hits.
// With EDI zero, B9F581 skips the only use of EDX (MoveNodeBefore).
// The native loop and the final check of a selected node read next,
// then payload. The original continuation owns both outcomes.
// No XMM/x87 value is live after the RTTI call at B9F4C5. Index arithmetic
// is integer only. The callee preserves the four nonvolatile registers.
#[unsafe(naked)]
unsafe extern "C" fn search() {
    naked_asm!(
        "test edi, edi", "jnz 2f", "mov eax, [ebx+0xe0]",
        "cmp dword ptr [ebx+0xe8], 33", "jb 5f", "jmp 9f",
        "2:", "mov edx, edi", "cmp [edx+8], esi", "je 8f", "mov eax, [edx]",
        "mov ecx, [{armed}]", "cmp ecx, edi", "je 4f",
        "and ecx, -2", "cmp ecx, edi", "jne 5f",
        "9:", "mov ecx, 8",
        "3:", "test eax, eax", "jz 7f", "mov edx, eax", "mov eax, [eax]",
        "cmp [edx+8], esi", "je 8f", "dec ecx", "jnz 3b",
        "test eax, eax", "jz 7f",
        "4:", "push ebp", "mov ebp, esp", "and esp, -16",
        "push 0", "push esi", "push edi", "push ebx",
        "call {select}", "mov esp, ebp", "pop ebp",
        "cmp eax, {present}", "je 8f",
        "5:", "test eax, eax", "jz 7f",
        "6:", "mov edx, eax", "mov eax, [eax]", "cmp [edx+8], esi", "je 8f",
        "test eax, eax", "jnz 6b",
        "7:", "jmp dword ptr [{miss}]",
        "8:", "jmp dword ptr [{hit}]",
        armed = sym ARMED, select = sym select, present = const PRESENT, hit = sym HIT, miss = sym MISS,
    );
}

const SEARCH: &[u8; 34] = &[
    0x8b, 0xc7, 0x85, 0xff, 0x75, 6, 0x8b, 0x83, 0xe0, 0, 0, 0, 0x85, 0xc0, 0x74, 0x12, 0x8d, 0x49,
    0, 0x8d, 0x48, 8, 0x8b, 0xd0, 0x8b, 0, 0x39, 0x31, 0x74, 0x54, 0x85, 0xc0, 0x75, 0xf1,
];

fn search_patch(site: usize) -> OwnedCodePatch {
    // B9F50D..B9F52E. Keep ordered hits inline until a long search
    // builds the index. Then even a head hit must advance the cursor.
    let mut bytes = [
        0x85, 0xff, 0x74, 24, // no fence -> slow
        0x39, 0x77, 8, 0x74, 19, // marker match -> slow
        0x8b, 0x17, 0x85, 0xd2, 0x74, 19, // empty suffix -> miss
        0x39, 0x72, 8, 0x75, 8, // disordered -> slow
        0x3b, 0x3d, 0, 0, 0, 0, 0x75, 0x56, // inactive -> ordered hit
        0, 0, 0, 0, 0, 0x90,
    ];
    bytes[22..26].copy_from_slice(&(&raw const ARMED as usize).to_le_bytes());
    bytes[28..33].copy_from_slice(&branch(0xe9, site + 28, search as *const () as usize));
    HIT.store(site + 0x72, Release);
    MISS.store(site + SEARCH.len(), Release);
    OwnedCodePatch::new(
        "Light membership search",
        site,
        SEARCH,
        Box::leak(Box::new(bytes)),
    )
}

fn bridge(site: usize, original: &'static [u8], target: unsafe extern "C" fn()) -> OwnedCodePatch {
    let mut bytes = vec![0x90; original.len()];
    bytes[..5].copy_from_slice(&branch(0xe8, site, target as usize));
    OwnedCodePatch::new("Light membership index", site, original, bytes.leak())
}

// The relink must remove exactly one node and publish it immediately
// before the marker. Recheck that body and the unpatched receiver setup at
// Ready as well as preflight. A changed provider cannot authorize an index.
fn verify_contract(address: impl Fn(usize) -> usize) -> Result<()> {
    const RANGES: &[(usize, &[u8])] = &[
        (
            0xb702e0,
            &[
                0x8b, 0x44, 0x24, 0x04, 0x8b, 0x54, 0x24, 0x08, 0x3b, 0xc2, 0x74, 0x43, 0x56, 0x39,
                0x01, 0x75, 0x04, 0x8b, 0x30, 0x89, 0x31, 0x39, 0x11, 0x75, 0x02, 0x89, 0x01, 0x39,
                0x41, 0x04, 0x75, 0x06, 0x8b, 0x70, 0x04, 0x89, 0x71, 0x04, 0x8b, 0x08, 0x85, 0xc9,
                0x74, 0x06, 0x8b, 0x70, 0x04, 0x89, 0x71, 0x04, 0x8b, 0x48, 0x04, 0x85, 0xc9, 0x74,
                0x04, 0x8b, 0x30, 0x89, 0x31, 0x8b, 0x4a, 0x04, 0x89, 0x48, 0x04, 0x89, 0x10, 0x5e,
                0x85, 0xc9, 0x74, 0x02, 0x89, 0x01, 0x89, 0x42, 0x04, 0xc2, 0x08, 0x00,
            ],
        ),
        (0xb9f480, &[0x53, 0xb8, 1, 0, 0, 0, 0x56, 0x8b, 0xd9]),
        (
            0xb9f563,
            &[0x8d, 0x8b, 0xe0, 0, 0, 0, 0xe8, 0x32, 0xbf, 7, 0],
        ),
        // Nonempty AddHead publishes the old head as next and increments
        // count before replacing the head. Both growth checks rely on it.
        (
            0xc1b4f0,
            &[
                0xc7, 0x46, 0x04, 0, 0, 0, 0, 0x8b, 0x17, 0x89, 0x16, 0x8b, 0x07, 0x85, 0xc0, 0x74,
                0x0e, 0x89, 0x70, 0x04, 0xff, 0x03, 0x89, 0x37,
            ],
        ),
        (0xb9fc91, &[0x53, 0x8b, 0xce, 0xe8, 7, 0xb8, 7, 0]),
        (
            0xb9ef30,
            &[0x53, 0x56, 0x57, 0x8b, 0xf9, 0x8b, 0xb7, 0xe0, 0, 0, 0],
        ),
        (
            0xba01c3,
            &[
                0x8b, 0xf1, 0x8b, 0x7c, 0x24, 0x20, 0x8b, 0x8f, 0xa8, 0, 0, 0,
            ],
        ),
        (0xba0202, &[0x8d, 0x8e, 0xe0, 0, 0, 0]),
        (
            0xba023b,
            &[
                0x8d, 0x8e, 0xe0, 0, 0, 0, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0,
            ],
        ),
        (0xba02b0, &[0x56, 0x57, 0x8b, 0xf9]),
        (
            0xe74d40,
            &[
                0x51, 0x53, 0x8b, 0x19, 0x55, 0x33, 0xed, 0x89, 0x4c, 0x24, 8,
            ],
        ),
    ];
    for &(va, expected) in RANGES {
        CodeSignature::new("Light membership contract", address(va), expected).verify()?;
    }
    // The SEH handler operands following these opcodes are relocated.
    for va in [0xb9fba0, 0xba01a0, 0xb9efa0, 0xb9fcc0] {
        CodeSignature::new("Light list entry", address(va), &[0x6a, 0xff, 0x68]).verify()?;
    }
    CodeSignature::new(
        "Light membership search",
        address(0xb9f507),
        &[0x8b, 0xbb, 0x38, 1, 0, 0],
    )
    .verify()?;
    CodeSignature::new(
        "Move before light marker",
        address(0xb9f57f),
        &[
            0x85, 0xff, 0x74, 0x0d, 0x57, 0x52, 0x8d, 0x8b, 0xe0, 0, 0, 0, 0xe8, 0x50, 0x0d, 0xfd,
            0xff, 0x8b, 0x76, 0x20, 0x85, 0xf6, 0x75, 0x05,
        ],
    )
    .verify()?;
    Ok(())
}

fn prepare(address: impl Fn(usize) -> usize) -> Result<[OwnedCodePatch; SITES]> {
    verify_contract(&address)?;
    CodeSignature::new("Light search loop", address(0xb9f50d), SEARCH).verify()?;
    let patches = [
        bridge(
            address(0xb9fc99),
            &[0x8b, 6, 0x89, 0x87, 0x38, 1, 0, 0],
            begin,
        ),
        bridge(address(0xba02b4), &[0x8b, 0xb7, 0x38, 1, 0, 0], finish),
        bridge(address(0xb9e771), &[0x8b, 0xb1, 0x38, 1, 0, 0], detach),
        bridge(
            address(0xba0208),
            &[0xe8, 0x93, 0xed, 0xff, 0xff],
            remove_pos,
        ),
        bridge(
            address(0xba0249),
            &[0xe8, 0x72, 0xfa, 0xff, 0xff],
            remove_key,
        ),
        bridge(address(0xb9ef7e), &[0xe8, 0xbd, 0x5d, 0x2d, 0], clear),
        search_patch(address(0xb9f50d)),
    ];
    for patch in patches {
        patch.verify()?;
    }
    REMOVE_POS.store(address(0xb9efa0), Release);
    REMOVE_KEY.store(address(0xb9fcc0), Release);
    CLEAR.store(address(0xe74d40), Release);
    Ok(patches)
}

/// Install all invalidations before the search at the quiescent barrier.
pub(super) fn install() -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary() && !crate::entry::is_initialized(),
        "light membership requires the pre-CRT barrier"
    );
    let patches = prepare(|va| va)?;
    ensure!(PATCHES.set(patches).is_ok(), "already prepared");
    let mut transaction = ModificationTransaction::new();
    let sites = PATCHES
        .get()
        .ok_or_else(|| anyhow::anyhow!("missing light index patches"))?;
    for patch in sites {
        transaction.apply_patch(patch)?;
    }
    transaction.commit();
    PREPARED.store(true, Release);
    Ok(())
}

/// Whether main-thread admission passed the late patch checks.
pub(in crate::mods::perf) fn is_live() -> bool {
    OWNER.load(Acquire) != 0
}

fn activate() -> Result<()> {
    let mut storage = Vec::<Scratch>::new();
    storage.try_reserve_exact(1)?;
    let buffer = storage.as_mut_ptr();
    // Every field is an integer or array of integers. The installed bridges
    // outlive the world and reuse this allocation until process exit.
    unsafe { buffer.write_bytes(0, 1) };
    std::mem::forget(storage);
    BUFFER.store(buffer, Release);
    OWNER.store(get_current_thread_id(), Release);
    Ok(())
}

/// Publish only at Ready. World teardown revokes all cursor admission.
pub(in crate::mods::perf) fn observe_event(event: EngineEvent) {
    match event {
        EngineEvent::Ready if PREPARED.load(Acquire) => {
            if verify_contract(|va| va).is_err()
                || !PATCHES
                    .get()
                    .is_some_and(|p| p.iter().all(|site| site.is_applied()))
            {
                log::warn!("[LIGHT_MEMBERSHIP] Sites changed, native search retained");
            } else if let Err(error) = activate() {
                log::warn!(
                    "[LIGHT_MEMBERSHIP] Index unavailable, native search retained ({error})"
                );
            } else {
                log::info!("[LIGHT_MEMBERSHIP] Fenced and unfenced geometry indexes enabled");
            }
        }
        EngineEvent::WorldFrame => FRAME_DIRTY.store(true, Release),
        EngineEvent::WorldUnload => {
            ARMED.store(0, Release);
            FRAME_DIRTY.store(true, Release);
        }
        _ => {}
    }
}

#[cfg(test)]
#[path = "light_membership_tests.rs"]
mod tests;
