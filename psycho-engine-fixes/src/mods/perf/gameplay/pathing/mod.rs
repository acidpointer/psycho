//! Speed up the repeated bucket search in the path request iterator.
//!
//! Only the search call in GetNext is redirected. The game still locks the
//! map, chooses the TLS interface, publishes the result and clears hazards.
//! No node survives a call. Marked or unstable links restart in native code
//! so that only the game can unlink, retire or reclaim a node.

use super::super::lighting_contract::{NativeRange, branch};
use crate::events::EngineEvent;
use anyhow::{Result, ensure};
use libpsycho::os::windows::{hook::callsite::Rel32CallHook, memory::validate_memory_range};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering, compiler_fence},
};

#[cfg(test)]
mod tests;

const SITE: usize = 0x44eba7;
const SEARCH: usize = 0x6662a0;
const TABLE: usize = 0x106d72c;

type Search = unsafe extern "thiscall" fn(*mut Cursor, usize, usize) -> u8;

// Only the prefix preceding the native retirement list is borrowed.
#[repr(C)]
struct Cursor {
    map: *const Map,
    protect_next: *mut AtomicUsize,
    protect_current: *mut AtomicUsize,
    protect_previous: *mut AtomicUsize,
    previous: *const AtomicUsize,
    current: usize,
    next: usize,
}

#[repr(C)]
struct Map {
    vtable: usize,
    slots: usize,
    count: usize,
    buckets: *const AtomicUsize,
}

#[repr(C)]
struct Node {
    key: usize,
    value: usize,
    next: AtomicUsize,
}

struct Contract {
    hook: Rel32CallHook<Search>,
    table: usize,
    order: usize,
    equal: usize,
    ranges: [NativeRange; BODIES.len()],
    caller: NativeRange,
}

static CONTRACT: OnceLock<Contract> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);

/// Install one checked call at the serialized pre-CRT barrier.
pub(super) fn install() -> Result<()> {
    prepare(|va| va)
}

fn prepare(address: impl Fn(usize) -> usize) -> Result<()> {
    let site = address(SITE);
    let caller = NativeRange::new(
        "path iterator",
        address(0x44eb9a),
        &[
            0x8b, 0x4d, 0x0c, 0x8b, 0x11, 0x52, 0x8b, 0x45, 8, 0x50, 0x8b, 0x4d, 0xf8, 0xe8, 0xf4,
            0x76, 0x21, 0, 0x88, 0x45, 0xff,
        ],
    );
    caller.prepare(&[(site, &branch(0xe8, site, search as *const () as usize))])?;
    let ranges = BODIES.map(|(va, bytes, alternatives)| {
        NativeRange::new("path search", address(va), bytes).with_alternatives(alternatives)
    });
    for range in &ranges {
        range.prepare(&[])?;
    }
    validate_memory_range((address(TABLE) + 0x34) as *const _, 8)?;
    // SAFETY: verified direct thiscall, ECX = thread interface, bucket and
    // previous key on the stack, AL result, RET 8. The image stays mapped.
    let hook = unsafe { Rel32CallHook::<Search>::new("pathing_search", site as *mut _, search)? };
    ensure!(
        hook.predecessor_address() == address(SEARCH),
        "redirected search"
    );
    let contract = Contract {
        hook,
        table: address(TABLE),
        order: address(0x44c1c0),
        equal: address(0x6b81d0),
        ranges,
        caller,
    };
    ensure!(CONTRACT.set(contract).is_ok(), "pathing already installed");
    // The predecessor must be published before changing the call.
    if let Some(contract) = CONTRACT.get() {
        contract.hook.enable()?;
    }
    Ok(())
}

impl Contract {
    fn comparisons_intact(&self) -> bool {
        // SAFETY: preflight verified these process-lifetime image ranges.
        // Slot identity alone cannot detect an inline replacement.
        unsafe {
            let vtable = self.table as *const usize;
            vtable.add(13).read_volatile() == self.order
                && vtable.add(14).read_volatile() == self.equal
        }
    }

    fn intact(&self) -> bool {
        // SAFETY: all ranges were checked before installing the hook.
        self.comparisons_intact()
            && unsafe { self.caller.matches() && self.ranges.iter().all(|range| range.matches()) }
    }
}

/// Ready gates the fast path. Each call still checks the live contract.
pub(super) fn observe_event(event: EngineEvent) {
    let Some(contract) = CONTRACT.get() else {
        return;
    };
    if event != EngineEvent::Ready || !contract.hook.is_enabled() {
        return;
    }
    READY.store(true, Ordering::Release);
    if contract.intact() {
        log::info!("[PATHING] Path request search active");
        return;
    }
    if !contract.comparisons_intact() {
        log::warn!("[PATHING] Native iteration retained, comparison slots at 0x0106D760 changed");
    }
    for range in std::iter::once(&contract.caller).chain(&contract.ranges) {
        if let Err(error) = range.diagnose() {
            log::warn!("[PATHING] Native iteration retained ({error:#})");
        }
    }
}

/// Report current capability without borrowing a game map.
pub(in crate::mods::perf) fn is_live() -> bool {
    READY.load(Ordering::Acquire)
        && CONTRACT
            .get()
            .is_some_and(|c| c.hook.is_enabled() && c.intact())
}

unsafe extern "thiscall" fn search(cursor: *mut Cursor, bucket: usize, key: usize) -> u8 {
    // Installation publishes the contract before this call can execute.
    let Some(contract) = CONTRACT.get() else {
        return 0;
    };
    // SAFETY: GetNext has acquired map+0x20 and selected its private TLS
    // cursor. Only the path table supplies the verified unsigned comparisons.
    unsafe {
        if READY.load(Ordering::Acquire)
            && (*(*cursor).map).vtable == contract.table
            && contract.intact()
            && let Some(found) = seek(&mut *cursor, bucket, key)
        {
            return u8::from(found);
        }
        (contract.hook.original())(cursor, bucket, key)
    }
}

// The three aligned per-thread hazard words are visible to the native
// reclaimer. Match x86 MOV and the compiler barrier at 40FBE0. Publication
// never replaces the caller's lock or the link checks before dereference.
#[inline(always)]
unsafe fn publish(slot: *mut AtomicUsize, node: usize) {
    unsafe { (*slot).store(node, Ordering::Relaxed) };
    compiler_fence(Ordering::SeqCst);
}

// SAFETY: the locked map owns its bucket array and live nodes. Each protected
// successor is validated before use. On failure ProcessNodeChain restarts
// from the bucket head, just as it does after a failed native link check.
#[inline]
unsafe fn seek(cursor: &mut Cursor, bucket: usize, key: usize) -> Option<bool> {
    unsafe {
        let map = cursor.map;
        if bucket >= (*map).count {
            return None;
        }
        let head = (*map).buckets.add(bucket);
        let mut previous = head;
        let mut current = (*previous).load(Ordering::Relaxed) & !1;
        publish(cursor.protect_current, current);
        if (*previous).load(Ordering::Relaxed) != current {
            return None;
        }
        while current != 0 {
            let node = current as *const Node;
            let link = &raw const (*node).next;
            let next = (*link).load(Ordering::Relaxed);
            if next & 1 != 0 {
                return None;
            }
            publish(cursor.protect_next, next);
            if (*link).load(Ordering::Relaxed) != next {
                return None;
            }
            let stored = (&raw const (*node).key).read_volatile();
            if (*previous).load(Ordering::Relaxed) != current {
                return None;
            }
            if stored >= key {
                // Exact match selects next. A removed key selects current,
                // the first greater key. The native caller owns both cases.
                cursor.previous = previous;
                cursor.current = current;
                cursor.next = next;
                return Some(stored == key);
            }
            previous = link;
            publish(cursor.protect_previous, current);
            current = next;
            publish(cursor.protect_current, current);
        }
        cursor.previous = previous;
        cursor.current = 0;
        // An initially empty bucket leaves the native next field alone.
        if previous != head {
            cursor.next = 0;
        }
        Some(false)
    }
}

// Only whole verified leaves through RET are interchangeable here. The
// guarded word read always receives a link or stack address, never null.
// The tagged-word setters write the same bits. Search ignores their EAX.
type Body = (usize, &'static [u8], &'static [&'static [u8]]);
const BODIES: [Body; 11] = [
    (SEARCH, include_bytes!("search.bin"), &[]),
    (
        0x44ee20,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc, 0x8b, 0x48, 0x0c, 0x8b,
            0x55, 0x08, 0x8d, 0x04, 0x91, 0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00,
        ],
        &[&[
            0x8b, 0x54, 0x24, 0x04, 0x8b, 0x49, 0x0c, 0x8d, 0x04, 0x91, 0xc2, 0x04, 0x00,
        ]],
    ),
    (
        0x44dec0,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc, 0x8b, 0x00, 0x83, 0xe0,
            0xfe, 0x8b, 0xe5, 0x5d, 0xc3,
        ],
        &[&[0x8b, 0x01, 0x83, 0xe0, 0xfe, 0xc3]],
    ),
    (
        0x44df00,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x4d, 0xfc, 0xe8, 0xb1, 0xff, 0xff,
            0xff, 0x8b, 0xe5, 0x5d, 0xc3,
        ],
        &[],
    ),
    (0x40fbe0, &[0x55, 0x8b, 0xec, 0x5d, 0xc3], &[]),
    (
        0x6ecba0,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc, 0x8b, 0x4d, 0x0c, 0x89,
            0x08, 0x0f, 0xb6, 0x55, 0x08, 0x52, 0x8b, 0x4d, 0xfc, 0xe8, 0x54, 0x14, 0xd6, 0xff,
            0x8b, 0x45, 0xfc, 0x8b, 0xe5, 0x5d, 0xc2, 0x08, 0x00,
        ],
        &[&[
            0x8b, 0x54, 0x24, 0x08, 0x8b, 0xc2, 0x83, 0xe0, 0xfe, 0x83, 0xca, 0x01, 0x80, 0x7c,
            0x24, 0x04, 0x00, 0x0f, 0x44, 0xd0, 0x89, 0x11, 0xc2, 0x08, 0x00,
        ]],
    ),
    (
        0x44e010,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x0f, 0xb6, 0x45, 0x08, 0x85, 0xc0, 0x74,
            0x0f, 0x8b, 0x4d, 0xfc, 0x8b, 0x11, 0x83, 0xca, 0x01, 0x8b, 0x45, 0xfc, 0x89, 0x10,
            0xeb, 0x0d, 0x8b, 0x4d, 0xfc, 0x8b, 0x11, 0x83, 0xe2, 0xfe, 0x8b, 0x45, 0xfc, 0x89,
            0x10, 0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00,
        ],
        &[&[
            0x8b, 0x11, 0x8b, 0xc2, 0x83, 0xe0, 0xfe, 0x83, 0xca, 0x01, 0x80, 0x7c, 0x24, 0x04,
            0x00, 0x0f, 0x44, 0xd0, 0x89, 0x11, 0xc2, 0x04, 0x00,
        ]],
    ),
    (
        0x559450,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc, 0x8b, 0x00, 0x8b, 0xe5,
            0x5d, 0xc3,
        ],
        &[&[0x8b, 0xc1, 0x85, 0xc0, 0x74, 0x02, 0x8b, 0x00, 0xc3]],
    ),
    (
        0x44dff0,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc, 0x8b, 0x08, 0x83, 0xe1,
            0x01, 0x0f, 0x95, 0xc0, 0x8b, 0xe5, 0x5d, 0xc3,
        ],
        &[&[0x8b, 0x01, 0x24, 0x01, 0xc3]],
    ),
    (
        0x44c1c0,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0x08, 0x3b, 0x45, 0x0c, 0x1b,
            0xc0, 0x83, 0xc0, 0x01, 0x8b, 0xe5, 0x5d, 0xc2, 0x08, 0x00,
        ],
        &[],
    ),
    (
        0x6b81d0,
        &[
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0x08, 0x33, 0xc9, 0x3b, 0x45,
            0x0c, 0x0f, 0x94, 0xc1, 0x8a, 0xc1, 0x8b, 0xe5, 0x5d, 0xc2, 0x08, 0x00,
        ],
        &[&[
            0x8b, 0x4c, 0x24, 0x04, 0x3b, 0x4c, 0x24, 0x08, 0x0f, 0x94, 0xc0, 0xc2, 0x08, 0x00,
        ]],
    ),
];
