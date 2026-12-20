//! Grace-period reclamation for the audio manager's active-sound map.
//!
//! # Native ownership (FalloutNV 1.4.0.525)
//!
//! `BSAudioManager` (singleton `0x011F6EF0`, constructor `0x00AD90E0`) owns
//! `SoundList` at `+0x54`: a `NiTPointerMap<UInt32, BSGameSound*>` with
//! vtable `0x010A3348`. That constructor is the only code that installs this
//! vtable, so its slots belong to this one map. The sound update
//! (`0x00ADDDD0`) runs under the manager's processing critical section
//! (`+0xF4`), on the `LibAudioUpdate` thread when `bMultiThreadAudio=1`. It
//! finishes a sound with `RemoveAt` (`0x00A1E240`), which unlinks the item and
//! calls `DeleteItem` (slot `+0x18`, `0x00A0D7C0`). It then deletes the sound
//! through the scalar deleting destructor of `BSWin32GameSound`, the only
//! concrete sound class (vtable `0x010A3BF4`, slot `+0x00`, `0x00AF1CC0`).
//!
//! `DeleteItem` clears the item's value and returns it to the shared
//! `NiTPointerAllocator` pool (`0x0045CEE0`). The pool immediately stores its
//! free-list head in the item's `next`, and any map on any thread can reuse the
//! item. The deleting destructor runs the destructor and then
//! `MemoryManager::Free` (`0x00AA4060`).
//!
//! # Failure
//!
//! A reader on the main thread can walk `SoundList` without the processing
//! critical section. For example, a script command can iterate playing sounds.
//! If the audio thread removes the item the reader is on, the reader's next
//! step follows the pool free list into items owned by unrelated maps. It then
//! dereferences their values as sounds, or reads a released sound.
//!
//! # Intervention
//!
//! Psycho chains both vtable slots at `EngineEvent::Ready`. Every native step
//! still runs at its native time, on its native thread, under the native lock,
//! except that memory is returned later:
//!
//! - `DeleteItem` performs the native value clear immediately, so a reader
//!   sees an empty item. The item's `next` keeps pointing to its successor.
//! - The deleting destructor runs with the free bit cleared, so destruction
//!   is not delayed.
//!
//! Each retired allocation records the current main-thread epoch, and
//! `EngineEvent::WorldFrame` advances that epoch. A main-thread reader cannot
//! span a world frame, so once the epoch has advanced past an entry's epoch, no
//! reader can still hold the entry. The next retirement on any thread then
//! releases eligible entries through the captured native `DeleteItem` and the
//! free routine called by the verified destructor. These are the same calls,
//! made from the same kind of context, as the native path.
//!
//! # Guarantees and limits
//!
//! This protects unlocked readers that finish within one main-loop frame. It
//! does not make destroyed sounds callable. A reader that keeps a sound
//! pointer across frames, or reads from another thread, is outside the
//! contract.
//!
//! # Cost
//!
//! A frame costs one atomic increment. A retirement takes one uncontended
//! lock and a deque push, and memory growth is amortized. Entries wait at most
//! one main-loop frame plus the gap until the next retirement. During a
//! loading screen without world frames they wait until gameplay resumes.
//! If the deque cannot grow, that allocation is released immediately through
//! the native path. No routine logging.

use std::{
    collections::VecDeque,
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
};

use anyhow::{Context, ensure};
use libpsycho::os::windows::{
    hook::{pointer::PointerSlotHookContainer, transaction::ModificationTransaction},
    winapi::load_pointer,
};
use parking_lot::Mutex;

use super::patching::{relative_call_target, verify_bytes};
use crate::events::EngineEvent;

const SOUND_LIST_VTABLE: usize = 0x010A_3348;
/// Complete `NiTPointerMap<UInt32, BSGameSound*>` vtable: destructor, hash,
/// key compare, set value, clear value, new item, delete item.
const SOUND_LIST_VTABLE_ENTRIES: [usize; 7] = [
    0x00AE_8F70,
    0x00A0_D260,
    0x00AE_8DC0,
    0x00A1_E720,
    0x00AA_4A50,
    0x00A0_D280,
    DELETE_ITEM,
];
const DELETE_ITEM_SLOT_INDEX: usize = 6;
const DELETE_ITEM: usize = 0x00A0_D7C0;
/// `DeleteItem(item)`: `item->value = 0`, then pool `Deallocate(item)`.
const DELETE_ITEM_CODE: [u8; 40] = [
    0x55, // push ebp
    0x8B, 0xEC, // mov ebp, esp
    0x83, 0xEC, 0x10, // sub esp, 0x10
    0x89, 0x4D, 0xF0, // mov [ebp-0x10], ecx
    0x8B, 0x45, 0x08, // mov eax, [ebp+8]
    0xC7, 0x40, 0x08, 0x00, 0x00, 0x00, 0x00, // mov dword [eax+8], 0
    0x8B, 0x4D, 0x08, // mov ecx, [ebp+8]
    0x51, // push ecx
    0x8B, 0x4D, 0xF0, // mov ecx, [ebp-0x10]
    0x83, 0xC1, 0x0C, // add ecx, 0xC
    0xE8, 0xFE, 0xF6, 0xA4, 0xFF, // call 0x0045CEE0
    0x8B, 0xE5, // mov esp, ebp
    0x5D, // pop ebp
    0xC2, 0x04, 0x00, // ret 4
];
/// `NiTMapItem { next, key, value }`: the field `DeleteItem` clears.
const ITEM_VALUE_OFFSET: usize = 8;

const SOUND_VTABLE: usize = 0x010A_3BF4;
const SOUND_DELETE: usize = 0x00AF_1CC0;
/// Scalar deleting destructor through the push before its heap immediate.
const SOUND_DELETE_PREFIX: [u8; 28] = [
    0x55, // push ebp
    0x8B, 0xEC, // mov ebp, esp
    0x51, // push ecx
    0x89, 0x4D, 0xFC, // mov [ebp-4], ecx
    0x8B, 0x4D, 0xFC, // mov ecx, [ebp-4]
    0xE8, 0xE1, 0x92, 0xFF, 0xFF, // call 0x00AEAFB0 (~BSWin32GameSound)
    0x8B, 0x45, 0x08, // mov eax, [ebp+8]
    0x83, 0xE0, 0x01, // and eax, 1
    0x74, 0x0E, // je return
    0x8B, 0x4D, 0xFC, // mov ecx, [ebp-4]
    0x51, // push ecx
    0xB9, // mov ecx, imm32 (MemoryManager, relocated)
];
const SOUND_DELETE_HEAP_OFFSET: usize = SOUND_DELETE_PREFIX.len();
const SOUND_DELETE_FREE_CALL_OFFSET: usize = SOUND_DELETE_HEAP_OFFSET + 4;
/// Free call, then return `this`.
const SOUND_DELETE_SUFFIX: [u8; 14] = [
    0xE8, 0x7B, 0x23, 0xFB, 0xFF, // call 0x00AA4060 (MemoryManager::Free)
    0x8B, 0x45, 0xFC, // mov eax, [ebp-4]
    0x8B, 0xE5, // mov esp, ebp
    0x5D, // pop ebp
    0xC2, 0x04, 0x00, // ret 4
];
const MEMORY_MANAGER: usize = 0x011F_6238;
const MEMORY_MANAGER_FREE: usize = 0x00AA_4060;
const DELETE_FLAG_FREE: u32 = 1;

/// Entries reserved at install, so steady play never grows the deque.
const INITIAL_CAPACITY: usize = 256;

type DeleteItemFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);
type DeleteSoundFn = unsafe extern "thiscall" fn(*mut c_void, u32) -> *mut c_void;
type FreeFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);

static ITEM_HOOK: PointerSlotHookContainer<DeleteItemFn> = PointerSlotHookContainer::new();
static SOUND_HOOK: PointerSlotHookContainer<DeleteSoundFn> = PointerSlotHookContainer::new();
static FREE: OnceLock<NativeFree> = OnceLock::new();

/// Set at the pre-CRT barrier from configuration. Only `Ready` reads it.
static CONFIGURED: AtomicBool = AtomicBool::new(false);
static INSTALL_ATTEMPTED: AtomicBool = AtomicBool::new(false);
/// Both slots are owned and both detours defer. Never cleared.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// Main-thread world frames observed since activation.
static EPOCH: AtomicU32 = AtomicU32::new(0);
static PENDING: Mutex<VecDeque<Retired>> = Mutex::new(VecDeque::new());
static ITEM_SLOT: AtomicUsize = AtomicUsize::new(0);
static SOUND_SLOT: AtomicUsize = AtomicUsize::new(0);

static DEFERRED_ITEMS: AtomicU64 = AtomicU64::new(0);
static DEFERRED_SOUNDS: AtomicU64 = AtomicU64::new(0);
static RELEASED: AtomicU64 = AtomicU64::new(0);
static IMMEDIATE_RELEASES: AtomicU64 = AtomicU64::new(0);
static PEAK_PENDING: AtomicU64 = AtomicU64::new(0);

/// The heap object and free routine that the verified destructor calls.
struct NativeFree {
    free: FreeFn,
    heap: usize,
}

#[derive(Clone, Copy)]
enum Allocation {
    /// A `SoundList` item, released through the captured native `DeleteItem`.
    Item { map: usize, item: usize },
    /// A destroyed sound, released through `MemoryManager::Free`.
    Sound(usize),
}

#[derive(Clone, Copy)]
struct Retired {
    allocation: Allocation,
    epoch: u32,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct DiagnosticSnapshot {
    /// Both slots still hold Psycho's detours.
    pub live: bool,
    pub deferred_items: u64,
    pub deferred_sounds: u64,
    pub released: u64,
    pub immediate_releases: u64,
    pub peak_pending: u64,
}

/// Record the configuration at the pre-CRT barrier. No engine state is
/// touched until `Ready`.
pub(super) fn prepare(enabled: bool) {
    CONFIGURED.store(enabled, Ordering::Release);
}

/// `Ready` installs both slots; `WorldFrame` ends a main-thread grace period.
pub(super) fn observe_event(event: EngineEvent) {
    match event {
        EngineEvent::Ready => install_once(),
        EngineEvent::WorldFrame if ACTIVE.load(Ordering::Acquire) => {
            // SeqCst pairs with the retirement load: an entry recorded at
            // epoch `e` is released only after this thread's increment past
            // `e`, which follows every reader the thread ran before it.
            EPOCH.fetch_add(1, Ordering::SeqCst);
        }
        _ => {}
    }
}

pub(super) fn diagnostic_snapshot() -> DiagnosticSnapshot {
    DiagnosticSnapshot {
        live: is_live(),
        deferred_items: DEFERRED_ITEMS.load(Ordering::Relaxed),
        deferred_sounds: DEFERRED_SOUNDS.load(Ordering::Relaxed),
        released: RELEASED.load(Ordering::Relaxed),
        immediate_releases: IMMEDIATE_RELEASES.load(Ordering::Relaxed),
        peak_pending: PEAK_PENDING.load(Ordering::Relaxed),
    }
}

/// Dashboard evidence: active and both slots still owned by Psycho.
pub(super) fn is_live() -> bool {
    ACTIVE.load(Ordering::Acquire)
        && slot_holds(&ITEM_SLOT, delete_item as DeleteItemFn as usize)
        && slot_holds(&SOUND_SLOT, delete_sound as DeleteSoundFn as usize)
}

fn slot_holds(slot: &AtomicUsize, detour: usize) -> bool {
    let slot = slot.load(Ordering::Acquire);
    slot != 0 && load_pointer(slot as *mut *mut c_void).is_ok_and(|v| v as usize == detour)
}

fn install_once() {
    if !CONFIGURED.load(Ordering::Acquire) || INSTALL_ATTEMPTED.swap(true, Ordering::AcqRel) {
        return;
    }
    match install_at(|va| va) {
        Ok(()) => log::info!(
            "[SOUND_LIST] Guard active: removed sound-list memory is kept until the next frame"
        ),
        Err(error) => log::warn!("[SOUND_LIST] Guard unavailable: {error:#}"),
    }
}

/// Verify the native contract and chain both slots in one transaction.
///
/// `address` maps a supported-image VA to this process. Production passes the
/// identity; the offline test passes its private relocated image.
fn install_at(address: impl Fn(usize) -> usize) -> anyhow::Result<()> {
    ensure!(!ACTIVE.load(Ordering::Acquire), "already active");
    let vtable = address(SOUND_LIST_VTABLE);
    for (index, &expected) in SOUND_LIST_VTABLE_ENTRIES.iter().enumerate() {
        let observed = slot_value(vtable + index * 4)?;
        ensure!(
            observed == address(expected),
            "sound-list vtable slot {index} is 0x{observed:08X}, expected 0x{:08X}",
            address(expected)
        );
    }
    let delete_item_code = address(DELETE_ITEM);
    let sound_slot = address(SOUND_VTABLE);
    let sound_delete = address(SOUND_DELETE);
    let observed = slot_value(sound_slot)?;
    ensure!(
        observed == sound_delete,
        "sound destructor slot is 0x{observed:08X}, expected 0x{sound_delete:08X}"
    );
    let heap = address(MEMORY_MANAGER);
    // SAFETY: the vtable checks above prove both functions are the supported
    // executable's code, which is mapped and immutable for the process.
    let free = unsafe {
        verify_bytes(delete_item_code, &DELETE_ITEM_CODE)?;
        verify_bytes(sound_delete, &SOUND_DELETE_PREFIX)?;
        verify_bytes(sound_delete + SOUND_DELETE_HEAP_OFFSET, &heap.to_le_bytes())?;
        verify_bytes(
            sound_delete + SOUND_DELETE_FREE_CALL_OFFSET,
            &SOUND_DELETE_SUFFIX,
        )?;
        relative_call_target(sound_delete + SOUND_DELETE_FREE_CALL_OFFSET)?
    };
    ensure!(
        free == address(MEMORY_MANAGER_FREE),
        "sound destructor frees through 0x{free:08X}"
    );
    // SAFETY: `free` is the verified thiscall `MemoryManager::Free(ptr)`
    // (`ret 4`) that the destructor calls with `heap` in ECX.
    let native_free = NativeFree {
        free: unsafe { core::mem::transmute::<usize, FreeFn>(free) },
        heap,
    };
    ensure!(
        FREE.set(native_free).is_ok(),
        "free routine already captured"
    );

    let item_slot = vtable + DELETE_ITEM_SLOT_INDEX * 4;
    // SAFETY: both slots are pointer-aligned entries of immutable vtables in
    // the image, verified above to hold functions with these exact ABIs.
    unsafe {
        ITEM_HOOK
            .init("sound-list DeleteItem", item_slot as *mut _, delete_item)
            .context("prepare sound-list DeleteItem slot")?;
        SOUND_HOOK
            .init(
                "sound deleting destructor",
                sound_slot as *mut _,
                delete_sound,
            )
            .context("prepare sound destructor slot")?;
    }
    ensure!(
        ITEM_HOOK.predecessor_address()? == address(DELETE_ITEM)
            && SOUND_HOOK.predecessor_address()? == sound_delete,
        "a vtable slot changed during preparation"
    );
    PENDING
        .lock()
        .try_reserve(INITIAL_CAPACITY)
        .context("reserve retirement queue")?;

    let mut transaction = ModificationTransaction::new();
    transaction.enable_pointer(&ITEM_HOOK)?;
    transaction.enable_pointer(&SOUND_HOOK)?;
    transaction.commit();
    ITEM_SLOT.store(item_slot, Ordering::Release);
    SOUND_SLOT.store(sound_slot, Ordering::Release);
    // Until this store both detours forward unchanged, so a rolled-back
    // install never queues anything.
    ACTIVE.store(true, Ordering::Release);
    Ok(())
}

fn slot_value(slot: usize) -> anyhow::Result<usize> {
    load_pointer(slot as *mut *mut c_void)
        .map(|value| value as usize)
        .with_context(|| format!("read vtable slot 0x{slot:08X}"))
}

/// `SoundList` slot `+0x18`. Thiscall `(map, item)`, `ret 4`, like native.
unsafe extern "thiscall" fn delete_item(map: *mut c_void, item: *mut c_void) {
    let Ok(native) = ITEM_HOOK.original() else {
        return;
    };
    if item.is_null() || !ACTIVE.load(Ordering::Acquire) {
        unsafe { native(map, item) };
        return;
    }
    // SAFETY: `RemoveAt`/`RemoveAll` pass an item they just unlinked from this
    // map. It is a live, 4-aligned pool item until it is deallocated. This is
    // the native first store; an atomic store because unlocked readers race it.
    unsafe {
        AtomicUsize::from_ptr(item.cast::<u8>().add(ITEM_VALUE_OFFSET).cast())
            .store(0, Ordering::Release);
    }
    let allocation = Allocation::Item {
        map: map as usize,
        item: item as usize,
    };
    if retire(allocation) {
        DEFERRED_ITEMS.fetch_add(1, Ordering::Relaxed);
    } else {
        unsafe { native(map, item) };
    }
    release_eligible();
}

/// `BSWin32GameSound` slot `+0x00`. Thiscall `(sound, flags)`, `ret 4`.
unsafe extern "thiscall" fn delete_sound(sound: *mut c_void, flags: u32) -> *mut c_void {
    let Ok(native) = SOUND_HOOK.original() else {
        return sound;
    };
    if sound.is_null() || flags & DELETE_FLAG_FREE == 0 || !ACTIVE.load(Ordering::Acquire) {
        return unsafe { native(sound, flags) };
    }
    // Destroy now, exactly as native; only the free is deferred.
    let result = unsafe { native(sound, flags & !DELETE_FLAG_FREE) };
    if retire(Allocation::Sound(sound as usize)) {
        DEFERRED_SOUNDS.fetch_add(1, Ordering::Relaxed);
    } else {
        release(Allocation::Sound(sound as usize));
    }
    release_eligible();
    result
}

/// Queue an allocation that the caller has already unlinked or destroyed.
/// False when the queue cannot grow; the caller then releases natively.
fn retire(allocation: Allocation) -> bool {
    let mut pending = PENDING.lock();
    if pending.try_reserve(1).is_err() {
        drop(pending);
        if IMMEDIATE_RELEASES.fetch_add(1, Ordering::Relaxed) == 0 {
            log::warn!(
                "[SOUND_LIST] Retirement queue could not grow; releasing immediately, as the game does"
            );
        }
        return false;
    }
    // The lock acquisition is a full barrier, so the caller's unlink or
    // destruction is visible before this epoch is read.
    let epoch = EPOCH.load(Ordering::SeqCst);
    pending.push_back(Retired { allocation, epoch });
    PEAK_PENDING.fetch_max(pending.len() as u64, Ordering::Relaxed);
    true
}

/// Release every entry whose grace period has ended, outside the queue lock.
fn release_eligible() {
    loop {
        let next = {
            let mut pending = PENDING.lock();
            let epoch = EPOCH.load(Ordering::SeqCst);
            match pending.front() {
                // Entries are pushed in epoch order, so the eligible ones
                // form a prefix. A full u32 wrap only delays release.
                Some(entry) if entry.epoch != epoch => pending.pop_front(),
                _ => None,
            }
        };
        let Some(entry) = next else {
            return;
        };
        release(entry.allocation);
        RELEASED.fetch_add(1, Ordering::Relaxed);
    }
}

fn release(allocation: Allocation) {
    match allocation {
        Allocation::Item { map, item } => {
            if let Ok(native) = ITEM_HOOK.original() {
                // SAFETY: the item was unlinked and is unreachable after the
                // grace period; native DeleteItem takes the pool lock itself.
                unsafe { native(map as *mut c_void, item as *mut c_void) };
            }
        }
        Allocation::Sound(sound) => {
            if let Some(native) = FREE.get() {
                // SAFETY: the sound was destroyed with its free bit cleared;
                // this is the free that the native destructor would have made.
                unsafe { (native.free)(native.heap as *mut c_void, sound as *mut c_void) };
            }
        }
    }
}

#[cfg(test)]
mod tests;
