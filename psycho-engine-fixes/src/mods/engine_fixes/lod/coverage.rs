//! Atomic ordinary-handoff permission and scoped native hidden queries.
//!
//! The ledger serializes all publishers; geometry readers load cell identity,
//! mode and permission as one atomic word without allocation, locking or retry.
//! The supported target has 32-bit addresses, leaving room for both verdict
//! fields in an AtomicU64. A concurrent publication cannot turn a tracked
//! pending decision into an untracked fallback. Forced loading/save/grid writes
//! publish their mode before D0 changes. Untracked cells retain native behavior;
//! ordinary incomplete cells keep LOD. The full epoch belongs to the ledger,
//! which derives permission and invalidates it before native reset mutations.
//! A complete current epoch is required independently at the completion splice.

use super::{
    native::Site,
    state::{
        self,
        publication::{self, FORCED, ORDINARY, snapshot},
    },
};
use libpsycho::{ffi::fnptr::FnPtr, os::windows::hook::transaction::ModificationTransaction};
use std::{
    ffi::c_void,
    sync::atomic::{AtomicU64, Ordering},
};

static UNPUBLISHED_COMPLETIONS: AtomicU64 = AtomicU64::new(0);

fn select_hidden(native: u8, publication: Option<(u32, bool)>) -> u8 {
    if native != 0 && publication.is_some_and(|(mode, allowed)| mode == ORDINARY && !allowed) {
        0
    } else {
        native
    }
}

static SEGMENTED: Site = Site::new(
    "lod_segmented_hidden",
    0x6FEFD1,
    &[0xE8, 0x5A, 0x8D, 0xE5, 0xFF],
    true,
);
static WHOLE: Site = Site::new(
    "lod_whole_hidden",
    0x6F5A39,
    &[0xE8, 0xF2, 0x22, 0xE6, 0xFF],
    true,
);
static PRIMARY_CHILDREN: Site = Site::new(
    "lod_primary_children",
    0x6FF019,
    &[0x8B, 0x45, 0xDC, 0x83, 0x78, 0x14, 0],
    false,
);
static COMPLETE: Site = Site::new(
    "lod_ordinary_complete",
    0x551AAA,
    &[0x8B, 0x8D, 0xF8, 0xFE, 0xFF, 0xFF],
    false,
);
static START: Site = Site::new(
    "lod_ordinary_start",
    0x557AB7,
    &[0x8B, 0x55, 0xFC, 0xC6, 0x82, 0xCE, 0, 0, 0, 1],
    false,
);
static REVERSE: Site = Site::new(
    "lod_reverse",
    0x557C7A,
    &[0x8B, 0x55, 0xEC, 0xC6, 0x82, 0xD0, 0, 0, 0, 0],
    false,
);
static LOAD_SAVE: Site = Site::new(
    "lod_forced_load_save",
    0x5494FC,
    &[0x8B, 0x8D, 4, 0xFF, 0xFF, 0xFF],
    false,
);
static GRID: Site = Site::new(
    "lod_forced_grid",
    0x557BA6,
    &[0x8B, 0x55, 0xEC, 0xC6, 0x82, 0xD0, 0, 0, 0, 1],
    false,
);
static FOLLOWUP: Site = Site::new(
    "lod_forced_followup",
    0x551A16,
    &[0x8B, 0x95, 0xF8, 0xFE, 0xFF, 0xFF],
    false,
);

/// Append degraded coverage counts without touching native state.
pub(super) fn append_report(out: &mut String) {
    use std::fmt::Write;
    let _ = writeln!(
        out,
        "LOD coverage publication-overflow={} publication-blocked-completions={}",
        publication::overflow_count(),
        UNPUBLISHED_COMPLETIONS.load(Ordering::Relaxed)
    );
}

/// Prepare bounded publication storage and install the full coverage transaction.
pub(super) fn install(tx: &mut ModificationTransaction) -> anyhow::Result<()> {
    for (address, bytes) in [
        (0x6FEFCE, &[0x8B, 0x4D, 0xE0][..]),
        (0x6FEFD6, &[0x0F, 0xB6, 0xC0][..]),
        (0x6F5A36, &[0x8B, 0x4D, 0xF0][..]),
        (0x6F5A3E, &[0x0F, 0xB6, 0xC8][..]),
    ] {
        unsafe {
            super::super::patching::verify_bytes(address, bytes)?;
        }
    }
    publication::initialize();
    for (site, entry) in [
        (&SEGMENTED, segmented as *const () as usize),
        (&WHOLE, whole as *const () as usize),
        (&COMPLETE, complete as *const () as usize),
        (&START, start as *const () as usize),
        (&REVERSE, reverse as *const () as usize),
        (&LOAD_SAVE, load_save as *const () as usize),
        (&GRID, grid as *const () as usize),
        (&FOLLOWUP, followup as *const () as usize),
    ] {
        site.install(tx, entry)?;
    }
    Ok(())
}

/// Extend the native selector only when all three callers supply the cursor slot.
pub(super) fn install_primary_children() -> anyhow::Result<()> {
    for (address, bytes) in [
        (
            0x6FE0F0,
            &[0x6A, 0, 0x8B, 0x4D, 0xD4, 0xE8, 0x96, 0x0D, 0, 0][..],
        ),
        (
            0x6F6967,
            &[
                0x6A, 0, 0x8B, 0x45, 0xCC, 0x8B, 0x08, 0xE8, 0x1D, 0x85, 0, 0,
            ][..],
        ),
        (
            0x6F6C6C,
            &[
                0x6A, 0, 0x8B, 0x45, 0xC0, 0x8B, 0x08, 0xE8, 0x18, 0x82, 0, 0,
            ][..],
        ),
    ] {
        unsafe { super::super::patching::verify_bytes(address, bytes)? };
    }
    let mut tx = ModificationTransaction::new();
    PRIMARY_CHILDREN.install(&mut tx, primary_children as *const () as usize)?;
    tx.commit();
    Ok(())
}

unsafe fn hidden(site: &Site, cell: *mut c_void) -> u8 {
    let provider = unsafe {
        FnPtr::<unsafe extern "thiscall" fn(*mut c_void) -> u8>::from_address_unchecked(
            site.provider(),
        )
    }
    .as_fn();
    let native = unsafe { provider(cell) };
    let result = select_hidden(native, snapshot(cell as usize));
    if result == 0 {
        super::metrics::selection(cell as usize);
    }
    result
}
unsafe extern "thiscall" fn segmented(cell: *mut c_void) -> u8 {
    unsafe { hidden(&SEGMENTED, cell) }
}
unsafe extern "thiscall" fn whole(cell: *mut c_void) -> u8 {
    unsafe { hidden(&WHOLE, cell) }
}

#[unsafe(naked)]
unsafe extern "C" fn primary_children() {
    // The three native calls pass zero in the unused ret-4 argument. Use that
    // slot as an invocation-local cursor and keep the native selector's frame.
    core::arch::naked_asm!(
        "pushfd", "pushad", "mov ecx, [ebp - 0x24]", "lea edx, [ebp + 8]",
        "call {}", "test eax, eax", "jz 2f", "mov [esp + 28], eax", "popad", "popfd",
        "push 0x6FEEE7", "ret",
        "2:", "popad", "popfd", "mov eax, [ebp - 0x24]", "cmp dword ptr [eax + 0x14], 0",
        "push 0x6FF020", "ret", sym next_primary_shape,
    );
}

unsafe extern "fastcall" fn next_primary_shape(node: *mut c_void, cursor: &mut u32) -> *mut c_void {
    const OBJECT_BLOCK: usize = 0x14;
    const PRIMARY_SHAPE: usize = 0x04;
    const PRIMARY_ROOT: usize = 0x08;
    const NODE_CHILDREN: usize = 0x9C;
    const AS_SEGMENTED_SHAPE: usize = 0x28;
    const SEGMENTS: usize = 0xC4;
    const SEGMENT_COUNT: usize = 0xC8;

    let Some(block) = super::read_pointer(node, OBJECT_BLOCK) else {
        return std::ptr::null_mut();
    };
    let Some(primary) = super::read_pointer(block, PRIMARY_SHAPE).filter(|shape| !shape.is_null())
    else {
        return std::ptr::null_mut();
    };
    let Some(root) = super::read_pointer(block, PRIMARY_ROOT).filter(|root| !root.is_null()) else {
        return std::ptr::null_mut();
    };

    // Native publication retains the loaded NiNode in block +0x08. The
    // manager owns the live block throughout selection. The segment methods
    // do not mutate the child list. Use the same accessor as the loader.
    type ChildCount = unsafe extern "thiscall" fn(*mut c_void) -> u32;
    type ChildAt = unsafe extern "thiscall" fn(*mut c_void, u32) -> *mut c_void;
    type AsSegmentedShape = unsafe extern "thiscall" fn(*mut c_void) -> *mut c_void;
    let count = unsafe { FnPtr::<ChildCount>::from_address_unchecked(0x658930) }.as_fn();
    let child_at = unsafe { FnPtr::<ChildAt>::from_address_unchecked(0x45BC00) }.as_fn();
    let children = unsafe { root.byte_add(NODE_CHILDREN) };
    let count = unsafe { count(children) };
    while *cursor < count {
        let index = *cursor;
        *cursor += 1;
        let child = unsafe { child_at(root, index) };
        if child.is_null() || child == primary {
            continue;
        }
        // This is the same virtual cast the native selector uses. The segment
        // finalizer addresses the last record, so skip empty shapes.
        let vtable = unsafe { child.cast::<*mut c_void>().read() };
        let address = unsafe { vtable.byte_add(AS_SEGMENTED_SHAPE).cast::<usize>().read() };
        let as_segmented =
            unsafe { FnPtr::<AsSegmentedShape>::from_address_unchecked(address) }.as_fn();
        let shape = unsafe { as_segmented(child) };
        if super::read_u32(shape, SEGMENT_COUNT).is_some_and(|count| count > 0)
            && super::read_pointer(shape, SEGMENTS).is_some_and(|segments| !segments.is_null())
        {
            return shape;
        }
    }
    std::ptr::null_mut()
}

#[unsafe(naked)]
unsafe extern "C" fn complete() {
    core::arch::naked_asm!("pushfd", "pushad", "mov ecx, [ebp - 0x108]", "call {}", "test al, al", "jz 2f",
        "popad", "popfd", "mov ecx, [ebp - 0x108]", "push 0x551AB0", "ret",
        "2:", "popad", "popfd", "push 0x551B0C", "ret", sym complete_body);
}
fn completion_allowed(native_ready: bool, publication: Option<(u32, bool)>) -> bool {
    native_ready && publication == Some((ORDINARY, true))
}

unsafe extern "fastcall" fn complete_body(cell: *mut c_void) -> u8 {
    if unsafe { super::hook_cell_ready_gate(cell) } == 0 {
        return 0;
    }
    // An ordinary hide must have a published slot that later membership can
    // invalidate for geometry readers. Capacity failure cannot authorize a
    // hide whose subsequent pending membership would be unobservable there.
    if !completion_allowed(true, snapshot(cell as usize)) {
        UNPUBLISHED_COMPLETIONS.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    1
}

#[unsafe(naked)]
unsafe extern "C" fn start() {
    core::arch::naked_asm!("pushfd", "pushad", "mov ecx, [ebp - 4]", "call {}", "popad", "popfd",
        "mov edx, [ebp - 4]", "mov byte ptr [edx + 0xCE], 1", "push 0x557AC1", "ret", sym ordinary);
}
unsafe extern "fastcall" fn ordinary(cell: usize) {
    state::set_mode(cell, ORDINARY);
}
#[unsafe(naked)]
unsafe extern "C" fn reverse() {
    core::arch::naked_asm!("pushfd", "pushad", "mov ecx, [ebp - 0x14]", "call {}", "popad", "popfd",
        "mov edx, [ebp - 0x14]", "mov byte ptr [edx + 0xD0], 0", "push 0x557C84", "ret", sym neutral);
}
unsafe extern "fastcall" fn neutral(cell: usize) {
    state::set_mode(cell, 0);
    super::metrics::reverse(cell);
    // Detach's FadeToLowDetail clears D0 without a native refresh request.
    // Re-run selection now so the retiring cell's LOD returns without a hole.
    super::refresh::request();
}
unsafe extern "fastcall" fn forced(cell: usize) {
    state::set_mode(cell, FORCED);
}
#[unsafe(naked)]
unsafe extern "C" fn load_save() {
    core::arch::naked_asm!("pushfd", "pushad", "mov ecx, [ebp - 0xFC]", "call {}", "popad", "popfd",
        "mov ecx, [ebp - 0xFC]", "push 0x549502", "ret", sym forced);
}
#[unsafe(naked)]
unsafe extern "C" fn grid() {
    core::arch::naked_asm!("pushfd", "pushad", "mov ecx, [ebp - 0x14]", "call {}", "popad", "popfd",
        "mov edx, [ebp - 0x14]", "mov byte ptr [edx + 0xD0], 1", "push 0x557BB0", "ret", sym forced);
}
#[unsafe(naked)]
unsafe extern "C" fn followup() {
    core::arch::naked_asm!("pushfd", "pushad", "mov ecx, [ebp - 0x108]", "call {}", "popad", "popfd",
        "mov edx, [ebp - 0x108]", "push 0x551A1C", "ret", sym forced);
}

#[cfg(test)]
mod tests {
    use super::{
        publication::{invalidate, publish},
        *,
    };

    #[test]
    #[ignore = "requires the supported FalloutNV.exe fixture"]
    fn disabled_parent_decrement_does_not_strand_ready_segments() {
        use super::super::{ALTERNATE_REMOVE_PREDECESSOR, alternate_remove_body, refresh};
        use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
        use std::cell::Cell;

        let _guard = refresh::test_lock();
        let image = NativeImage::load();
        type Increment = unsafe extern "thiscall" fn(usize);
        type Predicate = unsafe extern "thiscall" fn(usize) -> u8;
        let increment: Increment = unsafe { std::mem::transmute(image.address(0x452390)) };
        let predicate: Predicate = unsafe { std::mem::transmute(image.address(0x5495A0)) };
        publication::initialize();
        let words = [const { Cell::new(0u16) }; 0xAC / 2];
        let cell = words.as_ptr() as usize;
        let owner = cell as *mut c_void;
        let total = &words[0xA8 / 2];
        let ready = &words[0xAA / 2];
        let allowed = || {
            state::ready_gate(owner, total.get() as i16, ready.get() as i16, unsafe {
                predicate(cell) != 0
            })
        };

        // AddReference skips the initially disabled third reference's
        // enrollment. InitItem still decrements for its disabled parent.
        for reference in 1..=3 {
            if reference != 3 {
                state::reserve(cell, reference, 0x8000);
                total.set(total.get() + 1);
            }
            state::publication_begin(cell);
            state::publish(cell, reference, 0x8000, true);
        }
        let old =
            ALTERNATE_REMOVE_PREDECESSOR.swap(image.address(0x55E1D0) as usize, Ordering::AcqRel);
        unsafe { alternate_remove_body(owner, 3 as *mut _) };
        ALTERNATE_REMOVE_PREDECESSOR.store(old, Ordering::Release);
        assert_eq!(total.get(), 1);
        state::reconcile(cell, &[1, 2, 3], 1);
        for reference in 1..=2 {
            let identity = state::ready_identity(cell, reference);
            unsafe { increment(cell) };
            assert!(state::observe_ready(
                owner,
                reference as *mut _,
                1,
                ready.get() as i16,
                identity
            ));
            assert_ne!(unsafe { predicate(cell) }, 0);
            assert_eq!(allowed(), reference == 2);
        }
        state::set_mode(cell, ORDINARY);
        assert!(completion_allowed(allowed(), snapshot(cell)));
        assert_eq!(select_hidden(1, snapshot(cell)), 1);
        state::begin_reload(cell);
        assert_eq!(select_hidden(1, snapshot(cell)), 0);
        state::discard_cell(cell);
    }

    #[test]
    fn concurrent_pending_publication_never_hides_ordinary_coverage() {
        let _guard = super::super::refresh::test_lock();
        // There is one serialized publisher, as under the ledger lock. Readers
        // execute the actual table lookup and selection while it republishes
        // an ordinary cell whose real-model membership remains incomplete.
        let cell = 0x4000;
        publication::initialize();
        publish(cell, ORDINARY, false);
        let barrier = std::sync::Barrier::new(2);
        let mut unexpected = None;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                for _ in 0..100_000 {
                    publish(cell, ORDINARY, false);
                }
            });
            barrier.wait();
            for _ in 0..100_000 {
                let publication = snapshot(cell);
                if select_hidden(1, publication) != 0 {
                    unexpected = Some(publication);
                    break;
                }
            }
        });
        assert_eq!(unexpected, None, "pending ordinary coverage was hidden");
        invalidate(cell);
    }

    #[test]
    fn concurrent_mode_publication_never_combines_different_verdicts() {
        let _guard = super::super::refresh::test_lock();
        let cell = 0x5000;
        publication::initialize();
        publish(cell, ORDINARY, false);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                for i in 0..100_000 {
                    if i & 1 == 0 {
                        publish(cell, FORCED, true);
                    } else {
                        publish(cell, ORDINARY, false);
                    }
                }
            });
            barrier.wait();
            for _ in 0..100_000 {
                let publication = snapshot(cell);
                assert!(matches!(
                    publication,
                    Some((ORDINARY, false)) | Some((FORCED, true))
                ));
            }
        });
        invalidate(cell);
        assert_eq!(snapshot(cell), None);
        publish(cell, ORDINARY, false);
        assert_eq!(select_hidden(1, snapshot(cell)), 0);
        invalidate(cell);
    }

    #[test]
    fn scoped_selection_obeys_native_forced_and_ordinary_contracts() {
        assert_eq!(select_hidden(0, Some((ORDINARY, true))), 0);
        assert_eq!(select_hidden(1, Some((ORDINARY, false))), 0);
        assert_eq!(select_hidden(1, Some((ORDINARY, true))), 1);
        assert_eq!(select_hidden(1, Some((FORCED, false))), 1);
        assert_eq!(select_hidden(1, None), 1);
    }
    #[test]
    fn completion_rechecks_the_current_publication_after_native_readiness() {
        assert!(!completion_allowed(true, Some((FORCED, true))));
        assert!(!completion_allowed(true, Some((ORDINARY, false))));
        assert!(!completion_allowed(true, None));
        assert!(!completion_allowed(false, Some((ORDINARY, true))));
        assert!(completion_allowed(true, Some((ORDINARY, true))));
    }
}
