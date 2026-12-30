//! Bounded native IOManager parallelism and shared-state guards.
//!
//! Native submission always wakes the primary. An accepted submission can
//! also wake the supplemental worker once per active primary task. Native
//! resume is independent of that advisory wake and both workers use the
//! original queue, task ownership, and exhaustion path. Both extra-data
//! callers serialize region publication independently of temporary forms.

use std::{
    ffi::c_void,
    ptr,
    sync::{
        LazyLock,
        atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicUsize, Ordering},
    },
};

use anyhow::{Context, ensure};
use libpsycho::{
    ffi::fnptr::FnPtr,
    os::windows::{
        hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
        patch::OwnedCodePatch,
        winapi::{
            BorrowedHandle, CurrentThreadPriorityGuard, ThreadPriority, get_current_thread_id,
            get_last_error_code, release_semaphore, set_borrowed_thread_priority,
            set_current_thread_priority_scoped, set_last_error,
        },
    },
};
use parking_lot::{Mutex, ReentrantMutex};

use crate::mods::diagnostics::should_log_power_of_two;

use super::super::{patching::verify_bytes, statics};
use super::head_parts;

mod active_tasks;

const IO_THREAD_COUNT_OFFSET: usize = 0x4C;
const IO_THREAD_ARRAY_OFFSET: usize = 0x50;
const GAME_HEAP_ADDR: usize = 0x011F_6238;
const GAME_HEAP_ALLOC_ADDR: usize = 0x00AA_3E40;
const GAME_TLS_INDEX_ADDR: usize = 0x0126_FD98;
const GAME_TLS_ARRAY_OFFSET: usize = 0x2C;
const GAME_ALLOCATION_CONTEXT_OFFSET: usize = 0x2B4;
const BSFILE_ALLOCATION_CONTEXT: u32 = 0x17;
const BSFILE_RAW_READ_ADDR: usize = 0x00AA_1570;
const BSFILE_BUFFER_CAPACITY_OFFSET: usize = 0x10;
const BSFILE_BUFFER_FILL_OFFSET: usize = 0x14;
const BSFILE_BUFFER_CURSOR_OFFSET: usize = 0x18;
const BSFILE_BUFFER_OFFSET: usize = 0x20;
const BSFILE_STREAM_OFFSET: usize = 0x24;
const BSFILE_OPEN_OFFSET: usize = 0x2C;
const BSFILE_SIZE_VTABLE_OFFSET: usize = 0x1C;
const THREAD_HANDLE_OFFSET: usize = 0x04;
const THREAD_ID_OFFSET: usize = 0x08;
const START_SEMAPHORE_OFFSET: usize = 0x0C;
const THREAD_MANAGER_OFFSET: usize = 0x30;
const PRIMARY_THREAD_NUMBER: u32 = 2;
const SUPPLEMENTAL_THREAD_NUMBER: u32 = 3;
const VANILLA_WORKER_INSTRUCTION: [u8; 2] = [0x6A, 0x01];
const PARALLEL_WORKER_INSTRUCTION: [u8; 2] = [0x6A, 0x02];
const VANILLA_SELECTOR: [u8; 4] = 0x008D_0560_u32.to_le_bytes();
const SUBMISSION_WAKE_CALL: usize = 0x00C3_FC5F;
const NATIVE_WAKE: usize = 0x0044_2600;
const START_SIGNAL_CALL: usize = 0x0044_261C;
const NATIVE_SIGNAL: usize = 0x0044_2550;
const VANILLA_WAKE_CALL: [u8; 5] = [0xE8, 0x9C, 0x29, 0x80, 0xFF];
const NATIVE_WAKE_BYTES: [u8; 37] = [
    0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x4D, 0xFC, 0x83, 0xC1, 0x0C, 0xE8, 0x3E, 0x6E,
    0x11, 0x00, 0x85, 0xC0, 0x75, 0x0B, 0x8B, 0x4D, 0xFC, 0x83, 0xC1, 0x0C, 0xE8, 0x2F, 0xFF, 0xFF,
    0xFF, 0x8B, 0xE5, 0x5D, 0xC3,
];
const VANILLA_QUANTUM_BRANCH: [u8; 5] = [0xE9, 0x41, 0xFE, 0xFF, 0xFF];

const LOAD_EXTRA_DATA: usize = 0x0041_44A0;
const CELL_EXTRA_CALL: usize = 0x0054_2A33;
const REFERENCE_EXTRA_CALL: usize = 0x0055_B6FE;
const TESFILE_CURRENT_CHUNK: usize = 0x258;
const XCLR: u32 = u32::from_le_bytes(*b"XCLR");

type LoadExtraData = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, *mut c_void);
type Signal = unsafe extern "thiscall" fn(*mut u8) -> i32;

const MAP_FAMILY_A: usize = 0;
const MAP_FAMILY_B: usize = 1;
const BSTREE_MAP: usize = 2;

const PRIMARY_IDLE: u8 = 0;
const ASSIST_AVAILABLE: u8 = 1;
const ASSIST_ISSUED: u8 = 2;

static IO_WORKER_PATCH: OwnedCodePatch = OwnedCodePatch::new(
    "io_manager_two_workers",
    statics::IO_MANAGER_WORKER_PATCH_ADDR,
    &VANILLA_WORKER_INSTRUCTION,
    &PARALLEL_WORKER_INSTRUCTION,
);

// TESDataHandler::ConstructObject saves ESI at 0x467BF1 and restores it at
// 0x4693EA. It is dead throughout the reference case. Keep the exact cell
// tested by the native null branch across AddReference and the subsequent
// thiscalls, even if nested work clears or replaces the process-wide owner.
const LOAD_CELL_ECX: &[u8] = &[0x8B, 0x0D, 0x30, 0x3F, 0x1C, 0x01];
const REUSE_CELL_ECX: &[u8] = &[0x8B, 0xCE, 0x90, 0x90, 0x90, 0x90]; // mov ecx, esi
static REFERENCE_CELL: [OwnedCodePatch; 4] = [
    OwnedCodePatch::new(
        "reference_cell_check",
        0x0046_86D3,
        &[0x83, 0x3D, 0x30, 0x3F, 0x1C, 0x01, 0x00],
        // mov eax, [0x011C3F30] / test eax, eax
        &[0xA1, 0x30, 0x3F, 0x1C, 0x01, 0x85, 0xC0],
    ),
    OwnedCodePatch::new(
        "reference_cell_add",
        0x0046_86E9,
        LOAD_CELL_ECX,
        // mov esi, eax / mov ecx, eax
        &[0x8B, 0xF0, 0x8B, 0xC8, 0x90, 0x90],
    ),
    OwnedCodePatch::new(
        "reference_cell_persistent",
        0x0046_86F4,
        LOAD_CELL_ECX,
        REUSE_CELL_ECX,
    ),
    OwnedCodePatch::new(
        "reference_cell_worldspace",
        0x0046_873B,
        LOAD_CELL_ECX,
        REUSE_CELL_ECX,
    ),
];

static WAKE_REPLACEMENT: LazyLock<[u8; 5]> = LazyLock::new(|| {
    relative_branch(
        0xE8,
        SUBMISSION_WAKE_CALL,
        wake_after_submission as *const () as usize,
    )
});
static WAKE_PATCH: LazyLock<OwnedCodePatch> = LazyLock::new(|| {
    OwnedCodePatch::new(
        "io_manager_wake_after_submission",
        SUBMISSION_WAKE_CALL,
        &VANILLA_WAKE_CALL,
        &*WAKE_REPLACEMENT,
    )
});
static QUANTUM_REPLACEMENT: LazyLock<[u8; 5]> = LazyLock::new(|| {
    relative_branch(
        0xE9,
        statics::IO_WORKER_QUANTUM_BRANCH_ADDR,
        supplemental_quantum_entry as *const () as usize,
    )
});
static QUANTUM_PATCH: LazyLock<OwnedCodePatch> = LazyLock::new(|| {
    OwnedCodePatch::new(
        "io_manager_supplemental_single_task_quantum",
        statics::IO_WORKER_QUANTUM_BRANCH_ADDR,
        &VANILLA_QUANTUM_BRANCH,
        &*QUANTUM_REPLACEMENT,
    )
});

static PARALLEL_REQUESTED: AtomicBool = AtomicBool::new(false);
static PARALLEL_INSTALLED: AtomicBool = AtomicBool::new(false);
static CACHE_FALLBACK_INSTALLED: AtomicBool = AtomicBool::new(false);
static CELL_LOADER_SERIALIZATION_INSTALLED: AtomicBool = AtomicBool::new(false);
static PARALLEL_FALLBACKS: AtomicU32 = AtomicU32::new(0);
static CAPACITY_FAILURES: AtomicU32 = AtomicU32::new(0);
static CACHE_FALLBACKS: AtomicU32 = AtomicU32::new(0);
static IO_MANAGER: AtomicUsize = AtomicUsize::new(0);
static PRIMARY_WORKER: AtomicUsize = AtomicUsize::new(0);
static PRIMARY_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static PRIMARY_TASKS: active_tasks::Tasks = active_tasks::Tasks::new();
static SUPPLEMENTAL_TASKS: active_tasks::Tasks = active_tasks::Tasks::new();
static PRIMARY_ASSIST: AtomicU8 = AtomicU8::new(PRIMARY_IDLE);
static SUPPLEMENTAL_WORKER: AtomicUsize = AtomicUsize::new(0);
static SUPPLEMENTAL_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static START_SIGNAL: Rel32CallHookContainer<Signal> = Rel32CallHookContainer::new();
static START_FAILURES: AtomicU32 = AtomicU32::new(0);
static PRIORITY_GUARD_FAILURE_REPORTED: AtomicBool = AtomicBool::new(false);
static CELL_EXTRA: Rel32CallHookContainer<LoadExtraData> = Rel32CallHookContainer::new();
static REFERENCE_EXTRA: Rel32CallHookContainer<LoadExtraData> = Rel32CallHookContainer::new();
static REGION_LOAD: ReentrantMutex<()> = ReentrantMutex::new(());
static CELL_FORM_LOCK: ReentrantMutex<()> = ReentrantMutex::new(());
static AUTO_WATER_LOCK: Mutex<()> = Mutex::new(());

pub(in crate::mods::engine_fixes) struct Snapshot {
    pub parallel_requested: bool,
    pub parallel_installed: bool,
    pub cache_fallback_installed: bool,
    pub cell_loader_serialization_installed: bool,
    pub observed_workers: u32,
    pub parallel_fallbacks: u64,
    pub capacity_failures: u64,
    pub cache_fallbacks: u64,
    pub primary_thread_ready: bool,
    pub supplemental_thread_ready: bool,
}

pub(super) fn configure(parallel_requested: bool) {
    PARALLEL_REQUESTED.store(parallel_requested, Ordering::Release);
}

pub(super) fn install_parallel_io() -> anyhow::Result<()> {
    let result = install_parallel_io_inner();
    if result.is_err() {
        PARALLEL_FALLBACKS.fetch_add(1, Ordering::Relaxed);
    }
    result
}

fn install_parallel_io_inner() -> anyhow::Result<()> {
    ensure_parallel_owners_unconstructed()?;
    IO_WORKER_PATCH
        .verify()
        .context("verify native IOManager worker instruction")?;
    WAKE_PATCH
        .verify()
        .context("verify native submission wake call")?;
    QUANTUM_PATCH
        .verify()
        .context("verify IO worker post-task branch")?;

    unsafe {
        verify_bytes(
            statics::IO_MANAGER_SELECT_WORKER_SLOT_ADDR,
            &VANILLA_SELECTOR,
        )
        .context("verify native primary selection")?;
        prepare_start_signal(0).context("verify worker start semaphore")?;
        verify_bytes(
            0x00C3_FC53,
            &[
                0x8B, 0x55, 0xB4, 0x8B, 0x42, 0x50, 0x8B, 0x4D, 0xEC, 0x8B, 0x0C, 0x88,
            ],
        )?;
        verify_bytes(0x00C4_1144, &[0xC6, 0x45, 0xD3, 0x00])?;
        verify_bytes(0x00C4_1236, &[0xC6, 0x45, 0xD3, 0x01])?;
        verify_bytes(
            statics::IO_WORKER_WAIT_ADDR,
            &[0xC7, 0x45, 0xFC, 0xFF, 0xFF, 0xFF, 0xFF],
        )?;
        statics::LOCK_FREE_MAP_CONSTRUCTOR_A_HOOK.init(
            "lock_free_map_tls_capacity_a",
            statics::LOCK_FREE_MAP_CONSTRUCTOR_A_ADDR as *mut c_void,
            hook_lock_free_map_constructor_a,
        )?;
        statics::LOCK_FREE_MAP_CONSTRUCTOR_B_HOOK.init(
            "lock_free_map_tls_capacity_b",
            statics::LOCK_FREE_MAP_CONSTRUCTOR_B_ADDR as *mut c_void,
            hook_lock_free_map_constructor_b,
        )?;
        statics::BSTREE_LOCK_FREE_MAP_CONSTRUCTOR_HOOK.init(
            "bstree_lock_free_map_tls_capacity",
            statics::BSTREE_LOCK_FREE_MAP_CONSTRUCTOR_ADDR as *mut c_void,
            hook_bstree_lock_free_map_constructor,
        )?;
        statics::BSFILE_OPEN_STATE_HOOK.init(
            "bsfile_cache_allocation_fallback",
            statics::BSFILE_OPEN_STATE_ADDR as *mut c_void,
            hook_bsfile_open_state,
        )?;
        statics::CELL_FORM_INSERT_HOOK.init(
            "cell_form_owner_transaction",
            statics::CELL_FORM_INSERT_ADDR as *mut c_void,
            hook_cell_form_insert,
        )?;
        statics::AUTO_WATER_BUILD_HOOK.init(
            "auto_water_build_transaction",
            statics::AUTO_WATER_BUILD_ADDR as *mut c_void,
            hook_auto_water_build,
        )?;
        statics::IO_WORKER_CONSTRUCTOR_HOOK.init(
            "io_worker_identity_and_priority",
            statics::IO_WORKER_CONSTRUCTOR_ADDR as *mut c_void,
            hook_io_worker_constructor,
        )?;
        statics::IO_TASK_PHASE_ONE_HOOK.init(
            "io_worker_phase_one_state",
            statics::IO_TASK_PHASE_ONE_ADDR as *mut c_void,
            hook_io_task_phase_one,
        )?;
        statics::IO_TASK_PHASE_TWO_HOOK.init(
            "io_worker_phase_two_state",
            statics::IO_TASK_PHASE_TWO_ADDR as *mut c_void,
            hook_io_task_phase_two,
        )?;
    }

    let mut transaction = ModificationTransaction::new();
    transaction.enable_inline(&statics::LOCK_FREE_MAP_CONSTRUCTOR_A_HOOK)?;
    transaction.enable_inline(&statics::LOCK_FREE_MAP_CONSTRUCTOR_B_HOOK)?;
    transaction.enable_inline(&statics::BSTREE_LOCK_FREE_MAP_CONSTRUCTOR_HOOK)?;
    transaction.enable_inline(&statics::BSFILE_OPEN_STATE_HOOK)?;
    transaction.enable_inline(&statics::CELL_FORM_INSERT_HOOK)?;
    install_reference_cell(&mut transaction).context("preserve reference destination cell")?;
    transaction.enable_inline(&statics::AUTO_WATER_BUILD_HOOK)?;
    transaction.enable_inline(&statics::IO_WORKER_CONSTRUCTOR_HOOK)?;
    transaction.enable_inline(&statics::IO_TASK_PHASE_ONE_HOOK)?;
    transaction.enable_inline(&statics::IO_TASK_PHASE_TWO_HOOK)?;
    transaction.enable_callsite(&START_SIGNAL)?;
    transaction.apply_patch(&WAKE_PATCH)?;
    transaction.apply_patch(&QUANTUM_PATCH)?;
    head_parts::install(&mut transaction).context("guard head-part cleanup lock acquisition")?;
    install_region_loads(&mut transaction).context("guard region list loads")?;
    transaction.apply_patch(&IO_WORKER_PATCH)?;
    ensure_parallel_owners_unconstructed()?;
    transaction.commit();

    PARALLEL_INSTALLED.store(true, Ordering::Release);
    CACHE_FALLBACK_INSTALLED.store(true, Ordering::Release);
    CELL_LOADER_SERIALIZATION_INSTALLED.store(true, Ordering::Release);
    log::info!(
        "[IO] Two-worker IOManager active: atomic start notifications, one supplemental wake per active primary task, one completed task per supplemental wake at below-normal priority; head-part cleanup, region lists, cell-owner, reference cell snapshot, AutoWater, BSTree TLS and BSFile cache fallback guarded"
    );
    Ok(())
}

/// Keep one destination through the native reference insertion branch.
fn install_reference_cell(transaction: &mut ModificationTransaction) -> anyhow::Result<()> {
    // SAFETY: Fixed text of the supported executable. Verify the saved
    // register and that the null branch and argument setup preserve EAX.
    unsafe {
        verify_bytes(0x0046_7BF1, &[0x56, 0x50, 0x8D, 0x45, 0xF4])?;
        verify_bytes(0x0046_93E9, &[0x59, 0x5E, 0x8B, 0x4D, 0xE0])?;
        verify_bytes(
            0x0046_86DA,
            &[
                0x0F, 0x84, 0xB2, 0, 0, 0, 0x6A, 0, 0x8B, 0x95, 0x94, 0xFE, 0xFF, 0xFF, 0x52,
            ],
        )?;
    }
    for patch in &REFERENCE_CELL {
        transaction.apply_patch(patch)?;
    }
    Ok(())
}

/// Require both callers in the quiescent transaction before adding a worker.
fn install_region_loads(transaction: &mut ModificationTransaction) -> anyhow::Result<()> {
    // SAFETY: Fixed text in the supported executable. Check both argument
    // sequences, the parser's GetTESChunk call, cached ID and callee cleanup.
    unsafe {
        verify_bytes(
            0x0054_2A25,
            &[
                0x8B, 0x45, 0xB8, 0x50, 0x8B, 0x4D, 0x08, 0x51, 0x8B, 0x4D, 0xB8, 0x83, 0xC1, 0x28,
            ],
        )?;
        verify_bytes(
            0x0055_B6EC,
            &[
                0x8B, 0x45, 0x88, 0x50, 0x8B, 0x4D, 0x08, 0x51, 0x8B, 0x4D, 0x88, 0xE8, 0xC4, 0x8C,
                0x07, 0x00, 0x8B, 0xC8,
            ],
        )?;
        verify_bytes(
            0x0041_44C8,
            &[
                0x89, 0x8D, 0xA8, 0xFC, 0xFF, 0xFF, 0x8B, 0x4D, 0x08, 0xE8, 0xDA, 0xE1, 0x05, 0x00,
            ],
        )?;
        verify_bytes(0x0047_26BA, &[0x83, 0xB8, 0x58, 0x02, 0, 0, 0, 0x75, 0x13])?;
        verify_bytes(
            0x0047_26D6,
            &[0x8B, 0x55, 0xFC, 0x8B, 0x82, 0x58, 0x02, 0, 0],
        )?;
        // XCLR dispatch to the region branch, upstream of SetRegionList.
        verify_bytes(
            0x0041_495F,
            &[
                0x81, 0xBD, 0xA4, 0xFC, 0xFF, 0xFF, 0x58, 0x43, 0x4C, 0x52, 0x0F, 0x84, 0xEF, 0x06,
                0x00, 0x00,
            ],
        )?;
        verify_bytes(0x0041_6869, &[0x8B, 0xE5, 0x5D, 0xC2, 0x08, 0])?;
        for (hook, name, site) in [
            (&CELL_EXTRA, "io_cell_extra_data", CELL_EXTRA_CALL),
            (
                &REFERENCE_EXTRA,
                "io_reference_extra_data",
                REFERENCE_EXTRA_CALL,
            ),
        ] {
            hook.init(name, site as *mut c_void, load_extra_data)?;
            ensure!(
                hook.predecessor_address()? == LOAD_EXTRA_DATA,
                "unexpected extra-data provider at 0x{site:08X}"
            );
        }
    }
    transaction.enable_callsite(&CELL_EXTRA)?;
    transaction.enable_callsite(&REFERENCE_EXTRA)?;
    Ok(())
}

unsafe extern "thiscall" fn load_extra_data(
    list: *mut c_void,
    file: *mut c_void,
    owner: *mut c_void,
) {
    // SAFETY: Both loaders pass their live TESFile cursor as the first stack
    // argument. Read its current tag without consuming a header or retaining
    // a borrow across the native call. Both verified calls have the same target.
    unsafe {
        let chunk = file
            .byte_add(TESFILE_CURRENT_CHUNK)
            .cast::<u32>()
            .read_unaligned();
        let load = FnPtr::<LoadExtraData>::from_address_unchecked(LOAD_EXTRA_DATA).as_fn();
        with_extra_data_load(chunk, || load(list, file, owner));
    }
}

fn with_extra_data_load<T>(chunk: u32, load: impl FnOnce() -> T) -> T {
    // Zero asks GetTESChunk to fetch a header. Keep that decision inside
    // the engine and cover the possibility that it resolves to XCLR.
    if chunk != XCLR && chunk != 0 {
        return load();
    }
    // Different cells can mutate the same region index. Keep same-thread
    // nesting legal and release before returning to the outer record loop.
    let _priority = supplemental_priority_guard();
    let _guard = REGION_LOAD.lock();
    load()
}

unsafe extern "thiscall" fn hook_cell_form_insert(cell: *mut c_void, file: *mut c_void) -> u8 {
    let original = match statics::CELL_FORM_INSERT_HOOK.original() {
        Ok(original) => original,
        Err(error) => {
            log::error!("[IO] Cell form-insertion trampoline missing: {error:?}");
            return 0;
        }
    };

    // LoadTempDataFromFile publishes 0x011C3F30 once around its child loop.
    // Serialize competing loads while allowing nested calls on this thread.
    let _priority = supplemental_priority_guard();
    let _guard = CELL_FORM_LOCK.lock();
    unsafe { original(cell, file) }
}

unsafe extern "C" fn hook_auto_water_build(cell: *mut c_void) {
    let original = match statics::AUTO_WATER_BUILD_HOOK.original() {
        Ok(original) => original,
        Err(error) => {
            log::error!("[IO] AutoWater build trampoline missing: {error:?}");
            return;
        }
    };

    with_auto_water_transaction(|| unsafe { original(cell) });
}

fn with_auto_water_transaction<T>(operation: impl FnOnce() -> T) -> T {
    // This must cover the outer 0x0049C860 call, not only its crashing vector
    // append. The outer function tears down globals 0x011C57AC/0x011C57B0,
    // initializes them, builds water vertices, and publishes the result.
    // Locking a leaf would still let another cell replace its scratch state
    // between the null check and use. This lock is deliberately non-reentrant:
    // a nested build would destroy its caller's active globals just as surely
    // as a different thread. The audited call graph contains no recursive
    // owner path, so accepting nested entry would weaken the proven invariant.
    let _priority = supplemental_priority_guard();
    let _guard = AUTO_WATER_LOCK.lock();
    operation()
}

// The supported image is fixed in production. The offline fixture relocates
// both the code and the absolute kernel import references by the same delta.
unsafe fn prepare_start_signal(delta: usize) -> anyhow::Result<()> {
    let at = |va: usize| va.wrapping_add(delta);
    unsafe {
        verify_bytes(at(NATIVE_WAKE), &NATIVE_WAKE_BYTES)?;
        // Require the native count load and single-token signal. Leave a
        // modified provider alone if its accounting contract is unknown.
        verify_bytes(
            at(0x0055_9450),
            &[
                0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC, 0x8B, 0x00, 0x8B, 0xE5,
                0x5D, 0xC3,
            ],
        )?;
        verify_bytes(
            at(NATIVE_SIGNAL),
            &[
                0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x6A, 0, 0x6A, 1, 0x8B, 0x45, 0xFC, 0x8B,
                0x48, 4, 0x51, 0xFF, 0x15,
            ],
        )?;
        verify_bytes(at(0x0044_2564), &at(0x00FD_F1B4).to_le_bytes())?;
        verify_bytes(
            at(0x0044_2568),
            &[
                0x8B, 0x55, 0xFC, 0x52, 0xE8, 0xEF, 0x8E, 0xFC, 0xFF, 0x83, 0xC4, 4, 0x8B, 0xE5,
                0x5D, 0xC3,
            ],
        )?;
        // Constructor: +0x0C starts empty with LONG_MAX capacity, handle at +0x10.
        verify_bytes(
            at(0x00C4_2E01),
            &[
                0x8B, 0x4D, 0xE8, 0x83, 0xC1, 0x0C, 0x89, 0x4D, 0xF0, 0x8B, 0x55, 0xF0, 0xC7, 0x02,
                0, 0, 0, 0, 0x8B, 0x45, 0xF0, 0xC7, 0x40, 0x08, 0xFF, 0xFF, 0xFF, 0x7F,
            ],
        )?;
        verify_bytes(at(0x00C4_2E34), &[0x8B, 0x55, 0xF0, 0x89, 0x42, 0x04])?;
        // Worker waits on the handle and consumes exactly one reservation
        // with InterlockedDecrement before looking for work.
        verify_bytes(
            at(0x00C4_10F1),
            &[
                0x8B, 0x85, 0x78, 0xFF, 0xFF, 0xFF, 0x83, 0xC0, 0x0C, 0x89, 0x45, 0xC0, 0x6A, 0xFF,
                0x8B, 0x4D, 0xC0, 0x8B, 0x51, 0x04, 0x52, 0xFF, 0x15,
            ],
        )?;
        verify_bytes(at(0x00C4_1108), &at(0x00FD_F1C8).to_le_bytes())?;
        verify_bytes(at(0x00C4_110C), &[0x8B, 0x45, 0xC0, 0x50, 0xFF, 0x15])?;
        verify_bytes(at(0x00C4_1112), &at(0x00FD_F1C4).to_le_bytes())?;
        START_SIGNAL.init(
            "io_worker_start_signal",
            at(START_SIGNAL_CALL) as *mut c_void,
            signal_start,
        )?;
        ensure!(
            START_SIGNAL.predecessor_address()? == at(NATIVE_SIGNAL),
            "unexpected worker signal provider"
        );
    }
    Ok(())
}

// ECX points to the embedded BSSemaphore. This shared callsite
// receives submission, pause, resume and manager broadcasts. Forward other
// receivers (including the clone thread) without inspecting their fields.
unsafe extern "thiscall" fn signal_start(start: *mut u8) -> i32 {
    let worker = (start as usize).wrapping_sub(START_SEMAPHORE_OFFSET);
    if worker != PRIMARY_WORKER.load(Ordering::Acquire)
        && worker != SUPPLEMENTAL_WORKER.load(Ordering::Acquire)
    {
        // The transaction requires a captured predecessor before activation.
        return match START_SIGNAL.original() {
            Ok(signal) => unsafe { signal(start) },
            Err(_) => {
                START_FAILURES.fetch_add(1, Ordering::Relaxed);
                0
            }
        };
    }

    // The caller owns a live worker through this call. Its aligned LONG
    // is shared with native InterlockedDecrement. The provider's preceding
    // zero check is only a fast path: two senders can both have passed it.
    let count = unsafe { AtomicI32::from_ptr(start.cast()) };
    if let Err(pending) = count.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
        return pending;
    }
    // Publish before releasing. The worker can consume the token and park
    // again before ReleaseSemaphore returns. Never increment on return.
    let raw = unsafe { start.add(4).cast::<*mut c_void>().read() };
    if unsafe { BorrowedHandle::from_raw(raw) }
        .and_then(|handle| release_semaphore(handle, 1))
        .is_err()
    {
        // No token was issued. Leave the next notification eligible.
        count.store(0, Ordering::Release);
        START_FAILURES.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    #[cfg(test)]
    wake_tests::after_release();
    1
}

unsafe extern "thiscall" fn wake_after_submission(primary: *mut c_void) {
    type Wake = unsafe extern "thiscall" fn(*mut c_void);
    // SAFETY: Installation validated the native provider and the receiver
    // used by the successful publication callsite.
    let wake = unsafe { FnPtr::<Wake>::from_address_unchecked(NATIVE_WAKE) }.as_fn();
    unsafe { wake(primary) };

    if primary as usize != PRIMARY_WORKER.load(Ordering::Acquire) {
        return;
    }
    let Some(published_worker) = claim_supplemental_wake() else {
        return;
    };

    // SAFETY: The native submission owns the primary and its manager for
    // this call. Read the supplemental receiver from that live manager.
    let manager = unsafe {
        ptr::read_unaligned(
            primary
                .cast::<u8>()
                .add(THREAD_MANAGER_OFFSET)
                .cast::<*const u8>(),
        )
    };
    if manager as usize != IO_MANAGER.load(Ordering::Acquire)
        || unsafe { ptr::read_unaligned(manager.add(IO_THREAD_COUNT_OFFSET).cast::<u32>()) } != 2
    {
        return;
    }
    let workers = unsafe {
        ptr::read_unaligned(
            manager
                .add(IO_THREAD_ARRAY_OFFSET)
                .cast::<*const *mut c_void>(),
        )
    };
    let supplemental = unsafe {
        // The audited constructor publishes both slots before this manager
        // can accept submissions.
        ptr::read_unaligned(workers.add(1))
    };
    if supplemental as usize == published_worker {
        let last_error = get_last_error_code();
        unsafe { wake(supplemental) };
        set_last_error(last_error);
    }
}

fn claim_supplemental_wake() -> Option<usize> {
    // Skip the locked compare-exchange when the primary is idle or has
    // already had help. Only the CAS below can grant a wake.
    if PRIMARY_ASSIST.load(Ordering::Relaxed) != ASSIST_AVAILABLE
        || SUPPLEMENTAL_THREAD_ID.load(Ordering::Acquire) == 0
    {
        return None;
    }
    PRIMARY_ASSIST
        .compare_exchange(
            ASSIST_AVAILABLE,
            ASSIST_ISSUED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .ok()?;
    Some(SUPPLEMENTAL_WORKER.load(Ordering::Relaxed))
}

unsafe extern "thiscall" fn hook_io_worker_constructor(
    worker: *mut c_void,
    manager: *mut c_void,
    thread_number: u32,
) -> *mut c_void {
    let original = match statics::IO_WORKER_CONSTRUCTOR_HOOK.original() {
        Ok(original) => original,
        Err(error) => {
            log::error!("[IO] IO worker constructor trampoline missing: {error:?}");
            return ptr::null_mut();
        }
    };
    let constructed = unsafe { original(worker, manager, thread_number) };
    if constructed.is_null() {
        return constructed;
    }
    let worker = constructed;

    let thread_id =
        unsafe { ptr::read_unaligned(worker.cast::<u8>().add(THREAD_ID_OFFSET).cast::<u32>()) };
    match thread_number {
        PRIMARY_THREAD_NUMBER => {
            IO_MANAGER.store(manager as usize, Ordering::Release);
            PRIMARY_THREAD_ID.store(thread_id, Ordering::Release);
            PRIMARY_WORKER.store(worker as usize, Ordering::Release);
        }
        SUPPLEMENTAL_THREAD_NUMBER => {
            // The base thread constructor has created this Win32 thread
            // suspended, and its caller resumes it only after we return. Set
            // the background priority before the worker can consume a task.
            let handle = unsafe {
                ptr::read_unaligned(
                    worker
                        .cast::<u8>()
                        .add(THREAD_HANDLE_OFFSET)
                        .cast::<*mut c_void>(),
                )
            };
            let priority_ready = unsafe { BorrowedHandle::from_raw(handle) }
                .and_then(|handle| {
                    set_borrowed_thread_priority(handle, ThreadPriority::BelowNormal)
                })
                .is_ok();
            publish_supplemental_worker(worker, thread_id, priority_ready);
        }
        _ => {}
    }
    constructed
}

fn publish_supplemental_worker(worker: *mut c_void, thread_id: u32, priority_ready: bool) {
    // Native resume wakes both workers even when priority setup fails.
    // Publish the quantum identity before arming advisory wakes and boosts.
    SUPPLEMENTAL_WORKER.store(worker as usize, Ordering::Release);
    if priority_ready && thread_id != 0 {
        SUPPLEMENTAL_THREAD_ID.store(thread_id, Ordering::Release);
    } else {
        SUPPLEMENTAL_THREAD_ID.store(0, Ordering::Release);
        log::error!(
            "[IO] Supplemental priority or thread ID unavailable. Extra wakes disabled, native resume still limited to one completed task"
        );
    }
}

unsafe extern "thiscall" fn hook_io_task_phase_one(manager: *mut c_void, task: *mut c_void) {
    let original = match statics::IO_TASK_PHASE_ONE_HOOK.original() {
        Ok(original) => original,
        Err(error) => {
            log::error!("[IO] IO task phase-one trampoline missing: {error:?}");
            return;
        }
    };
    let call = || unsafe { original(manager, task) };
    let Some(worker) = current_worker(manager) else {
        return call();
    };
    if ptr::eq(worker, &PRIMARY_TASKS) {
        PRIMARY_ASSIST.store(ASSIST_AVAILABLE, Ordering::Release);
    }
    worker.run(task, call);
}

unsafe extern "thiscall" fn hook_io_task_phase_two(manager: *mut c_void, task: *mut c_void) {
    let original = match statics::IO_TASK_PHASE_TWO_HOOK.original() {
        Ok(original) => original,
        Err(error) => {
            log::error!("[IO] IO task phase-two trampoline missing: {error:?}");
            return;
        }
    };
    let call = || unsafe { original(manager, task) };
    let Some(worker) = current_worker(manager) else {
        return call();
    };
    worker.finish(task, call);
    if ptr::eq(worker, &PRIMARY_TASKS) {
        PRIMARY_ASSIST.store(PRIMARY_IDLE, Ordering::Release);
    }
}

fn current_worker(manager: *mut c_void) -> Option<&'static active_tasks::Tasks> {
    if manager as usize != IO_MANAGER.load(Ordering::Acquire) {
        return None;
    }
    let tid = get_current_thread_id();
    if tid == PRIMARY_THREAD_ID.load(Ordering::Acquire) {
        Some(&PRIMARY_TASKS)
    } else if tid == SUPPLEMENTAL_THREAD_ID.load(Ordering::Acquire) {
        Some(&SUPPLEMENTAL_TASKS)
    } else {
        None
    }
}

// The displaced branch may overwrite ECX but must preserve every other
// register and the task-result flags. PUSHAD stores the caller's ECX at
// [ESP+24], so the dispatcher returns one of the two proven native branch
// targets through that saved slot before POPAD and the final indirect jump.
#[unsafe(naked)]
unsafe extern "C" fn supplemental_quantum_entry() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "movzx eax, byte ptr [ebp - 0x2D]",
        "push eax",
        "push dword ptr [ebp - 0x88]",
        "call {dispatch}",
        "add esp, 8",
        "mov [esp + 24], eax",
        "popad",
        "popfd",
        "jmp ecx",
        dispatch = sym supplemental_quantum_dispatch,
    );
}

extern "C" fn supplemental_quantum_dispatch(worker: *mut c_void, claimed: u32) -> usize {
    // Native sets the current-wake claim byte only after a successful claim.
    // At this splice the corresponding task phases and cleanup have returned.
    if claimed != 0 && worker as usize == SUPPLEMENTAL_WORKER.load(Ordering::Acquire) {
        statics::IO_WORKER_WAIT_ADDR
    } else {
        statics::IO_WORKER_CONTINUE_ADDR
    }
}

fn relative_branch(opcode: u8, address: usize, target: usize) -> [u8; 5] {
    let displacement = target.wrapping_sub(address + 5) as i32;
    let mut replacement = [0u8; 5];
    replacement[0] = opcode;
    replacement[1..].copy_from_slice(&displacement.to_le_bytes());
    replacement
}

/// Run a synchronous operation under the owning subsystem's lifetime lock.
/// A nested call inherits both guards until the outer operation returns.
#[inline]
pub(super) fn with_worker_lock<T>(lock: &ReentrantMutex<()>, operation: impl FnOnce() -> T) -> T {
    // The cheap hint only skips an owner lookup. Only confirmed ownership
    // permits entry without acquiring the lock.
    if lock.is_locked() && lock.is_owned_by_current_thread() {
        return operation();
    }
    let _priority = supplemental_priority_guard();
    let _guard = lock.lock();
    operation()
}

/// Raise the supplemental IO worker only while it can block a normal-priority
/// engine thread on one of Psycho's process-global safety locks.
///
/// Other threads are left untouched. Dropping the returned guard restores the
/// supplemental worker's below-normal base priority.
pub(in crate::mods::engine_fixes) fn supplemental_priority_guard()
-> Option<CurrentThreadPriorityGuard> {
    if get_current_thread_id() != SUPPLEMENTAL_THREAD_ID.load(Ordering::Acquire) {
        return None;
    }
    match set_current_thread_priority_scoped(ThreadPriority::Normal) {
        Ok(guard) => Some(guard),
        Err(error) => {
            if !PRIORITY_GUARD_FAILURE_REPORTED.swap(true, Ordering::AcqRel) {
                log::warn!(
                    "[IO] Could not raise supplemental worker around a shared-state lock: {error}"
                );
            }
            None
        }
    }
}

fn ensure_parallel_owners_unconstructed() -> anyhow::Result<()> {
    let io_manager =
        unsafe { ptr::read_unaligned(statics::IO_MANAGER_SINGLETON_ADDR as *const *mut c_void) };
    ensure!(
        io_manager.is_null(),
        "IOManager already exists at 0x{:08X}",
        io_manager as usize
    );
    let tree_manager = unsafe {
        ptr::read_unaligned(statics::BSTREE_MANAGER_SINGLETON_ADDR as *const *mut c_void)
    };
    ensure!(
        tree_manager.is_null(),
        "BSTreeManager already exists at 0x{:08X}",
        tree_manager as usize
    );
    Ok(())
}

unsafe extern "thiscall" fn hook_lock_free_map_constructor_a(
    this: *mut c_void,
    per_thread_capacity: i32,
    table_capacity: u32,
    value_size: u32,
) -> *mut c_void {
    let original = match statics::LOCK_FREE_MAP_CONSTRUCTOR_A_HOOK.original() {
        Ok(original) => original,
        Err(error) => {
            log::error!("[IO] LockFreeMap constructor A trampoline missing: {error:?}");
            return ptr::null_mut();
        }
    };
    let capacity = expanded_capacity(per_thread_capacity, MAP_FAMILY_A);
    unsafe { original(this, capacity, table_capacity, value_size) }
}

unsafe extern "thiscall" fn hook_lock_free_map_constructor_b(
    this: *mut c_void,
    per_thread_capacity: i32,
    table_capacity: u32,
    value_size: u32,
) -> *mut c_void {
    let original = match statics::LOCK_FREE_MAP_CONSTRUCTOR_B_HOOK.original() {
        Ok(original) => original,
        Err(error) => {
            log::error!("[IO] LockFreeMap constructor B trampoline missing: {error:?}");
            return ptr::null_mut();
        }
    };
    let capacity = expanded_capacity(per_thread_capacity, MAP_FAMILY_B);
    unsafe { original(this, capacity, table_capacity, value_size) }
}

unsafe extern "thiscall" fn hook_bstree_lock_free_map_constructor(
    this: *mut c_void,
    per_thread_capacity: i32,
    table_capacity: u32,
    value_size: u32,
) -> *mut c_void {
    let original = match statics::BSTREE_LOCK_FREE_MAP_CONSTRUCTOR_HOOK.original() {
        Ok(original) => original,
        Err(error) => {
            log::error!("[IO] BSTree LockFreeMap constructor trampoline missing: {error:?}");
            return ptr::null_mut();
        }
    };
    let capacity = expanded_capacity(per_thread_capacity, BSTREE_MAP);
    unsafe { original(this, capacity, table_capacity, value_size) }
}

fn expanded_capacity(capacity: i32, family: usize) -> i32 {
    if capacity >= 0
        && let Some(expanded) = capacity.checked_add(1)
    {
        return expanded;
    }

    let count = CAPACITY_FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
    if should_log_power_of_two(u64::from(count)) {
        log::error!(
            "[IO] Invalid LockFreeMap TLS capacity {} in family {} count={count}",
            capacity,
            family + 1,
        );
    }
    capacity
}

type GameHeapAllocFn = unsafe extern "thiscall" fn(*mut c_void, usize) -> *mut c_void;
type BsFileSizeFn = unsafe extern "thiscall" fn(*mut c_void) -> u32;
type BsFileRawReadFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, u32) -> u32;

unsafe extern "fastcall" fn hook_bsfile_open_state(bsfile: *mut c_void) {
    if bsfile.is_null() {
        return;
    }

    let bytes = bsfile.cast::<u8>();
    let stream =
        unsafe { ptr::read_unaligned(bytes.add(BSFILE_STREAM_OFFSET).cast::<*mut c_void>()) };
    if stream.is_null() {
        unsafe { ptr::write_unaligned(bytes.add(BSFILE_OPEN_OFFSET), 0) };
        return;
    }
    unsafe { ptr::write_unaligned(bytes.add(BSFILE_OPEN_OFFSET), 1) };

    let mut capacity =
        unsafe { ptr::read_unaligned(bytes.add(BSFILE_BUFFER_CAPACITY_OFFSET).cast::<u32>()) };
    let buffer =
        unsafe { ptr::read_unaligned(bytes.add(BSFILE_BUFFER_OFFSET).cast::<*mut c_void>()) };
    if capacity == 0 || !buffer.is_null() {
        return;
    }

    let preload = capacity == u32::MAX;
    if preload {
        capacity = unsafe { bsfile_size(bsfile) };
        unsafe {
            ptr::write_unaligned(
                bytes.add(BSFILE_BUFFER_CAPACITY_OFFSET).cast::<u32>(),
                capacity,
            )
        };
    }
    if capacity == 0 {
        return;
    }

    let buffer = unsafe { game_heap_alloc(capacity as usize) };
    unsafe {
        ptr::write_unaligned(
            bytes.add(BSFILE_BUFFER_OFFSET).cast::<*mut c_void>(),
            buffer,
        )
    };
    if buffer.is_null() {
        // BSFile's native read path treats a zero cache capacity as direct IO.
        // Keeping the FILE stream open preserves the task under memory pressure.
        unsafe {
            ptr::write_unaligned(bytes.add(BSFILE_BUFFER_CAPACITY_OFFSET).cast::<u32>(), 0);
            ptr::write_unaligned(bytes.add(BSFILE_BUFFER_FILL_OFFSET).cast::<u32>(), 0);
            ptr::write_unaligned(bytes.add(BSFILE_BUFFER_CURSOR_OFFSET).cast::<u32>(), 0);
        }
        CACHE_FALLBACKS.fetch_add(1, Ordering::Relaxed);
        return;
    }

    if preload {
        unsafe {
            ptr::write_unaligned(bytes.add(BSFILE_BUFFER_FILL_OFFSET).cast::<u32>(), capacity);
            ptr::write_unaligned(bytes.add(BSFILE_BUFFER_CURSOR_OFFSET).cast::<u32>(), 0);
        }
        if unsafe { bsfile_raw_read(bsfile, buffer, capacity) } != capacity {
            unsafe { ptr::write_unaligned(bytes.add(BSFILE_OPEN_OFFSET), 0) };
        }
    }
}

unsafe fn bsfile_size(bsfile: *mut c_void) -> u32 {
    let vtable = unsafe { ptr::read_unaligned(bsfile.cast::<*const usize>()) };
    let address = unsafe {
        ptr::read_unaligned(
            vtable
                .cast::<u8>()
                .add(BSFILE_SIZE_VTABLE_OFFSET)
                .cast::<usize>(),
        )
    };
    let size = unsafe { FnPtr::<BsFileSizeFn>::from_address_unchecked(address) };
    unsafe { size.as_fn()(bsfile) }
}

unsafe fn game_heap_alloc(size: usize) -> *mut c_void {
    let alloc = unsafe { FnPtr::<GameHeapAllocFn>::from_address_unchecked(GAME_HEAP_ALLOC_ADDR) };
    let context = unsafe { game_allocation_context() };
    if context.is_null() {
        return unsafe { alloc.as_fn()(GAME_HEAP_ADDR as *mut c_void, size) };
    }

    let previous = unsafe { ptr::read_unaligned(context) };
    unsafe { ptr::write_unaligned(context, BSFILE_ALLOCATION_CONTEXT) };
    let allocation = unsafe { alloc.as_fn()(GAME_HEAP_ADDR as *mut c_void, size) };
    unsafe { ptr::write_unaligned(context, previous) };
    allocation
}

unsafe fn game_allocation_context() -> *mut u32 {
    let tls_array: *mut *mut u8;
    unsafe {
        core::arch::asm!(
            "mov {tls_array:e}, fs:[{tls_offset}]",
            tls_array = out(reg) tls_array,
            tls_offset = const GAME_TLS_ARRAY_OFFSET,
            options(nostack, preserves_flags, readonly),
        )
    };
    if tls_array.is_null() {
        return ptr::null_mut();
    }

    let tls_index = unsafe { ptr::read_unaligned(GAME_TLS_INDEX_ADDR as *const u32) } as usize;
    let tls = unsafe { ptr::read_unaligned(tls_array.add(tls_index)) };
    if tls.is_null() {
        return ptr::null_mut();
    }
    unsafe { tls.add(GAME_ALLOCATION_CONTEXT_OFFSET).cast::<u32>() }
}

unsafe fn bsfile_raw_read(bsfile: *mut c_void, buffer: *mut c_void, size: u32) -> u32 {
    let read = unsafe { FnPtr::<BsFileRawReadFn>::from_address_unchecked(BSFILE_RAW_READ_ADDR) };
    unsafe { read.as_fn()(bsfile, buffer, size) }
}

/// Format existing scheduler state only when the watchdog reports a stall.
/// The supplemental ID is zero if its priority setup failed, even if native
/// resume can run that worker.
pub(in crate::mods::engine_fixes) struct WorkerStatus;

impl std::fmt::Display for WorkerStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let assist = match PRIMARY_ASSIST.load(Ordering::Acquire) {
            PRIMARY_IDLE => "idle",
            ASSIST_AVAILABLE => "available",
            ASSIST_ISSUED => "issued",
            _ => "unknown",
        };
        write!(
            f,
            "parallel={} primary_tid={} assist_tid={} assist={} start_failures={} primary_task={} assist_task={}",
            parallel_installed(),
            PRIMARY_THREAD_ID.load(Ordering::Acquire),
            SUPPLEMENTAL_THREAD_ID.load(Ordering::Acquire),
            assist,
            START_FAILURES.load(Ordering::Relaxed),
            PRIMARY_TASKS,
            SUPPLEMENTAL_TASKS,
        )
    }
}

pub(super) fn snapshot() -> Snapshot {
    Snapshot {
        parallel_requested: PARALLEL_REQUESTED.load(Ordering::Acquire),
        parallel_installed: PARALLEL_INSTALLED.load(Ordering::Acquire),
        cache_fallback_installed: CACHE_FALLBACK_INSTALLED.load(Ordering::Acquire),
        cell_loader_serialization_installed: CELL_LOADER_SERIALIZATION_INSTALLED
            .load(Ordering::Acquire),
        observed_workers: observed_worker_count(),
        parallel_fallbacks: u64::from(PARALLEL_FALLBACKS.load(Ordering::Relaxed)),
        capacity_failures: u64::from(CAPACITY_FAILURES.load(Ordering::Relaxed)),
        cache_fallbacks: u64::from(CACHE_FALLBACKS.load(Ordering::Relaxed)),
        primary_thread_ready: PRIMARY_THREAD_ID.load(Ordering::Acquire) != 0,
        supplemental_thread_ready: SUPPLEMENTAL_THREAD_ID.load(Ordering::Acquire) != 0,
    }
}

fn observed_worker_count() -> u32 {
    let io_manager =
        unsafe { ptr::read_unaligned(statics::IO_MANAGER_SINGLETON_ADDR as *const *mut c_void) };
    if io_manager.is_null() {
        return 0;
    }
    let count = unsafe {
        ptr::read_unaligned((io_manager as *const u8).add(IO_THREAD_COUNT_OFFSET) as *const u32)
    };
    if (1..=8).contains(&count) { count } else { 0 }
}

/// Whether the parallel IO scheduler hooks were committed.
pub(super) fn parallel_installed() -> bool {
    PARALLEL_INSTALLED.load(Ordering::Acquire)
}

#[cfg(test)]
static WORKER_TEST: Mutex<()> = Mutex::new(());

#[cfg(test)]
/// Measure just the production synchronization and priority work on a real
/// thread. The caller supplies the same transaction for both priority cases.
pub(super) fn time_transaction(name: &str, operation: impl Fn()) {
    use std::time::Instant;

    let _worker = WORKER_TEST.lock();
    for supplemental in [false, true] {
        let _priority = supplemental.then(|| {
            let guard = set_current_thread_priority_scoped(ThreadPriority::BelowNormal).unwrap();
            SUPPLEMENTAL_THREAD_ID.store(get_current_thread_id(), Ordering::Release);
            guard
        });
        let iterations = if supplemental { 2_000 } else { 200_000 };
        let mut samples = [0.0; 7];
        for sample in &mut samples {
            let start = Instant::now();
            for _ in 0..iterations {
                operation();
            }
            *sample = start.elapsed().as_secs_f64() * 1e9 / iterations as f64;
        }
        SUPPLEMENTAL_THREAD_ID.store(0, Ordering::Release);
        samples.sort_by(f64::total_cmp);
        println!(
            "{name} supplemental={supplemental} iterations={iterations} ns/transaction {samples:.1?}"
        );
    }
}

#[cfg(test)]
mod wake_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn native_resume_limits_supplemental_work_even_when_priority_setup_fails() {
        let _worker = WORKER_TEST.lock();
        // The dispatcher only compares identities and never dereferences them.
        let current = thread::current();
        let worker = ptr::from_ref(&current).cast_mut().cast();
        let id = get_current_thread_id();
        PRIMARY_ASSIST.store(ASSIST_AVAILABLE, Ordering::Release);
        for (thread_id, priority_ready) in [(id, false), (0, true)] {
            publish_supplemental_worker(worker, thread_id, priority_ready);
            assert_eq!(claim_supplemental_wake(), None);
            assert!(supplemental_priority_guard().is_none());
            assert_eq!(
                supplemental_quantum_dispatch(worker, 0),
                statics::IO_WORKER_CONTINUE_ADDR
            );
            assert_eq!(
                supplemental_quantum_dispatch(worker, 1),
                statics::IO_WORKER_WAIT_ADDR
            );
        }
        PRIMARY_ASSIST.store(PRIMARY_IDLE, Ordering::Release);
        publish_supplemental_worker(worker, id, true);
        assert_eq!(claim_supplemental_wake(), None);
        PRIMARY_ASSIST.store(ASSIST_AVAILABLE, Ordering::Release);
        assert_eq!(claim_supplemental_wake(), Some(worker as usize));
        assert_eq!(claim_supplemental_wake(), None);
        assert_eq!(
            supplemental_quantum_dispatch(worker, 1),
            statics::IO_WORKER_WAIT_ADDR
        );
        PRIMARY_ASSIST.store(PRIMARY_IDLE, Ordering::Release);
        SUPPLEMENTAL_THREAD_ID.store(0, Ordering::Release);
        SUPPLEMENTAL_WORKER.store(0, Ordering::Release);
    }

    #[test]
    fn region_publication_serializes_across_workers_and_leaves_ownership_parallel() {
        for chunk in [XCLR, 0] {
            let (ownership, loaded) = mpsc::channel();
            let (publication, entered) = mpsc::channel();
            let worker = with_extra_data_load(XCLR, || {
                let worker = thread::spawn(move || {
                    with_extra_data_load(u32::from_le_bytes(*b"XOWN"), || {
                        ownership.send(()).unwrap()
                    });
                    with_extra_data_load(chunk, || publication.send(()).unwrap());
                });
                loaded.recv_timeout(Duration::from_secs(2)).unwrap();
                assert_eq!(
                    entered.recv_timeout(Duration::from_millis(50)),
                    Err(mpsc::RecvTimeoutError::Timeout),
                );
                worker
            });
            entered.recv_timeout(Duration::from_secs(2)).unwrap();
            worker.join().unwrap();
        }
    }

    #[test]
    fn auto_water_build_transactions_cannot_overlap() {
        let (first_entered_tx, first_entered_rx) = mpsc::channel();
        let (release_first_tx, release_first_rx) = mpsc::channel();
        let first = thread::spawn(move || {
            with_auto_water_transaction(|| {
                first_entered_tx.send(()).expect("announce first owner");
                release_first_rx.recv().expect("release first owner");
            });
        });
        first_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("first transaction did not enter");

        let (second_started_tx, second_started_rx) = mpsc::channel();
        let (second_entered_tx, second_entered_rx) = mpsc::channel();
        let second = thread::spawn(move || {
            second_started_tx.send(()).expect("announce second attempt");
            with_auto_water_transaction(|| {
                second_entered_tx.send(()).expect("announce second owner");
            });
        });
        second_started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("second transaction did not start");
        assert!(
            second_entered_rx
                .recv_timeout(Duration::from_millis(50))
                .is_err(),
            "second AutoWater transaction overlapped the first"
        );

        release_first_tx
            .send(())
            .expect("release first transaction");
        second_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("second transaction did not resume");
        first.join().expect("first transaction thread");
        second.join().expect("second transaction thread");
    }

    #[test]
    fn quantum_patch_displaces_the_exact_vanilla_branch() {
        let displacement =
            i32::from_le_bytes(VANILLA_QUANTUM_BRANCH[1..].try_into().expect("rel32"));
        let target = statics::IO_WORKER_QUANTUM_BRANCH_ADDR
            .wrapping_add(5)
            .wrapping_add_signed(displacement as isize);
        assert_eq!(target, statics::IO_WORKER_CONTINUE_ADDR);
    }

    #[test]
    fn relative_jump_targets_its_requested_address() {
        let address = 0x1000;
        let target = 0x2345;
        let patch = relative_branch(0xE9, address, target);
        assert_eq!(patch[0], 0xE9);
        let displacement = i32::from_le_bytes(patch[1..].try_into().expect("rel32"));
        assert_eq!(
            address
                .wrapping_add(5)
                .wrapping_add_signed(displacement as isize),
            target
        );
    }
}
