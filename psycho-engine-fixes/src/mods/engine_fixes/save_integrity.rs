//! Durable save commits and safe changed-record loading.
//!
//! New Vegas writes a temporary `.fos.tmp`, but its original promotion path
//! ignores short writes, buffered flush failures, `fclose`, backup rotation,
//! and rename results. The hooks below turn the existing save-result check
//! into a real commit boundary. A failed transaction follows the game's own
//! Save Failed branch without publishing an incomplete `.fos`.
//!
//! The factory callsite is intentionally not patched. Other plugins may own
//! that mutable callsite, and wrapping it again can create a hook cycle. The
//! stable factory entry validates vanilla-created files while the activation
//! helper captures the file that the current callsite owner actually chose.
//!
//! Missing masters are a separate load-time failure mode. The engine decodes
//! their changed records to FormID zero, but normally enters first-pass form
//! reconstruction before checking whether a live form exists. We reject those
//! records at that shared boundary so unavailable content cannot publish
//! partially reconstructed state.
//!
//! An existing created reference can itself have a null base even when the
//! saved base resolves. CheckInitialData then skips that record and returns
//! its consumed byte count. The outer load pass owns live-form cleanup.
//!
//! Dynamic actor containers have a second pre-mutation boundary. Character
//! load calls vanilla inventory reconstruction through two direct calls in the
//! supported executable. Before either call, Psycho validates an `FFxxxxxx`
//! actor base and its complete `TESContainer` through allocator metadata and
//! loaded-form registry identity. A corrupt live container is never detached
//! or partially repaired; its changed record and the whole load are rejected
//! before vanilla can dereference the malformed list.
//!
//! Radio global data contains FormIDs until its post-load fixup completes.
//! `radio_load` prevents the shared accessor from publishing that temporary
//! representation after a rejected load. It never modifies the engine list.

mod commit;
mod radio_load;
mod recovery;

use std::{
    cell::Cell,
    ffi::c_void,
    fmt,
    mem::size_of,
    ptr,
    sync::{
        LazyLock,
        atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering},
    },
};

use anyhow::{Context, ensure};

use libpsycho::{
    ffi::fnptr::FnPtr,
    os::windows::{
        hook::{
            callsite::Rel32CallHookContainer, inline::inlinehook::InlineHookContainer,
            transaction::ModificationTransaction,
        },
        memory::validate_memory_range,
        winapi::{
            flush_instructions_cache, get_current_thread_id, get_last_error_code, set_last_error,
            virtual_alloc_rwx,
        },
    },
};
use parking_lot::Mutex;

use super::{actor_container_guard, patching};
use crate::mods::diagnostics::{self, Stopwatch};

const SAVE_FACTORY_ADDR: usize = 0x0085_0030;
const SAVE_OWNER_ADDR: usize = 0x0085_03B0;
const SAVE_ACTIVATION_ADDR: usize = 0x0085_0EA0;
const SAVE_NULL_BRANCH: usize = 0x0085_0553;
const SAVE_FAILURE_UI: usize = 0x0085_05DF;
const SAVE_STATUS_ADDR: usize = 0x0084_63C0;
const SAVE_DESTROY_ADDR: usize = 0x0085_0330;
const SAVE_WRITE_ADDR: usize = 0x0084_6330;
const SAVE_RESULT_CALL_ADDR: usize = 0x0085_05C6;
const SAVE_RELEASE_ADDR: usize = 0x0085_0100;
const BSFILE_FINALIZE_ADDR: usize = 0x00AA_15A0;
const VANILLA_FCLOSE_ADDR: usize = 0x00EC_9907;

const LOAD_OWNER_ADDR: usize = 0x0084_7DF0;
const LOAD_APPLY_ADDR: usize = 0x0084_9D00;
const BUFFER_READ_ADDR: usize = 0x0086_4820;
const BUFFER_PEEK_ADDR: usize = 0x0086_4A60;
const PLAYER_LOAD_ADDR: usize = 0x0095_6F70;
const ACTOR_INVENTORY_LOAD_FIRST_CALL_ADDR: usize = 0x0056_2B8C;
const ACTOR_INVENTORY_LOAD_SECOND_CALL_ADDR: usize = 0x0056_2B98;
const ACTOR_INVENTORY_LOAD_FIRST_PREFIX_ADDR: usize = 0x0056_2B83;
const ACTOR_INVENTORY_LOAD_FIRST_PREFIX: &[u8] =
    &[0x85, 0xC9, 0x74, 0x0C, 0x6A, 0x00, 0x8B, 0x4D, 0xD8];
const ACTOR_INVENTORY_LOAD_BETWEEN_ADDR: usize = 0x0056_2B91;
const ACTOR_INVENTORY_LOAD_BETWEEN: &[u8] = &[0xEB, 0x0A, 0x6A, 0x01, 0x8B, 0x4D, 0xD8];
const ACTOR_INVENTORY_LOAD_SECOND_SUFFIX_ADDR: usize = 0x0056_2B9D;
const ACTOR_INVENTORY_LOAD_SECOND_SUFFIX: &[u8] = &[0xEB, 0x12];
const SAVE_VERSION_ADDR: usize = 0x008D_F040;
const SAVELOAD_SINGLETON: usize = 0x011D_E45C;
const CHANGED_RECORD_VTABLE: usize = 0x0108_2028;
const LOAD_BASE_FORM_GUARD_ADDR: usize = 0x0084_9DE6;
const LOAD_BASE_FORM_ID_ADDR: usize = 0x0084_E3A0;
const LOAD_BASE_FORM_COMPARE_ADDR: usize = 0x0084_9DED;
const LOAD_BASE_FORM_SKIP_ADDR: usize = 0x0084_9F09;
const LOAD_BASE_FORM_GUARD_BYTES: [u8; 7] = [0x8B, 0xC8, 0xE8, 0xB3, 0x45, 0x00, 0x00];

const SAVE_FILE_BSFILE_OFFSET: usize = 0x104;
const SAVE_MANAGER_PERSISTENT_FILE_OFFSET: usize = 0x20;
const BSFILE_STREAM_OFFSET: usize = 0x24;
const BSFILE_PATH_OFFSET: usize = 0x44;
const SAVELOAD_ERROR_FLAGS_OFFSET: usize = 0x244;
const LOAD_ERROR_FLAG: u32 = 0x80;
const CHANGED_RECORD_REJECTED_FLAG: u32 = 1;
const MAX_ENGINE_PATH: usize = 260;
const SAVE_MAGIC: &[u8; 11] = b"FO3SAVEGAME";
const PLAYER_SINGLETON: usize = 0x011D_EA3C;
const TES_OBJECT_REFR_BASE_FORM_OFFSET: usize = 0x20;
const PLAYER_SPEED_VALUE_INDEX: usize = 21;
const PLAYER_VALUE_ARRAY_OFFSETS: [usize; 3] = [0x244, 0x378, 0x4B0];
const PLAYER_SPEED_VALUE_OFFSETS: [usize; 3] = [
    PLAYER_VALUE_ARRAY_OFFSETS[0] + PLAYER_SPEED_VALUE_INDEX * size_of::<f32>(),
    PLAYER_VALUE_ARRAY_OFFSETS[1] + PLAYER_SPEED_VALUE_INDEX * size_of::<f32>(),
    PLAYER_VALUE_ARRAY_OFFSETS[2] + PLAYER_SPEED_VALUE_INDEX * size_of::<f32>(),
];

const FAILURE_SHORT_WRITE: u32 = 1 << 0;
const FAILURE_BUFFER_FLUSH: u32 = 1 << 1;
const FAILURE_CLOSE: u32 = 1 << 2;
const FAILURE_DURABLE_FLUSH: u32 = 1 << 3;
const FAILURE_PROMOTION: u32 = 1 << 4;
const FAILURE_TRACKING: u32 = 1 << 5;
const FAILURE_STRUCTURE: u32 = 1 << 6;
const FAILURE_STATE_MUTATION: u32 = 1 << 7;

type SaveFactoryFn =
    unsafe extern "thiscall" fn(*mut c_void, *const i8, u8, i32, u32) -> *mut c_void;
type SaveOwnerFn = unsafe extern "thiscall" fn(*mut c_void, *const i8, u32, u8) -> u8;
type SaveActivationFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);
type SaveStatusFn = unsafe extern "fastcall" fn(*mut c_void) -> u8;
type SaveDestroyFn = unsafe extern "thiscall" fn(*mut c_void, u32) -> *mut c_void;
type SaveWriteFn = unsafe extern "thiscall" fn(*mut c_void, *const c_void, u32) -> u32;
type SaveResultFn = unsafe extern "fastcall" fn(*mut c_void) -> u8;
type SaveReleaseFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, u8);
type BsFileFinalizeFn = unsafe extern "fastcall" fn(*mut c_void) -> u8;
type FcloseFn = unsafe extern "cdecl" fn(*mut c_void) -> i32;

type LoadOwnerFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, u8) -> u8;
type LoadApplyFn = unsafe extern "thiscall" fn(*mut c_void, u32, *mut c_void, u32) -> u32;
type BufferReadFn = unsafe extern "thiscall" fn(*mut RecordBuffer, *mut c_void, i32);
type BufferPeekFn = unsafe extern "fastcall" fn(*mut RecordBuffer) -> u32;
type PlayerLoadFn = unsafe extern "thiscall" fn(*mut c_void, u32, u32);
type ActorInventoryLoadFn = unsafe extern "thiscall" fn(*mut c_void, u8);
type SaveVersionFn = unsafe extern "fastcall" fn(*mut c_void) -> u8;

#[repr(C)]
struct RecordBuffer {
    vtable: usize,
    data: *mut u8,
    size: u32,
    cursor: u32,
}

/// Engine changed-record object used by both load passes.
///
/// The object derives from `RecordBuffer` at offset zero. Ghidra confirms that
/// `form_id` is the decoded runtime identity and bit zero of `flags` is the
/// engine's own second-pass rejection marker.
#[repr(C)]
struct ChangedRecord {
    buffer: RecordBuffer,
    form_id: u32,
    header: [u8; 12],
    payload_size: u32,
    live_form: *mut c_void,
    flags: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PlayerSpeedSnapshot {
    player: usize,
    values: [u32; 3],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActorInventoryLoadError {
    NullCharacter,
    NullBaseForm,
    InvalidContainer(actor_container_guard::LiveActorContainerError),
}

static SAVE_WRITE_HOOK: LazyLock<InlineHookContainer<SaveWriteFn>> =
    LazyLock::new(InlineHookContainer::new);
static SAVE_FACTORY_HOOK: LazyLock<InlineHookContainer<SaveFactoryFn>> =
    LazyLock::new(InlineHookContainer::new);
static SAVE_OWNER_HOOK: LazyLock<InlineHookContainer<SaveOwnerFn>> =
    LazyLock::new(InlineHookContainer::new);
static SAVE_ACTIVATION_HOOK: LazyLock<InlineHookContainer<SaveActivationFn>> =
    LazyLock::new(InlineHookContainer::new);
static SAVE_RELEASE_HOOK: LazyLock<InlineHookContainer<SaveReleaseFn>> =
    LazyLock::new(InlineHookContainer::new);
static BSFILE_FINALIZE_HOOK: LazyLock<InlineHookContainer<BsFileFinalizeFn>> =
    LazyLock::new(InlineHookContainer::new);
static LOAD_OWNER_HOOK: LazyLock<InlineHookContainer<LoadOwnerFn>> =
    LazyLock::new(InlineHookContainer::new);
static LOAD_APPLY_HOOK: LazyLock<InlineHookContainer<LoadApplyFn>> =
    LazyLock::new(InlineHookContainer::new);
static BUFFER_READ_HOOK: LazyLock<InlineHookContainer<BufferReadFn>> =
    LazyLock::new(InlineHookContainer::new);
static BUFFER_PEEK_HOOK: LazyLock<InlineHookContainer<BufferPeekFn>> =
    LazyLock::new(InlineHookContainer::new);
static PLAYER_LOAD_HOOK: LazyLock<InlineHookContainer<PlayerLoadFn>> =
    LazyLock::new(InlineHookContainer::new);
static ACTOR_INVENTORY_LOAD_FIRST_CALL_HOOK: LazyLock<
    Rel32CallHookContainer<ActorInventoryLoadFn>,
> = LazyLock::new(Rel32CallHookContainer::new);
static ACTOR_INVENTORY_LOAD_SECOND_CALL_HOOK: LazyLock<
    Rel32CallHookContainer<ActorInventoryLoadFn>,
> = LazyLock::new(Rel32CallHookContainer::new);
static FCLOSE_HOOK: LazyLock<InlineHookContainer<FcloseFn>> =
    LazyLock::new(InlineHookContainer::new);

static SAVE_INSTALLED: AtomicBool = AtomicBool::new(false);
static CURRENT_SAVE_SNAPSHOT: AtomicPtr<InventorySaveSnapshot> = AtomicPtr::new(ptr::null_mut());
// Inert until the exclusive runtime save owner publishes its own stack scope.
// No TLS, heap owner, callback, worker, import or initialization is introduced.
static CURRENT_SAVE_TIMING: AtomicPtr<SaveTiming> = AtomicPtr::new(ptr::null_mut());

static ACTIVE_SAVE_FILE: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_SAVE_MANAGER: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_BSFILE: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_FILE_STREAM: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_SAVE_THREAD: AtomicU32 = AtomicU32::new(0);
static SAVE_OWNER_THREAD: AtomicU32 = AtomicU32::new(0);
static SAVE_FAILURES: AtomicU32 = AtomicU32::new(0);
static RELEASE_ALREADY_DONE: AtomicUsize = AtomicUsize::new(0);
static SAVE_RESULT_PREDECESSOR: AtomicUsize = AtomicUsize::new(0);
static SAVE_SPEED_SNAPSHOT: Mutex<Option<PlayerSpeedSnapshot>> = Mutex::new(None);

static ACTIVE_LOAD_OWNER: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_CHANGED_RECORD: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_LOAD_THREAD: AtomicU32 = AtomicU32::new(0);
static LOAD_REJECTED: AtomicBool = AtomicBool::new(false);

static SAVE_ATTEMPTS: AtomicU32 = AtomicU32::new(0);
static SAVE_COMMITS: AtomicU32 = AtomicU32::new(0);
static SAVE_ABORTS: AtomicU32 = AtomicU32::new(0);
static SHORT_WRITES: AtomicU32 = AtomicU32::new(0);
static CLOSE_FAILURES: AtomicU32 = AtomicU32::new(0);
static STRUCTURE_REJECTIONS: AtomicU32 = AtomicU32::new(0);
static STATE_MUTATIONS: AtomicU32 = AtomicU32::new(0);
static LOAD_REJECTIONS: AtomicU32 = AtomicU32::new(0);
static PLAYER_LOAD_REJECTIONS: AtomicU32 = AtomicU32::new(0);
static ACTOR_CONTAINER_LOAD_REJECTIONS: AtomicU32 = AtomicU32::new(0);
static UNRESOLVED_RECORDS: AtomicU32 = AtomicU32::new(0);
static MISSING_BASE_FORM_RECORDS: AtomicU32 = AtomicU32::new(0);

/// Point-in-time counters and hook state consumed by the engine-fix dashboard.
///
/// Counters are process-lifetime totals. Hook booleans describe the current
/// installation state, while `result_predecessor` identifies the callable that
/// Psycho preserved at the shared save-result callsite.
pub(super) struct DiagnosticSnapshot {
    /// Save transactions that reached Psycho's activation boundary.
    pub save_attempts: u32,
    /// Save transactions durably promoted to their final `.fos` path.
    pub save_commits: u32,
    /// Save transactions rejected before promotion.
    pub save_aborts: u32,
    /// Tracked physical writes that returned fewer bytes than requested.
    pub short_writes: u32,
    /// Tracked CRT close operations that reported failure.
    pub close_failures: u32,
    /// Completed temporary files rejected by envelope validation.
    pub structure_rejections: u32,
    /// Save transactions rejected because the PlayerCharacter canary changed.
    pub state_mutations: u32,
    /// Whole-load transactions rejected as malformed.
    pub load_rejections: u32,
    /// PlayerCharacter records rejected before their mutation owner ran.
    pub player_load_rejections: u32,
    /// Character records rejected before corrupt dynamic inventory traversal.
    pub actor_container_load_rejections: u32,
    /// Changed records skipped because their source content was unavailable.
    pub unresolved_records: u32,
    /// Whether the stable temporary-file factory hook is active.
    pub factory_hook: bool,
    /// Whether the outer save-owner scope hook is active.
    pub owner_hook: bool,
    /// Whether the save activation and tracking hook is active.
    pub activation_hook: bool,
    /// Whether tracked CRT close results are being observed.
    pub fclose_hook: bool,
    /// Whether the whole-load transaction owner hook is active.
    pub load_owner_hook: bool,
    /// Whether PlayerCharacter record preflight is active.
    pub player_load_hook: bool,
    /// Whether the mode-zero Character inventory-load callsite guard is active.
    pub actor_container_load_first_hook: bool,
    /// Whether the mode-one Character inventory-load callsite guard is active.
    pub actor_container_load_second_hook: bool,
    /// Original target preserved from the shared save-result callsite.
    pub result_predecessor: usize,
}

/// Capture the current save-integrity diagnostics without resetting counters.
pub(super) fn diagnostic_snapshot() -> DiagnosticSnapshot {
    DiagnosticSnapshot {
        save_attempts: SAVE_ATTEMPTS.load(Ordering::Relaxed),
        save_commits: SAVE_COMMITS.load(Ordering::Relaxed),
        save_aborts: SAVE_ABORTS.load(Ordering::Relaxed),
        short_writes: SHORT_WRITES.load(Ordering::Relaxed),
        close_failures: CLOSE_FAILURES.load(Ordering::Relaxed),
        structure_rejections: STRUCTURE_REJECTIONS.load(Ordering::Relaxed),
        state_mutations: STATE_MUTATIONS.load(Ordering::Relaxed),
        load_rejections: LOAD_REJECTIONS.load(Ordering::Relaxed),
        player_load_rejections: PLAYER_LOAD_REJECTIONS.load(Ordering::Relaxed),
        actor_container_load_rejections: ACTOR_CONTAINER_LOAD_REJECTIONS.load(Ordering::Relaxed),
        unresolved_records: UNRESOLVED_RECORDS.load(Ordering::Relaxed),
        factory_hook: SAVE_FACTORY_HOOK.is_enabled(),
        owner_hook: SAVE_OWNER_HOOK.is_enabled(),
        activation_hook: SAVE_ACTIVATION_HOOK.is_enabled(),
        fclose_hook: FCLOSE_HOOK.is_enabled(),
        load_owner_hook: LOAD_OWNER_HOOK.is_enabled(),
        player_load_hook: PLAYER_LOAD_HOOK.is_enabled(),
        actor_container_load_first_hook: ACTOR_INVENTORY_LOAD_FIRST_CALL_HOOK.is_enabled(),
        actor_container_load_second_hook: ACTOR_INVENTORY_LOAD_SECOND_CALL_HOOK.is_enabled(),
        result_predecessor: SAVE_RESULT_PREDECESSOR.load(Ordering::Relaxed),
    }
}

/// Install the complete save-integrity boundary as one owned transaction.
///
/// No transaction-producing owner is enabled until every supporting hook and
/// fixed patch site has been prepared. A failure restores every activation
/// that this module still owns instead of leaving a partial integrity policy.
pub(super) fn install() -> anyhow::Result<()> {
    actor_container_guard::prepare_validation();
    initialize_hooks()?;

    let result_predecessor = install_save_result_call()?;
    let base_form_guard = match install_missing_base_form_guard() {
        Ok(replacement) => replacement,
        Err(error) => {
            rollback_save_result_call(result_predecessor);
            return Err(error);
        }
    };

    let mut transaction = ModificationTransaction::new();
    let activation = (|| -> anyhow::Result<()> {
        transaction.enable_inline(&SAVE_WRITE_HOOK)?;
        transaction.enable_inline(&SAVE_RELEASE_HOOK)?;
        transaction.enable_inline(&BSFILE_FINALIZE_HOOK)?;
        transaction.enable_inline(&FCLOSE_HOOK)?;

        transaction.enable_inline(&LOAD_APPLY_HOOK)?;
        transaction.enable_inline(&BUFFER_READ_HOOK)?;
        transaction.enable_inline(&BUFFER_PEEK_HOOK)?;
        transaction.enable_inline(&PLAYER_LOAD_HOOK)?;
        transaction.enable_callsite(&ACTOR_INVENTORY_LOAD_FIRST_CALL_HOOK)?;
        transaction.enable_callsite(&ACTOR_INVENTORY_LOAD_SECOND_CALL_HOOK)?;
        radio_load::enable(&mut transaction)?;

        transaction.enable_inline(&SAVE_FACTORY_HOOK)?;

        // Owner hooks are last. Their complete support graph is active before
        // a save or load can enter the integrity boundary.
        transaction.enable_inline(&SAVE_ACTIVATION_HOOK)?;
        transaction.enable_inline(&LOAD_OWNER_HOOK)?;
        transaction.enable_inline(&SAVE_OWNER_HOOK)?;
        Ok(())
    })();
    if let Err(error) = activation {
        drop(transaction);
        rollback_missing_base_form_guard(&base_form_guard);
        rollback_save_result_call(result_predecessor);
        return Err(error).context("activate complete save-integrity transaction");
    }
    transaction.commit();
    radio_load::admit();

    install_failure_ui_branch();
    SAVE_INSTALLED.store(true, Ordering::Release);
    log::info!(
        "[SAVE] Save integrity active: a failed or partial write cannot replace a good save"
    );
    Ok(())
}

/// Whether the complete save-failure owner was installed successfully.
pub(super) fn save_owner_installed() -> bool {
    SAVE_INSTALLED.load(Ordering::Acquire)
}

/// Stack-owned context for the actual snapshot(file) invocation. Only the
/// active save owner thread may access its Cells; publication does not lend
/// the stack object to other threads. Nested native snapshots restore scope.
struct InventorySaveSnapshot {
    thread: u32,
    file: usize,
    buffer: Cell<usize>,
    form: Cell<usize>,
}

struct InventorySnapshotPublication {
    current: *mut InventorySaveSnapshot,
    previous: *mut InventorySaveSnapshot,
}

impl Drop for InventorySnapshotPublication {
    fn drop(&mut self) {
        if CURRENT_SAVE_SNAPSHOT
            .compare_exchange(
                self.current,
                self.previous,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            // A foreign publication violates the active save-owner contract.
            // Do not restore over it or let this transaction promote a file.
            latch_save_failure(FAILURE_TRACKING);
        }
    }
}

/// Constant-storage totals owned by one synchronous main save. Snapshot time
/// includes admission; commit time covers validation/flush/recovery/promotion.
/// No counter is updated per entry and nothing is logged until the owner exits.
#[derive(Default)]
struct SaveTiming {
    snapshot_ticks: Cell<u64>,
    admission_ticks: [Cell<u64>; 3],
    admission_calls: [Cell<u64>; 3],
    commit_ticks: Cell<u64>,
    clock_misses: Cell<u32>,
}

/// Milliseconds with microsecond precision, without allocation or float rounding.
struct SaveDuration(Option<u64>);

impl fmt::Display for SaveDuration {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(us) => write!(out, "{}.{:03} ms", us / 1000, us % 1000),
            None => out.write_str("unavailable"),
        }
    }
}

/// Render one save summary; formatting never runs inside an admission walk.
fn log_save_timing(timing: &SaveTiming, total_us: Option<u64>, result: u8) {
    let admission_ticks = timing.admission_ticks.each_ref().map(Cell::get);
    let admission_calls = timing.admission_calls.each_ref().map(Cell::get);
    let [record_us, list_us, alternate_us] = admission_ticks.map(diagnostics::ticks_to_us);
    let outcome = if result == 0 { "failed" } else { "succeeded" };
    let clock_status = if total_us.is_none() || timing.clock_misses.get() != 0 {
        "incomplete"
    } else {
        "complete"
    };
    log::info!(
        "[SAVE] Timing: {outcome}, total {}\n\
         \x20 Snapshot:              {}\n\
         \x20   Inventory checks:    {} ({} calls)\n\
         \x20     Records:           {} ({} calls)\n\
         \x20     Lists:             {} ({} calls)\n\
         \x20     Player/projectile: {} ({} calls)\n\
         \x20 Commit:                {}\n\
         \x20 Other time: unclassified | clock: {clock_status} ({} missed samples)",
        SaveDuration(total_us),
        SaveDuration(Some(diagnostics::ticks_to_us(timing.snapshot_ticks.get()))),
        SaveDuration(Some(diagnostics::ticks_to_us(
            admission_ticks.into_iter().fold(0u64, u64::saturating_add)
        ))),
        admission_calls.into_iter().fold(0u64, u64::saturating_add),
        SaveDuration(Some(record_us)),
        admission_calls[0],
        SaveDuration(Some(list_us)),
        admission_calls[1],
        SaveDuration(Some(alternate_us)),
        admission_calls[2],
        SaveDuration(Some(diagnostics::ticks_to_us(timing.commit_ticks.get()))),
        timing.clock_misses.get(),
    );
}

struct SaveTimingPublication;

impl Drop for SaveTimingPublication {
    fn drop(&mut self) {
        // Only the exclusive save owner publishes this pointer. Clear it before
        // that owner releases its thread claim or its stack storage goes away.
        CURRENT_SAVE_TIMING.store(ptr::null_mut(), Ordering::Release);
    }
}

fn with_save_timing<T>(operation: impl FnOnce(Option<&SaveTiming>) -> T) -> T {
    let timing = CURRENT_SAVE_TIMING.load(Ordering::Acquire);
    if timing.is_null() || SAVE_OWNER_THREAD.load(Ordering::Acquire) != get_current_thread_id() {
        return operation(None);
    }
    // SAFETY: Only the exclusive owner thread can reach this dereference. The
    // synchronous caller retains the stack publication throughout this access;
    // reentrant saves fail before publishing and foreign threads return above.
    // This reference must stay within the owner call, never be stored or escape.
    operation(Some(unsafe { &*timing }))
}

enum SavePhase {
    Snapshot,
    Admission(InventoryAdmission),
    Commit,
}

fn measure_save_phase<T>(phase: SavePhase, operation: impl FnOnce() -> T) -> T {
    with_save_timing(|timing| {
        let Some(timing) = timing else {
            return operation();
        };
        let before = get_last_error_code();
        let started = diagnostics::perf_counter();
        set_last_error(before);
        let result = operation();
        let after = get_last_error_code();
        let ended = diagnostics::perf_counter();
        let counter = match phase {
            SavePhase::Snapshot => &timing.snapshot_ticks,
            SavePhase::Admission(kind) => {
                let calls = &timing.admission_calls[kind as usize];
                calls.set(calls.get().saturating_add(1));
                &timing.admission_ticks[kind as usize]
            }
            SavePhase::Commit => &timing.commit_ticks,
        };
        if started != 0 && ended >= started {
            counter.set(counter.get().saturating_add(ended - started));
        } else {
            timing
                .clock_misses
                .set(timing.clock_misses.get().saturating_add(1));
        }
        set_last_error(after);
        result
    })
}

/// The existing operation boundaries, never per-entry samples. Record time
/// includes native extra-lock waits and cache queries; list time includes nested
/// extra admission. Alternate time covers Player/Projectile private storage.
#[derive(Clone, Copy)]
pub(super) enum InventoryAdmission {
    Record,
    EntryList,
    Alternate,
}

/// Time whole admission operations, including lock waits, never individual
/// entries. Contributions are nested in snapshot time, not extra save phases.
pub(super) fn measure_inventory_admission<T>(
    kind: InventoryAdmission,
    operation: impl FnOnce() -> T,
) -> T {
    measure_save_phase(SavePhase::Admission(kind), operation)
}

/// Bind only the real native snapshot's file argument to the active save.
/// The closure preserves native snapshot cleanup on every normal return.
pub(super) fn with_inventory_save_snapshot(file: usize, operation: impl FnOnce()) {
    let thread = get_current_thread_id();
    if file == 0
        || SAVE_OWNER_THREAD.load(Ordering::Acquire) != thread
        || ACTIVE_SAVE_THREAD.load(Ordering::Acquire) != thread
        || ACTIVE_SAVE_FILE.load(Ordering::Acquire) != file
    {
        operation();
        return;
    }
    let mut snapshot = InventorySaveSnapshot {
        thread,
        file,
        buffer: Cell::new(0),
        form: Cell::new(0),
    };
    let current = &raw mut snapshot;
    let previous = CURRENT_SAVE_SNAPSHOT.swap(current, Ordering::AcqRel);
    let _publication = InventorySnapshotPublication { current, previous };
    if previous.is_null() {
        // Nested snapshots are already included in the outer measurement.
        measure_save_phase(SavePhase::Snapshot, operation);
    } else {
        operation();
    }
}

/// Access context only after the exclusive file owner and current thread match.
fn with_inventory_snapshot<T>(operation: impl FnOnce(&InventorySaveSnapshot) -> T) -> Option<T> {
    let thread = get_current_thread_id();
    if SAVE_OWNER_THREAD.load(Ordering::Acquire) != thread
        || ACTIVE_SAVE_THREAD.load(Ordering::Acquire) != thread
    {
        return None;
    }
    let file = ACTIVE_SAVE_FILE.load(Ordering::Acquire);
    if file == 0 {
        return None;
    }
    let snapshot = CURRENT_SAVE_SNAPSHOT.load(Ordering::Acquire);
    if snapshot.is_null() {
        return None;
    }
    // SAFETY: Only the exclusive active save thread publishes or dereferences
    // this stack scope. It remains alive through the synchronous native call;
    // foreign threads exit above and nested scopes restore their predecessor.
    let snapshot = unsafe { &*snapshot };
    (snapshot.thread == thread && snapshot.file == file).then(|| operation(snapshot))
}

/// Establish the current record from its single audited native bind callsite.
pub(super) fn bind_inventory_save_record(buffer: usize, form: usize) -> bool {
    with_inventory_snapshot(|snapshot| {
        snapshot.buffer.set(buffer);
        snapshot.form.set(form);
    })
    .is_some()
}

/// Whether this buffer belongs to the current record of the actual main save.
pub(super) fn owns_inventory_save_record(buffer: usize) -> bool {
    buffer != 0 && with_inventory_snapshot(|snapshot| snapshot.buffer.get() == buffer) == Some(true)
}

/// Reject structural inventory failure only inside the verified record owner.
/// A false result explicitly means no matching failure owner was available.
pub(super) fn reject_inventory_save(buffer: usize) -> bool {
    if !owns_inventory_save_record(buffer) {
        return false;
    }
    latch_save_failure(FAILURE_STRUCTURE);
    true
}

fn initialize_hooks() -> anyhow::Result<()> {
    radio_load::prepare()?;
    unsafe {
        SAVE_WRITE_HOOK.init(
            "save_integrity_write_result",
            SAVE_WRITE_ADDR as *mut c_void,
            hook_save_write,
        )?;
        SAVE_ACTIVATION_HOOK.init(
            "save_integrity_activation",
            SAVE_ACTIVATION_ADDR as *mut c_void,
            hook_save_activation,
        )?;
        SAVE_RELEASE_HOOK.init(
            "save_integrity_release",
            SAVE_RELEASE_ADDR as *mut c_void,
            hook_save_release,
        )?;
        BSFILE_FINALIZE_HOOK.init(
            "save_integrity_buffer_finalize",
            BSFILE_FINALIZE_ADDR as *mut c_void,
            hook_bsfile_finalize,
        )?;
        FCLOSE_HOOK.init(
            "save_integrity_fclose_result",
            VANILLA_FCLOSE_ADDR as *mut c_void,
            tracked_fclose,
        )?;
        LOAD_APPLY_HOOK.init(
            "save_integrity_load_apply",
            LOAD_APPLY_ADDR as *mut c_void,
            hook_load_apply,
        )?;
        BUFFER_READ_HOOK.init(
            "save_integrity_buffer_read",
            BUFFER_READ_ADDR as *mut c_void,
            hook_buffer_read,
        )?;
        BUFFER_PEEK_HOOK.init(
            "save_integrity_buffer_peek",
            BUFFER_PEEK_ADDR as *mut c_void,
            hook_buffer_peek,
        )?;
        LOAD_OWNER_HOOK.init(
            "save_integrity_load_owner",
            LOAD_OWNER_ADDR as *mut c_void,
            hook_load_owner,
        )?;
        PLAYER_LOAD_HOOK.init(
            "save_integrity_player_load_preflight",
            PLAYER_LOAD_ADDR as *mut c_void,
            hook_player_load,
        )?;
        // These context fingerprints prove the Character*, byte argument, and
        // branch layout around both calls. The callsite containers separately
        // capture and chain the current direct targets, allowing a compatible
        // predecessor without accepting an unrelated instruction role.
        patching::verify_bytes(
            ACTOR_INVENTORY_LOAD_FIRST_PREFIX_ADDR,
            ACTOR_INVENTORY_LOAD_FIRST_PREFIX,
        )?;
        patching::verify_bytes(
            ACTOR_INVENTORY_LOAD_BETWEEN_ADDR,
            ACTOR_INVENTORY_LOAD_BETWEEN,
        )?;
        patching::verify_bytes(
            ACTOR_INVENTORY_LOAD_SECOND_SUFFIX_ADDR,
            ACTOR_INVENTORY_LOAD_SECOND_SUFFIX,
        )?;
        ACTOR_INVENTORY_LOAD_FIRST_CALL_HOOK.init(
            "save_integrity_actor_inventory_load_first",
            ACTOR_INVENTORY_LOAD_FIRST_CALL_ADDR as *mut c_void,
            hook_actor_inventory_load_first,
        )?;
        ACTOR_INVENTORY_LOAD_SECOND_CALL_HOOK.init(
            "save_integrity_actor_inventory_load_second",
            ACTOR_INVENTORY_LOAD_SECOND_CALL_ADDR as *mut c_void,
            hook_actor_inventory_load_second,
        )?;
        SAVE_FACTORY_HOOK.init(
            "save_integrity_factory_validation",
            SAVE_FACTORY_ADDR as *mut c_void,
            hook_save_factory,
        )?;
        SAVE_OWNER_HOOK.init(
            "save_integrity_owner_scope",
            SAVE_OWNER_ADDR as *mut c_void,
            hook_save_owner,
        )?;
    }
    Ok(())
}

fn install_save_result_call() -> anyhow::Result<usize> {
    // The predicate itself has unrelated callers. Wrapping only this audited
    // CALL preserves its fastcall manager argument and cannot commit early
    // from another predicate use. A pre-existing direct-call owner is chained.
    let previous = unsafe { patching::relative_call_target(SAVE_RESULT_CALL_ADDR) }
        .context("inspect save-result commit call")?;
    ensure!(
        previous != hook_save_result as *const () as usize,
        "save-result commit call already targets Psycho without a known predecessor"
    );
    let redirected = unsafe {
        patching::redirect_relative_call(SAVE_RESULT_CALL_ADDR, hook_save_result as *mut c_void)
    }
    .context("install save-result commit boundary")?;
    ensure!(
        redirected == previous,
        "save-result call target changed during install"
    );
    SAVE_RESULT_PREDECESSOR.store(previous, Ordering::Release);
    Ok(previous)
}

fn rollback_save_result_call(predecessor: usize) {
    let wrapper = hook_save_result as *const () as usize;
    let current = unsafe { patching::relative_call_target(SAVE_RESULT_CALL_ADDR) };
    let result = match current {
        Ok(current) if current == wrapper => unsafe {
            patching::redirect_relative_call(SAVE_RESULT_CALL_ADDR, predecessor as *mut c_void)
        },
        Ok(current) => {
            log::error!(
                "[SAVE] Cannot restore result call after failed install; ownership moved to 0x{current:08X}"
            );
            return;
        }
        Err(error) => {
            log::error!(
                "[SAVE] Cannot inspect result call during failed-install rollback: {error:#}"
            );
            return;
        }
    };
    match result {
        Ok(previous) if previous == wrapper => {
            SAVE_RESULT_PREDECESSOR.store(0, Ordering::Release);
        }
        Ok(previous) => {
            log::error!("[SAVE] Result-call rollback displaced unexpected target 0x{previous:08X}");
        }
        Err(error) => {
            log::error!("[SAVE] Result-call rollback failed: {error:#}");
        }
    }
}

fn install_missing_base_form_guard() -> anyhow::Result<[u8; LOAD_BASE_FORM_GUARD_BYTES.len()]> {
    // The supported game uses its preferred base. The standalone fixture
    // relocates the same image and the guard's engine destinations together.
    let (replacement, _) = unsafe { install_base_form_guard_at(std::convert::identity) }?;
    Ok(replacement)
}

// Safety: resolve maps supported VAs into a quiescent executable image.
// The stub must remain mapped while the replacement can run.
unsafe fn install_base_form_guard_at(
    resolve: impl Fn(usize) -> usize,
) -> anyhow::Result<([u8; LOAD_BASE_FORM_GUARD_BYTES.len()], *mut c_void)> {
    let site = resolve(LOAD_BASE_FORM_GUARD_ADDR);
    // Require the type-5 getter, saved ID comparison, SetSkipForm(true)
    // continuation and return of the already consumed initial-data size.
    for (address, expected) in [
        (0x0084_9D97, &[0x89, 0x45, 0xE4][..]),
        (
            0x0084_9DD8,
            &[
                0x83, 0x7D, 0xFC, 5, 0x75, 0x18, 0x8B, 0x4D, 0xDC, 0xE8, 0x4A, 0x56, 0xF6, 0xFF,
            ][..],
        ),
        (LOAD_BASE_FORM_GUARD_ADDR, &LOAD_BASE_FORM_GUARD_BYTES[..]),
        (
            LOAD_BASE_FORM_COMPARE_ADDR,
            &[0x3B, 0x45, 0xB0, 0x74, 4][..],
        ),
        (
            LOAD_BASE_FORM_SKIP_ADDR,
            &[
                0x6A, 1, 0x8B, 0x4D, 0x0C, 0xE8, 0x7D, 0xEE, 0xFF, 0xFF, 0xEB, 0x70,
            ][..],
        ),
        (0x0084_9F85, &[0xE9, 0x2A, 1, 0, 0][..]),
        (0x0084_A0B4, &[0xE9, 0x9C, 2, 0, 0][..]),
        (
            0x0084_A355,
            &[0x8B, 0x45, 0xE4, 0x8B, 0xE5, 0x5D, 0xC2, 0x0C, 0][..],
        ),
    ] {
        unsafe { patching::verify_bytes(resolve(address), expected)? };
    }
    let stub = virtual_alloc_rwx(64).context("allocate changed-record base-form guard")?;
    let stub_addr = stub as usize;
    let mut code = Vec::with_capacity(64);

    code.extend_from_slice(&[0x85, 0xC0]); // test eax, eax
    code.extend_from_slice(&[0x0F, 0x85, 0, 0, 0, 0]); // jnz valid base form
    let valid_jump_displacement = 4;

    code.extend_from_slice(&[0xFF, 0x75, 0xB0]); // push dword ptr [ebp-0x50]
    code.extend_from_slice(&[0xFF, 0x75, 0x0C]); // push dword ptr [ebp+0x0c]
    code.push(0xE8); // call log_missing_base_form
    code.extend_from_slice(&rel32(
        stub_addr + code.len() + 4,
        log_missing_base_form as *const () as usize,
    ));
    code.extend_from_slice(&[0x83, 0xC4, 0x08]); // add esp, 8
    // A mismatch clears the live form and can immediately look the same ID
    // up again in CreateReference. Leave the live form with the outer loader
    // for its null-base cleanup and skip the record in the second pass.
    code.push(0xE9);
    code.extend_from_slice(&rel32(
        stub_addr + code.len() + 4,
        resolve(LOAD_BASE_FORM_SKIP_ADDR),
    ));

    let valid_base_form = stub_addr + code.len();
    code[valid_jump_displacement..valid_jump_displacement + 4].copy_from_slice(&rel32(
        stub_addr + valid_jump_displacement + 4,
        valid_base_form,
    ));
    code.extend_from_slice(&[0x8B, 0xC8]); // mov ecx, eax
    code.push(0xE8); // call TESForm::GetFormID
    code.extend_from_slice(&rel32(
        stub_addr + code.len() + 4,
        resolve(LOAD_BASE_FORM_ID_ADDR),
    ));
    code.push(0xE9); // resume vanilla comparison
    code.extend_from_slice(&rel32(
        stub_addr + code.len() + 4,
        resolve(LOAD_BASE_FORM_COMPARE_ADDR),
    ));

    ensure!(
        code.len() <= 64,
        "changed-record base-form guard stub overflow"
    );
    unsafe { ptr::copy_nonoverlapping(code.as_ptr(), stub.cast::<u8>(), code.len()) };
    flush_instructions_cache(stub, code.len()).context("flush changed-record base-form guard")?;

    let mut replacement = [0x90; LOAD_BASE_FORM_GUARD_BYTES.len()];
    replacement[0] = 0xE9;
    replacement[1..5].copy_from_slice(&rel32(site + 5, stub_addr));
    unsafe { patching::replace_block(site, &LOAD_BASE_FORM_GUARD_BYTES, &replacement) }
        .context("install changed-record null base-form guard")?;

    log::info!(
        "[SAVE] Guard active at 0x{:08X}: rejects changed records whose base form is missing",
        site,
    );
    Ok((replacement, stub))
}

fn rollback_missing_base_form_guard(replacement: &[u8; LOAD_BASE_FORM_GUARD_BYTES.len()]) {
    if let Err(error) = unsafe {
        patching::replace_block(
            LOAD_BASE_FORM_GUARD_ADDR,
            replacement,
            &LOAD_BASE_FORM_GUARD_BYTES,
        )
    } {
        log::error!("[SAVE] Changed-record guard rollback failed: {error:#}");
    }
}

unsafe extern "cdecl" fn log_missing_base_form(record: *const ChangedRecord, expected: u32) {
    let record_form_id = if record.is_null() {
        0
    } else {
        unsafe { ptr::read_unaligned(&raw const (*record).form_id) }
    };
    let total = MISSING_BASE_FORM_RECORDS.fetch_add(1, Ordering::Relaxed) + 1;
    UNRESOLVED_RECORDS.fetch_add(1, Ordering::Relaxed);
    if total == 1 || total.is_power_of_two() {
        log::warn!(
            "[SAVE] Skipping changed record with null live base before recreation: total={} record=0x{:08X} form_id=0x{:08X} expected=0x{:08X}",
            total,
            record as usize,
            record_form_id,
            expected,
        );
    }
}

fn rel32(src_after: usize, dst: usize) -> [u8; 4] {
    let displacement = (dst as isize).wrapping_sub(src_after as isize) as i32;
    displacement.to_le_bytes()
}

fn install_failure_ui_branch() {
    let observed = unsafe { std::slice::from_raw_parts(SAVE_NULL_BRANCH as *const u8, 5) };
    if observed.first().copied() == Some(0xE9) {
        let displacement = i32::from_le_bytes([observed[1], observed[2], observed[3], observed[4]]);
        let target = (SAVE_NULL_BRANCH + 5).wrapping_add_signed(displacement as isize);
        if target != SAVE_FAILURE_UI {
            log::warn!(
                "[SAVE] Null-file UI branch is redirected to 0x{target:08X}; leaving it unchanged"
            );
        }
        return;
    }

    const VANILLA_PREFIX: [u8; 5] = [0x8B, 0x8D, 0xBC, 0xFC, 0xFF];
    if observed != VANILLA_PREFIX {
        log::warn!(
            "[SAVE] Null-file UI branch is owned by another patch; leaving it unchanged bytes={:02X?}",
            observed
        );
        return;
    }

    let displacement = SAVE_FAILURE_UI.wrapping_sub(SAVE_NULL_BRANCH + 5) as i32;
    let mut replacement = [0u8; 5];
    replacement[0] = 0xE9;
    replacement[1..].copy_from_slice(&displacement.to_le_bytes());
    if let Err(error) =
        unsafe { patching::replace_block(SAVE_NULL_BRANCH, &VANILLA_PREFIX, &replacement) }
    {
        log::warn!("[SAVE] Could not connect null-file failure UI: {error:#}");
    }
}

unsafe extern "thiscall" fn hook_save_factory(
    manager: *mut c_void,
    name: *const i8,
    temporary: u8,
    buffer_mode: i32,
    factory_arg: u32,
) -> *mut c_void {
    let Ok(original) = SAVE_FACTORY_HOOK.original() else {
        log::error!("[SAVE] Save factory trampoline is unavailable");
        return ptr::null_mut();
    };
    let file = unsafe { original(manager, name, temporary, buffer_mode, factory_arg) };
    if file.is_null() {
        return file;
    }
    if SAVE_OWNER_THREAD.load(Ordering::Acquire) != get_current_thread_id() {
        return file;
    }

    let status =
        unsafe { FnPtr::<SaveStatusFn>::from_address_unchecked(SAVE_STATUS_ADDR).as_fn()(file) };
    if status == 0 {
        log::error!("[SAVE] Temporary save file failed its engine open/status check");
        destroy_save_file(file);
        return ptr::null_mut();
    }

    file
}

unsafe extern "thiscall" fn hook_save_owner(
    manager: *mut c_void,
    name: *const i8,
    argument: u32,
    show_success: u8,
) -> u8 {
    let Ok(original) = SAVE_OWNER_HOOK.original() else {
        log::error!("[SAVE] Save owner trampoline is unavailable");
        return 0;
    };

    let thread = get_current_thread_id();
    if SAVE_OWNER_THREAD
        .compare_exchange(0, thread, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        SAVE_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        SAVE_ABORTS.fetch_add(1, Ordering::Relaxed);
        log::error!("[SAVE] Concurrent or reentrant save rejected before serialization");
        return 0;
    }
    let mut timing = SaveTiming::default();
    CURRENT_SAVE_TIMING.store(&raw mut timing, Ordering::Release);
    let publication = SaveTimingPublication;
    let before = get_last_error_code();
    let total = Stopwatch::start();
    set_last_error(before);
    let result = unsafe { original(manager, name, argument, show_success) };
    let after = get_last_error_code();
    let total_us = total.elapsed_us();
    drop(publication);
    SAVE_OWNER_THREAD.store(0, Ordering::Release);
    if ACTIVE_SAVE_THREAD.load(Ordering::Acquire) == thread {
        log::error!(
            "[SAVE] Save returned without reaching Psycho's commit boundary; transaction tracking cleared"
        );
        clear_save_tracking();
    }
    log_save_timing(&timing, total_us, result);
    set_last_error(after);
    result
}

unsafe extern "thiscall" fn hook_save_activation(manager: *mut c_void, file: *mut c_void) {
    clear_save_tracking();
    if is_manager_persistent_file(manager, file) {
        let Ok(original) = SAVE_ACTIVATION_HOOK.original() else {
            log::error!("[SAVE] Save activation trampoline is unavailable");
            return;
        };
        unsafe { original(manager, file) };
        return;
    }

    SAVE_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    match unsafe { begin_save_tracking(manager, file) } {
        Ok(()) => {}
        Err(error) => {
            clear_save_tracking();
            latch_save_failure(FAILURE_TRACKING);
            ACTIVE_SAVE_MANAGER.store(manager as usize, Ordering::Release);
            ACTIVE_SAVE_THREAD.store(get_current_thread_id(), Ordering::Release);
            ACTIVE_SAVE_FILE.store(file as usize, Ordering::Release);
            log::error!(
                "[SAVE] Save-file tracking is invalid; transaction will fail closed: {error:#}"
            );
        }
    }

    let Ok(original) = SAVE_ACTIVATION_HOOK.original() else {
        latch_save_failure(FAILURE_TRACKING);
        log::error!("[SAVE] Save activation trampoline is unavailable");
        return;
    };
    unsafe { original(manager, file) };
}

fn is_manager_persistent_file(manager: *mut c_void, file: *mut c_void) -> bool {
    if manager.is_null() || file.is_null() {
        return false;
    }
    let slot = unsafe {
        (manager as *const u8).add(SAVE_MANAGER_PERSISTENT_FILE_OFFSET) as *const *mut c_void
    };
    if validate_memory_range(slot.cast(), size_of::<usize>()).is_err() {
        return false;
    }
    unsafe { ptr::read_unaligned(slot) == file }
}

unsafe fn begin_save_tracking(manager: *mut c_void, file: *mut c_void) -> anyhow::Result<()> {
    ensure!(!file.is_null(), "missing BGSSaveLoadFile");
    validate_memory_range(file, SAVE_FILE_BSFILE_OFFSET + size_of::<usize>())?;
    let bsfile = unsafe {
        ptr::read_unaligned((file as *const u8).add(SAVE_FILE_BSFILE_OFFSET) as *const *mut c_void)
    };
    ensure!(!bsfile.is_null(), "BGSSaveLoadFile has no BSFile");
    validate_memory_range(bsfile, BSFILE_PATH_OFFSET + MAX_ENGINE_PATH)?;
    let stream = unsafe {
        ptr::read_unaligned((bsfile as *const u8).add(BSFILE_STREAM_OFFSET) as *const *mut c_void)
    };
    ensure!(!stream.is_null(), "BSFile has no FILE stream");

    SAVE_FAILURES.store(0, Ordering::Release);
    RELEASE_ALREADY_DONE.store(0, Ordering::Release);
    match capture_player_speed() {
        Ok(snapshot) => *SAVE_SPEED_SNAPSHOT.lock() = Some(snapshot),
        Err(error) => {
            *SAVE_SPEED_SNAPSHOT.lock() = None;
            STATE_MUTATIONS.fetch_add(1, Ordering::Relaxed);
            latch_save_failure(FAILURE_STATE_MUTATION);
            log::error!("[SAVE] Player speed canary is unavailable: {error:#}");
        }
    }
    ACTIVE_SAVE_MANAGER.store(manager as usize, Ordering::Release);
    ACTIVE_BSFILE.store(bsfile as usize, Ordering::Release);
    ACTIVE_FILE_STREAM.store(stream as usize, Ordering::Release);
    ACTIVE_SAVE_THREAD.store(get_current_thread_id(), Ordering::Release);
    ACTIVE_SAVE_FILE.store(file as usize, Ordering::Release);
    Ok(())
}

unsafe extern "thiscall" fn hook_save_write(
    file: *mut c_void,
    data: *const c_void,
    requested: u32,
) -> u32 {
    let Ok(original) = SAVE_WRITE_HOOK.original() else {
        latch_save_failure(FAILURE_TRACKING);
        return 0;
    };
    let written = unsafe { original(file, data, requested) };
    if file as usize == ACTIVE_SAVE_FILE.load(Ordering::Acquire) {
        if written != requested {
            SHORT_WRITES.fetch_add(1, Ordering::Relaxed);
            latch_save_failure(FAILURE_SHORT_WRITE);
        }
    }
    written
}

fn capture_player_speed() -> anyhow::Result<PlayerSpeedSnapshot> {
    let singleton = PLAYER_SINGLETON as *const *mut c_void;
    validate_memory_range(singleton.cast(), size_of::<usize>())
        .context("validate PlayerCharacter singleton")?;
    let player = unsafe { ptr::read_unaligned(singleton) };
    ensure!(!player.is_null(), "PlayerCharacter singleton is null");

    let required = PLAYER_SPEED_VALUE_OFFSETS[2]
        .checked_add(size_of::<u32>())
        .context("PlayerCharacter speed range overflow")?;
    validate_memory_range(player, required).context("validate PlayerCharacter speed arrays")?;

    let mut values = [0; 3];
    for (index, offset) in PLAYER_SPEED_VALUE_OFFSETS.iter().copied().enumerate() {
        let address = unsafe { (player as *const u8).add(offset).cast::<u32>() };
        let bits = unsafe { ptr::read_unaligned(address) };
        ensure!(
            f32::from_bits(bits).is_finite(),
            "PlayerCharacter SpeedMult slot {index} is not finite"
        );
        values[index] = bits;
    }
    Ok(PlayerSpeedSnapshot {
        player: player as usize,
        values,
    })
}

fn validate_player_speed_unchanged() -> anyhow::Result<()> {
    let expected = SAVE_SPEED_SNAPSHOT
        .lock()
        .as_ref()
        .copied()
        .context("player speed canary was not captured")?;
    let observed = capture_player_speed()?;
    ensure!(
        observed.player == expected.player,
        "PlayerCharacter singleton changed during save"
    );
    ensure!(
        observed.values == expected.values,
        "PlayerCharacter SpeedMult modifiers changed during save: before={:08X?} after={:08X?}",
        expected.values,
        observed.values
    );
    Ok(())
}

unsafe extern "fastcall" fn hook_bsfile_finalize(bsfile: *mut c_void) -> u8 {
    let Ok(original) = BSFILE_FINALIZE_HOOK.original() else {
        latch_save_failure(FAILURE_TRACKING);
        return 0;
    };
    let result = unsafe { original(bsfile) };
    if bsfile as usize == ACTIVE_BSFILE.load(Ordering::Acquire) && result == 0 {
        latch_save_failure(FAILURE_BUFFER_FLUSH);
    }
    result
}

unsafe extern "cdecl" fn tracked_fclose(stream: *mut c_void) -> i32 {
    let Ok(original) = FCLOSE_HOOK.original() else {
        latch_save_failure(FAILURE_TRACKING);
        return -1;
    };
    let result = unsafe { original(stream) };
    if stream as usize == ACTIVE_FILE_STREAM.load(Ordering::Acquire) && result != 0 {
        CLOSE_FAILURES.fetch_add(1, Ordering::Relaxed);
        latch_save_failure(FAILURE_CLOSE);
    }
    result
}

unsafe extern "fastcall" fn hook_save_result(manager_state: *mut c_void) -> u8 {
    let predecessor = SAVE_RESULT_PREDECESSOR.load(Ordering::Acquire);
    if predecessor == 0 {
        latch_save_failure(FAILURE_TRACKING);
        return 1;
    }
    let original = unsafe { FnPtr::<SaveResultFn>::from_address_unchecked(predecessor) };
    let vanilla_failure = unsafe { original.as_fn()(manager_state) } != 0;
    let file = ACTIVE_SAVE_FILE.load(Ordering::Acquire);
    if file == 0 || ACTIVE_SAVE_THREAD.load(Ordering::Acquire) != get_current_thread_id() {
        return u8::from(vanilla_failure);
    }

    if SAVE_FAILURES.load(Ordering::Acquire) & FAILURE_STATE_MUTATION == 0
        && let Err(error) = validate_player_speed_unchanged()
    {
        STATE_MUTATIONS.fetch_add(1, Ordering::Relaxed);
        latch_save_failure(FAILURE_STATE_MUTATION);
        log::error!("[SAVE] Player state changed inside save transaction: {error:#}");
    }

    let manager = ACTIVE_SAVE_MANAGER.load(Ordering::Acquire);
    let paths = unsafe { commit::save_paths(ACTIVE_BSFILE.load(Ordering::Acquire) as *mut c_void) };

    // Close through the complete engine destructor before inspecting or
    // renaming the file. The later vanilla promote call is consumed by the
    // release hook because the object has already been destroyed here.
    let close_result = close_without_promotion(manager as *mut c_void, file as *mut c_void);
    if close_result.is_err() {
        latch_save_failure(FAILURE_TRACKING);
    }

    if vanilla_failure || SAVE_FAILURES.load(Ordering::Acquire) != 0 {
        abort_save(vanilla_failure, paths.as_ref().ok());
        return 1;
    }

    let paths = match paths {
        Ok(paths) => paths,
        Err(error) => {
            latch_save_failure(FAILURE_TRACKING);
            log::error!("[SAVE] Temporary path is invalid: {error:#}");
            abort_save(false, None);
            return 1;
        }
    };

    if let Err(error) = measure_save_phase(SavePhase::Commit, || commit::commit_save(&paths)) {
        latch_save_failure(FAILURE_PROMOTION);
        log::error!(
            "[SAVE] Commit failed after recovery handling: {error:#} temp={}",
            paths.temp.to_string_lossy()
        );
        abort_save(false, Some(&paths));
        return 1;
    }

    RELEASE_ALREADY_DONE.store(file, Ordering::Release);
    clear_active_save();
    SAVE_COMMITS.fetch_add(1, Ordering::Relaxed);
    log::info!(
        "[SAVE] Save committed durably: {}",
        paths.final_path.to_string_lossy()
    );
    0
}

unsafe extern "thiscall" fn hook_save_release(
    manager: *mut c_void,
    file: *mut c_void,
    promote: u8,
) {
    if file as usize != 0
        && RELEASE_ALREADY_DONE
            .compare_exchange(file as usize, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        return;
    }

    let Ok(original) = SAVE_RELEASE_HOOK.original() else {
        log::error!("[SAVE] Save-file release trampoline is unavailable");
        return;
    };
    unsafe { original(manager, file, promote) };
}

fn close_without_promotion(manager: *mut c_void, file: *mut c_void) -> anyhow::Result<()> {
    let original = SAVE_RELEASE_HOOK
        .original()
        .context("save release trampoline unavailable")?;
    unsafe { original(manager, file, 0) };
    Ok(())
}

fn destroy_save_file(file: *mut c_void) {
    let destroy = unsafe { FnPtr::<SaveDestroyFn>::from_address_unchecked(SAVE_DESTROY_ADDR) };
    unsafe { destroy.as_fn()(file, 1) };
}

fn abort_save(vanilla_failure: bool, paths: Option<&commit::SavePaths>) {
    let failures = SAVE_FAILURES.load(Ordering::Acquire);
    SAVE_ABORTS.fetch_add(1, Ordering::Relaxed);
    log::error!(
        "[SAVE] Save aborted before promotion vanilla_failure={} failure_bits=0x{:02X} temp={}",
        vanilla_failure,
        failures,
        paths.map_or_else(
            || "<unavailable>".into(),
            |paths| paths.temp.to_string_lossy()
        ),
    );
    clear_active_save();
}

fn latch_save_failure(failure: u32) {
    SAVE_FAILURES.fetch_or(failure, Ordering::AcqRel);
}

fn clear_active_save() {
    ACTIVE_SAVE_FILE.store(0, Ordering::Release);
    ACTIVE_SAVE_MANAGER.store(0, Ordering::Release);
    ACTIVE_BSFILE.store(0, Ordering::Release);
    ACTIVE_FILE_STREAM.store(0, Ordering::Release);
    ACTIVE_SAVE_THREAD.store(0, Ordering::Release);
    *SAVE_SPEED_SNAPSHOT.lock() = None;
}

fn clear_save_tracking() {
    clear_active_save();
    RELEASE_ALREADY_DONE.store(0, Ordering::Release);
    SAVE_FAILURES.store(0, Ordering::Release);
}

unsafe extern "thiscall" fn hook_load_owner(owner: *mut c_void, file: *mut c_void, mode: u8) -> u8 {
    let Ok(original) = LOAD_OWNER_HOOK.original() else {
        log::error!("[SAVE] Changed-form load owner trampoline is unavailable");
        return 0;
    };
    if owner.is_null() {
        LOAD_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        log::error!("[SAVE] Load rejected because its owner is null");
        return 0;
    }
    if ACTIVE_LOAD_OWNER
        .compare_exchange(0, owner as usize, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        LOAD_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        set_load_error_flag(owner, true);
        log::error!("[SAVE] Concurrent or reentrant load rejected before form mutation");
        return 0;
    }
    // Publish the owner thread before the native load begins. Character load
    // can also run for unrelated engine work; the callsite guard must never
    // borrow this transaction's changed-record pointer from another thread.
    ACTIVE_LOAD_THREAD.store(get_current_thread_id(), Ordering::Release);

    crate::mods::diagnostics::mark_load_site(
        crate::mods::diagnostics::LoadSite::ChangedFormOwnerEnter,
    );
    ACTIVE_CHANGED_RECORD.store(0, Ordering::Release);
    LOAD_REJECTED.store(false, Ordering::Release);
    let unresolved_before = UNRESOLVED_RECORDS.load(Ordering::Relaxed);
    let result = unsafe { original(owner, file, mode) };
    crate::mods::diagnostics::mark_load_site(
        crate::mods::diagnostics::LoadSite::ChangedFormOwnerExit,
    );

    let rejected = LOAD_REJECTED.swap(false, Ordering::AcqRel);
    if rejected {
        // A rejection is terminal. Clearing this bit here used to erase the
        // malformed-read decision and allowed the owner to report success.
        LOAD_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        set_load_error_flag(owner, true);
        log::error!("[SAVE] Malformed save data rejected; load owner forced to failure");
    }
    let unresolved = UNRESOLVED_RECORDS
        .load(Ordering::Relaxed)
        .wrapping_sub(unresolved_before);
    if unresolved != 0 {
        log::info!(
            "[SAVE] Skipped {unresolved} changed record(s) with unresolved forms or missing live bases"
        );
        if result != 0 && !rejected {
            recovery::preserve_loaded_save(file as usize);
        }
    }
    ACTIVE_CHANGED_RECORD.store(0, Ordering::Release);
    ACTIVE_LOAD_THREAD.store(0, Ordering::Release);
    ACTIVE_LOAD_OWNER.store(0, Ordering::Release);

    // The decompiler models this engine function as void, but its only caller
    // consumes AL immediately after the call. Zero means missing masters and
    // opens the confirmation menu; nonzero continues or completes the load.
    // Returning after the atomic cleanup without preserving this byte makes a
    // valid load look like a new missing-content decision. A malformed load is
    // different: the owner must not publish its original success byte.
    if rejected { 0 } else { result }
}

unsafe extern "thiscall" fn hook_player_load(player: *mut c_void, argument: u32, mode: u32) {
    let Ok(original) = PLAYER_LOAD_HOOK.original() else {
        mark_load_rejected("PlayerCharacter load trampoline unavailable");
        return;
    };
    if ACTIVE_LOAD_OWNER.load(Ordering::Acquire) != 0
        && let Err(error) = validate_player_load_speed_block(player)
    {
        PLAYER_LOAD_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        log::error!("[SAVE] PlayerCharacter actor-value preflight failed: {error:#}");
        mark_load_rejected("invalid PlayerCharacter actor-value block");
        return;
    }
    unsafe { original(player, argument, mode) };
}

unsafe extern "thiscall" fn hook_actor_inventory_load_first(character: *mut c_void, mode: u8) {
    unsafe {
        hook_actor_inventory_load(
            &ACTOR_INVENTORY_LOAD_FIRST_CALL_HOOK,
            "first",
            character,
            mode,
        )
    };
}

unsafe extern "thiscall" fn hook_actor_inventory_load_second(character: *mut c_void, mode: u8) {
    unsafe {
        hook_actor_inventory_load(
            &ACTOR_INVENTORY_LOAD_SECOND_CALL_HOOK,
            "second",
            character,
            mode,
        )
    };
}

unsafe fn hook_actor_inventory_load(
    hook: &'static Rel32CallHookContainer<ActorInventoryLoadFn>,
    phase: &'static str,
    character: *mut c_void,
    mode: u8,
) {
    let Ok(original) = hook.original() else {
        if active_load_runs_on_current_thread() {
            mark_load_rejected("Character inventory load predecessor unavailable");
        }
        log::error!("[ACTOR_CONTAINER] Character inventory load {phase} predecessor unavailable");
        return;
    };

    let preflight = if active_load_runs_on_current_thread() {
        unsafe { preflight_actor_inventory_load(character) }
    } else {
        // Character load has callers outside changed-record application. They
        // do not own a transaction that can roll back partial mutation, so the
        // focused save-integrity policy must leave them on their predecessor.
        Ok(())
    };

    if let Err(error) = run_actor_inventory_load(preflight, || unsafe { original(character, mode) })
    {
        let record = mark_active_changed_record_rejected();
        let total = ACTOR_CONTAINER_LOAD_REJECTIONS.fetch_add(1, Ordering::Relaxed) + 1;
        if total == 1 || total.is_power_of_two() {
            log::error!(
                "[ACTOR_CONTAINER] actor container validation failed before Character inventory load: phase={phase} inventory_mode={mode} allocator_mode={:?} character=0x{:08X} record=0x{record:08X} issue={error:?} total={total}",
                crate::mods::heap_replacer::current_mode().map(|mode| mode.config_value()),
                character as usize,
            );
        }
        // Returning from this callsite skips only the crash-producing
        // inventory owner. The enclosing Character loader unwinds normally,
        // while the latched owner error prevents its partial state from being
        // reported as a successful load. Live inventory is never detached.
        mark_load_rejected("actor container ownership or structure could not be validated");
    }
}

fn run_actor_inventory_load<E>(preflight: Result<(), E>, original: impl FnOnce()) -> Result<(), E> {
    preflight?;
    original();
    Ok(())
}

fn active_load_runs_on_current_thread() -> bool {
    if ACTIVE_LOAD_OWNER.load(Ordering::Acquire) == 0 {
        return false;
    }
    let thread = ACTIVE_LOAD_THREAD.load(Ordering::Acquire);
    thread != 0 && thread == get_current_thread_id()
}

/// Keep an inventory-reset rejection terminal for an active load transaction.
///
/// Only the load-owner thread may latch its borrowed owner's failure state.
/// Ordinary gameplay and callers outside that thread leave load state alone.
/// A shared reset has no changed-record ownership: the tracking pointer can
/// outlive record application. Do not read or mark that record here. The
/// existing whole-load latch prevents acceptance and later record application;
/// the precise Character-load guards retain their own record rejection policy.
pub(super) fn reject_inventory_reset_during_load() {
    if active_load_runs_on_current_thread() {
        mark_load_rejected("invalid base inventory during reset");
    }
}

unsafe fn preflight_actor_inventory_load(
    character: *mut c_void,
) -> Result<(), ActorInventoryLoadError> {
    if character.is_null() {
        return Err(ActorInventoryLoadError::NullCharacter);
    }

    // The exact native callsites place their live Character `this` pointer in
    // ECX and immediately call the predecessor. That caller-owned lifetime is
    // the proof for this one embedded read; using a page-readability probe here
    // would neither prove object identity nor pin the Character against reuse.
    let base_form = unsafe {
        ptr::read_unaligned(
            character
                .cast::<u8>()
                .add(TES_OBJECT_REFR_BASE_FORM_OFFSET)
                .cast::<*mut c_void>(),
        )
    };
    if base_form.is_null() {
        return Err(ActorInventoryLoadError::NullBaseForm);
    }

    actor_container_guard::validate_live_actor_container(base_form)
        .map_err(ActorInventoryLoadError::InvalidContainer)
}

fn mark_active_changed_record_rejected() -> usize {
    let record = ACTIVE_CHANGED_RECORD.load(Ordering::Acquire) as *mut ChangedRecord;
    if record.is_null() || !is_changed_record(unsafe { &raw mut (*record).buffer }) {
        return 0;
    }

    // LOAD_APPLY_HOOK owns this record for the duration of the predecessor
    // call. Marking the engine's native rejection bit preserves its later-pass
    // behavior in addition to the whole-load error latched below.
    mark_changed_record_rejected(record);
    record as usize
}

fn player_speed_block_layout(version: u8) -> Option<(usize, usize, usize)> {
    if !(31..90).contains(&version) {
        return None;
    }
    let (array_size, array_count) = if version < 49 {
        (0x130usize, 2usize)
    } else if version < 59 {
        (0x130usize, 3usize)
    } else {
        (0x134usize, 3usize)
    };
    let minimum_size = size_of::<u16>()
        .checked_add(array_size.checked_mul(array_count)?)?
        .checked_add(size_of::<u32>())?;
    Some((array_size, array_count, minimum_size))
}

fn player_block_within_record(
    record_data: usize,
    record_size: usize,
    cursor: usize,
    block_size: usize,
) -> bool {
    let Some(record_end) = record_data.checked_add(record_size) else {
        return false;
    };
    let Some(block_end) = cursor
        .checked_add(4)
        .and_then(|address| address.checked_add(block_size))
    else {
        return false;
    };
    cursor >= record_data && block_end <= record_end
}

fn validate_player_load_speed_block(player: *mut c_void) -> anyhow::Result<()> {
    ensure!(!player.is_null(), "PlayerCharacter load target is null");
    let player_singleton = PLAYER_SINGLETON as *const *mut c_void;
    validate_memory_range(player_singleton.cast(), size_of::<usize>())
        .context("validate PlayerCharacter singleton")?;
    ensure!(
        unsafe { ptr::read_unaligned(player_singleton) } == player,
        "PlayerCharacter load target does not match singleton"
    );

    let manager_singleton = SAVELOAD_SINGLETON as *const *mut c_void;
    validate_memory_range(manager_singleton.cast(), size_of::<usize>())
        .context("validate TESSaveLoadGame singleton")?;
    let manager = unsafe { ptr::read_unaligned(manager_singleton) };
    ensure!(!manager.is_null(), "TESSaveLoadGame singleton is null");

    let version_getter =
        unsafe { FnPtr::<SaveVersionFn>::from_address_unchecked(SAVE_VERSION_ADDR) };
    let version = unsafe { version_getter.as_fn()(manager) };
    let Some((array_size, array_count, minimum_size)) = player_speed_block_layout(version) else {
        return Ok(());
    };

    let cursor_slot = unsafe { (manager as *const u8).add(0x14).cast::<*const u8>() };
    validate_memory_range(cursor_slot.cast(), size_of::<usize>())
        .context("validate save cursor slot")?;
    let cursor = unsafe { ptr::read_unaligned(cursor_slot) };
    ensure!(!cursor.is_null(), "save cursor is null");
    validate_memory_range(cursor.cast(), 4 + size_of::<u16>())
        .context("validate PlayerCharacter block prefix")?;
    ensure!(
        unsafe { std::slice::from_raw_parts(cursor, 4) } == b"KOLB",
        "PlayerCharacter block marker mismatch"
    );

    let size_address = unsafe { cursor.add(4).cast::<u16>() };
    let block_size = usize::from(unsafe { ptr::read_unaligned(size_address) });
    ensure!(
        block_size >= minimum_size,
        "PlayerCharacter block is too short: {block_size} < {minimum_size}"
    );

    let record = ACTIVE_CHANGED_RECORD.load(Ordering::Acquire) as *mut ChangedRecord;
    ensure!(
        !record.is_null(),
        "active PlayerCharacter changed record is unavailable"
    );
    validate_memory_range(record.cast(), size_of::<ChangedRecord>())
        .context("validate active PlayerCharacter changed record")?;
    ensure!(
        is_changed_record(unsafe { &raw mut (*record).buffer }),
        "active PlayerCharacter record has an unexpected layout"
    );
    let record_data = unsafe { ptr::read_unaligned(&raw const (*record).buffer.data) } as usize;
    let record_size =
        usize::try_from(unsafe { ptr::read_unaligned(&raw const (*record).buffer.size) })
            .context("changed-record size overflow")?;
    ensure!(record_data != 0, "active changed-record payload is null");
    ensure!(
        player_block_within_record(record_data, record_size, cursor as usize, block_size),
        "PlayerCharacter block exceeds changed-record payload"
    );
    validate_memory_range(size_address.cast(), block_size)
        .context("validate complete PlayerCharacter actor-value block")?;

    let payload = unsafe { cursor.add(4 + size_of::<u16>()) };
    for array_index in 0..array_count {
        let speed_offset = array_index
            .checked_mul(array_size)
            .and_then(|offset| offset.checked_add(PLAYER_SPEED_VALUE_INDEX * size_of::<f32>()))
            .context("PlayerCharacter SpeedMult offset overflow")?;
        let value = unsafe { ptr::read_unaligned(payload.add(speed_offset).cast::<u32>()) };
        ensure!(
            f32::from_bits(value).is_finite(),
            "PlayerCharacter SpeedMult slot {array_index} is not finite"
        );
    }
    Ok(())
}

unsafe extern "thiscall" fn hook_buffer_read(
    buffer: *mut RecordBuffer,
    destination: *mut c_void,
    length: i32,
) {
    let Ok(original) = BUFFER_READ_HOOK.original() else {
        reject_buffer_read(buffer, "read trampoline unavailable");
        return;
    };
    if changed_record_is_rejected(buffer) {
        return;
    }

    match validate_record_read(buffer, destination, length) {
        Ok(()) => unsafe { original(buffer, destination, length) },
        Err(reason) => reject_buffer_read(buffer, reason),
    }
}

unsafe extern "fastcall" fn hook_buffer_peek(buffer: *mut RecordBuffer) -> u32 {
    let Ok(original) = BUFFER_PEEK_HOOK.original() else {
        reject_buffer_read(buffer, "peek trampoline unavailable");
        return 0;
    };
    if changed_record_is_rejected(buffer) {
        return 0;
    }

    if buffer.is_null() {
        reject_buffer_read(buffer, "invalid record buffer");
        return 0;
    }
    let record = unsafe { &*buffer };
    if record.data.is_null() || record.cursor >= record.size {
        reject_buffer_read(buffer, "peek beyond record buffer");
        return 0;
    }
    let Some(byte_address) = (record.data as usize).checked_add(record.cursor as usize) else {
        reject_buffer_read(buffer, "record tag address overflow");
        return 0;
    };
    let byte = byte_address as *const u8;
    if unsafe { ptr::read(byte) } & 3 == 3 {
        reject_buffer_read(buffer, "reserved record-length tag");
        return 0;
    }
    // Vanilla decodes the tag by calling BUFFER_READ, so the nested hook
    // performs the full payload and spacer check. Repeating it here would put
    // two complete validations on every variable-length field.
    unsafe { original(buffer) }
}

unsafe extern "thiscall" fn hook_load_apply(
    owner: *mut c_void,
    argument: u32,
    record: *mut c_void,
    form_id: u32,
) -> u32 {
    if record.is_null() {
        mark_load_rejected("missing changed-record object");
        return 0;
    }

    let record = record.cast::<ChangedRecord>();

    // A malformed owner/header buffer invalidates the whole load, while a
    // malformed changed record sets the local rejection bit below. Check the
    // shared state once per record here, not for every field copied from it.
    if LOAD_REJECTED.load(Ordering::Acquire) {
        mark_changed_record_rejected(record);
        return 0;
    }
    if changed_record_is_rejected(unsafe { &raw mut (*record).buffer }) {
        return 0;
    }

    // Saved forms supplied by missing masters decode to zero. Save-created
    // dynamic forms retain their 0xFFxxxxxx identity, so this does not reject
    // legitimate reconstruction. Vanilla otherwise calls this mutation owner
    // before its null-form check and can publish state for unavailable content.
    if unsafe { ptr::read_unaligned(&raw const (*record).form_id) } == 0 {
        mark_changed_record_rejected(record);
        UNRESOLVED_RECORDS.fetch_add(1, Ordering::Relaxed);
        return 0;
    }

    let Ok(original) = LOAD_APPLY_HOOK.original() else {
        mark_changed_record_rejected(record);
        mark_load_rejected("record application trampoline unavailable");
        return 0;
    };
    ACTIVE_CHANGED_RECORD.store(record as usize, Ordering::Release);
    unsafe { original(owner, argument, record.cast(), form_id) }
}

#[inline]
fn validate_record_read(
    buffer: *mut RecordBuffer,
    destination: *mut c_void,
    length: i32,
) -> Result<(), &'static str> {
    // Ghidra shows that the RecordBuffer object and its data allocation are
    // created and bound by the engine; the save controls only their contents
    // and encoded lengths. VirtualQuery cannot pin either allocation against a
    // lifetime bug, and calling it for every tiny field made all loads much
    // slower. The engine-owned size is the authoritative copy boundary.
    if buffer.is_null() {
        return Err("invalid record buffer");
    }
    if length < 0 {
        return Err("negative record read length");
    }
    let length = length as usize;
    if length != 0 && destination.is_null() {
        return Err("null record read destination");
    }

    let record = unsafe { &*buffer };
    if record.data.is_null() {
        return Err("null record data");
    }
    let cursor = record.cursor as usize;
    let size = record.size as usize;
    let Some(spacer_index) = cursor.checked_add(length) else {
        return Err("record read overflow");
    };
    if spacer_index >= size {
        return Err("record read exceeds payload");
    }
    let Some(spacer_address) = (record.data as usize).checked_add(spacer_index) else {
        return Err("record spacer address overflow");
    };
    if unsafe { ptr::read(spacer_address as *const u8) } != b'|' {
        return Err("record spacer mismatch");
    }
    Ok(())
}

fn reject_buffer_read(buffer: *mut RecordBuffer, reason: &'static str) {
    if !buffer.is_null() {
        // The buffer is engine-owned. Moving its cursor to the end makes every
        // later read fail locally without a global atomic on the valid path.
        let size = unsafe { ptr::read_unaligned(&raw const (*buffer).size) };
        unsafe { ptr::write_unaligned(&raw mut (*buffer).cursor, size) };
        if is_changed_record(buffer) {
            mark_changed_record_rejected(buffer.cast());
        }
    }
    mark_load_rejected(reason);
}

#[inline]
fn is_changed_record(buffer: *mut RecordBuffer) -> bool {
    if buffer.is_null() {
        return false;
    }
    unsafe { ptr::read_unaligned(&raw const (*buffer).vtable) == CHANGED_RECORD_VTABLE }
}

#[inline]
fn changed_record_is_rejected(buffer: *mut RecordBuffer) -> bool {
    if !is_changed_record(buffer) {
        return false;
    }
    let record = buffer.cast::<ChangedRecord>();
    unsafe { ptr::read_unaligned(&raw const (*record).flags) & CHANGED_RECORD_REJECTED_FLAG != 0 }
}

#[inline]
fn mark_changed_record_rejected(record: *mut ChangedRecord) {
    let flags = unsafe { ptr::read_unaligned(&raw const (*record).flags) };
    unsafe {
        ptr::write_unaligned(
            &raw mut (*record).flags,
            flags | CHANGED_RECORD_REJECTED_FLAG,
        )
    };
}

fn mark_load_rejected(reason: &'static str) {
    if !LOAD_REJECTED.swap(true, Ordering::AcqRel) {
        let owner = ACTIVE_LOAD_OWNER.load(Ordering::Acquire) as *mut c_void;
        if !owner.is_null() {
            set_load_error_flag(owner, true);
        }
        log::error!("[SAVE] Rejected malformed changed-record buffer: {reason}");
    }
}

fn set_load_error_flag(owner: *mut c_void, enabled: bool) {
    let flags = unsafe { (owner as *mut u8).add(SAVELOAD_ERROR_FLAGS_OFFSET) as *mut u32 };
    if validate_memory_range(flags.cast(), 4).is_err() {
        return;
    }
    let current = unsafe { ptr::read_unaligned(flags) };
    let next = if enabled {
        current | LOAD_ERROR_FLAG
    } else {
        current & !LOAD_ERROR_FLAG
    };
    unsafe { ptr::write_unaligned(flags, next) };
}

#[cfg(test)]
mod base_form_tests;

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn production_save_timing_preserves_error_and_rejects_foreign_access() {
        let thread = get_current_thread_id();
        assert!(
            SAVE_OWNER_THREAD
                .compare_exchange(0, thread, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        );
        let mut timing = SaveTiming::default();
        CURRENT_SAVE_TIMING.store(&raw mut timing, Ordering::Release);
        let publication = SaveTimingPublication;
        set_last_error(123);
        assert_eq!(
            measure_inventory_admission(InventoryAdmission::Record, || {
                assert_eq!(get_last_error_code(), 123);
                set_last_error(456);
                17
            }),
            17
        );
        assert_eq!(get_last_error_code(), 456);
        assert_eq!(
            timing.admission_calls[InventoryAdmission::Record as usize].get(),
            1
        );
        std::thread::spawn(|| {
            // A foreign thread must not dereference the published Cell storage.
            measure_inventory_admission(InventoryAdmission::Record, || set_last_error(789));
            assert_eq!(get_last_error_code(), 789);
        })
        .join()
        .expect("foreign access returns");
        assert_eq!(
            timing.admission_calls[InventoryAdmission::Record as usize].get(),
            1
        );
        drop(publication);
        SAVE_OWNER_THREAD.store(0, Ordering::Release);
        assert!(CURRENT_SAVE_TIMING.load(Ordering::Acquire).is_null());
        assert_eq!(
            measure_inventory_admission(InventoryAdmission::Record, || 19),
            19
        );
        assert_eq!(
            timing.admission_calls[InventoryAdmission::Record as usize].get(),
            1
        );
    }

    #[test]
    fn inventory_rejection_cannot_claim_an_unowned_snapshot_or_buffer() {
        let ran = Cell::new(false);
        // This is deliberately outside any native save owner. The actual
        // production boundary must forward the operation without publishing
        // record ownership or touching the supplied inaccessible identities.
        with_inventory_save_snapshot(7, || {
            ran.set(true);
            assert!(!bind_inventory_save_record(7, 9));
            assert!(!owns_inventory_save_record(7));
            assert!(!reject_inventory_save(7));
        });
        assert!(ran.get());
    }

    #[test]
    fn player_speed_layout_matches_versioned_actor_arrays() {
        assert_eq!(player_speed_block_layout(30), None);
        assert_eq!(player_speed_block_layout(31), Some((0x130, 2, 614)));
        assert_eq!(player_speed_block_layout(48), Some((0x130, 2, 614)));
        assert_eq!(player_speed_block_layout(49), Some((0x130, 3, 918)));
        assert_eq!(player_speed_block_layout(59), Some((0x134, 3, 930)));
        assert_eq!(player_speed_block_layout(90), None);
    }

    #[test]
    fn actor_inventory_preflight_suppresses_only_rejected_calls() {
        let calls = Cell::new(0);
        let rejected = run_actor_inventory_load(Err("corrupt"), || calls.set(calls.get() + 1));
        assert_eq!(rejected, Err("corrupt"));
        assert_eq!(calls.get(), 0);

        let accepted = run_actor_inventory_load::<()>(Ok(()), || calls.set(calls.get() + 1));
        assert_eq!(accepted, Ok(()));
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn actor_inventory_callsite_fingerprints_cover_both_abis_in_order() {
        assert_eq!(
            ACTOR_INVENTORY_LOAD_FIRST_PREFIX_ADDR + ACTOR_INVENTORY_LOAD_FIRST_PREFIX.len(),
            ACTOR_INVENTORY_LOAD_FIRST_CALL_ADDR,
        );
        assert_eq!(
            ACTOR_INVENTORY_LOAD_FIRST_CALL_ADDR + 5,
            ACTOR_INVENTORY_LOAD_BETWEEN_ADDR,
        );
        assert_eq!(
            ACTOR_INVENTORY_LOAD_BETWEEN_ADDR + ACTOR_INVENTORY_LOAD_BETWEEN.len(),
            ACTOR_INVENTORY_LOAD_SECOND_CALL_ADDR,
        );
        assert_eq!(
            ACTOR_INVENTORY_LOAD_SECOND_CALL_ADDR + 5,
            ACTOR_INVENTORY_LOAD_SECOND_SUFFIX_ADDR,
        );
    }

    #[test]
    fn player_block_must_fit_changed_record_payload() {
        assert!(player_block_within_record(0x1000, 1024, 0x1010, 614));
        assert!(!player_block_within_record(0x1000, 620, 0x1010, 614));
        assert!(!player_block_within_record(0x1000, 1024, 0x0ff0, 614));
        assert!(!player_block_within_record(
            usize::MAX - 4,
            16,
            usize::MAX - 4,
            614,
        ));
    }
}
