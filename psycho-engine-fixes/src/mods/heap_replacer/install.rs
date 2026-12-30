//! Heap replacer initialization and activation.
//!
//! Every hook is prepared first, allocator state is initialized second, and
//! related JMPs and raw patches are activated as one transaction. Modes 2 and
//! 3 share the GameHeap/CRT entry surface and the engine lifecycle hooks;
//! gheap adds its pressure, AI, IO, and model-task hooks, while the mimalloc
//! heap replaces the vanilla pool page release. Generic
//! rollback behavior lives in `libpsycho`; this module defines only the
//! Fallout-specific order.

use libc::c_void;

use libpsycho::os::windows::hook::transaction::ModificationTransaction;

use super::game_heap::{self, GameHeapBackend};
use super::gheap::allocator::Gheap;
use super::mimalloc_heap::{self, MimallocHeap};
use super::{gheap, manifest, scrap_heap};

// ---------------------------------------------------------------------------
// GameHeap replacement -- prepare trampolines
// ---------------------------------------------------------------------------

/// Prepare every gheap-related trampoline without redirecting game code or
/// reserving allocator tiers.
pub fn prepare_gheap_hooks(hook_realloc_1: bool) -> anyhow::Result<bool> {
    // Prepare every trampoline before reserving allocator VAS. InlineHook
    // validates the live instruction stream and rejects targets it cannot
    // relocate safely without requiring vanilla byte-for-byte prologues.
    let realloc_1_ready = prepare_game_heap_entry_hooks::<Gheap>(hook_realloc_1)?;
    prepare_shared_lifecycle_hooks()?;

    // These address/signature pairs are the audited Fallout executable
    // contract recorded by the corresponding typed statics.
    unsafe {
        use gheap::statics::*;

        MAIN_LOOP_MAINTENANCE_HOOK.init(
            "main_loop_maintenance",
            MAIN_LOOP_MAINTENANCE_ADDR as *mut c_void,
            gheap::hooks::hook_main_loop_maintenance,
        )?;
        POST_THREADS_HOOK.init(
            "gheap_post_threads",
            POST_THREADS_CALL as *mut c_void,
            gheap::hooks::hook_post_threads,
        )?;
        gheap::engine::memory_check::prepare(0)?;
        AI_THREAD_START_HOOK.init(
            "ai_thread_start",
            AI_THREAD_START_ADDR as *mut c_void,
            gheap::hooks::hook_ai_thread_start,
        )?;
        AI_THREAD_JOIN_HOOK.init(
            "ai_thread_join",
            AI_THREAD_JOIN_ADDR as *mut c_void,
            gheap::hooks::hook_ai_thread_join,
        )?;
        // The model task guard reads gheap's out-of-band free-cell state.
        MODEL_TASK_DTOR_HOOK.init(
            "model_task_dtor_guard",
            MODEL_TASK_DTOR_ADDR as *mut c_void,
            gheap::model_task_fix::hook_model_task_dtor,
        )?;
        IO_MANAGER_PAUSE_HOOK.init(
            "io_manager_pause",
            IO_MANAGER_PAUSE_ADDR as *mut c_void,
            gheap::hooks::hook_io_manager_pause,
        )?;
        IO_MANAGER_RESUME_HOOK.init(
            "io_manager_resume",
            IO_MANAGER_RESUME_ADDR as *mut c_void,
            gheap::hooks::hook_io_manager_resume,
        )?;
    }

    log::info!("[GHEAP] Hook trampolines ready");
    Ok(realloc_1_ready)
}

/// Prepare the mimalloc game-heap surface without redirecting game code.
///
/// The surface is the shared GameHeap and CRT entries, the shared engine
/// lifecycle hooks, and the replacement of the vanilla pool page release.
pub(crate) fn prepare_mimalloc_hooks(hook_realloc_1: bool) -> anyhow::Result<bool> {
    let realloc_1_ready = prepare_game_heap_entry_hooks::<MimallocHeap>(hook_realloc_1)?;
    prepare_shared_lifecycle_hooks()?;

    // The manifest proved the vanilla cdecl no-argument prologue.
    unsafe {
        mimalloc_heap::PAGE_RELEASE_HOOK.init(
            "sbm_page_release",
            mimalloc_heap::PAGE_RELEASE_ADDR as *mut c_void,
            mimalloc_heap::hook_release_unused_pages,
        )?;
        // Same audited fastcall target that mode 2 hooks as the AI join.
        mimalloc_heap::AI_JOIN_HOOK.init(
            "mimalloc_quarantine_ai_join",
            mimalloc_heap::AI_JOIN_ADDR as *mut c_void,
            mimalloc_heap::hook_ai_thread_join,
        )?;
    }

    log::info!("[MIMALLOC_HEAP] Hook trampolines ready");
    Ok(realloc_1_ready)
}

/// Prepare the GameHeap and CRT allocation entries for backend `B`.
///
/// Returns whether the optional realloc entry 1 is ready.
fn prepare_game_heap_entry_hooks<B: GameHeapBackend>(hook_realloc_1: bool) -> anyhow::Result<bool> {
    use game_heap::crt::*;

    // These address/signature pairs are the audited Fallout executable
    // contract recorded by the corresponding typed statics. Preparing every
    // hook under one unsafe boundary keeps that native ABI assumption here.
    unsafe {
        game_heap::ALLOC_HOOK.init(
            "game_heap_alloc",
            game_heap::ALLOC_ADDR as *mut c_void,
            game_heap::hook_alloc::<B>,
        )?;
        game_heap::FREE_HOOK.init(
            "game_heap_free",
            game_heap::FREE_ADDR as *mut c_void,
            game_heap::hook_free::<B>,
        )?;
        game_heap::MSIZE_HOOK.init(
            "game_heap_msize",
            game_heap::MSIZE_ADDR as *mut c_void,
            game_heap::hook_msize::<B>,
        )?;
        let realloc_1_ready = if hook_realloc_1 {
            match game_heap::REALLOC_HOOK_1.init(
                "game_heap_realloc1",
                game_heap::REALLOC_ADDR_1 as *mut c_void,
                game_heap::hook_realloc_without_context::<B>,
            ) {
                Ok(()) => true,
                Err(error) => {
                    log::warn!(
                        "[MEMORY] Optional GameHeap realloc entry 1 could not be prepared: {}. Continuing with realloc entry 2",
                        error,
                    );
                    false
                }
            }
        } else {
            false
        };
        game_heap::REALLOC_HOOK_2.init(
            "game_heap_realloc2",
            game_heap::REALLOC_ADDR_2 as *mut c_void,
            game_heap::hook_realloc::<B>,
        )?;

        MALLOC_HOOK_1.init("malloc1", MALLOC_ADDR_1 as *mut c_void, hook_malloc::<B>)?;
        MALLOC_HOOK_2.init("malloc2", MALLOC_ADDR_2 as *mut c_void, hook_malloc::<B>)?;
        CALLOC_HOOK_1.init("calloc1", CALLOC_ADDR_1 as *mut c_void, hook_calloc::<B>)?;
        CALLOC_HOOK_2.init("calloc2", CALLOC_ADDR_2 as *mut c_void, hook_calloc::<B>)?;
        REALLOC_HOOK_1.init("realloc1", REALLOC_ADDR_1 as *mut c_void, hook_realloc::<B>)?;
        REALLOC_HOOK_2.init("realloc2", REALLOC_ADDR_2 as *mut c_void, hook_realloc::<B>)?;
        RECALLOC_HOOK_1.init(
            "recalloc1",
            RECALLOC_ADDR_1 as *mut c_void,
            hook_recalloc::<B>,
        )?;
        RECALLOC_HOOK_2.init(
            "recalloc2",
            RECALLOC_ADDR_2 as *mut c_void,
            hook_recalloc::<B>,
        )?;
        FREE_HOOK.init("free", FREE_ADDR as *mut c_void, hook_free::<B>)?;
        MSIZE_HOOK.init("msize", MSIZE_ADDR as *mut c_void, hook_msize::<B>)?;
        Ok(realloc_1_ready)
    }
}

/// Prepare the engine lifecycle hooks every GameHeap replacement installs.
fn prepare_shared_lifecycle_hooks() -> anyhow::Result<()> {
    use gheap::statics::*;

    // Audited Fallout executable contract, as above.
    unsafe {
        RADIO_STATION_RESOLVE_HOOK.init(
            "radio_station_resolve",
            RADIO_STATION_RESOLVE_ADDR as *mut c_void,
            gheap::hooks::hook_radio_station_resolve,
        )?;
        PER_FRAME_QUEUE_DRAIN_HOOK.init(
            "per_frame_queue_drain",
            PER_FRAME_QUEUE_DRAIN_ADDR as *mut c_void,
            gheap::hooks::hook_per_frame_queue_drain,
        )?;
        // OOM stages 0-6 run under destruction barriers on the main thread;
        // stage 8 (HeapCompact) releases BSTaskManagerThread semaphores safely.
        OOM_STAGE_EXEC_HOOK.init(
            "oom_stage_exec",
            OOM_STAGE_EXEC_HOOK_ADDR as *mut c_void,
            gheap::hooks::hook_oom_stage_exec,
        )?;
        // Texture cache ownership-root unlink.
        NISOURCETEXTURE_DTOR_HOOK.init(
            "nisourcetexture_dtor",
            NISOURCETEXTURE_DTOR_ADDR as *mut c_void,
            gheap::texture_cache::hook_nisourcetexture_dtor,
        )?;
    }
    Ok(())
}

/// Initialize allocator state after every required hook target is proven.
///
/// This ordering avoids reserving allocator address space when a later hook
/// turns out to be incompatible. Game code is still not redirected here.
pub fn initialize_gheap_runtime() -> anyhow::Result<()> {
    // Pool allocator: each class reserves its own VA aligned to POOL_ALIGN.
    if !gheap::pool::init() {
        return Err(anyhow::anyhow!("Pool allocator initialization failed"));
    }

    // Block allocator: lazy independent 16 MB reservations. Empty
    // VirtualAlloc-backed slots can therefore return their complete VAS range
    // during bounded OOM recovery; no address space is reserved at init.
    if !gheap::block::init() {
        log::warn!(
            "[GHEAP] Block tier reservation failed; medium \
             allocations will use the fallback allocator"
        );
    }

    // Cache process heap handles so free/msize/realloc can route pre-hook
    // pointers back to the correct Windows heap after hooks go live.
    super::heap_validate::init_heap_cache();

    // Trigger LazyLock construction for pressure relief singleton.
    gheap::pressure::PressureRelief::instance();

    log::info!("[GHEAP] Allocator runtime ready");
    Ok(())
}

/// Initialize the mimalloc game-heap runtime after every hook target is proven.
///
/// Applies the page policy before mimalloc's first allocation reserves an
/// arena. Game code is still not redirected here.
pub(crate) fn initialize_mimalloc_heap_runtime() {
    mimalloc_heap::initialize();
    // Pre-hook pointers route back to the Windows heap that created them.
    super::heap_validate::init_heap_cache();
    log::info!("[MIMALLOC_HEAP] Allocator runtime ready");
}

// ---------------------------------------------------------------------------
// GameHeap replacement -- enable hooks and patches
// ---------------------------------------------------------------------------

/// Transactionally enable the complete gheap + CRT + scrap-heap surface.
pub(crate) fn install_gheap_and_sheap_hooks(
    hook_realloc_1: bool,
    report_hang: gheap::hang::HangReporter,
) -> anyhow::Result<()> {
    let mut transaction = ModificationTransaction::new();
    // All replacement entrypoints must be live before their vanilla providers
    // are disabled. A raw-patch failure then rolls the hooks back in reverse.
    enable_game_heap_entry_hooks(&mut transaction, hook_realloc_1)?;
    enable_shared_lifecycle_hooks(&mut transaction)?;
    enable_gheap_lifecycle_hooks(&mut transaction)?;
    enable_crt_hooks(&mut transaction)?;
    enable_sheap_hooks(&mut transaction)?;
    for patch in manifest::GAME_HEAP_PROVIDER_PATCHES {
        transaction.apply_patch(patch)?;
    }
    transaction.apply_patch(&manifest::GHEAP_PAGE_RELEASE_PATCH)?;
    for patch in manifest::SHEAP_PATCHES {
        transaction.apply_patch(patch)?;
    }
    transaction.commit();
    start_deferred_threads(report_hang);
    log::info!("[GHEAP] Gheap, CRT and scrap_heap activated");
    Ok(())
}

/// Transactionally enable the complete mimalloc + CRT + scrap-heap surface.
///
/// The page-release replacement goes live before the provider patches, so
/// every engine release point reaches mimalloc once SBM is suppressed.
pub(crate) fn install_mimalloc_and_sheap_hooks(hook_realloc_1: bool) -> anyhow::Result<()> {
    let mut transaction = ModificationTransaction::new();
    enable_game_heap_entry_hooks(&mut transaction, hook_realloc_1)?;
    enable_shared_lifecycle_hooks(&mut transaction)?;
    enable_crt_hooks(&mut transaction)?;
    enable_sheap_hooks(&mut transaction)?;
    transaction.enable_replacement(&mimalloc_heap::PAGE_RELEASE_HOOK)?;
    transaction.enable_inline(&mimalloc_heap::AI_JOIN_HOOK)?;
    for patch in manifest::GAME_HEAP_PROVIDER_PATCHES {
        transaction.apply_patch(patch)?;
    }
    for patch in manifest::SHEAP_PATCHES {
        transaction.apply_patch(patch)?;
    }
    transaction.commit();
    log::info!("[MIMALLOC_HEAP] mimalloc game heap, CRT and scrap_heap activated");
    Ok(())
}

// ---------------------------------------------------------------------------
// scrap_heap -- prepare trampolines and runtime
// ---------------------------------------------------------------------------

/// Prepare all six scrap-heap hooks without redirecting game code.
pub fn prepare_sheap_hooks() -> anyhow::Result<()> {
    use scrap_heap::*;

    // Each typed hook signature is the audited ABI for its fixed game address.
    unsafe {
        GET_THREAD_LOCAL_HOOK.init(
            "sheap_get_thread_local",
            SHEAP_GET_THREAD_LOCAL_ADDR as *mut c_void,
            hook_get_thread_local,
        )?;
        INIT_FIX_HOOK.init(
            "sheap_init_fix",
            SHEAP_INIT_FIX_ADDR as *mut c_void,
            hook_init_fix,
        )?;
        INIT_VAR_HOOK.init(
            "sheap_init_var",
            SHEAP_INIT_VAR_ADDR as *mut c_void,
            hook_init_var,
        )?;
        ALLOC_HOOK.init("sheap_alloc", SHEAP_ALLOC_ADDR as *mut c_void, hook_alloc)?;
        FREE_HOOK.init("sheap_free", SHEAP_FREE_ADDR as *mut c_void, hook_free)?;
        PURGE_HOOK.init("sheap_purge", SHEAP_PURGE_ADDR as *mut c_void, hook_purge)?;
    }

    log::info!("[scrap_heap] Hook trampolines ready");
    Ok(())
}

/// Initialize the scrap-heap runtime after all hook targets are proven.
pub fn initialize_sheap_runtime() -> anyhow::Result<()> {
    scrap_heap::initialize_runtime()?;
    log::info!("[scrap_heap] Allocator runtime ready");
    Ok(())
}

// ---------------------------------------------------------------------------
// scrap_heap -- enable hooks and patches
// ---------------------------------------------------------------------------

/// Enable scrap-heap JMPs and apply the embedded-sheap constructor
/// NOP patch. Both are required whenever scrap-heap replacement is active.
pub fn install_sheap_hooks() -> anyhow::Result<()> {
    let mut transaction = ModificationTransaction::new();
    enable_sheap_hooks(&mut transaction)?;
    for patch in manifest::SHEAP_PATCHES {
        transaction.apply_patch(patch)?;
    }
    transaction.commit();
    // Only standalone scrap mode retains the native Default and File heaps.
    // Failure leaves the existing locked ownership walk available.
    if let Err(error) = super::allocation_state::install_native_checkpoints() {
        log::warn!("[MEMORY] Native heap checks will use full walks: {error:#}");
    }
    log::info!("[scrap_heap] Hooks activated");
    Ok(())
}

fn enable_game_heap_entry_hooks(
    transaction: &mut ModificationTransaction,
    hook_realloc_1: bool,
) -> anyhow::Result<()> {
    use game_heap::{ALLOC_HOOK, FREE_HOOK, MSIZE_HOOK, REALLOC_HOOK_1, REALLOC_HOOK_2};

    // Publish release/size/resize ownership before allocation. Even though the
    // pre-CRT barrier keeps engine threads out, this order prevents any future
    // caller from receiving a backend pointer before matching consumers exist.
    transaction.enable_inline(&FREE_HOOK)?;
    transaction.enable_inline(&MSIZE_HOOK)?;
    transaction.enable_inline(&REALLOC_HOOK_2)?;
    if hook_realloc_1 && let Err(error) = transaction.enable_inline(&REALLOC_HOOK_1) {
        // A clean failure means another component changed this optional entry
        // between preparation and activation. A still-enabled hook means its
        // immediate rollback failed, so the whole transaction must unwind.
        if REALLOC_HOOK_1.is_enabled() {
            return Err(error.into());
        }
        log::warn!(
            "[MEMORY] Optional GameHeap realloc entry 1 could not be activated: {}. Continuing with realloc entry 2",
            error,
        );
    }
    transaction.enable_inline(&ALLOC_HOOK)?;
    Ok(())
}

fn enable_shared_lifecycle_hooks(transaction: &mut ModificationTransaction) -> anyhow::Result<()> {
    use gheap::statics::*;

    transaction.enable_inline(&RADIO_STATION_RESOLVE_HOOK)?;
    transaction.enable_inline(&PER_FRAME_QUEUE_DRAIN_HOOK)?;
    transaction.enable_inline(&OOM_STAGE_EXEC_HOOK)?;
    transaction.enable_inline(&NISOURCETEXTURE_DTOR_HOOK)?;
    Ok(())
}

fn enable_gheap_lifecycle_hooks(transaction: &mut ModificationTransaction) -> anyhow::Result<()> {
    use gheap::statics::*;

    transaction.enable_inline(&MAIN_LOOP_MAINTENANCE_HOOK)?;
    transaction.enable_callsite(&POST_THREADS_HOOK)?;
    gheap::engine::memory_check::enable(transaction)?;
    transaction.enable_inline(&AI_THREAD_START_HOOK)?;
    transaction.enable_inline(&AI_THREAD_JOIN_HOOK)?;
    transaction.enable_inline(&MODEL_TASK_DTOR_HOOK)?;
    transaction.enable_inline(&IO_MANAGER_PAUSE_HOOK)?;
    transaction.enable_inline(&IO_MANAGER_RESUME_HOOK)?;
    Ok(())
}

fn enable_crt_hooks(transaction: &mut ModificationTransaction) -> anyhow::Result<()> {
    use game_heap::crt::*;

    // Release and size before allocation, as for the GameHeap entries.
    transaction.enable_inline(&FREE_HOOK)?;
    transaction.enable_inline(&MSIZE_HOOK)?;
    transaction.enable_inline(&REALLOC_HOOK_1)?;
    transaction.enable_inline(&REALLOC_HOOK_2)?;
    transaction.enable_inline(&RECALLOC_HOOK_1)?;
    transaction.enable_inline(&RECALLOC_HOOK_2)?;
    transaction.enable_inline(&MALLOC_HOOK_1)?;
    transaction.enable_inline(&MALLOC_HOOK_2)?;
    transaction.enable_inline(&CALLOC_HOOK_1)?;
    transaction.enable_inline(&CALLOC_HOOK_2)?;
    Ok(())
}

fn enable_sheap_hooks(transaction: &mut ModificationTransaction) -> anyhow::Result<()> {
    use scrap_heap::*;

    // The TLS provider is a direct replacement, not a chain. It must become
    // live only after every operation it can return is ready; allocation is
    // last for the same producer-before-consumer reason as gheap.
    transaction.enable_inline(&FREE_HOOK)?;
    transaction.enable_inline(&PURGE_HOOK)?;
    transaction.enable_inline(&INIT_FIX_HOOK)?;
    transaction.enable_inline(&INIT_VAR_HOOK)?;
    transaction.enable_replacement(&GET_THREAD_LOCAL_HOOK)?;
    transaction.enable_inline(&ALLOC_HOOK)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Deferred thread startup
// ---------------------------------------------------------------------------

/// Start background monitoring threads. Must be called outside DllMain
/// (loader lock prevents thread creation).
fn start_deferred_threads(report_hang: gheap::hang::HangReporter) {
    let watchdog = gheap::watchdog::Watchdog::start(report_hang);
    if watchdog.is_running() {
        // Allocator services live for the process lifetime. Dropping the handle
        // would stop and join the thread immediately.
        std::mem::forget(watchdog);
    }
}
