//! Heap replacer module for Fallout New Vegas.
//!
//! Replaces the game's heap and scrap heap allocators. The user-facing
//! `memory.allocator` config controls whether this module is disabled (0),
//! runs scrap_heap only (1), or replaces the GameHeap and CRT allocators with
//! gheap (2) or mimalloc (3), each together with scrap_heap. Modes 2 and 3
//! share the native entry routing in `game_heap`.

pub(crate) mod allocation_state;
#[cfg(test)]
mod backend_benchmark;
mod game_heap;
pub mod gheap;
pub mod heap_validate;
mod install;
mod manifest;
pub(crate) mod mem_report;
pub mod mem_stats;
mod mimalloc;
mod mimalloc_heap;
mod mode;
pub mod scrap_heap;

pub(crate) use install::install_gheap_and_sheap_hooks;

/// Dashboard evidence for allocator switches. The allocator mode itself is
/// reported separately as the active and requested mode.
pub(crate) static PROBES: &[crate::mods::feature_probe::Probe] =
    &[crate::mods::feature_probe::Probe {
        key: "memory.gheap_periodic_pdd_purge",
        configured: |config| config.memory.gheap_periodic_pdd_purge,
        evidence: gheap::hooks::periodic_purge_evidence,
    }];
pub use install::{
    initialize_gheap_runtime, initialize_sheap_runtime, install_sheap_hooks, prepare_gheap_hooks,
    prepare_sheap_hooks,
};
pub(crate) use install::{
    initialize_mimalloc_heap_runtime, install_mimalloc_and_sheap_hooks, prepare_mimalloc_hooks,
};
pub use manifest::{AllocatorPatchPlan, preflight};
pub use mimalloc::initialize_mimalloc;
pub(crate) use mode::set_active_mode;
pub use mode::{AllocatorMode, current_mode, decide_mode, requested_mode};

use libc::c_void;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TaskPoolState {
    Unknown,
    Live,
    Free,
}

pub(crate) use gheap::pool::PoolTaskPinResult as TaskPoolPinResult;

#[derive(Clone, Copy, Debug)]
pub(crate) struct TaskCellInfo {
    pub pool_index: u16,
    pub item_size: u32,
    pub cell_index: usize,
}

pub(crate) fn task_pool_state(task: *const c_void) -> TaskPoolState {
    if current_mode() != Some(AllocatorMode::GheapAndScrapHeap) {
        return TaskPoolState::Unknown;
    }
    let Some(info) = gheap::pool::ptr_info(task) else {
        return TaskPoolState::Unknown;
    };
    if !info.committed || !info.issued || info.offset != 0 {
        return TaskPoolState::Unknown;
    }
    if info.is_free {
        TaskPoolState::Free
    } else {
        TaskPoolState::Live
    }
}

pub(crate) fn pin_task_refcount(task: *mut c_void) -> TaskPoolPinResult {
    if current_mode() != Some(AllocatorMode::GheapAndScrapHeap) {
        return TaskPoolPinResult::NotOwned;
    }
    gheap::pool::pin_task_refcount(task)
}

pub(crate) fn tombstone_free_task(
    task: *mut c_void,
    vtable: usize,
    refcount: i32,
) -> Option<TaskCellInfo> {
    if current_mode() != Some(AllocatorMode::GheapAndScrapHeap) {
        return None;
    }
    let info = gheap::pool::tombstone_free_cell(task, vtable, refcount)?;
    Some(TaskCellInfo {
        pool_index: info.pool_index,
        item_size: info.item_size,
        cell_index: info.cell_index,
    })
}
