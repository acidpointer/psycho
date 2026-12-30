//! Main-loop hang telemetry.
//!
//! This does not change game behavior. Hot hooks only write atomics; the
//! watchdog thread turns stale heartbeats into diagnostics.

use std::{
    fmt::Arguments,
    sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use crate::mods::diagnostics;
use libpsycho::os::windows::guarded_memory::read_current_process_memory;

use super::engine::{
    addr,
    globals::{self, PddQueue},
};
use super::game_guard;

const STALE_MAIN_MS: u32 = 10_000;
const STALE_REPORT_MS: u32 = 10_000;

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Site {
    Phase7Enter = 1,
    Phase7Exit = 4,
    Phase10Enter = 5,
    PostSwapReturned = 6,
    Phase10Exit = 8,
    PostThreads = 9,
    PostThreadsReturned = 10,
}

static LAST_MAIN_TICK_MS: AtomicU32 = AtomicU32::new(0);
static LAST_MAIN_SITE: AtomicUsize = AtomicUsize::new(0);
static LAST_MAIN_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static MAIN_HEARTBEATS: AtomicU64 = AtomicU64::new(0);
static PHASE7_FRAMES: AtomicU64 = AtomicU64::new(0);
static PHASE10_FRAMES: AtomicU64 = AtomicU64::new(0);

static AI_START_CALLS: AtomicU64 = AtomicU64::new(0);
static AI_JOIN_CALLS: AtomicU64 = AtomicU64::new(0);
static LAST_STALE_REPORT_MS: AtomicU32 = AtomicU32::new(0);

const IO_DRAIN_COMPLETE_ADDR: usize = 0x011AF70C;
const IO_COMPLETION_ACTIVE_ADDR: usize = 0x01202DD8;

struct ModelLoaderSnapshot {
    manager: usize,
    state: u32,
    active: u32,
    accepted_total: u32,
    dequeue_owner: u32,
    paused_workers: u32,
    pause_depth: u32,
    counts: [u32; 24],
    completed_queues: usize,
    external_count: usize,
    completion_gate: usize,
    progress_callback: usize,
    drain_complete: u8,
    completion_active: u8,
}

/// Refine the last heartbeat without taking a clock or advancing the frame.
#[inline]
pub(super) fn mark_main_site(site: Site) {
    LAST_MAIN_SITE.store(site as usize, Ordering::Release);
}

#[inline]
pub fn mark_main(site: Site) {
    let now = libpsycho::os::windows::winapi::get_tick_count();
    let mut tid = LAST_MAIN_THREAD_ID.load(Ordering::Relaxed);
    if tid == 0 {
        tid = libpsycho::os::windows::winapi::get_current_thread_id();
        LAST_MAIN_THREAD_ID.store(tid, Ordering::Release);
    }
    LAST_MAIN_TICK_MS.store(now, Ordering::Release);
    LAST_MAIN_SITE.store(site as usize, Ordering::Release);
    MAIN_HEARTBEATS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn phase7_enter() {
    PHASE7_FRAMES.fetch_add(1, Ordering::Relaxed);
    mark_main(Site::Phase7Enter);
}

#[inline]
pub fn phase10_enter() {
    PHASE10_FRAMES.fetch_add(1, Ordering::Relaxed);
    mark_main(Site::Phase10Enter);
}

#[inline]
pub fn ai_start_enter() {
    AI_START_CALLS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn ai_join_enter() {
    AI_JOIN_CALLS.fetch_add(1, Ordering::Relaxed);
}

/// Formats the engine diagnostics once the watchdog detects a stale heartbeat.
pub(crate) type HangReporter = fn(now: u32, main_age: u32);

// Replay the stale heartbeat from the transition report in the isolated
// native pause fixture without delaying a real worker for 17 seconds.
#[cfg(test)]
pub(super) fn replay_stale_frame() {
    let now = libpsycho::os::windows::winapi::get_tick_count();
    LAST_MAIN_TICK_MS.store(now.wrapping_sub(17_370), Ordering::Release);
    mark_main_site(Site::PostThreadsReturned);
}

pub(crate) fn log_if_main_stale(report: HangReporter) {
    let now = libpsycho::os::windows::winapi::get_tick_count();
    let last_main = LAST_MAIN_TICK_MS.load(Ordering::Acquire);
    if last_main == 0 {
        return;
    }

    let main_age = now.wrapping_sub(last_main);
    if main_age < STALE_MAIN_MS {
        return;
    }

    let last_report = LAST_STALE_REPORT_MS.load(Ordering::Acquire);
    if last_report != 0 && now.wrapping_sub(last_report) < STALE_REPORT_MS {
        return;
    }
    LAST_STALE_REPORT_MS.store(now, Ordering::Release);

    report(now, main_age);
}

/// Emit allocator and engine telemetry for the reported heartbeat.
pub(crate) fn log_stale_snapshot(main_age: u32, display: Arguments<'_>, io: Arguments<'_>) {
    let load = diagnostics::load_snapshot();
    let (pause, resume, requested) = game_guard::io_snapshot();
    let loading = globals::is_loading();
    game_guard::report_stall();

    log::warn!(
        "[HANG] main-loop heartbeat stale: age={}ms main_site={} main_seq={} main_tid={} phase7={} phase10={} load_seq={} load_depth={} load_site={} load_tid={} ai_start={} ai_join={} io_pause={} io_resume={} ai_active={} io_pause_requested={} loading={} heap_trigger={} pddq={}/{}/{}/{}/{} {} {}",
        main_age,
        site_name(LAST_MAIN_SITE.load(Ordering::Acquire)),
        MAIN_HEARTBEATS.load(Ordering::Relaxed),
        LAST_MAIN_THREAD_ID.load(Ordering::Acquire),
        PHASE7_FRAMES.load(Ordering::Relaxed),
        PHASE10_FRAMES.load(Ordering::Relaxed),
        load.sequence,
        load.depth,
        load.site,
        load.thread_id,
        AI_START_CALLS.load(Ordering::Relaxed),
        AI_JOIN_CALLS.load(Ordering::Relaxed),
        pause,
        resume,
        game_guard::is_ai_active(),
        requested,
        loading,
        globals::heap_compact_trigger_value(),
        globals::pdd_queue_count(PddQueue::NiNode),
        globals::pdd_queue_count(PddQueue::Form),
        globals::pdd_queue_count(PddQueue::Generic),
        globals::pdd_queue_count(PddQueue::Anim),
        globals::pdd_queue_count(PddQueue::Texture),
        io,
        display,
    );

    // IO completion also runs in ordinary frames with both loading flags
    // clear. The stale heartbeat already limits the cost of these copies.
    if let Some(model) = model_loader_snapshot() {
        log::warn!(
            "[HANG_LOAD] manager=0x{:08X} state={} active={} accepted_total={} counts={:?} completed_queues=0x{:08X} external_count=0x{:08X} completion_gate=0x{:08X} progress=0x{:08X} drain_complete={} completion_active={} dequeue_tid={} paused_workers={} pause_depth={}",
            model.manager,
            model.state,
            model.active,
            model.accepted_total,
            model.counts,
            model.completed_queues,
            model.external_count,
            model.completion_gate,
            model.progress_callback,
            model.drain_complete,
            model.completion_active,
            model.dequeue_owner,
            model.paused_workers,
            model.pause_depth,
        );
    }
}

// The watchdog cannot pin a manager or its bucket array. Copy each range
// behind the process reader and discard incomplete or replaced snapshots.
// These fields are observations only and need not be from the same instant.
fn model_loader_snapshot() -> Option<ModelLoaderSnapshot> {
    let singleton = || {
        let mut bytes = [0; 4];
        read_current_process_memory(globals::io_address(addr::IO_MANAGER_SINGLETON), &mut bytes)
            .ok()?;
        Some(usize::from_le_bytes(bytes))
    };
    let manager = singleton()?;
    let mut header = [0; 0x84];
    read_current_process_memory(manager, &mut header).ok()?;
    let words = header.as_chunks::<4>().0;
    let field = |offset: usize| u32::from_le_bytes(words[offset / 4]);
    let mut buckets = [0; 24 * 4];
    read_current_process_memory(field(0x54) as usize, &mut buckets).ok()?;
    if singleton()? != manager {
        return None;
    }

    Some(ModelLoaderSnapshot {
        manager,
        active: field(0x18),
        dequeue_owner: field(addr::IO_DEQUEUE_LOCK_OFFSET),
        paused_workers: field(addr::IO_PAUSED_WORKERS),
        pause_depth: field(addr::IO_PAUSE_DEPTH),
        accepted_total: field(0x58),
        completed_queues: field(0x64) as usize,
        state: field(0x68),
        external_count: field(0x6C) as usize,
        completion_gate: field(0x74) as usize,
        progress_callback: field(0x78) as usize,
        drain_complete: unsafe {
            (globals::io_address(IO_DRAIN_COMPLETE_ADDR) as *const u8).read_volatile()
        },
        completion_active: unsafe {
            (globals::io_address(IO_COMPLETION_ACTIVE_ADDR) as *const u8).read_volatile()
        },
        counts: std::array::from_fn(|i| u32::from_le_bytes(buckets.as_chunks::<4>().0[i])),
    })
}

fn site_name(site: usize) -> &'static str {
    match site {
        x if x == Site::Phase7Enter as usize => "phase7-enter",
        x if x == Site::Phase7Exit as usize => "phase7-exit",
        x if x == Site::Phase10Enter as usize => "phase10-enter",
        x if x == Site::PostSwapReturned as usize => "post-swap-returned",
        x if x == Site::PostThreads as usize => "post-threads-enter",
        x if x == Site::PostThreadsReturned as usize => "post-threads-returned",
        x if x == Site::Phase10Exit as usize => "phase10-exit",
        _ => "none",
    }
}
