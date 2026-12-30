//! Correlate exceptional gheap recovery with audio interruptions. Only the
//! watchdog formats messages. Each slot retains the latest completed sample
//! between polls, so repeated failures cannot flood the logger or block a
//! recovering thread. Samples never control allocation or playback.

use std::sync::atomic::{AtomicU64, Ordering};

use libpsycho::os::windows::{guarded_memory::read_local_memory, winapi::get_tick_count};

use super::addr;
use crate::mods::heap_replacer::{AllocatorMode, current_mode};

static NATIVE_STAGES: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];
static MAIN_RETRY: AtomicU64 = AtomicU64::new(0);
static AUDIO_RETRY: AtomicU64 = AtomicU64::new(0);
static PRESSURE: AtomicU64 = AtomicU64::new(0);

// Read only the static image fields. Never initialize an audio singleton or
// follow a live handle during recovery. The radio byte can change independently.
fn radio_state() -> u8 {
    let mut value = [0];
    // Reserve zero for an empty sample even if the clock wraps at entry.
    if read_local_memory(addr::RADIO_ENABLED, &mut value).is_ok() && value[0] <= 1 {
        value[0] + 1
    } else {
        u8::MAX
    }
}

/// A cold recovery interval. Abandoned attempts leave no partial record.
pub(in super::super) struct Sample {
    slot: &'static AtomicU64,
    start: u32,
    radio: u8,
}

impl Sample {
    fn begin(slot: &'static AtomicU64) -> Self {
        Self {
            slot,
            start: get_tick_count(),
            radio: radio_state(),
        }
    }

    /// Publish both endpoints together. Durations saturate after 65,535 ms.
    pub(in super::super) fn finish(self) {
        // Publish one coherent observation without synchronizing with any
        // other engine state. Reserve zero for empty, including at tick wrap.
        let elapsed = get_tick_count().wrapping_sub(self.start);
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&self.start.to_le_bytes());
        bytes[4..6].copy_from_slice(&u16::try_from(elapsed).unwrap_or(u16::MAX).to_le_bytes());
        bytes[6] = self.radio;
        bytes[7] = radio_state();
        self.slot
            .store(u64::from_le_bytes(bytes), Ordering::Relaxed);
    }
}

/// Track an engine-requested stage separately from an allocator retry.
pub(in super::super) fn native_stage(stage: i32) -> Option<Sample> {
    let slot = NATIVE_STAGES.get(usize::try_from(stage).ok()?)?;
    (current_mode() == Some(AllocatorMode::GheapAndScrapHeap)).then(|| Sample::begin(slot))
}

/// Include all retries and repeated native stages in one measurement.
pub(in super::super) fn main_retry() -> Option<Sample> {
    (current_mode() == Some(AllocatorMode::GheapAndScrapHeap)).then(|| Sample::begin(&MAIN_RETRY))
}

/// Include admission time but avoid reading radio state on refused frames.
pub(in super::super) fn pressure_cleanup(start: u32) -> Sample {
    Sample {
        slot: &PRESSURE,
        start,
        radio: radio_state(),
    }
}

/// Measure only final allocation recovery on the recorded audio worker.
pub(in super::super) fn audio_retry(thread: u32) -> Option<Sample> {
    // StartAudioThread copies the CreateThread ID into the process-lifetime
    // BSAudioManager at +0x138. A match is diagnostic only (IDs can be reused).
    let mut id = [0; 4];
    (current_mode() == Some(AllocatorMode::GheapAndScrapHeap)
        && read_local_memory(addr::AUDIO_UPDATE_THREAD_ID, &mut id).is_ok()
        && u32::from_le_bytes(id) == thread)
        .then(|| Sample::begin(&AUDIO_RETRY))
}

/// Drain the last observation per cause at the existing watchdog cadence.
pub(in super::super) fn report_recoveries() {
    for (stage, slot) in NATIVE_STAGES.iter().enumerate() {
        report(slot, format_args!("native-stage stage={stage}"));
    }
    report(&MAIN_RETRY, "main-allocation");
    report(&AUDIO_RETRY, "audio-worker-retry stage=8");
    report(&PRESSURE, "vas-pressure");
}

fn report(slot: &AtomicU64, reason: impl std::fmt::Display) {
    let sample = slot.swap(0, Ordering::Relaxed);
    if sample == 0 {
        return;
    }
    let [a, b, c, d, lo, hi, before, after] = sample.to_le_bytes();
    let start = u32::from_le_bytes([a, b, c, d]);
    let elapsed = u16::from_le_bytes([lo, hi]);
    let state = |value| match value {
        1 => "off",
        2 => "on",
        _ => "unknown",
    };
    log::info!(
        "[MEMORY] Recovery reason={reason} started_ms_ago={} elapsed_ms={elapsed}{} radio={}->{}",
        get_tick_count().wrapping_sub(start),
        if elapsed == u16::MAX { "+" } else { "" },
        state(before),
        state(after),
    );
}
