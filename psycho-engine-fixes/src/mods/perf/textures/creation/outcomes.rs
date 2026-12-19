//! Outcome accounting and the status line of out-of-lock texture creation.
//!
//! Every redirected creation request ends in exactly one `Outcome`: it ran in
//! parallel, reran an aborted claim, received another thread's result, or took
//! the native locked path for one named reason. `Event`s count steps inside a
//! request (aborts and waits) and are not requests themselves.
//!
//! The status line is written at the first request, at the 64th, and at every
//! power of two from 1024, so a session logs a handful of lines that show
//! whether creation runs in parallel and, if not, which check sent it to the
//! native path. Recording is one relaxed atomic increment; only the milestone
//! request formats a line.

use std::sync::atomic::{AtomicU64, Ordering};

use super::native::CallSite;

/// How one creation request finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// The fast path completed out of lock on this thread.
    Parallel,
    /// This thread reran an aborted claim under the lock.
    Rerun,
    /// Another thread published renderer data first.
    Published,
    /// Another lock holder reran this thread's aborted claim, publishing
    /// nothing.
    RerunElsewhere,
    /// Native: no renderer, so no source-data lock to release.
    NoLock,
    // Native fallback, split by caller and the failing lock field.
    SourceOwner,
    PrepareOwner,
    PrecacheOwner,
    SourceDepth,
    PrepareDepth,
    PrecacheDepth,
    /// Native: the lock is held recursively and cannot be released.
    Recursive,
    /// Native: another thread's claim on this texture already ran.
    AfterWait,
    /// Native: same-texture creation nested inside this thread's own claim.
    Nested,
    /// Native: every claim slot is in use.
    TableFull,
    /// Native, not eligible: Create's global fast-path byte is zero.
    FastPathOff,
    /// Native, not eligible: persistent source renderer data (`+0x38`).
    PersistentData,
    /// Native, not eligible: source pixel data (`+0x3C`).
    PixelData,
    /// Native, not eligible: load-direct hint (`+0x41`) is zero.
    NoDirectHint,
    /// Native, not eligible: cube map.
    CubeMap,
}

impl Outcome {
    /// A matching owner with nonpositive recursion is still ineligible.
    pub(super) fn lock_rejection(site: CallSite, owner_matches: bool) -> Self {
        match (site, owner_matches) {
            (CallSite::CreateSourceTexture, false) => Self::SourceOwner,
            (CallSite::Prepare, false) => Self::PrepareOwner,
            (CallSite::Precache, false) => Self::PrecacheOwner,
            (CallSite::CreateSourceTexture, true) => Self::SourceDepth,
            (CallSite::Prepare, true) => Self::PrepareDepth,
            (CallSite::Precache, true) => Self::PrecacheDepth,
        }
    }
}

/// A step inside one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    /// The claim gate found `+0x38`/`+0x3C` set out of lock and aborted.
    GateAbort,
    /// The fast path failed and aborted at the converter entry.
    ConverterAbort,
    /// The lock was released to wait for another thread's claim.
    Wait,
    /// A recursive lock holder waited for another thread's claim.
    NestedWait,
}

const OUTCOMES: [(Outcome, &str); 20] = [
    (Outcome::Parallel, "parallel"),
    (Outcome::Rerun, "rerun"),
    (Outcome::Published, "published"),
    (Outcome::RerunElsewhere, "rerun_elsewhere"),
    (Outcome::NoLock, "no_lock"),
    (Outcome::SourceOwner, "source_owner_mismatch"),
    (Outcome::PrepareOwner, "prepare_owner_mismatch"),
    (Outcome::PrecacheOwner, "precache_owner_mismatch"),
    (Outcome::SourceDepth, "source_invalid_depth"),
    (Outcome::PrepareDepth, "prepare_invalid_depth"),
    (Outcome::PrecacheDepth, "precache_invalid_depth"),
    (Outcome::Recursive, "recursive"),
    (Outcome::AfterWait, "after_wait"),
    (Outcome::Nested, "nested"),
    (Outcome::TableFull, "table_full"),
    (Outcome::FastPathOff, "fast_path_off"),
    (Outcome::PersistentData, "persistent_data"),
    (Outcome::PixelData, "pixel_data"),
    (Outcome::NoDirectHint, "no_direct_hint"),
    (Outcome::CubeMap, "cube_map"),
];

const EVENTS: [(Event, &str); 4] = [
    (Event::GateAbort, "gate_aborts"),
    (Event::ConverterAbort, "converter_aborts"),
    (Event::Wait, "waits"),
    (Event::NestedWait, "nested_waits"),
];

// `record` and `observe` index the count arrays by discriminant; the build
// fails if a table entry is out of declaration order.
const _: () = {
    let mut index = 0;
    while index < OUTCOMES.len() {
        assert!(OUTCOMES[index].0 as usize == index);
        index += 1;
    }
    let mut index = 0;
    while index < EVENTS.len() {
        assert!(EVENTS[index].0 as usize == index);
        index += 1;
    }
};

static OUTCOME_COUNTS: [AtomicU64; OUTCOMES.len()] = [const { AtomicU64::new(0) }; OUTCOMES.len()];
static EVENT_COUNTS: [AtomicU64; EVENTS.len()] = [const { AtomicU64::new(0) }; EVENTS.len()];
static REQUESTS: AtomicU64 = AtomicU64::new(0);

/// Count a finished request; write the status line at a milestone.
pub(super) fn record(outcome: Outcome) {
    OUTCOME_COUNTS[outcome as usize].fetch_add(1, Ordering::Relaxed);
    let requests = REQUESTS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if is_milestone(requests) {
        log::info!("[TEXTURE_CREATION] {}", status_line(requests));
    }
}

/// Count a step inside a request. Returns the event's new total.
pub(super) fn observe(event: Event) -> u64 {
    EVENT_COUNTS[event as usize]
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1)
}

fn is_milestone(requests: u64) -> bool {
    requests == 1 || requests == 64 || (requests >= 1024 && requests.is_power_of_two())
}

/// `requests=N parallel=..`, then every non-zero native reason and event.
/// The first four outcomes are always shown so a zero is visible.
fn status_line(requests: u64) -> String {
    let mut line = format!("requests={requests}");
    let outcomes = OUTCOMES
        .iter()
        .zip(&OUTCOME_COUNTS)
        .enumerate()
        .map(|(index, ((_, name), count))| (index < 4, *name, count));
    let events = EVENTS
        .iter()
        .zip(&EVENT_COUNTS)
        .map(|((_, name), count)| (false, *name, count));
    let mut rejected = 0u64;
    for (index, (always, name, count)) in outcomes.chain(events).enumerate() {
        let value = count.load(Ordering::Relaxed);
        if (Outcome::SourceOwner as usize..=Outcome::PrecacheDepth as usize).contains(&index) {
            rejected = rejected.saturating_add(value);
        }
        if always || value != 0 {
            line.push_str(&format!(" {name}={value}"));
        }
    }
    if rejected > 0 {
        line.push_str(&format!(" not_owner={rejected}"));
    }
    line
}

/// Texture creations routed through the out-of-lock path this session.
pub(super) fn requests() -> u64 {
    REQUESTS.load(Ordering::Relaxed)
}
