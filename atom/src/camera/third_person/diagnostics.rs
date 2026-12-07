//! Bounded third-person execution and ownership diagnostics.
//!
//! Camera and movement hooks only increment fixed atomics. They never format,
//! allocate, lock, or write a log. MCM's requested diagnostics summary copies
//! these counters later, outside every native callback. Saturation prevents a
//! long session from wrapping a real execution count back to zero.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::native::NativeRejection;

static ENABLED: AtomicBool = AtomicBool::new(false);
static HEADING_CALLS: AtomicU32 = AtomicU32::new(0);
static HEADING_CONSUMED: AtomicU32 = AtomicU32::new(0);
static CAMERA_HEADING_CALLS: AtomicU32 = AtomicU32::new(0);
static CAMERA_HEADING_OVERRIDES: AtomicU32 = AtomicU32::new(0);
static FOLLOW_CALLS: AtomicU32 = AtomicU32::new(0);
static FOLLOW_OFFSETS: AtomicU32 = AtomicU32::new(0);
static NONZERO_FOLLOW_OFFSETS: AtomicU32 = AtomicU32::new(0);
static FOLLOW_COLLISION_SAMPLES: AtomicU32 = AtomicU32::new(0);
static FOLLOW_DISTANCE_DROPS: AtomicU32 = AtomicU32::new(0);
static MAX_COLLISION_CONTRACTION: AtomicU32 = AtomicU32::new(0);
static MAX_RESOLVED_DISTANCE_DROP: AtomicU32 = AtomicU32::new(0);
static MAX_UNEXPLAINED_DISTANCE_DROP: AtomicU32 = AtomicU32::new(0);
static FOLLOW_SAMPLE_VALID: AtomicBool = AtomicBool::new(false);
static FOLLOW_SAMPLE_PLAYER: AtomicU32 = AtomicU32::new(0);
static FOLLOW_SAMPLE_FRAME: AtomicU32 = AtomicU32::new(0);
static FOLLOW_SAMPLE_REQUEST_X: AtomicU32 = AtomicU32::new(0);
static FOLLOW_SAMPLE_REQUEST_Y: AtomicU32 = AtomicU32::new(0);
static FOLLOW_SAMPLE_REQUEST_Z: AtomicU32 = AtomicU32::new(0);
static FOLLOW_SAMPLE_RESOLVED_DISTANCE: AtomicU32 = AtomicU32::new(0);
static MOVEMENT_SCOPE_CALLS: AtomicU32 = AtomicU32::new(0);
static MOVEMENT_SCOPES_ADMITTED: AtomicU32 = AtomicU32::new(0);
static MOVEMENT_CALLS: AtomicU32 = AtomicU32::new(0);
static MOVEMENT_OVERRIDES: AtomicU32 = AtomicU32::new(0);
static PITCH_HOLDS: AtomicU32 = AtomicU32::new(0);
static HEADING_HOLDS: AtomicU32 = AtomicU32::new(0);
static RECENTER_SUPPRESSIONS: AtomicU32 = AtomicU32::new(0);
static RECENTER_STARTS: AtomicU32 = AtomicU32::new(0);
static OWNED_OBSERVATIONS: AtomicU32 = AtomicU32::new(0);
static OBSERVATIONS: [AtomicU32; NativeRejection::COUNT] =
    [const { AtomicU32::new(0) }; NativeRejection::COUNT];
static RELEASES_OWNER: AtomicU32 = AtomicU32::new(0);
static RELEASES_WORLD_GAP: AtomicU32 = AtomicU32::new(0);
static RELEASES_IDENTITY: AtomicU32 = AtomicU32::new(0);
static MAX_RELEASE_DROP: AtomicU32 = AtomicU32::new(0);

/// Why an owned third-person epoch released its outputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReleaseClass {
    /// A genuine visible owner appeared (VATS, menu, TFC, death, external
    /// token, controls takeover). Immediate native handoff is correct.
    OwnerPredicate,
    /// World-validity inputs stayed invalid past the hold budget.
    WorldGapPersisted,
    /// The player pointer or a non-adoptable parent cell changed.
    IdentitySwap,
}

/// Point-in-time copy of third-person runtime-path counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Snapshot {
    pub(super) heading_calls: u32,
    pub(super) heading_consumed: u32,
    pub(super) camera_heading_calls: u32,
    pub(super) camera_heading_overrides: u32,
    pub(super) follow_calls: u32,
    pub(super) follow_offsets: u32,
    pub(super) nonzero_follow_offsets: u32,
    pub(super) follow_collision_samples: u32,
    pub(super) follow_distance_drops: u32,
    pub(super) max_collision_contraction_bits: u32,
    pub(super) max_resolved_distance_drop_bits: u32,
    pub(super) max_unexplained_distance_drop_bits: u32,
    pub(super) movement_scope_calls: u32,
    pub(super) movement_scopes_admitted: u32,
    pub(super) movement_calls: u32,
    pub(super) movement_overrides: u32,
    pub(super) pitch_holds: u32,
    pub(super) heading_holds: u32,
    pub(super) recenter_suppressions: u32,
    pub(super) recenter_starts: u32,
    pub(super) owned_observations: u32,
    pub(super) releases_owner: u32,
    pub(super) releases_world_gap: u32,
    pub(super) releases_identity: u32,
    pub(super) max_release_drop_bits: u32,
    observations: [u32; NativeRejection::COUNT],
}

impl Snapshot {
    pub(super) const fn observations(self, reason: NativeRejection) -> u32 {
        self.observations[reason as usize]
    }
}

pub(super) fn configure(enabled: bool) {
    ENABLED.store(enabled, Ordering::Release);
}

pub(super) fn reset() {
    for counter in stage_counters() {
        counter.store(0, Ordering::Relaxed);
    }
    for counter in &OBSERVATIONS {
        counter.store(0, Ordering::Relaxed);
    }
    FOLLOW_SAMPLE_VALID.store(false, Ordering::Release);
    FOLLOW_SAMPLE_PLAYER.store(0, Ordering::Relaxed);
    FOLLOW_SAMPLE_FRAME.store(0, Ordering::Relaxed);
    FOLLOW_SAMPLE_REQUEST_X.store(0, Ordering::Relaxed);
    FOLLOW_SAMPLE_REQUEST_Y.store(0, Ordering::Relaxed);
    FOLLOW_SAMPLE_REQUEST_Z.store(0, Ordering::Relaxed);
    FOLLOW_SAMPLE_RESOLVED_DISTANCE.store(0, Ordering::Relaxed);
}

pub(super) fn mark_heading(consumed: bool) {
    increment(&HEADING_CALLS);
    if consumed {
        increment(&HEADING_CONSUMED);
    }
}

pub(super) fn mark_camera_heading(overridden: bool) {
    increment(&CAMERA_HEADING_CALLS);
    if overridden {
        increment(&CAMERA_HEADING_OVERRIDES);
    }
}

pub(super) fn mark_follow_call() {
    increment(&FOLLOW_CALLS);
}

pub(super) fn mark_follow_offset(offset: super::Vec3) {
    increment(&FOLLOW_OFFSETS);
    if offset.horizontal_length() > 0.000_1 || offset.z.abs() > 0.000_1 {
        increment(&NONZERO_FOLLOW_OFFSETS);
    }
}

/// Measure the native collision/distance result without changing camera output.
///
/// The largest direct contraction records how far the native predecessor
/// shortened its requested boom. The inter-frame metric subtracts the exact
/// requested-boom movement from a resolved-distance drop, exposing a camera
/// contraction which request motion alone cannot explain. State is retained
/// only for the same player on consecutive input frames.
pub(super) fn mark_follow_collision(
    player: u32,
    requested_boom: super::Vec3,
    resolved_boom: super::Vec3,
) {
    if !ENABLED.load(Ordering::Acquire)
        || player == 0
        || !requested_boom.is_finite()
        || !resolved_boom.is_finite()
    {
        FOLLOW_SAMPLE_VALID.store(false, Ordering::Release);
        return;
    }
    let requested_distance = requested_boom.length();
    let resolved_distance = resolved_boom.length();
    if !requested_distance.is_finite() || !resolved_distance.is_finite() {
        FOLLOW_SAMPLE_VALID.store(false, Ordering::Release);
        return;
    }

    increment(&FOLLOW_COLLISION_SAMPLES);
    record_max(
        &MAX_COLLISION_CONTRACTION,
        (requested_distance - resolved_distance).max(0.0),
    );

    let frame = crate::input::latest_action_header().frame_id();
    if FOLLOW_SAMPLE_VALID.load(Ordering::Acquire)
        && FOLLOW_SAMPLE_PLAYER.load(Ordering::Relaxed) == player
        && frame == FOLLOW_SAMPLE_FRAME.load(Ordering::Relaxed).wrapping_add(1)
    {
        let previous_request = super::Vec3::new(
            f32::from_bits(FOLLOW_SAMPLE_REQUEST_X.load(Ordering::Relaxed)),
            f32::from_bits(FOLLOW_SAMPLE_REQUEST_Y.load(Ordering::Relaxed)),
            f32::from_bits(FOLLOW_SAMPLE_REQUEST_Z.load(Ordering::Relaxed)),
        );
        let previous_resolved =
            f32::from_bits(FOLLOW_SAMPLE_RESOLVED_DISTANCE.load(Ordering::Relaxed));
        if previous_request.is_finite() && previous_resolved.is_finite() {
            let resolved_drop = (previous_resolved - resolved_distance).max(0.0);
            if resolved_drop > 0.0 {
                let requested_change = (requested_boom - previous_request).length();
                if requested_change.is_finite() {
                    increment(&FOLLOW_DISTANCE_DROPS);
                    record_max(&MAX_RESOLVED_DISTANCE_DROP, resolved_drop);
                    record_max(
                        &MAX_UNEXPLAINED_DISTANCE_DROP,
                        (resolved_drop - requested_change).max(0.0),
                    );
                }
            }
        }
    }

    FOLLOW_SAMPLE_VALID.store(false, Ordering::Release);
    FOLLOW_SAMPLE_PLAYER.store(player, Ordering::Relaxed);
    FOLLOW_SAMPLE_FRAME.store(frame, Ordering::Relaxed);
    FOLLOW_SAMPLE_REQUEST_X.store(requested_boom.x.to_bits(), Ordering::Relaxed);
    FOLLOW_SAMPLE_REQUEST_Y.store(requested_boom.y.to_bits(), Ordering::Relaxed);
    FOLLOW_SAMPLE_REQUEST_Z.store(requested_boom.z.to_bits(), Ordering::Relaxed);
    FOLLOW_SAMPLE_RESOLVED_DISTANCE.store(resolved_distance.to_bits(), Ordering::Relaxed);
    FOLLOW_SAMPLE_VALID.store(true, Ordering::Release);
}

pub(super) fn mark_movement_scope(admitted: bool) {
    increment(&MOVEMENT_SCOPE_CALLS);
    if admitted {
        increment(&MOVEMENT_SCOPES_ADMITTED);
    }
}

pub(super) fn mark_movement(applied: bool) {
    increment(&MOVEMENT_CALLS);
    if applied {
        increment(&MOVEMENT_OVERRIDES);
    }
}

pub(super) fn mark_pitch_hold() {
    increment(&PITCH_HOLDS);
}

pub(super) fn mark_heading_hold() {
    increment(&HEADING_HOLDS);
}

pub(super) fn mark_recenter_suppressed() {
    increment(&RECENTER_SUPPRESSIONS);
}

pub(super) fn mark_recenter_started() {
    increment(&RECENTER_STARTS);
}

pub(super) fn mark_observation(reason: NativeRejection, owned: bool) {
    increment(&OBSERVATIONS[reason as usize]);
    if owned {
        increment(&OWNED_OBSERVATIONS);
    }
}

/// Record one owned-epoch release with the axial distance it stopped applying.
///
/// `dropped_units` is the magnitude of the follow offset that was published
/// until this release; it quantifies how far the camera would have stepped
/// had the release dropped the composition instead of a future fix. The
/// register is a max, so zero means no owned epoch ever released with a
/// live spatial composition.
pub(super) fn mark_release(class: ReleaseClass, dropped_units: f32) {
    if !ENABLED.load(Ordering::Acquire) {
        return;
    }
    match class {
        ReleaseClass::OwnerPredicate => increment(&RELEASES_OWNER),
        ReleaseClass::WorldGapPersisted => increment(&RELEASES_WORLD_GAP),
        ReleaseClass::IdentitySwap => increment(&RELEASES_IDENTITY),
    }
    record_max(&MAX_RELEASE_DROP, dropped_units);
}

pub(super) fn snapshot() -> Snapshot {
    Snapshot {
        heading_calls: HEADING_CALLS.load(Ordering::Relaxed),
        heading_consumed: HEADING_CONSUMED.load(Ordering::Relaxed),
        camera_heading_calls: CAMERA_HEADING_CALLS.load(Ordering::Relaxed),
        camera_heading_overrides: CAMERA_HEADING_OVERRIDES.load(Ordering::Relaxed),
        follow_calls: FOLLOW_CALLS.load(Ordering::Relaxed),
        follow_offsets: FOLLOW_OFFSETS.load(Ordering::Relaxed),
        nonzero_follow_offsets: NONZERO_FOLLOW_OFFSETS.load(Ordering::Relaxed),
        follow_collision_samples: FOLLOW_COLLISION_SAMPLES.load(Ordering::Relaxed),
        follow_distance_drops: FOLLOW_DISTANCE_DROPS.load(Ordering::Relaxed),
        max_collision_contraction_bits: MAX_COLLISION_CONTRACTION.load(Ordering::Relaxed),
        max_resolved_distance_drop_bits: MAX_RESOLVED_DISTANCE_DROP.load(Ordering::Relaxed),
        max_unexplained_distance_drop_bits: MAX_UNEXPLAINED_DISTANCE_DROP.load(Ordering::Relaxed),
        movement_scope_calls: MOVEMENT_SCOPE_CALLS.load(Ordering::Relaxed),
        movement_scopes_admitted: MOVEMENT_SCOPES_ADMITTED.load(Ordering::Relaxed),
        movement_calls: MOVEMENT_CALLS.load(Ordering::Relaxed),
        movement_overrides: MOVEMENT_OVERRIDES.load(Ordering::Relaxed),
        pitch_holds: PITCH_HOLDS.load(Ordering::Relaxed),
        heading_holds: HEADING_HOLDS.load(Ordering::Relaxed),
        recenter_suppressions: RECENTER_SUPPRESSIONS.load(Ordering::Relaxed),
        recenter_starts: RECENTER_STARTS.load(Ordering::Relaxed),
        owned_observations: OWNED_OBSERVATIONS.load(Ordering::Relaxed),
        releases_owner: RELEASES_OWNER.load(Ordering::Relaxed),
        releases_world_gap: RELEASES_WORLD_GAP.load(Ordering::Relaxed),
        releases_identity: RELEASES_IDENTITY.load(Ordering::Relaxed),
        max_release_drop_bits: MAX_RELEASE_DROP.load(Ordering::Relaxed),
        observations: load_observations(),
    }
}

fn increment(counter: &AtomicU32) {
    if !ENABLED.load(Ordering::Acquire) {
        return;
    }
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}

fn record_max(target: &AtomicU32, candidate: f32) {
    if !candidate.is_finite() || candidate <= 0.0 {
        return;
    }
    let _ = target.try_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
        (candidate > f32::from_bits(bits)).then_some(candidate.to_bits())
    });
}

fn stage_counters() -> [&'static AtomicU32; 24] {
    [
        &HEADING_CALLS,
        &HEADING_CONSUMED,
        &CAMERA_HEADING_CALLS,
        &CAMERA_HEADING_OVERRIDES,
        &FOLLOW_CALLS,
        &FOLLOW_OFFSETS,
        &NONZERO_FOLLOW_OFFSETS,
        &FOLLOW_COLLISION_SAMPLES,
        &FOLLOW_DISTANCE_DROPS,
        &MAX_COLLISION_CONTRACTION,
        &MAX_RESOLVED_DISTANCE_DROP,
        &MAX_UNEXPLAINED_DISTANCE_DROP,
        &MOVEMENT_SCOPE_CALLS,
        &MOVEMENT_SCOPES_ADMITTED,
        &MOVEMENT_CALLS,
        &MOVEMENT_OVERRIDES,
        &PITCH_HOLDS,
        &HEADING_HOLDS,
        &RECENTER_SUPPRESSIONS,
        &RECENTER_STARTS,
        &OWNED_OBSERVATIONS,
        &RELEASES_OWNER,
        &RELEASES_WORLD_GAP,
        &RELEASES_IDENTITY,
    ]
}

fn load_observations() -> [u32; NativeRejection::COUNT] {
    let mut values = [0; NativeRejection::COUNT];
    for (value, counter) in values.iter_mut().zip(&OBSERVATIONS) {
        *value = counter.load(Ordering::Relaxed);
    }
    values
}

/// Write a requested third-person path summary outside native callbacks.
pub(crate) fn log_diagnostics_summary() {
    let snapshot = snapshot();
    let runtime = super::RUNTIME.with_mut(|state| {
        (
            state.ownership.state(),
            state.ownership.epoch(),
            state.last_frame_id,
        )
    });
    log::info!("[CAMERA_TELEMETRY] Requested third-person path summary");
    log::info!(
        "[CAMERA_TELEMETRY] Third-person look: delta_calls={}, consumed={}, camera_heading_calls={}, overridden={}",
        snapshot.heading_calls,
        snapshot.heading_consumed,
        snapshot.camera_heading_calls,
        snapshot.camera_heading_overrides,
    );
    log::info!(
        "[CAMERA_TELEMETRY] Third-person follow: calls={}, admitted={}, nonzero_offsets={}",
        snapshot.follow_calls,
        snapshot.follow_offsets,
        snapshot.nonzero_follow_offsets,
    );
    log::info!(
        "[CAMERA_TELEMETRY] Native camera collision: samples={}, distance_drops={}, max_contraction={:.3}, max_frame_drop={:.3}, max_unexplained_drop={:.3}",
        snapshot.follow_collision_samples,
        snapshot.follow_distance_drops,
        f32::from_bits(snapshot.max_collision_contraction_bits),
        f32::from_bits(snapshot.max_resolved_distance_drop_bits),
        f32::from_bits(snapshot.max_unexplained_distance_drop_bits),
    );
    log::info!(
        "[CAMERA_TELEMETRY] Third-person movement: scope_calls={}, admitted_scopes={}, wrapper_calls={}, overridden={}",
        snapshot.movement_scope_calls,
        snapshot.movement_scopes_admitted,
        snapshot.movement_calls,
        snapshot.movement_overrides,
    );
    log::info!(
        "[CAMERA_TELEMETRY] Third-person stability: transient_heading_holds={}, internal_pitch_holds={}, vertical_recenter_suppressions={}, recenter_starts={}",
        snapshot.heading_holds,
        snapshot.pitch_holds,
        snapshot.recenter_suppressions,
        snapshot.recenter_starts,
    );
    log::info!(
        "[CAMERA_TELEMETRY] Third-person releases: owner={}, world_gap_persisted={}, identity_swap={}, max_dropped_follow={:.3}",
        snapshot.releases_owner,
        snapshot.releases_world_gap,
        snapshot.releases_identity,
        f32::from_bits(snapshot.max_release_drop_bits),
    );
    if let Some((state, epoch, frame_id)) = runtime {
        log::info!(
            "[CAMERA_TELEMETRY] Third-person owner: state={state:?}, epoch={epoch}, frame_id={frame_id}, owned_observations={}",
            snapshot.owned_observations,
        );
    } else {
        log::info!(
            "[CAMERA_TELEMETRY] Third-person owner: state snapshot busy, owned_observations={}",
            snapshot.owned_observations,
        );
    }
    log::info!(
        "[CAMERA_TELEMETRY] Third-person native state accepted: {}",
        snapshot.observations(NativeRejection::Accepted),
    );
    for reason in NativeRejection::ALL {
        if reason == NativeRejection::Accepted {
            continue;
        }
        let count = snapshot.observations(reason);
        if count != 0 {
            log::info!(
                "[CAMERA_TELEMETRY] Third-person rejected by {}: {}",
                reason.label(),
                count,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{NativeRejection, configure, mark_observation, reset, snapshot};

    #[test]
    fn collection_is_inert_when_disabled_and_bounded_when_enabled() {
        configure(false);
        reset();
        mark_observation(NativeRejection::Perspective, false);
        assert_eq!(snapshot().observations(NativeRejection::Perspective), 0);

        configure(true);
        mark_observation(NativeRejection::Perspective, false);
        assert_eq!(snapshot().observations(NativeRejection::Perspective), 1);
        configure(false);
    }
}
