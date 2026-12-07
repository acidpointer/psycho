use core::ffi::c_void;

use super::{
    OwnershipInput, OwnershipState, RuntimeState, ThirdPersonConfig, Vec3, camera_motion_to_world,
    native, recenter_horizon_weight,
};

fn frame(frame_id: u32, pivot: Vec3, heading: f32, dt: f32) -> native::NativeFrame {
    native::NativeFrame {
        frame_id,
        player: 0x10_0000usize as *mut c_void,
        mover: 0x20_0000usize as *mut c_void,
        cell: 0x30_0000usize as *mut c_void,
        pivot,
        actor_yaw: 0.0,
        camera_heading: heading,
        camera_heading_offset: 0.0,
        pitch: 0.25,
        delta_seconds: dt,
        stable_third_person: true,
        world_ready: true,
        world_valid: true,
        native_owner: false,
        hard_valid: true,
        rejection: native::NativeRejection::Accepted,
        weapon_out: false,
        combat_intent: false,
    }
}

fn own_explore(state: &mut RuntimeState) {
    let input = OwnershipInput::new(true, true, false, true, false, 3);
    state.ownership.advance(input);
    state.ownership.advance(input);
    assert_eq!(state.ownership.state(), OwnershipState::Explore);
}

#[test]
fn camera_temporal_state_advances_once_per_input_frame() {
    let config = ThirdPersonConfig::from_ini(
        "[Camera]\n\
         bFollowCamera=1\n\
         fFollowSpeed=7.5\n\
         fSoftZone=0\n\
         fLookAhead=0\n\
         bAutoCenter=1\n\
         fCenterDelay=0\n\
         fCenterSpeed=120\n\
         [Movement]\n\
         b360Movement=1\n",
    )
    .expect("valid camera configuration");
    let mut state = RuntimeState::new();
    own_explore(&mut state);
    state.follow.reset(Vec3::default());
    state.view_yaw = -1.0;
    state.movement_input_heading = Some(0.0);
    state.last_movement_heading = 1.0;
    state.last_movement_magnitude = 1.0;

    let input = frame(7, Vec3::new(0.0, 24.0, 0.0), -2.0, 1.0 / 60.0);
    state.advance_camera_temporal(input, config, true, true, false);
    let first_heading = state.view_yaw;
    let first_follow = state.follow.position();
    assert!(first_heading > -1.0, "recenter must precede publication");
    assert!(first_follow.y > 0.0 && first_follow.y < 24.0);

    state.advance_camera_temporal(input, config, true, true, false);
    assert_eq!(state.view_yaw, first_heading);
    assert_eq!(state.follow.position(), first_follow);
}

#[test]
fn follow_only_refreshes_native_heading_each_frame() {
    let config = ThirdPersonConfig::from_ini("[Camera]\nbFollowCamera=1\n")
        .expect("valid follow-only configuration");
    let mut state = RuntimeState::new();
    own_explore(&mut state);
    state.follow.reset(Vec3::default());
    state.view_yaw = -1.0;

    state.advance_camera_temporal(
        frame(9, Vec3::default(), 0.75, 1.0 / 60.0),
        config,
        true,
        false,
        false,
    );
    assert_eq!(state.view_yaw, 0.75);
}

#[test]
fn skyward_views_disable_movement_recentering_smoothly() {
    assert_eq!(recenter_horizon_weight(0.0), 1.0);
    assert_eq!(recenter_horizon_weight(70.0_f32.to_radians()), 1.0);
    let midpoint = recenter_horizon_weight(76.0_f32.to_radians());
    assert!((midpoint - 0.5).abs() < 0.000_01);
    assert_eq!(recenter_horizon_weight(82.0_f32.to_radians()), 0.0);
    assert_eq!(recenter_horizon_weight(89.0_f32.to_radians()), 0.0);
    assert_eq!(recenter_horizon_weight(f32::NAN), 0.0);
}

#[test]
fn local_motion_uses_camera_right_forward_and_world_up() {
    let local = Vec3::new(1.0, 2.0, 3.0);
    assert_eq!(camera_motion_to_world(local, 0.0), Some(local));
    let quarter_turn =
        camera_motion_to_world(local, core::f32::consts::FRAC_PI_2).expect("finite camera basis");
    assert!((quarter_turn.x - 2.0).abs() < 0.000_01);
    assert!((quarter_turn.y + 1.0).abs() < 0.000_01);
    assert_eq!(quarter_turn.z, 3.0);

    assert!(camera_motion_to_world(local, f32::NAN).is_none());
}

#[test]
fn short_world_gaps_hold_the_owned_epoch_and_persisted_gaps_release() {
    let mut guard = super::WorldGapGuard::new();
    let step = super::ownership::WORLD_GAP_RELEASE_SECONDS / 4.0;

    // Isolated invalid frames hold; any valid frame clears the budget.
    for _ in 0..3 {
        assert_eq!(
            guard.advance(true, false, false, step),
            super::WorldGapDecision::Hold
        );
    }
    assert_eq!(
        guard.advance(true, false, true, step),
        super::WorldGapDecision::Clear
    );
    // The cleared budget must not carry toward a later release.
    for _ in 0..3 {
        assert_eq!(
            guard.advance(true, false, false, step),
            super::WorldGapDecision::Hold
        );
    }
    assert_eq!(
        guard.advance(true, false, false, step * 2.0),
        super::WorldGapDecision::ReleasePersisted
    );
}

#[test]
fn world_gap_holds_are_frame_partition_invariant_and_owner_scoped() {
    let mut single = super::WorldGapGuard::new();
    let split = super::WorldGapGuard::new();
    let mut split = split;
    let total = super::ownership::WORLD_GAP_RELEASE_SECONDS - 0.05;

    assert_eq!(
        single.advance(true, false, false, total),
        super::WorldGapDecision::Hold
    );
    let half = total / 2.0;
    assert_eq!(
        split.advance(true, false, false, half),
        super::WorldGapDecision::Hold
    );
    // A zero interval contributes no time: refresh passes zero for native
    // callers that share an already-counted input frame.
    assert_eq!(
        split.advance(true, false, false, 0.0),
        super::WorldGapDecision::Hold
    );
    assert_eq!(
        split.advance(true, false, false, half),
        super::WorldGapDecision::Hold
    );
    // Crossing the budget releases exactly once the sum reaches it.
    assert_eq!(
        split.advance(true, false, false, 0.06),
        super::WorldGapDecision::ReleasePersisted
    );

    // A genuine owner short-circuits accumulation entirely.
    assert_eq!(
        single.advance(true, true, false, total),
        super::WorldGapDecision::Clear
    );
    assert_eq!(
        single.advance(true, false, false, 0.01),
        super::WorldGapDecision::Hold
    );
}

#[test]
fn unowned_and_invalid_time_never_accumulate_gap_credit() {
    let mut guard = super::WorldGapGuard::new();
    assert_eq!(
        guard.advance(
            false,
            false,
            false,
            super::ownership::WORLD_GAP_RELEASE_SECONDS
        ),
        super::WorldGapDecision::Clear
    );
    assert_eq!(
        guard.advance(true, false, false, f32::NAN),
        super::WorldGapDecision::Clear
    );
    assert_eq!(
        guard.advance(true, false, false, -1.0),
        super::WorldGapDecision::Clear
    );
    // Zero-delta samples preserve an incomplete gap like the handoff guard.
    assert_eq!(
        guard.advance(true, false, false, 0.0),
        super::WorldGapDecision::Hold
    );
}

#[test]
fn cell_adoption_requires_full_continuity() {
    use super::{CellObservation, resolve_cell_observation};
    const A: u32 = 0x30_0000;
    const B: u32 = 0x31_0000;

    let continuity = |observed, owned, stable, owner_clear, same_player| {
        resolve_cell_observation(A, observed, owned, stable, owner_clear, same_player)
    };

    assert_eq!(
        continuity(B, true, true, true, true),
        CellObservation::Adopt(B)
    );
    // Any broken contract revokes exactly as before.
    assert_eq!(
        continuity(B, false, true, true, true),
        CellObservation::Revoke
    );
    assert_eq!(
        continuity(B, true, false, true, true),
        CellObservation::Revoke
    );
    assert_eq!(
        continuity(B, true, true, false, true),
        CellObservation::Revoke
    );
    assert_eq!(
        continuity(B, true, true, true, false),
        CellObservation::Revoke
    );
    // Equal tokens and zero tokens are never adoptions.
    assert_eq!(
        continuity(A, true, true, true, true),
        CellObservation::Revoke
    );
    assert_eq!(
        continuity(0, true, true, true, true),
        CellObservation::Revoke
    );
}

#[test]
fn release_drop_measures_only_the_live_axial_composition() {
    use super::dropped_axial_units;
    let offset = Vec3::new(0.0, -6.5, 1.25);
    let dropped = dropped_axial_units(offset, 0.0, 0.0).expect("finite view axis");
    assert!((dropped - 6.5).abs() < 0.000_1);

    // Sideways composition is not chase distance and must not count.
    let sideways = Vec3::new(9.0, 0.0, 0.0);
    assert_eq!(dropped_axial_units(sideways, 0.0, 0.0), Some(0.0));

    assert_eq!(
        dropped_axial_units(Vec3::new(f32::NAN, 0.0, 0.0), 0.0, 0.0),
        None
    );
}
