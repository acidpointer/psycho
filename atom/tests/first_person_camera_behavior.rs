//! Public behavioral acceptance checks for first-person motion.

use atom::camera::{
    CameraPose, FirstPersonConfig, HandlingState, HitImpulse, LocomotionState, MotionGenerator,
    MotionInput, WeaponAction, WeaponProfile, WeaponTraits,
};

fn enabled_config(extra: &str) -> FirstPersonConfig {
    FirstPersonConfig::from_ini(&format!(
        "[FirstPerson]\nbEnabled=1\nfCameraMotion=0.65\nfLandingMotion=0.45\nfAimMotion=0.20\n{extra}"
    ))
    .expect("valid first-person config")
}

fn input(dt: f32, velocity: [f32; 3], state: LocomotionState) -> MotionInput {
    MotionInput::new(
        dt,
        velocity,
        state,
        true,
        [0.0; 2],
        false,
        WeaponAction::Free,
    )
}

#[test]
fn gait_phase_and_pose_are_stable_across_frame_partitions() {
    let config = enabled_config("");
    let partitions = [
        vec![1.0 / 30.0; 30],
        vec![1.0 / 60.0; 60],
        vec![1.0 / 120.0; 120],
        [0.05, 0.01, 0.02, 0.02].repeat(10),
    ];
    let results = partitions.map(|steps| {
        let mut generator = MotionGenerator::new();
        let motion = steps.into_iter().fold(Default::default(), |_, dt| {
            generator.update(
                input(dt, [120.0, 0.0, 0.0], LocomotionState::Grounded),
                config,
            )
        });
        (generator.gait_phase(), motion)
    });

    let (reference_phase, reference_motion) = results[0];
    for (phase, motion) in results.into_iter().skip(1) {
        assert!((reference_phase - phase).abs() < 1.0e-5);
        for (reference_pose, pose) in [
            (reference_motion.world_pose(), motion.world_pose()),
            (reference_motion.viewmodel_pose(), motion.viewmodel_pose()),
        ] {
            for (left, right) in reference_pose
                .translation()
                .into_iter()
                .chain(reference_pose.rotation())
                .zip(pose.translation().into_iter().chain(pose.rotation()))
            {
                assert!((left - right).abs() < 1.0e-4, "{left} != {right}");
            }
        }
    }
}

#[test]
fn support_relative_stillness_never_manufactures_platform_bob() {
    let config = enabled_config("");
    let mut generator = MotionGenerator::new();
    for _ in 0..120 {
        assert_eq!(
            generator
                .update(
                    input(1.0 / 60.0, [0.0; 3], LocomotionState::Grounded),
                    config,
                )
                .world_pose(),
            CameraPose::IDENTITY
        );
    }
}

#[test]
fn idle_native_mover_rejects_persistent_controller_velocity() {
    let config = enabled_config("");
    let idle_with_residual_velocity = MotionInput::new(
        1.0 / 60.0,
        [180.0, -75.0, 0.0],
        LocomotionState::Grounded,
        false,
        [0.0; 2],
        false,
        WeaponAction::Free,
    );

    let mut generator = MotionGenerator::new();
    for _ in 0..600 {
        let motion = generator.update(idle_with_residual_velocity, config);
        assert_eq!(motion.world_pose(), CameraPose::IDENTITY);
        assert_eq!(motion.viewmodel_pose(), CameraPose::IDENTITY);
        assert_eq!(generator.gait_phase(), 0.0);
    }

    for _ in 0..120 {
        let _ = generator.update(
            input(1.0 / 60.0, [120.0, 0.0, 0.0], LocomotionState::Grounded),
            config,
        );
    }
    let stopped_phase = generator.gait_phase();
    let mut settled = Default::default();
    for _ in 0..600 {
        settled = generator.update(idle_with_residual_velocity, config);
        assert_eq!(generator.gait_phase(), stopped_phase);
    }
    assert_eq!(settled.world_pose(), CameraPose::IDENTITY);
    assert_eq!(settled.viewmodel_pose(), CameraPose::IDENTITY);
}

#[test]
fn landing_emits_once_and_scales_with_downward_velocity() {
    fn landing_peak(downward_velocity: f32) -> (f32, f32) {
        let config = enabled_config("");
        let mut generator = MotionGenerator::new();
        for _ in 0..12 {
            let _ = generator.update(
                input(
                    1.0 / 60.0,
                    [0.0, 0.0, downward_velocity],
                    LocomotionState::Airborne,
                ),
                config,
            );
        }
        let mut head_dip = 0.0_f32;
        let mut weapon_lag = 0.0_f32;
        for _ in 0..48 {
            let motion = generator.update(
                input(1.0 / 60.0, [0.0; 3], LocomotionState::Grounded),
                config,
            );
            head_dip = head_dip.min(motion.world_pose().translation()[1]);
            // A positive weapon-camera rise drops the weapon on screen.
            weapon_lag = weapon_lag.max(motion.relative_viewmodel_pose().translation()[1]);
        }
        (head_dip.abs(), weapon_lag)
    }

    let soft = landing_peak(-180.0);
    let hard = landing_peak(-520.0);
    assert!(soft.0 > 0.0);
    assert!(hard.0 > soft.0, "head dip must scale with fall speed");
    // Landing belongs to the head; the weapon camera stays native.
    assert_eq!((soft.1, hard.1), (0.0, 0.0));
}

#[test]
fn grounded_steps_never_manufacture_a_landing() {
    let config = enabled_config("");
    let mut generator = MotionGenerator::new();
    for _ in 0..120 {
        assert_eq!(
            generator
                .update(
                    input(1.0 / 60.0, [0.0; 3], LocomotionState::Grounded),
                    config,
                )
                .viewmodel_pose(),
            CameraPose::IDENTITY
        );
    }
}

#[test]
fn zero_gain_and_invalid_samples_are_exact_identity_boundaries() {
    let zero = enabled_config("fCameraMotion=0\nfRecoilMotion=0\nfHitMotion=0\n");
    let enabled = enabled_config("");
    let mut generator = MotionGenerator::new();

    let _ = generator.update(
        input(1.0 / 60.0, [150.0, 0.0, 0.0], LocomotionState::Grounded),
        enabled,
    );
    assert!(generator.gait_phase() > 0.0);

    assert_eq!(
        generator
            .update(
                input(1.0 / 60.0, [150.0, 0.0, 0.0], LocomotionState::Grounded),
                zero,
            )
            .viewmodel_pose(),
        CameraPose::IDENTITY
    );
    let _ = generator.update(
        input(1.0 / 60.0, [150.0, 0.0, 0.0], LocomotionState::Grounded),
        enabled,
    );
    assert!(generator.gait_phase() > 0.0);
    assert_eq!(
        generator
            .update(
                input(f32::NAN, [150.0, 0.0, 0.0], LocomotionState::Grounded),
                enabled,
            )
            .viewmodel_pose(),
        CameraPose::IDENTITY
    );
    assert_eq!(generator.gait_phase(), 0.0);
}

#[test]
fn configuration_rejects_non_finite_and_invalid_boolean_values() {
    assert!(FirstPersonConfig::from_ini("[FirstPerson]\nbEnabled=2\n").is_err());
    assert!(FirstPersonConfig::from_ini("[FirstPerson]\nfCameraMotion=NaN\n").is_err());
    // The withdrawn camera weapon rig key is ignored like any unknown key.
    assert!(FirstPersonConfig::from_ini("[FirstPerson]\nfWeaponMotion=1.5\n").is_ok());
    assert!(FirstPersonConfig::from_ini("[FirstPerson]\nfRecoilMotion=NaN\n").is_err());
    let recoil = FirstPersonConfig::from_ini("[FirstPerson]\nfRecoilMotion=9\n")
        .expect("finite recoil is bounded");
    assert_eq!(recoil.recoil_motion(), 2.0);

    let bounded = FirstPersonConfig::from_ini(
        "[FirstPerson]\nbEnabled=1\nfCameraMotion=8\nfLandingMotion=-2\nfAimMotion=4\n",
    )
    .expect("finite values are bounded");
    assert_eq!(bounded.camera_motion(), 1.0);
    assert_eq!(bounded.landing_motion(), 0.0);
    assert_eq!(bounded.aim_motion(), 1.0);
}

#[test]
fn grounded_movement_generates_bounded_world_head_motion() {
    let config = enabled_config("");
    let mut generator = MotionGenerator::new();
    let mut largest = 0.0_f32;

    for _ in 0..180 {
        let pose = generator
            .update(
                input(1.0 / 60.0, [120.0, 0.0, 0.0], LocomotionState::Grounded),
                config,
            )
            .world_pose();
        let [forward, up, right] = pose.translation();
        let [roll, yaw, pitch] = pose.rotation();
        largest = largest.max(forward.abs() + up.abs() + right.abs() + roll.abs());
        assert_eq!(forward, 0.0);
        assert!(up.abs() <= 0.50);
        assert!(right.abs() <= 0.15);
        assert_eq!(roll, 0.0);
        assert_eq!(yaw, 0.0);
        assert_eq!(pitch, 0.0);
    }

    assert!(largest > 0.05, "head motion must be visibly non-identity");
}

#[test]
fn extreme_native_speed_cannot_turn_head_bob_into_rapid_shake() {
    const MAX_FULL_STRIDE_HZ: f64 = 1.6;
    const MAX_WORLD_TRANSLATION_SPEED: f32 = 6.7;

    for dt in [1.0 / 30.0, 1.0 / 60.0, 1.0 / 120.0] {
        let config = enabled_config("fCameraMotion=1\n");
        assert_eq!(config.camera_motion(), 1.0);
        let mut generator = MotionGenerator::new();
        let extreme = input(dt, [20_000.0, 0.0, 0.0], LocomotionState::Grounded);

        // Settle both analytic filters before measuring the steady maximum.
        for _ in 0..(2.0 / dt) as usize {
            let _ = generator.update(extreme, config);
        }

        let mut prior_pose = generator.update(extreme, config).world_pose();
        let mut prior_phase = generator.gait_phase();
        for _ in 0..(2.0 / dt) as usize {
            let pose = generator.update(extreme, config).world_pose();
            let phase = generator.gait_phase();
            let phase_step = (phase - prior_phase).rem_euclid(core::f64::consts::TAU);
            assert!(
                phase_step <= core::f64::consts::TAU * MAX_FULL_STRIDE_HZ * f64::from(dt) + 1.0e-6,
                "phase step {phase_step} exceeded the cadence cap at dt={dt}",
            );

            let [forward, up, right] = pose.translation();
            let [prior_forward, prior_up, prior_right] = prior_pose.translation();
            let translation_speed = ((forward - prior_forward).powi(2)
                + (up - prior_up).powi(2)
                + (right - prior_right).powi(2))
            .sqrt()
                / dt;
            assert!(
                translation_speed <= MAX_WORLD_TRANSLATION_SPEED,
                "world motion speed {translation_speed} exceeded the smoothness bound at dt={dt}",
            );
            assert_eq!(pose.rotation(), [0.0; 3]);

            prior_phase = phase;
            prior_pose = pose;
        }
    }
}

#[test]
fn aiming_suppresses_world_motion_exactly() {
    let config = enabled_config("");
    let mut generator = MotionGenerator::new();
    for _ in 0..45 {
        let motion = generator.update(
            input(1.0 / 60.0, [120.0, 0.0, 0.0], LocomotionState::Grounded),
            config,
        );
        assert!(!motion.world_pose().is_identity());
    }

    let aiming = generator.update(
        MotionInput::new(
            1.0 / 60.0,
            [120.0, 0.0, 0.0],
            LocomotionState::Grounded,
            true,
            [0.0; 2],
            true,
            WeaponAction::Free,
        ),
        config,
    );
    assert_eq!(aiming.world_pose(), CameraPose::IDENTITY);
    assert_eq!(aiming.viewmodel_pose(), CameraPose::IDENTITY);
}

#[test]
fn stopped_motion_settles_to_exact_native_identity() {
    let config = enabled_config("");
    let mut generator = MotionGenerator::new();
    for _ in 0..60 {
        let _ = generator.update(
            input(1.0 / 60.0, [120.0, 0.0, 0.0], LocomotionState::Grounded),
            config,
        );
    }

    let mut settled = Default::default();
    for _ in 0..180 {
        settled = generator.update(
            input(1.0 / 60.0, [0.0; 3], LocomotionState::Grounded),
            config,
        );
    }

    assert_eq!(settled.world_pose(), CameraPose::IDENTITY);
    assert_eq!(settled.viewmodel_pose(), CameraPose::IDENTITY);
}

fn pistol() -> WeaponProfile {
    WeaponProfile::from_traits(WeaponTraits::new(3.0, false, true, false))
}

fn rifle() -> WeaponProfile {
    WeaponProfile::from_traits(WeaponTraits::new(8.0, true, true, false))
}

fn heavy_automatic() -> WeaponProfile {
    WeaponProfile::from_traits(WeaponTraits::new(30.0, true, true, true))
}

fn still(weapon: WeaponProfile, look: [f32; 2], aiming: bool) -> MotionInput {
    MotionInput::new(
        1.0 / 60.0,
        [0.0; 3],
        LocomotionState::Grounded,
        false,
        look,
        aiming,
        WeaponAction::Free,
    )
    .with_weapon(weapon)
}

fn settle_to_identity(
    generator: &mut MotionGenerator,
    weapon: WeaponProfile,
    config: FirstPersonConfig,
) {
    let mut motion = Default::default();
    for _ in 0..240 {
        motion = generator.update(still(weapon, [0.0; 2], false), config);
    }
    assert_eq!(motion.world_pose(), CameraPose::IDENTITY);
    assert_eq!(motion.relative_viewmodel_pose(), CameraPose::IDENTITY);
}

#[test]
fn a_shot_kicks_the_weapon_up_punches_the_head_and_recovers_exactly() {
    let config = enabled_config("fCameraMotion=1\n");
    let mut generator = MotionGenerator::new();
    let mut weapon_rise = 0.0_f32;
    let mut kick_back = 0.0_f32;
    let mut head_punch = 0.0_f32;
    let fired = generator.update(still(rifle(), [0.0; 2], false).with_shots(1, 1), config);
    for motion in core::iter::once(fired)
        .chain((0..30).map(|_| generator.update(still(rifle(), [0.0; 2], false), config)))
    {
        let pose = motion.relative_viewmodel_pose();
        weapon_rise = weapon_rise.min(pose.rotation()[2]);
        kick_back = kick_back.max(pose.translation()[0]);
        head_punch = head_punch.max(motion.head_rotation()[2]);
    }
    assert!(weapon_rise < -0.01, "weapon rise {weapon_rise}");
    assert!(kick_back > 0.1, "kick-back {kick_back}");
    assert!(head_punch > 0.005, "head punch {head_punch}");
    settle_to_identity(&mut generator, rifle(), config);
}

#[test]
fn heavier_weapons_and_more_pellets_kick_harder() {
    let config = enabled_config("fCameraMotion=0\n");
    let peak = |weapon: WeaponProfile, pellets: u8| {
        let mut generator = MotionGenerator::new();
        let mut rise = 0.0_f32;
        let first = generator.update(
            still(weapon, [0.0; 2], false).with_shots(1, pellets),
            config,
        );
        rise = rise.min(first.relative_viewmodel_pose().rotation()[2]);
        for _ in 0..30 {
            let motion = generator.update(still(weapon, [0.0; 2], false), config);
            rise = rise.min(motion.relative_viewmodel_pose().rotation()[2]);
        }
        -rise
    };
    assert!(peak(rifle(), 1) > peak(pistol(), 1));
    assert!(peak(rifle(), 8) > peak(rifle(), 1));
    let melee = WeaponProfile::from_traits(WeaponTraits::new(10.0, true, false, false));
    assert_eq!(peak(melee, 1), 0.0);
}

#[test]
fn sustained_automatic_fire_climbs_beyond_one_shot_stays_bounded_and_recovers() {
    let config = enabled_config("fCameraMotion=0\n");
    let weapon = heavy_automatic();
    let mut single = MotionGenerator::new();
    let mut single_peak = 0.0_f32;
    let first = single.update(still(weapon, [0.0; 2], false).with_shots(1, 1), config);
    single_peak = single_peak.min(first.relative_viewmodel_pose().rotation()[2]);
    for _ in 0..30 {
        let motion = single.update(still(weapon, [0.0; 2], false), config);
        single_peak = single_peak.min(motion.relative_viewmodel_pose().rotation()[2]);
    }

    let mut burst = MotionGenerator::new();
    let mut burst_peak = 0.0_f32;
    for frame in 0..120 {
        // Twelve rounds per second at 60 Hz.
        let shots = u8::from(frame % 5 == 0);
        let motion = burst.update(still(weapon, [0.0; 2], false).with_shots(shots, 1), config);
        let pose = motion.relative_viewmodel_pose();
        burst_peak = burst_peak.min(pose.rotation()[2]);
        assert!(pose.rotation()[2] >= -0.07 && pose.translation()[0] <= 0.8);
    }
    assert!(
        burst_peak < single_peak * 1.5,
        "burst {burst_peak} single {single_peak}"
    );
    settle_to_identity(&mut burst, weapon, config);
}

#[test]
fn aiming_keeps_a_visible_recoil_floor_and_reduces_kick_back() {
    let config = enabled_config("fCameraMotion=0\nfAimMotion=0.20\n");
    let measure = |aiming: bool| {
        let mut generator = MotionGenerator::new();
        for _ in 0..60 {
            let _ = generator.update(still(rifle(), [0.0; 2], aiming), config);
        }
        let mut rise = 0.0_f32;
        let mut back = 0.0_f32;
        let first = generator.update(still(rifle(), [0.0; 2], aiming).with_shots(1, 1), config);
        for motion in core::iter::once(first)
            .chain((0..30).map(|_| generator.update(still(rifle(), [0.0; 2], aiming), config)))
        {
            let pose = motion.relative_viewmodel_pose();
            rise = rise.min(pose.rotation()[2]);
            back = back.max(pose.translation()[0]);
        }
        (-rise, back)
    };
    let hip = measure(false);
    let ads = measure(true);
    assert!(
        ads.0 > hip.0 * 0.35 && ads.0 < hip.0 * 0.6,
        "hip {hip:?} ads {ads:?}"
    );
    assert!(ads.1 < hip.1 * 0.4);
}

#[test]
fn recoil_is_stable_across_frame_partitions() {
    let config = enabled_config("fCameraMotion=1\n");
    let results = [30.0_f32, 60.0, 120.0].map(|rate| {
        let mut generator = MotionGenerator::new();
        let dt = 1.0 / rate;
        let input = |shots| {
            MotionInput::new(
                dt,
                [0.0; 3],
                LocomotionState::Grounded,
                false,
                [0.0; 2],
                false,
                WeaponAction::Combat,
            )
            .with_weapon(rifle())
            .with_shots(shots, 1)
        };
        let mut motion = generator.update(input(1), config);
        for _ in 1..(0.2 * rate).round() as usize {
            motion = generator.update(input(0), config);
        }
        motion
    });
    for motion in &results[1..] {
        let reference = results[0].relative_viewmodel_pose();
        let pose = motion.relative_viewmodel_pose();
        for (left, right) in reference
            .translation()
            .into_iter()
            .chain(reference.rotation())
            .zip(pose.translation().into_iter().chain(pose.rotation()))
        {
            assert!((left - right).abs() < 1.0e-4, "{left} != {right}");
        }
        assert!((results[0].head_rotation()[2] - motion.head_rotation()[2]).abs() < 1.0e-5);
    }
}

/// Present one hit, then 60 quiet frames; return peak `[|yaw|, pitch]` head
/// rotation with signs, peak weapon-camera pitch, and the final motion.
fn hit_response(
    hit: HitImpulse,
    config: FirstPersonConfig,
) -> ([f32; 2], f32, atom::camera::GeneratedMotion) {
    let mut generator = MotionGenerator::new();
    let mut head = [0.0_f32; 2];
    let mut weapon_pitch = 0.0_f32;
    let mut last = generator.update(still(rifle(), [0.0; 2], false).with_hit(Some(hit)), config);
    for frame in 0..60 {
        if frame > 0 {
            last = generator.update(still(rifle(), [0.0; 2], false), config);
        }
        let rotation = last.head_rotation();
        if rotation[1].abs() > head[0].abs() {
            head[0] = rotation[1];
        }
        if rotation[2].abs() > head[1].abs() {
            head[1] = rotation[2];
        }
        let pitch = last.relative_viewmodel_pose().rotation()[2];
        if pitch.abs() > weapon_pitch.abs() {
            weapon_pitch = pitch;
        }
    }
    (head, weapon_pitch, last)
}

#[test]
fn hits_jolt_the_head_away_from_the_attacker_and_settle_exactly() {
    let config = enabled_config("fCameraMotion=0\n");
    // From the front: the head snaps back (positive pitch looks up).
    let (front, _, settled) = hit_response(HitImpulse::new(1.0, Some([1.0, 0.0])), config);
    assert!(front[1] > 0.02, "front hit is imperceptible: {front:?}");
    assert!(front[0].abs() < 1.0e-6);
    // From behind: pushed forward. From the right: turned left (positive yaw).
    let (behind, _, _) = hit_response(HitImpulse::new(1.0, Some([-1.0, 0.0])), config);
    assert!(behind[1] < -0.02);
    let (right, _, _) = hit_response(HitImpulse::new(1.0, Some([0.0, 1.0])), config);
    assert!(right[0] > 0.015 && right[1].abs() < 1.0e-6);
    let (left, _, _) = hit_response(HitImpulse::new(1.0, Some([0.0, -1.0])), config);
    assert!(left[0] < -0.015);
    // Sourceless damage flinches down without turning.
    let (flinch, _, _) = hit_response(HitImpulse::new(1.0, None), config);
    assert!(flinch[1] < 0.0 && flinch[0] == 0.0);
    // Weaker hits jolt less.
    let (light, _, _) = hit_response(HitImpulse::new(0.3, Some([1.0, 0.0])), config);
    assert!(0.0 < light[1] && light[1] < front[1]);
    // Everything returns to exact rest.
    let mut generator = MotionGenerator::new();
    let _ = generator.update(
        still(rifle(), [0.0; 2], false).with_hit(Some(HitImpulse::new(1.0, Some([0.6, 0.8])))),
        config,
    );
    settle_to_identity(&mut generator, rifle(), config);
    assert!(settled.head_rotation()[1].abs() < 1.0e-3);
    let quiet = generator.update(still(rifle(), [0.0; 2], false), config);
    assert_eq!(quiet.head_rotation(), [0.0; 3]);
}

#[test]
fn stacked_hits_stay_bounded_and_only_hits_turn_the_head() {
    let config = enabled_config("fCameraMotion=1\nfHitMotion=2\n");
    let mut generator = MotionGenerator::new();
    for frame in 0..120 {
        let hit = (frame % 3 == 0).then_some(HitImpulse::new(1.0, Some([0.0, 1.0])));
        let motion = generator.update(
            input(1.0 / 60.0, [0.0, 150.0, 0.0], LocomotionState::Grounded)
                .with_weapon(rifle())
                .with_hit(hit),
            config,
        );
        let rotation = motion.head_rotation();
        assert!(rotation[1].abs() <= 0.05 + 1.0e-6);
        assert!(rotation[2].abs() <= 0.09 + 1.0e-6);
        let pose = motion.relative_viewmodel_pose().rotation();
        assert!(pose[1].abs() <= 0.08 && pose[2].abs() <= 0.07);
    }
    // Ordinary walking never yaws the head.
    let mut walker = MotionGenerator::new();
    for _ in 0..120 {
        let motion = walker.update(
            input(1.0 / 60.0, [0.0, 150.0, 0.0], LocomotionState::Grounded).with_weapon(rifle()),
            config,
        );
        assert_eq!(motion.head_rotation()[1], 0.0);
    }
}

fn strained_rifle(deficit: u8, left: bool, right: bool) -> WeaponProfile {
    WeaponProfile::from_traits(
        WeaponTraits::new(8.0, true, true, false)
            .with_handling(HandlingState::new(deficit, left, right)),
    )
}

#[test]
fn hit_gain_is_validated_and_bounded() {
    assert_eq!(enabled_config("fHitMotion=9\n").hit_motion(), 2.0);
    assert_eq!(enabled_config("fHitMotion=-1\n").hit_motion(), 0.0);
    assert_eq!(FirstPersonConfig::default().hit_motion(), 1.0);
    assert!(FirstPersonConfig::from_ini("[FirstPerson]\nfHitMotion=nan\n").is_err());
}

/// Peak muzzle rise (positive) over one shot and 30 quiet frames.
fn peak_rise(
    generator: &mut MotionGenerator,
    shot: MotionInput,
    quiet: MotionInput,
    config: FirstPersonConfig,
) -> f32 {
    let mut rise = -generator
        .update(shot.with_shots(1, 1), config)
        .relative_viewmodel_pose()
        .rotation()[2];
    for _ in 0..30 {
        rise = rise.max(
            -generator
                .update(quiet, config)
                .relative_viewmodel_pose()
                .rotation()[2],
        );
    }
    rise
}

/// Playtest regression (2026-12-13): camera movement made the whole hands
/// camera jump on top of FNV's weapon animation. Looking, moving, jumping,
/// landing, entering aim, and character strain must leave the weapon camera
/// exactly native; only recoil may move it.
#[test]
fn looking_moving_and_strain_never_move_the_weapon_camera() {
    let config = enabled_config("fCameraMotion=1\nfLandingMotion=1\n");
    let weapon = strained_rifle(10, true, true);
    let mut generator = MotionGenerator::new();
    let look_rates = [0.0, 0.4, 1.0, 3.0, 8.0, -12.0, 2.0, -0.5];
    for frame in 0..600_u32 {
        let index = (frame / 20) as usize % look_rates.len();
        let rate = look_rates[index];
        let state = match frame % 150 {
            60..=69 => LocomotionState::Jumping,
            70..=89 => LocomotionState::Airborne,
            _ => LocomotionState::Grounded,
        };
        let vertical = match state {
            LocomotionState::Jumping => 300.0,
            LocomotionState::Airborne => -500.0,
            _ => 0.0,
        };
        let velocity = if frame % 200 < 100 {
            [180.0, 60.0, vertical]
        } else {
            [-90.0, 0.0, vertical]
        };
        let motion = generator.update(
            MotionInput::new(
                1.0 / 60.0,
                velocity,
                state,
                true,
                [rate / 60.0, -rate / 120.0],
                frame % 97 > 80,
                WeaponAction::Free,
            )
            .with_weapon(weapon),
            config,
        );
        assert_eq!(
            motion.relative_viewmodel_pose(),
            CameraPose::IDENTITY,
            "frame {frame}: the weapon camera moved without a shot"
        );
    }
}

#[test]
fn hits_jolt_only_the_world_camera() {
    let config = enabled_config("fCameraMotion=0\nfHitMotion=2\n");
    for direction in [Some([1.0, 0.0]), Some([0.0, -1.0]), None] {
        let (head, weapon, _) = hit_response(HitImpulse::new(1.0, direction), config);
        assert!(head[0] != 0.0 || head[1] != 0.0);
        assert_eq!(weapon, 0.0, "a hit must not move the weapon camera");
    }
    let off = enabled_config("fCameraMotion=0\nfHitMotion=0\n");
    let (head, _, _) = hit_response(HitImpulse::new(1.0, Some([1.0, 0.0])), off);
    assert_eq!(head, [0.0; 2]);
    let (single, _, _) = hit_response(
        HitImpulse::new(1.0, Some([0.7, 0.7])),
        enabled_config("fCameraMotion=0\n"),
    );
    let (double, _, _) = hit_response(HitImpulse::new(1.0, Some([0.7, 0.7])), config);
    assert!(double[1] > single[1]);
    assert!(double[0].abs() <= 0.05 && double[1].abs() <= 0.035 + 0.055);
}

#[test]
fn authored_actions_attenuate_recoil_and_combat_actions_keep_it() {
    let config = enabled_config("fCameraMotion=0\n");
    let held = |action| {
        MotionInput::new(
            1.0 / 60.0,
            [0.0; 3],
            LocomotionState::Grounded,
            false,
            [0.0; 2],
            false,
            action,
        )
        .with_weapon(rifle())
    };
    let peak = |action| {
        let mut generator = MotionGenerator::new();
        for _ in 0..120 {
            generator.update(held(action), config);
        }
        peak_rise(&mut generator, held(action), held(action), config)
    };
    let free = peak(WeaponAction::Free);
    assert!(free > 0.01);
    assert!((peak(WeaponAction::Authored) / free - 0.35).abs() < 0.01);
    assert!((peak(WeaponAction::Combat) - free).abs() < 1.0e-6);
}

#[test]
fn a_weak_or_crippled_character_feels_more_recoil_from_the_same_weapon() {
    let config = enabled_config("fCameraMotion=0\n");
    let rise = |weapon: WeaponProfile| {
        let mut generator = MotionGenerator::new();
        let quiet = still(weapon, [0.0; 2], false);
        peak_rise(&mut generator, quiet, quiet, config)
    };
    let fit = rise(rifle());
    let weak = rise(strained_rifle(5, false, false));
    let crippled = rise(strained_rifle(10, true, true));
    assert!(fit < weak && weak < crippled, "{fit} {weak} {crippled}");
    assert!(crippled < 0.07);
}
