//! Exercise automatic scene choices across travel and prior commits.

use super::*;

#[test]
fn quiet_travel_after_a_hostile_commit_gives_travelers_a_turn() {
    let (mut director, config, mut scene) = scenario();
    director.record_encounter(
        SceneRecord {
            world: WORLD,
            goal: Some(goal::Kind::Guard),
            friendly: false,
            sites: 1,
            members: 1,
            band: Band::Far,
            cast: [FAMILY, 0, 0, 0],
        },
        false,
    );
    scene.friendly = true;
    scene.creatures = true;
    for _ in 0..45 {
        scene.player.point.x += 100.0;
        sample(&mut director, config, scene);
    }
    let mut goals = Vec::new();
    for seed in 1..=256 {
        let mut next = director.clone();
        next.random = seed;
        if let Some(draw) = next.opportunity(config, None, scene) {
            assert!(draw.intent.friendly, "selected {}", draw.name);
            assert!(draw.intent.require_route);
            goals.push(draw.intent.goal);
        }
    }
    for kind in [goal::Kind::Cross, goal::Kind::Patrol, goal::Kind::Rest] {
        assert!(goals.contains(&kind));
    }
}

#[test]
fn a_split_does_not_block_independent_rivals_on_the_next_journey() {
    let (mut director, config, mut scene) = scenario();
    director.record_encounter(
        SceneRecord {
            world: WORLD,
            goal: Some(goal::Kind::Cross),
            friendly: false,
            sites: 2,
            members: 2,
            band: Band::Far,
            cast: [FAMILY, FAMILY, 0, 0],
        },
        false,
    );
    scene.rivals = Some(Rivals::Duel([0x6000001, 0x6000002]));
    for _ in 0..=LOCAL_COOLDOWN {
        scene.player.point.x += 100.0;
        sample(&mut director, config, scene);
    }
    let draw = director.opportunity(config, None, scene).unwrap();
    assert_eq!(draw.intent.goal, goal::Kind::Rival);
}

#[test]
fn opposed_patrols_need_both_sides_and_four_free_slots() {
    let (mut director, config, mut scene) = scenario();
    scene.friendly = true;
    scene.rivals = Some(Rivals::Patrols([0x06000001, 0x06000002]));
    for _ in 0..45 {
        sample(&mut director, config, scene);
    }
    let crossing = |config, scene| {
        (1..=256).find_map(|seed| {
            let mut d = director.clone();
            d.random = seed;
            let draw = d.opportunity(config, None, scene)?;
            (draw.intent.goal == goal::Kind::Rival).then_some(draw)
        })
    };
    assert!(crossing(config, scene).is_none());
    scene.member_limit = 4;
    for size in 0..=3 {
        let settings = EncounterConfig::from_ini(&format!(
            "[Encounters]\niSize={size}\niMinInterval=15\niMaxInterval=15\n"
        ))
        .unwrap();
        let draw = crossing(settings, scene);
        if size < 2 {
            assert!(draw.is_none());
            continue;
        }
        let draw = draw.unwrap();
        let intent = draw.intent;
        assert_eq!((intent.sites, intent.members), (2, 2));
        assert!(intent.exact_formation && intent.require_route);
        assert!(intent.friendly_at(0) && !intent.friendly_at(1));
        assert_eq!(intent.rivals, scene.rivals);
        assert!(!draw.challenge.elite_window());
    }
    scene.friendly = false;
    assert!(crossing(config, scene).is_none());
}
