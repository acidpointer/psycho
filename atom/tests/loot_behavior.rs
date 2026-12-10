//! Execute the production loot planner with concrete FNV ammo and stack sizes.
//! These checks exercise copied inputs and decisions. They do not exercise
//! engine inventory generation, acquisition, or mutation.

use std::num::{NonZeroU8, NonZeroU16, NonZeroU32};

use atom::config::AtomConfig;
use atom::loot::{
    Campaign, Candidate, Chance, Decision, Director, DirectorSettings, Exposure, LootItem,
    LootManager, LootPolicy, LootPreset, LootSource, Opportunity, RollKey, ScavengeCategory, Slot,
    SlotRequest, SourceKey, Stack, StackKind,
};

const AMMO_556: u32 = 0x0000_4240;
const AMMO_9MM: u32 = 0x0008_ed03;
const AMMO_556_SURPLUS: u32 = 0x0013_e440;
const AMMO_556_AP: u32 = 0x0014_0a9f;
const LOOT_AMMO_556: u32 = 0x0002_fe73;
const MOJAVE_AMMO_BOX: u32 = 0x0010_8e15;
const TTW_AMMO_BOX: u32 = 0x0604_b865;

fn stack(form: u32, count: u32, group: u32, unit_value: u32) -> Stack {
    Stack {
        form: NonZeroU32::new(form).unwrap(),
        count: NonZeroU32::new(count).unwrap(),
        group: NonZeroU32::new(group).unwrap(),
        unit_value,
    }
}

fn ammo_slot(alternatives: &[Candidate]) -> Slot<'_> {
    Slot {
        original: stack(AMMO_556, 20, AMMO_556, 2),
        alternatives,
        minimum_count: 0,
        kind: StackKind::Counted,
    }
}

fn key() -> RollKey {
    RollKey {
        campaign: 71,
        source: u64::from(LOOT_AMMO_556),
        slot: 0,
    }
}

fn chance(points: u16) -> Chance {
    Chance::from_basis_points(points).unwrap()
}

fn source(reference: u32) -> SourceKey {
    SourceKey::authored(reference, 0).unwrap()
}

#[test]
fn mcm_presets_drive_real_decisions_and_preserve_custom_values() {
    let select = |preset| {
        AtomConfig::from_ini(&format!(
            "[Loot]\nbEnabled=1\niPreset={preset}\nbDirector=1\n[LootCustom]\niAmmoLoss=50\niVariety=0\n"
        ))
        .unwrap()
        .loot()
    };
    let hard = select(0);
    let hardcore = select(1);
    let custom = select(2);
    let eligible = Opportunity::Eligible(ammo_slot(&[]));
    let source = LootSource::Container { locked: false };
    assert_eq!(hard.preset(), LootPreset::Hard);
    assert_eq!(hardcore.preset(), LootPreset::Hardcore);
    assert_eq!(custom.preset(), LootPreset::Custom);
    assert!(custom.director_enabled());
    assert_eq!(hard.custom(), custom.custom());
    assert_eq!(hardcore.custom(), custom.custom());
    assert!(matches!(
        hard.policy(source, LootItem::Ammo).decide(eligible, key()),
        Decision::Retain(13 | 14)
    ));
    assert_eq!(
        hardcore
            .policy(source, LootItem::Ammo)
            .decide(eligible, key()),
        Decision::Retain(6)
    );
    assert_eq!(
        custom
            .policy(source, LootItem::Ammo)
            .decide(eligible, key()),
        Decision::Retain(10)
    );
    assert_eq!(
        hard.policy(LootSource::Container { locked: true }, LootItem::Ammo)
            .scarcity,
        chance(1_650)
    );
    assert_eq!(
        hard.policy(LootSource::Corpse { creature: true }, LootItem::Aid)
            .scarcity,
        chance(4_950)
    );
    assert_eq!(hard.rates().mine_break.get(), 45);
    assert!(hardcore.rates().flora_loss.get() > hard.rates().flora_loss.get());
    let disabled = AtomConfig::default().loot();
    assert_eq!(
        disabled
            .policy(source, LootItem::Ammo)
            .decide(eligible, key()),
        Decision::Native
    );
}

#[test]
fn invalid_loot_config_cannot_replace_a_coherent_snapshot() {
    for text in [
        "[Loot]\niPreset=3\n",
        "[Loot]\nbEnabled=2\n",
        "[Loot]\nbDirector=2\n",
        "[LootCustom]\niAmmoLoss=101\n",
        "[LootCustom]\niMineBreak=-1\n",
    ] {
        assert!(AtomConfig::from_ini(text).is_err(), "accepted {text:?}");
    }
}

#[test]
fn worn_armor_uses_retained_condition_without_modifying_pristine_items() {
    // FalloutNV.esm LeveledNVRangerCivilianOutfitArmor carries a 0.6 COED fraction.
    let worn = 0.6_f32;
    let hard = AtomConfig::default().loot().rates().armor_condition;
    let custom = AtomConfig::from_ini("[Loot]\niPreset=2\n[LootCustom]\niArmorCondition=0\n")
        .unwrap()
        .loot()
        .rates()
        .armor_condition;
    assert_eq!(hard.worn_condition(worn), Some(0.3));
    assert_eq!(custom.worn_condition(worn), Some(0.0));
    assert_eq!(hard.worn_condition(1.0), None);
    assert_eq!(hard.worn_condition(0.99995), None);
    assert_eq!(hard.worn_condition(0.0), None);
    assert_eq!(hard.worn_condition(f32::NAN), None);
}

#[test]
fn scarcity_respects_native_protection_floors_and_whole_placements() {
    let policy = LootPolicy {
        scarcity: Chance::ALWAYS,
        variety: Chance::ALWAYS,
    };
    assert_eq!(policy.decide(Opportunity::Native, key()), Decision::Native);

    let mut eligible = ammo_slot(&[]);
    assert_eq!(
        policy.decide(Opportunity::Eligible(eligible), key()),
        Decision::Retain(0)
    );

    eligible.minimum_count = 1;
    assert_eq!(
        policy.decide(Opportunity::Eligible(eligible), key()),
        Decision::Retain(1)
    );
    eligible.kind = StackKind::Whole;
    assert_eq!(
        policy.decide(Opportunity::Eligible(eligible), key()),
        Decision::Native
    );
}

#[test]
fn variety_keeps_calibre_and_budget_after_thinning() {
    let weight = NonZeroU16::MIN;
    let compatible = stack(AMMO_556_SURPLUS, 10, AMMO_556, 0);
    let alternatives = [
        Candidate {
            stack: stack(AMMO_9MM, 10, AMMO_9MM, 1),
            weight,
        },
        Candidate {
            stack: compatible,
            weight,
        },
        Candidate {
            stack: stack(AMMO_556_AP, 10, AMMO_556, 4),
            weight,
        },
    ];
    let policy = LootPolicy {
        scarcity: chance(5_000),
        variety: Chance::ALWAYS,
    };
    let eligible = Opportunity::Eligible(ammo_slot(&alternatives));

    assert_eq!(
        policy.decide(eligible, key()),
        Decision::Substitute(compatible)
    );
    let static_only = LootPolicy {
        variety: Chance::NEVER,
        ..policy
    };
    assert_eq!(static_only.decide(eligible, key()), Decision::Retain(10));
}

#[test]
fn a_source_gets_one_plan_and_capacity_never_evicts_it() {
    let mut manager =
        LootManager::new(71, NonZeroU16::MIN, NonZeroU32::MIN, NonZeroU32::MIN).unwrap();
    let requests = [SlotRequest {
        key: 0,
        opportunity: Opportunity::Eligible(ammo_slot(&[])),
        policy: LootPolicy {
            scarcity: Chance::ALWAYS,
            variety: Chance::NEVER,
        },
        category: None,
    }];
    let mut output = [Decision::Native];
    let first = source(MOJAVE_AMMO_BOX);
    assert!(manager.plan(first, &requests, &mut output, None));
    assert_eq!(output, [Decision::Retain(0)]);
    assert!(!manager.plan(source(TTW_AMMO_BOX), &requests, &mut output, None));
    assert_eq!(output, [Decision::Native]);
    assert!(!manager.plan(first, &requests, &mut output, None));
    assert_eq!(output, [Decision::Native]);
}

#[test]
fn director_reacts_to_real_gaps_gradually_and_never_to_skipped_offers() {
    let mut director = Director::new(DirectorSettings {
        window: NonZeroU8::new(5).unwrap(),
        dry_streak: NonZeroU8::new(2).unwrap(),
        surplus_units: NonZeroU32::new(15).unwrap(),
        per_source_credit: NonZeroU32::new(20).unwrap(),
        maximum_bias: chance(1_000),
        change_per_exposure: chance(500),
    })
    .unwrap();
    let category = ScavengeCategory::Ammo;
    let policy = LootPolicy {
        scarcity: chance(3_000),
        variety: Chance::NEVER,
    };
    let eligible = Opportunity::Eligible(ammo_slot(&[]));
    let exposure = |reference, offered| Exposure {
        source: source(reference),
        offered,
    };

    assert!(director.expose(category, exposure(1, 0)));
    assert!(director.expose(category, exposure(2, 20)));
    assert!(!director.expose(category, exposure(2, 20)));
    assert!(director.expose(category, exposure(3, 0)));
    assert_eq!(
        director.decide(category, policy, eligible, key()),
        Decision::Retain(14)
    );
    assert!(director.expose(category, exposure(4, 0)));
    assert!(director.expose(category, exposure(5, 0)));
    assert_eq!(
        director.decide(category, policy, eligible, key()),
        Decision::Retain(15)
    );
    assert!(director.expose(category, exposure(6, 0)));
    assert!(director.expose(category, exposure(7, 0)));
    assert_eq!(
        director.decide(category, policy, eligible, key()),
        Decision::Retain(16)
    );
    assert_eq!(
        director.decide(ScavengeCategory::Healing, policy, eligible, key()),
        Decision::Retain(14)
    );
}

#[test]
fn director_credits_only_original_offer_units_and_counts_partials_once() {
    let mut director = Director::new(DirectorSettings {
        window: NonZeroU8::new(3).unwrap(),
        dry_streak: NonZeroU8::new(2).unwrap(),
        surplus_units: NonZeroU32::new(15).unwrap(),
        per_source_credit: NonZeroU32::new(20).unwrap(),
        maximum_bias: chance(1_000),
        change_per_exposure: chance(500),
    })
    .unwrap();
    let category = ScavengeCategory::Ammo;
    let eligible = Opportunity::Eligible(ammo_slot(&[]));
    let policy = LootPolicy {
        scarcity: chance(3_000),
        variety: Chance::NEVER,
    };

    assert!(director.expose(
        category,
        Exposure {
            source: source(1),
            offered: 20
        }
    ));
    assert!(!director.acquired_total(category, source(2), 20));
    assert!(!director.acquired_total(category, source(1), 21));
    assert!(director.acquired_total(category, source(1), 10));
    assert!(!director.acquired_total(category, source(1), 10));
    assert!(director.expose(
        category,
        Exposure {
            source: source(2),
            offered: 20
        }
    ));
    assert_eq!(
        director.decide(category, policy, eligible, key()),
        Decision::Retain(14)
    );
    assert!(director.acquired_total(category, source(1), 15));
    assert!(director.expose(
        category,
        Exposure {
            source: source(3),
            offered: 20
        }
    ));
    assert_eq!(
        director.decide(category, policy, eligible, key()),
        Decision::Retain(13)
    );
}

#[test]
fn cosave_keeps_generations_closed_and_withdrawals_counted_after_remapping() {
    let mut manager = LootManager::new(
        71,
        NonZeroU16::new(3).unwrap(),
        NonZeroU32::MIN,
        NonZeroU32::MIN,
    )
    .unwrap();
    let ttw = SourceKey::authored(TTW_AMMO_BOX, 2).unwrap();
    assert!(manager.close(ttw));
    assert!(manager.close(source(MOJAVE_AMMO_BOX)));

    let mut director = Director::new(DirectorSettings {
        window: NonZeroU8::new(3).unwrap(),
        dry_streak: NonZeroU8::MIN,
        surplus_units: NonZeroU32::MIN,
        per_source_credit: NonZeroU32::new(20).unwrap(),
        maximum_bias: chance(1_000),
        change_per_exposure: chance(500),
    })
    .unwrap();
    let ammo = ScavengeCategory::Ammo;
    assert!(director.expose(
        ammo,
        Exposure {
            source: ttw,
            offered: 20
        }
    ));
    assert!(director.acquired_total(ammo, ttw, 10));
    assert!(director.expose(
        ammo,
        Exposure {
            source: source(MOJAVE_AMMO_BOX),
            offered: 20
        }
    ));

    let data = Campaign::new(manager, Some(director)).save();
    let moved = 0x0704_b865;
    let remap = |id| Some(if id == TTW_AMMO_BOX { moved } else { id });
    let mut restored = Campaign::load(Campaign::VERSION, &data, remap).unwrap();
    let (manager, director) = restored.state();
    let restored_key = SourceKey::authored(moved, 2).unwrap();
    let director = director.unwrap();
    let policy = LootPolicy {
        scarcity: chance(3_000),
        variety: Chance::NEVER,
    };
    let eligible = Opportunity::Eligible(ammo_slot(&[]));
    assert_eq!(
        director.decide(ammo, policy, eligible, key()),
        Decision::Retain(13)
    );
    assert!(!director.acquired_total(ammo, restored_key, 10));
    assert!(director.acquired_total(ammo, restored_key, 11));

    let requests = [SlotRequest {
        key: 0,
        opportunity: eligible,
        policy,
        category: None,
    }];
    let mut decisions = [Decision::Retain(1)];
    assert!(!manager.plan(restored_key, &requests, &mut decisions, None));
    assert_eq!(decisions, [Decision::Native]);
    assert!(manager.plan(
        SourceKey::authored(moved, 3).unwrap(),
        &requests,
        &mut decisions,
        None
    ));
    assert_eq!(decisions, [Decision::Retain(14)]);
}

#[test]
fn bad_cosave_records_cannot_publish_a_partial_ledger() {
    let mut manager = LootManager::new(
        93,
        NonZeroU16::new(2).unwrap(),
        NonZeroU32::MIN,
        NonZeroU32::MIN,
    )
    .unwrap();
    assert!(manager.close(source(MOJAVE_AMMO_BOX)));
    assert!(manager.close(source(TTW_AMMO_BOX)));
    let mut data = Campaign::new(manager, None).save();
    let version = Campaign::VERSION;
    for end in 0..data.len() {
        assert!(Campaign::load(version, &data[..end], Some).is_none());
    }
    assert!(Campaign::load(version + 1, &data, Some).is_none());
    assert!(Campaign::load(version, &data, |_| None).is_none());
    assert!(Campaign::load(version, &data, |_| Some(MOJAVE_AMMO_BOX)).is_none());
    assert!(SourceKey::authored(0xff04_b865, 0).is_none());
    let restored = Campaign::load(version, &data, Some).unwrap();
    assert_eq!(data, restored.save());
    // Version 7 appends the untracked-refill flag.
    let version_six = &data[..data.len() - 1];
    let restored = Campaign::load(6, version_six, Some).unwrap();
    assert_eq!(data, restored.save());
    // Version 6 appends a menu-offer count. This fixture has no offers.
    let version_five = &version_six[..version_six.len() - 2];
    // Version 5 adds recipe fingerprints to receipts. This fixture has
    // neither recipes nor plugin names or refill generations.
    for older in [5, 4] {
        let restored = Campaign::load(older, version_five, Some).unwrap();
        assert_eq!(data, restored.save());
    }
    let version_three = &version_five[1..version_five.len() - 2];
    let restored = Campaign::load(3, version_three, Some).unwrap();
    assert_eq!(data, restored.save());
    let prior_body = &version_three[..version_three.len() - 2];
    let previous_version = Campaign::load(2, prior_body, Some).unwrap();
    assert_eq!(data, previous_version.save());
    let original_version = Campaign::load(1, &prior_body[1..], Some).unwrap();
    assert!(!original_version.requires_native_generation());
    assert_eq!(data, original_version.save());
    data.push(0);
    assert!(Campaign::load(version, &data, Some).is_none());
}
