//! Resolve provider-supplied loot rules against the active load order.
//! DeferredInit owns file I/O and the native lookups. Gameplay sees only
//! resolved identities and verified program declarations.

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::OnceLock;

use libpsycho::os::windows::guarded_memory::prepare_current_process_memory_reader;
use serde::Deserialize;

use super::LootPolicy;
use super::native_memory::word;
use super::owners;

const EDITOR_ID_LOOKUP: usize = 0x0048_3A00;

/// Maximum private program copy allowed by the refill verifier.
pub(super) const MAX_REFILL_BYTECODE: usize = 4096;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Rules {
    protected_editor_ids: Vec<String>,
    editor_id_loss: Vec<LossRule<String>>,
    forms: Vec<Forms>,
    scripted_refills: Vec<ScriptedRefill>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Forms {
    plugin: String,
    requires: Option<String>,
    #[serde(default)]
    protected_items: Vec<u32>,
    #[serde(default)]
    protected_references: Vec<u32>,
    #[serde(default)]
    low_value_supplies: Vec<u32>,
    #[serde(default)]
    loss: Vec<LossRule<u32>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LossRule<T> {
    item: T,
    percent: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptedRefill {
    quest_owner: String,
    quests: Vec<u32>,
    bytecode_size: usize,
    fingerprint: String,
}

/// A reviewed refill program and its resolved quest references.
pub(super) struct RefillProgram {
    pub(super) bytecode_size: usize,
    pub(super) fingerprint: u64,
    pub(super) quests: Vec<u32>,
}

#[derive(Default)]
struct Protection {
    items: Vec<u32>,
    references: Vec<u32>,
    low_value_supplies: Vec<u32>,
    loss: Vec<(u32, u8)>,
    refills: Vec<RefillProgram>,
}

struct ResolvedLoss<'a> {
    form: u32,
    percent: u8,
    file: &'a Path,
}

static PROTECTION: OnceLock<Protection> = OnceLock::new();

impl Protection {
    fn add<'a>(
        &mut self,
        rules: Rules,
        index: &impl Fn(&str) -> Option<u8>,
        lookup: &impl Fn(&CStr) -> Option<u32>,
        file: &'a Path,
        loss: &mut Vec<ResolvedLoss<'a>>,
    ) -> Result<(), &'static str> {
        for group in rules.forms {
            let owner = index(&group.plugin).filter(|_| {
                group
                    .requires
                    .as_deref()
                    .is_none_or(|name| index(name).is_some())
            });
            for (output, ids) in [
                (&mut self.items, group.protected_items),
                (&mut self.references, group.protected_references),
                (&mut self.low_value_supplies, group.low_value_supplies),
            ] {
                if !valid_ids(&ids) {
                    return Err("invalid plugin-local form ID");
                }
                if let Some(owner) = owner {
                    output.extend(resolve_ids(owner, ids));
                }
            }
            for rule in group.loss {
                if !valid_id(rule.item) || rule.percent > 100 {
                    return Err(
                        "invalid item loss rule. Use a plugin-local form ID and percent in 0..=100",
                    );
                }
                if let Some(owner) = owner {
                    loss.push(ResolvedLoss {
                        form: (u32::from(owner) << 24) | rule.item,
                        percent: rule.percent,
                        file,
                    });
                }
            }
        }
        for name in rules.protected_editor_ids {
            let name = CString::new(name).map_err(|_| "EditorID contains a NUL byte")?;
            self.items.extend(lookup(&name));
        }
        for rule in rules.editor_id_loss {
            if rule.percent > 100 {
                return Err("invalid item loss percent. Use a value in 0..=100");
            }
            let name = CString::new(rule.item).map_err(|_| "EditorID contains a NUL byte")?;
            if let Some(form) = lookup(&name) {
                loss.push(ResolvedLoss {
                    form,
                    percent: rule.percent,
                    file,
                });
            }
        }
        for refill in rules.scripted_refills {
            let fingerprint = u64::from_str_radix(&refill.fingerprint, 16)
                .map_err(|_| "invalid refill fingerprint")?;
            if !(1..=MAX_REFILL_BYTECODE).contains(&refill.bytecode_size)
                || refill.quests.is_empty()
                || !valid_ids(&refill.quests)
            {
                return Err("invalid refill program declaration");
            }
            if let Some(owner) = index(&refill.quest_owner) {
                self.refills.push(RefillProgram {
                    bytecode_size: refill.bytecode_size,
                    fingerprint,
                    quests: resolve_ids(owner, refill.quests).collect(),
                });
            }
        }
        Ok(())
    }

    fn finish(mut self, mut loss: Vec<ResolvedLoss<'_>>) -> Self {
        for entries in [
            &mut self.items,
            &mut self.references,
            &mut self.low_value_supplies,
        ] {
            entries.sort_unstable();
            entries.dedup();
        }
        loss.sort_unstable_by_key(|rule| (rule.form, rule.percent));
        for rules in loss.chunk_by(|first, second| first.form == second.form) {
            let first = &rules[0];
            let last = &rules[rules.len() - 1];
            if self.items.binary_search(&first.form).is_ok() {
                continue;
            }
            if first.percent == last.percent {
                self.loss.push((first.form, first.percent));
            } else {
                log::warn!(target: "LOOT",
                    "Item {:08X} has conflicting loss multipliers ({}% in {}, {}% in {}). Using the configured category rate.",
                    first.form, first.percent, first.file.display(), last.percent, last.file.display(),
                );
            }
        }
        self
    }

    fn apply_loss(&self, form: u32, mut policy: LootPolicy) -> LootPolicy {
        if let Ok(index) = self.loss.binary_search_by_key(&form, |&(item, _)| item) {
            policy.scarcity = policy.scarcity.scaled_by_percent(self.loss[index].1);
        }
        policy
    }
}

fn valid_id(id: u32) -> bool {
    (1..=0x00FF_FFFF).contains(&id)
}

fn valid_ids(ids: &[u32]) -> bool {
    ids.iter().copied().all(valid_id)
}

fn resolve_ids(owner: u8, ids: Vec<u32>) -> impl Iterator<Item = u32> {
    let owner = u32::from(owner) << 24;
    ids.into_iter().map(move |local| owner | local)
}

/// Load provider rules against the active file table at DeferredInit.
pub(super) fn initialize(path: &Path) -> Result<(), String> {
    prepare_current_process_memory_reader().map_err(|_| "native memory reader unavailable")?;
    let files = owners::initialize().ok_or("invalid selected-file table")?;
    let index = |name: &str| {
        files
            .iter()
            .position(|file| file.eq_ignore_ascii_case(name.as_bytes()))
            .and_then(|index| u8::try_from(index).ok())
    };
    let protection = load_rules(path, &index, &editor_id)?;
    let items = protection.items.len();
    let references = protection.references.len();
    let loss = protection.loss.len();
    PROTECTION
        .set(protection)
        .map_err(|_| "exceptions already initialized")?;
    log::info!(target: "LOOT", "Compatibility exceptions protect {items} item types and {references} placed objects or actors.");
    if loss != 0 {
        log::info!(target: "LOOT", "Loaded scarcity multipliers for {loss} item types.");
    }
    Ok(())
}

fn load_rules(
    path: &Path,
    index: &impl Fn(&str) -> Option<u8>,
    lookup: &impl Fn(&CStr) -> Option<u32>,
) -> Result<Protection, String> {
    let mut files = Vec::new();
    for entry in fs::read_dir(path).map_err(|error| format!("{}: {error}", path.display()))? {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("toml"))
        {
            files.push(path);
        }
    }
    if files.is_empty() {
        return Err(format!("{} has no loot rule files", path.display()));
    }
    files.sort();
    let mut protection = Protection::default();
    let mut loss = Vec::new();
    for file in &files {
        let input =
            fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))?;
        let rules =
            toml::from_str(&input).map_err(|error| format!("{}: {error}", file.display()))?;
        protection
            .add(rules, index, lookup, file, &mut loss)
            .map_err(|error| format!("{}: {error}", file.display()))?;
    }
    Ok(protection.finish(loss))
}

fn editor_id(name: &CStr) -> Option<u32> {
    type Lookup = unsafe extern "C" fn(*const c_char) -> *const c_void;
    // SAFETY: DeferredInit runs after the active plugins are loaded. The
    // lookup borrows a NUL-terminated EditorID and may return a null form.
    let lookup: Lookup = unsafe { std::mem::transmute(EDITOR_ID_LOOKUP) };
    let form = unsafe { lookup(name.as_ptr()) };
    word(form as usize, 0x0C).filter(|id| *id != 0 && *id >> 24 != 0xFF)
}

/// Whether an explicit provider rule protects this item.
pub fn is_protected_item(form: u32) -> bool {
    PROTECTION
        .get()
        .is_none_or(|rules| rules.items.binary_search(&form).is_ok())
}

/// Whether an explicit provider rule protects this placement.
pub fn is_protected_reference(form: u32) -> bool {
    PROTECTION
        .get()
        .is_none_or(|rules| rules.references.binary_search(&form).is_ok())
}

/// Whether the value floor may be bypassed for this expendable supply.
pub(super) fn is_low_value_supply(form: u32) -> bool {
    PROTECTION
        .get()
        .is_some_and(|rules| rules.low_value_supplies.binary_search(&form).is_ok())
}

/// Scale the configured loss for a concrete item after source factors.
pub(super) fn apply_item_loss(form_id: NonZeroU32, policy: LootPolicy) -> LootPolicy {
    PROTECTION
        .get()
        .map_or(policy, |rules| rules.apply_loss(form_id.get(), policy))
}

/// Reviewed refill programs resolved against the active load order.
pub(super) fn refill_programs() -> &'static [RefillProgram] {
    PROTECTION.get().map_or(&[], |rules| &rules.refills)
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::num::NonZeroU32;
    use std::path::Path;

    use super::{Protection, load_rules};
    use crate::loot::{
        Decision, LootConfig, LootItem, LootSource, Opportunity, RollKey, Slot, Stack, StackKind,
    };

    #[test]
    fn custom_loss_rules_can_target_authored_stock() {
        // These are FalloutNV.esm forms, including the native Lockpick EditorID.
        const CAPS: u32 = 0x0000_000F;
        const LOCKPICK: u32 = 0x0000_000A;
        let rules = toml::from_str(
            r#"
            [[forms]]
            plugin = "FalloutNV.esm"

            [[forms.loss]]
            item = 0x00000F
            percent = 50

            [[editor_id_loss]]
            item = "Lockpick"
            percent = 0
            "#,
        )
        .unwrap();
        let index = |name: &str| (name == "FalloutNV.esm").then_some(0);
        let lookup = |name: &CStr| (name == c"Lockpick").then_some(LOCKPICK);
        let mut protection = Protection::default();
        let mut loss = Vec::new();
        protection
            .add(rules, &index, &lookup, Path::new("custom.toml"), &mut loss)
            .unwrap();
        let protections = protection.finish(loss);
        let config =
            LootConfig::from_ini("[Loot]\nbEnabled=1\niPreset=2\n[LootCustom]\niMiscLoss=100\n")
                .unwrap();
        let policy = config.policy(LootSource::Container { locked: false }, LootItem::Misc);
        let key = RollKey {
            campaign: 17,
            source: 0x1394_04,
            slot: 0,
        };
        let decision = |form| {
            let id = NonZeroU32::new(form).unwrap();
            let stock = Opportunity::Eligible(Slot {
                original: Stack {
                    form: id,
                    count: NonZeroU32::new(4).unwrap(),
                    group: id,
                    unit_value: 1,
                },
                alternatives: &[],
                kind: StackKind::Counted,
                minimum_count: 0,
            });
            protections.apply_loss(form, policy).decide(stock, key)
        };
        assert_eq!(decision(CAPS), Decision::Retain(2));
        assert_eq!(decision(LOCKPICK), Decision::Native);
    }

    #[test]
    fn protected_items_and_conflicting_multipliers_use_existing_policy() {
        let index = |name: &str| (name == "FalloutNV.esm").then_some(0);
        let lookup = |name: &CStr| (name == c"Caps001").then_some(0x0000_000F);
        let mut protection = Protection::default();
        let mut loss = Vec::new();
        let form_rules = r#"
            [[forms]]
            plugin = "FalloutNV.esm"
            protected_items = [0x00000A]

            [[forms.loss]]
            item = 0x00000A
            percent = 25

            [[forms.loss]]
            item = 0x00000F
            percent = 50
            "#;
        let editor_rules = r#"
            [[editor_id_loss]]
            item = "Caps001"
            percent = 0
            "#;
        for (file, source) in [("forms.toml", form_rules), ("names.toml", editor_rules)] {
            protection
                .add(
                    toml::from_str(source).unwrap(),
                    &index,
                    &lookup,
                    Path::new(file),
                    &mut loss,
                )
                .unwrap();
        }
        let protections = protection.finish(loss);
        let config = LootConfig::from_ini("[Loot]\nbEnabled=1\niPreset=1\n").unwrap();
        let policy = config.policy(LootSource::Container { locked: false }, LootItem::Misc);
        assert!(protections.items.contains(&0x0000_000A));
        assert_eq!(protections.apply_loss(0x0000_000A, policy), policy);
        assert_eq!(protections.apply_loss(0x0000_000F, policy), policy);
    }

    #[test]
    fn companion_protections_follow_active_owners_and_dependencies() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config/LootRules");
        let without_perks = |name: &str| match name {
            "FalloutNV.esm" => Some(0),
            "Fallout3.esm" => Some(0x19),
            _ => None,
        };
        let base = load_rules(&path, &without_perks, &|_| None).unwrap();
        assert!(base.references.binary_search(&0x1909_18B0).is_ok());
        assert!(base.references.binary_search(&0x1902_D508).is_ok());
        assert!(base.references.binary_search(&0x0609_18B0).is_err());
        assert!(base.items.binary_search(&0x0003_997E).is_ok());
        assert!(base.items.binary_search(&0x0003_C345).is_err());
        assert!(base.low_value_supplies.binary_search(&0x0000_000F).is_ok());

        let with_perks = |name: &str| match name {
            "S6S Base Game Perks Redux.esp" => Some(0xBA),
            _ => without_perks(name),
        };
        let active = load_rules(&path, &with_perks, &|_| None).unwrap();
        assert!(active.items.binary_search(&0x0003_C345).is_ok());
    }
}
