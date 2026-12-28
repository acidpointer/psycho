# ATOM Loot Manager and Loot Director

ATOM has the planner, source-generation ledger, director history, MCM settings,
and xNVSE co-save integration. The native adapters handle eligible generated
container and authored corpse loot, empty-roll persistence, aid substitution
within flat and nested recipes, fixed worn gear, and authored mine breakage.
Full native resets also reduce eligible fixed stock, including original
Caesar's Favour refills. A verified full reset starts a separate roll and
retires the container's previous empty-roll receipts. Combat deaths reduce
eligible fixed stock and surplus in isolated leveled stacks.
The Director can observe confirmed authored loose ammunition pickups and
adjust scarcity on newly generated container ammunition. The
[delivery plan](#delivery-order-and-acceptance) covers fixed stock on first
exposure, combat generations, loose loot, harvest and mine coverage, wider
variety and observation, and save compatibility. In-game acceptance is pending.

## Player experience

Scavenging should yield modestly less useful surplus and more variety within
places that make sense. A locked ammunition cache should still be worth opening.
A raider's body should reflect what the raider carried, with some variation
in spare supplies. A clinic should remain a better place to look for medicine
than an ammunition box. Familiar routes should be less predictable across new
characters, and a find should stay consistent once the player could see or use
it. Existing worlds, scripted rewards, and unusual hand-placed finds retain
their purpose.

Build **Loot Manager** as an independent ESP-less ATOM subsystem. It owns
eligibility, item pools, per-source outcomes, and native loot adapters. The
optional **Loot Director** is a policy inside that subsystem. It observes
what the player actually takes and gently adjusts the odds of future eligible
rolls. Static scarcity and shuffle work with the director disabled. ATOM adds
no player-facing announcements for individual decisions.

## First playtest candidate

The first candidate should support ATOM as the only scavenging modifier. It
must cover static scarcity and contextual variety for containers, bodies and
loose items, including authored corpses and verified respawning caches. Worn equipment
condition, initial and subsequent harvest scarcity, and breakage of
non-player mines on disarm are also in the candidate's scope. Give these
mechanics separate controls and qualify their independent engine boundaries.
Qualify ATOM's preset rates against the loot acquired on representative routes.

Large modlists are a primary acceptance profile. Use winning live records,
source relationships and confirmed operations. Support mod-added items, lists,
and references through those capabilities, including plugin-created sources
when they can prove their ownership and lifetime. Require pass-through for
unknown scripts, quest relationships, player storage, and another provider's
unproven route. Exercise native and quick-loot paths against the same source
generation. Test the TTW protection cases with ATOM as the sole scavenging
modifier. Test fresh and formerly modded saves separately. Changes previously
saved to inventories, placed references and quest state can persist after
removing the mod that made them.

## Protection rules

The Raven Rock player inventory container (`MQ09PlayerContainerRef1`) and
the Statesman wrecked Protectron (`MS18WreckedProtectron01REF`) both need
reference-level protection. The installed TTW `Fallout3.esm` confirms a
placed object for the former and a creature reference for the latter. The
creature base defines both ordinary inventory and a death item (`CNTO`
and `INAM`).
In the local `FalloutNV.esm`, Donovan's wrench has record flags
`0x00000400`. Office ID, fingers and ears have zero record flags. Those
headers alone cannot distinguish ordinary junk from protected progression
objects. Use these cases to exercise protection at the source, item and
reference level. For the same reason, an absent quest flag cannot make an
otherwise ambiguous item eligible.

### Bundled and custom exceptions

ATOM loads all TOML files in `Data/config/Atom/LootRules` at DeferredInit.
Each bundled `*.exceptions.toml` file supplies an independent list. Rule files can
bind local IDs to their owning plugin, require another active plugin, or
resolve item EditorIDs. The loader publishes the resolved IDs once for the
session. Adapters apply these protections before scarcity or condition
writes. Startup logs report the resolved counts and identify unreadable or
invalid rule files. Restart the game to apply changes to these files.

Add a file such as `my-mod.exceptions.toml` in the same directory. A
`[[forms]]` group names the owning `plugin`, can limit itself with `requires`, and declares
`protected_items`, `protected_references`, or `low_value_supplies` as
plugin-local IDs. Top-level `protected_editor_ids` holds named item
exceptions whose IDs are resolved by the game. Protection wins over a
low-value supply exception. Eligibility for NPCs and other live actors
comes from the current engine state and uses the same rules for every mod.

```toml
[[forms]]
plugin = "MyMod.esp"
protected_items = [0x000800]

[[forms.loss]]
item = 0x000801
percent = 50

[[editor_id_loss]]
item = "MyModScavengeAmmo"
percent = 0
```

`percent` multiplies the item's configured loss chance after source factors.
`50` uses half that chance and `0` stops scarcity for the item. Generated
containers, fixed stock and isolated combat stacks use the item's actual
FormID for this lookup. Aid substitution uses the same effective loss
chance as reduction. The Director policy uses the adjusted ammo rate as
its baseline and preserves a zero loss chance. Protection takes precedence.
When multiple rules resolve to the same item with different multipliers,
ATOM logs the conflict and uses the configured category rate for that item.

`stock-rules.toml` holds the low-value supply and scripted refill rules.
When merging an upgrade into an existing installation, replace the old
bundled lists, including `Compatibility.toml` from earlier builds. Keep
custom entries in their own files so each bundled list can be enabled
independently.

| Bundled list | Protection |
|---|---|
| [Base-game items](../atom/config/LootRules/base-game.exceptions.toml) | Five protected base-game items and the Classic Pack canteen. |
| [TTW progression items](../atom/config/LootRules/ttw-progression.exceptions.toml) | Six progression items including Office ID and Super Mutant Blood. |
| [Statesman Hotel](../atom/config/LootRules/statesman-hotel.exceptions.toml) | The wrecked Protectron placed reference. |
| [Raven Rock](../atom/config/LootRules/raven-rock.exceptions.toml) | The player's gear recovery container. |
| [Sweet Perk Overhaul](../atom/config/LootRules/sweet-perk-overhaul.exceptions.toml) | 47 creature ingredients while the Sweet Perk Overhaul base plugin is loaded. |
| [MaalyG Skill Books](../atom/config/LootRules/maalyg-skill-books.exceptions.toml) | 15 skill book EditorIDs. |
| [Cyberware](../atom/config/LootRules/cyberware.exceptions.toml) | 115 Cyberware EditorIDs. |

With ATOM as the sole scavenging modifier, verify the startup line
`[LOOT] Compatibility exceptions protect`. On a save branch before Raven Rock,
compare the contents of the recovery container with the equipment taken by
the quest. In the Statesman Hotel, confirm that the quest robot's native
inventory and drops remain available. With Sweet Perk Overhaul enabled, check
that a generated multi-unit stack of a listed creature item stays at its
native count under Hardcore. Harvest scripts belong to the flora adapter work.
[Runtime plugin identity](fnv_extended_plugin_limit_engine_contract_and_plan.md#native-storage-and-identity-contracts)

## Engine evidence and open boundaries

In the installed base master, `LootAmmoBoxGeneric` (`0002FE89`) contains
`LootAmmoGeneric100` (`0002FE8B`), a list with repeated entries
and distinct level thresholds. `LootAmmo9mm` (`00096C0F`) and
`LootAmmo556mm` (`0002FE73`) are distinct leveled lists. Each mixes a
single round with larger boxes or stacks in its entries. Preserve the unit
count separately from the roll and retain cartridge compatibility when
substituting ammo. The master contains 2,738 `LVLI` records, 37 with a global
chance field, and 2,478 container bases, 124 with scripts. Container bases,
reference instances and list entries have different scopes. The list system
also has nested entries, level eligibility, chance-none, and per-count
behavior. [FNV record definitions](https://github.com/TES5Edit/TES5Edit/blob/dev-4.1.5/Core/wbDefinitionsFNV.pas)
[GECK leveled items](https://geckwiki.com/index.php/LeveledItem)

Vendored xNVSE's inventory reader combines authored base quantities with
instance deltas. An entry carrying `ExtraLeveledItem` can override a base
quantity. Its presence alone cannot recover which source produced a stack once
the same item from different origins has merged. Inventory references are
temporary views. Container enumeration must not keep one alive across
mutation, a script dispatch, a frame, or a load. The native inventory contract
already establishes the base accessor at `0x0055D310` and existing-data
lookup at `0x00418520`. The latter can report missing data without creating
it. A missing result cannot be interpreted as a generated empty inventory.
[xNVSE inventory reader](../libnvse/xnvse/nvse/nvse/GameObjects.cpp)
[xNVSE extra-data layout](../libnvse/xnvse/nvse/nvse/GameExtraData.h)
[Native reset and getter contract](crash_20261020_levelup_inventory_plan.md)
[GECK inventory references](https://geckwiki.com/index.php?title=Inventory_reference)

The supported 1.4.0.525 executable confirms that the xNVSE activation point
at `0x0057318E` precedes reference resolution, recursion and native activation
dispatch. Native disassembly identifies separate windows for world pickup
(`0x00953FF0`), container transfer (`0x0075DC80`), and the Take All callback
(`0x0075DA60`). Transfer reads the menu's current side and can select the
player as the source. These are research anchors. Native caller coverage,
completion semantics and thread/lifetime proof are required before using any
window. An activation callback or a generic item-added event cannot stand in
for successful scavenging by the player. In particular, death-list addition
and the player perk that adds a list on kill have distinct behavior from an
ordinary item add.
Combat death dispatches perk entry point 21 from `0x0089DB45`, passing the
player as perk owner and the dying actor as the recipient. Its inventory can
therefore contain both combat stock and fresh perk grants by the end of the
death handler. The live-death adapter uses the absence of an instance entry
and checks the authored death-item recipe before touching a fixed stack.
Generated stacks outside the isolated-stack check and dropped references
still need separate provenance.
The ordinary menu path at `0x0075E030` delegates the selected entry and
requested count to `0x0075D6B0`. The Take All callback starts at `0x0075DA60`
and dispatches the `RemoveItem` virtual at call site `0x0075DC70`.
The single-item helper at `0x0075D6B0` chooses the player and container in
opposite roles depending on the active side. The ordinary transfer at
`0x0075DA51` passes both endpoints to `RemoveItem`. The separate branch
at `0x0075D7E4` passes a null destination. Take All dispatches the same
slot at `0x0075DC70` with the container or body as receiver and the player
as destination. Its reference-backed row branch calls the player's world
pickup slot at `0x0075DB16`. The primary reference, Character and
Creature vtables share the removal wrapper at `0x005750A0`. It calls the
shared inventory getter at `0x0057511A` before dispatching the downstream
operation at `0x0057515A`. That downstream function can call itself.
These paths identify attempts. The amount actually taken and the origin of
the units still need commit proof. Quick loot needs its own caller proof.

Ordinary ContainerMenu setup calls the full list builder at
`0x0075B67A`. The builder enumerates its source side through
`0x0075C5C2`, passing the reference at menu `+0x74`.
`0x00719F95` obtains the source inventory and iterator, then
`0x00719FB5` requests the first row before `0x0071A139` publishes
a row. The iterator setup calls the same create-or-attach getter at
`0x00575561`. The source-side build supplies a point to observe the
ordinary native offer. New attachment there cannot identify fresh stock.
[Radare2 evidence](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)
[Menu transfer disassembly](../analysis/radare2/output/gameplay/fnv_loot_menu_transfer.txt)
[List, transfer and world disassembly](../analysis/radare2/output/gameplay/fnv_loot_observation_boundaries.txt)
[xNVSE event implementation](../libnvse/xnvse/nvse/nvse/EventManager.cpp)
[GECK death entry point](https://geckwiki.com/index.php/Entry_Point)
[GECK OnAdd](https://geckwiki.com/index.php/OnAdd)

The shared getter at `0x004BF220` consumes a reference and can construct and
attach missing inventory data. Calling it to inspect loot can therefore
change initialization order. The `0x004D1960` path uses `0x004826D0` to cast
items to `TESScriptableForm` and may prepare scripted entries. Avoid using
that path as a generic generated-loot boundary. The distinct
`0x004D26D0` walk casts base entries to `TESLevItem`. A caller has both an
existing-data path and a new-data path. The leveled extra-data constructor
at `0x00432BE0` stores an argument and a state byte. Trace that data before
using it as provenance. Establish which callers prove first creation, which
merge or restore existing state, and whether source, item and script
protections survive that transition.
[Inventory provenance disassembly](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)

Projectile activation at `0x004FDE40` checks the mine capability and the
`0x200` flag before virtual disarm. On a successful disarm it returns before
the fallback activation call at `0x004FDF10`. The grenade override calls
`0x009C43E0`, which sets that flag before its statistic and optional XP
work, then runs a separate virtual update. Breaking a mine must preserve
this native first activation. The authored mine adapter observes its result
and uses the existing Disable queue. The separate fallback activation remains
under engine ownership. Disarm, pickup and reload still need gameplay checks.
[Mine activation evidence](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)

| Surface | First boundary to prove | Required alternate routes and failure behavior |
|---|---|---|
| Containers | A source-scoped generation or publication point with the reference, final native list result, and enough provenance to change only admitted generated stacks. Prefer an engine-owned result before any consumer sees it. | Trace ordinary opens, locked and terminal unlock paths, script opens, quick-loot inspection, reset, and load restore. If no suitable generation boundary exists, qualify a narrower first-access route only with proof of earlier exposure and player-deposit exclusion. With ambiguous provenance or exposure, seal the source as native for that generation. |
| Corpses | Post-death inventory finalization after authored and perk-injected death items, with a proven pre-loot interval. Qualify authored dead references under a separate adapter or admission route. | Trace player and NPC kills, creatures, combat drops, death scripts, reanimation/resurrection and despawn. Keep live equipment, dropped weapons and scripted/death-reward inventory native unless its exact origin and preservation rules are proven. |
| Loose world loot | A verified placed-reference preparation point before **both** first render and interaction, with a persistent authored identity. | Trace interiors, exterior neighbors, fast travel, detach/reattach, render, activation and save restore. Version one of the adapter can suppress approved ordinary placements once per generation. A replacement needs separate proof that the native placement remains valid for the new model, collision, ownership and activation. Unknown or already exposed references keep their native state. |
| Acquisition | A completed player pickup or transfer with source, direction, item and successful unit count. Capture facts while the transfer context is valid and publish only after success. | Cover the ordinary menu, Take All, loose pickup and quick loot where an equivalent post-success fact can be proven. Ignore barter, grants, crafting, companion moves, player deposits, failed transfers and pickups of the player's own drops. An unsupported path yields no director observation. |
| Equipment condition | Instance-level condition while a native loot result is still private. | Preserve protected or pristine items, equipped and disarmed weapons, stack extras and exact ownership. Verify already damaged gear and no repeated degradation across opens and reloads. |
| Flora | Harvestable eligibility with proven per-reference availability and native regrowth generation. | Verify FNV, DLC and TTW plants, alternate harvest scripts, theft and regrowth. Apply scarcity before a plant can be seen or harvested. Preserve each provider's script and normal restoration. |
| Mines | Verified non-player mine disarm and the reward-producing path at its actual commit point. | Verify native success and failure, player mines, scripted traps, remote detonation, and clear feedback. Keep the activation and quest callbacks intact when suppressing an item reward. |

Before production changes to a surface, trace the actual supported executable's
callers, ordering, ABI, threads, reference lifetime, native serialization,
and any Psycho/ATOM overlap. For loose objects, a cell scan alone cannot prove
that the player had no earlier view of a reference. For containers and bodies,
rewriting an already visible menu can invalidate its rows and bypass other
loot providers. Neither is an acceptable late fallback.

The ordinary cell-attach loop tests the disabled bit at `0x0054BEB3` before
queueing a model at `0x0054BF95`. The queued-reference completion path can
already have read that bit at `0x00440C17` before it acquires the cell's
reference lock at `0x00440C67`. Changing the bit in one loop therefore
requires a separate proof that the reference has no in-flight publication,
as well as proof it was never exposed. This boundary remains open.
[Attach and queue evidence](../analysis/radare2/output/gameplay/fnv_loot_nested_and_exposure.txt)

### Generated container loot adapter

In `0x004D1440`, FNV walks authored `TESLevItem` entries, checks the live
destination for the per-list generation marker at `0x004D1380`, and only
then constructs a disposable `TESContainer` on its stack. `0x00487F70`
resolves the native roll into it and `0x00482090` applies optional author
metadata. The sole direct call to the publisher `0x00482770` is at
`0x004D15C6`. ECX is the intact scratch receiver, the two stack arguments
are the provenance ordinal and the destination data, and the callee uses
`ret 8`. The caller destroys the temporary after return. The publisher
allocates native per-stack extra data and copies the supplied count and
form into inventory through `0x004C29A0`. Existing destination inventory
is outside the temporary result. [Publication disassembly](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)

The adapter captures the current call target at DeferredInit. On the
gameplay thread it can reduce generated expendable stacks or scale explicitly
worn equipment in the native temporary before invoking that target once.
Loot initialization and MCM settings publication run independently of input
hook admission.
Guarded copies establish the destination owner and the complete scratch
list. It admits ordinary authored, unowned containers.
Persistent, deleted, linked, owned, scripted, and No AI Acquire references
stay under native ownership. It stages every edit before writing an aligned
word. A malformed list, a repeated write address, or a list beyond 256 rows
keeps the complete result native.

An ordinary pickable `ExtraLock` qualifies for the configured lock discount.
FNV's unlock routine clears the lock bit and keeps the level, so the discount
still applies if first publication comes after a successful lockpick. The
adapter leaves keyed, scaled, or special locks and teleport-linked references
under native ownership. The Gun Cabinet `00151F97` in Nipton Road General
Store is a vanilla fixture with an unkeyed level-50 lock and leveled ammo.
With Custom Ammo Loss at 100% and both condition settings at 100%, compare
first publication across untouched save branches. Locked Factor at 0% keeps
generated ammo counts native. At 100%, ATOM can remove eligible plain ammo
rows. Check that an ordinary unlock and a save/reload preserve the lock and
inventory behavior. [Lock evidence](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)

Count edits cover playable unscripted ammo and thrown weapons, ordinary
stacked aid, and miscellaneous supplies that pass the value and weight
limits. Aid with scripted effects and miscellaneous items with scripts stay
native. The adapter admits absent row metadata or pristine condition with
no owner or rank. Complete removal requires absent row metadata. Rows with
metadata, authored corpses and respawning containers retain a positive count.
Condition edits require playable, unscripted armor or weapons and
scratch-local metadata containing a worn condition and no owner or rank.
FNV allocates its own metadata in `0x004818E0`, copies the native condition
fraction at `+0x08`, and converts it to item health during publication at
`0x0040EA20`. ATOM scales only the fraction and leaves pristine gear and
authored ownership intact. [Item and condition evidence](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)

FNV attaches generation markers to positive stacks and substitutes one for
a zero count. ATOM removes eligible rows from the private list through
`TESContainer::Remove` at `0x00481790`. It verifies the scratch spine and
row uniqueness before invoking that routine. Native removal unlinks the
exact row and frees it through the ordinary scratch destructor.

When ATOM empties a roll, the `LOOT` record preserves the reference,
container base, leveled list, native ordinal, authored count, and winning
recipe fingerprint. The hook
at `0x004D1539` chains the native marker predicate first. A matching receipt
can then keep the roll empty during reconstruction or ordinary access.
Receipt replay also applies when the player disables Loot. ATOM rechecks
live source protections and matches a bounded recipe fingerprint. It
covers plain list settings, ordered nested entries and their live
scarcity eligibility. It uses plugin names and local IDs so reordered
slots can preserve the same recipe. Global chance, unknown flags and extra
entry metadata leave no verified receipt, and ATOM keeps a positive
count when it cannot safely record an empty roll. Respawning containers
retain FNV's own generation markers. The v3 and v4 empty receipts lack
recipe evidence, so Fallout may generate those lists again. Other valid
history migrates. [Recipe reader](../atom/src/loot/native/leveled.rs)

The saved campaign seed combines with the authored reference and native
ordinal for subsequent rolls. A save before first generation preserves the
seed as well.
An existing save with no `LOOT` record remains restricted to verified native
generation even when saved before its first eligible roll. This includes an
existing save with no physical co-save. FNV can also
invoke the walker during changed-reference reconstruction
through `TESObjectREFR::InitItem`. The adapter only replays receipts during
save reconstruction and can evaluate a fresh private list after successful
`PostLoadGame`, including when FNV invokes the publisher before the next
input sample. The native publication boundary and its main-thread check
admit this operation. Other campaign operations still require a current
gameplay input sample. Native generation with no row remains empty, and the
adapter leaves existing inventories and runtime item-extra lists intact.
[Container adapter](../atom/src/loot/native/container.rs), [reference initialization evidence](crash_20260802_encounter_zone_form_guard.md)

### Fixed equipment condition

`0x004D1610` skips leveled forms and rows with no metadata. It allocates an
extra-data list, adds authored count and metadata at `0x004D1717`, and creates
an entry with a zero count delta. `0x004D177D` publishes the private entry
through `0x004C3380`. ATOM chains that call and can scale the private absolute
health value before the publisher consumes it. It admits only ordinary
container and corpse sources, a single extra list with health and optional
count, and a form absent from the destination deltas. It preserves the native
record during co-save restoration, forbids changes to pristine or broken
equipment, and leaves the original base and extra lists on existing stacks
untouched. Plain authored counts use a different path.

In an untouched Nipton Tinker House, cabinet `00139404` has a direct Single
Shotgun `000E393B` at 15% condition. Compare first access in save branches
with Custom Weapon Condition at 100% and 50%. Expected values are 15% and
approximately 7.5%, subject to the menu's rounding. Reopen, save and reload,
and deposit a different instance of the same weapon to confirm its health
remains intact. `atom-latest.log` reports the authored hook at initialization
and the count of adjusted gear entries when you save.
[Authored adapter](../atom/src/loot/native/authored.rs), [Native evidence](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)

### Fixed stock and Caesar's Favour

The native `ResetInventory` command (`0x11ED`, execute `0x005DAC60`) dispatches
mode zero to the reference's reset slot. On TESObjectREFR, `0x00574920`
detaches old inventory changes, creates fresh `InventoryChanges::Data`, and
resolves leveled stock. The engine can force the partial branch for a quest
object. ATOM chains the reset entry during DeferredInit and scopes proof to
that invocation on the gameplay thread. The full branch runs the leveled
walker at `0x005749D1`, the authored walker at `0x005749E1`, and the scripted
walker at `0x005749E9`. ATOM evaluates fixed stock after the scripted walker
returns, while the Data is still attached and before native empty cleanup
at `0x005749F1`. The scripted walker also runs during partial resets.

The cdecl getter at `0x0057499E` is specific to the full rebuild branch.
Before chaining it, ATOM requires a container reference with no attached
container-changes extra. It then verifies the getter returned the inventory
that Fallout attached to that same registered reference. The verified branch
retires the old receipts and advances the saved generation before the
leveled pass, including while Loot is disabled with an active campaign.
The generation, exact attachment and load interval must survive to each
fixed removal. A scoped partial or unverified container reset preserves the
native generated stock. The marker hook skips saved empty-roll replay
inside the reset. The two callsite hooks install together. If they cannot
install, the reset entry can still identify resets and preserve native
stock. If the entry itself cannot install, new fixed reductions are
unavailable and ordinary stock paths keep their existing hooks. Save
summaries distinguish verified full resets from confirmed stock reductions.
The read-only `.research/fnv_decomp` tree at revision `091be58e` exposes
the same sequence in `TESObjectREFR::ResetInventory`. The matching retail
1.4.0.525 disassembly verifies the calling conventions and branches.
[Reset and walker disassembly](../analysis/radare2/output/gameplay/fnv_loot_observation_boundaries.txt)
[Reset adapter](../atom/src/loot/native/fixed/reset.rs)

```text
Before
  full getter -> campaign generation
  authored walker -> campaign generation -> fixed removal

With reset-scoped proof
  ResetInventory -> full getter -> attached Data and new campaign generation
                 -> leveled walker checks that proof
                 -> scripted walker returns -> checked fixed removal
```

A fixed stack must have plain metadata and a unique form absent from both
existing destination deltas and every winning leveled recipe for that box.
The leveled check shares a bounded traversal budget and passes ambiguous
recipes through. ATOM invokes native `RemoveItem` with the same arguments as
the command's no-destination route, which owns the signed count delta, save
flags, and inventory bookkeeping. No hold container, token, or shared base
count is used. A successful reduction can leave the fixed count at zero.
Initial plain fixed supplies still need their first-exposure boundary.
`TESObjectREFR::InitItem` calls the cdecl data getter at `0x0055E11B`, then
runs the leveled and authored walkers. The read-only probe chains that getter
and checks the same owner on the returned Data. It reports whether the
getter reused the attached inventory, attached different Data, or ran
during xNVSE save restoration. Probes count protected-source-checked
container recipes with at least one plain fixed row. A new attachment can
also occur during changed-reference reconstruction or after previous
exposure, so its receipt supplies no authority to edit stock. The probe
retains no native pointer after returning.
[Initial stock probe](../atom/src/loot/native/fixed/initial.rs), [Initialization disassembly](../analysis/radare2/output/gameplay/fnv_loot_source_admission.txt)

The original Caesar's Favour quest refills persistent containers via
`ResetInventory`. The bundled rules declare its reviewed refill program.
ATOM checks the winning activation bytecode, resolved quest bindings, the
container's respawn capability and the normal ownership, links and
protection rules. Any compatible placement can qualify through the same
checks. A different program needs its own provider declaration and review.
The quest owns opening boxes, stages, enable state and scheduling. FNV
keeps positive leveled markers for subsequent refills.

On an untouched test save, the Vault 11 food footlocker `000EA44B` in
`Vault11c` has four fixed food stacks of two each. Compare a native full
`ResetInventory` with Custom Aid Loss at 0% and 100%. At 100% the box should
stay empty after reopening and reloading, until FNV resets it again. For
the quest route, compare the 125-unit authored Legion currency stock in
`00163421` with Misc Loss at 0% and 100% after the quest's own three-day
refill. Verify the original quest advances on opening and still refills on
schedule. Save to check the `Container refills` line for a confirmed reduction.
[Reset adapter](../atom/src/loot/native/fixed/reset.rs), [Live refill checks](../atom/src/loot/native/refill.rs), [Native evidence](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)

### Same-list aid substitution

At the same private leveled publication used for scarcity, ATOM first lets
FNV resolve the roll. Substitution needs a single plain stack from a
one-count root. For a nested recipe, ATOM follows the winning entries and
requires the original form to trace to one leaf list. Repeated references
to the same leaf are allowed. Matching entries in distinct leaves,
unsupported list types and an exhausted traversal budget preserve the
resolved form. Each matching ancestor must use ordinary flags, no global
chance and a plain one-count child entry. The leaf must be flat with equally
leveled, equal-count entries. FNV resolves chance-none and levels before
publication. ATOM admits ordinary aid variants from the leaf with the same effect
settings, equip type, flags and addiction properties. Duplicate candidate
entries retain their relative weight. The selected item stays within the
native quantity and value, and cannot overlap fixed stock, another authored
root, or an existing destination entry. No extra FNV random draw occurs.

Oven `001389B6` in Nipton House `NiptonHouse5` contains `OvenFoodGood35NV`
with several qualifying foods. Set the Custom loss values to 0% and retained
condition to 100%. Compare Variety at 0% and 100% on independent untouched
save branches. The `Sent edits to Fallout` line counts swapped aid stacks when you
save. Check that the item comes from the
winning recipe with a compatible effect set and survives reopen and reload.
A native chance-none or a roll with no compatible alternative retains its
native result.

The Vault 22 entrance duffle bag `000FC1E2` in `Vault22a` uses the same
`FoodAll100` root in the installed FNV and TTW masters. That root has two
entries for `FoodGeneric100` and one for `FoodLiquor100`. FNV recurses into
a selected child at `0x004880FC` or `0x00488232` and publishes the resulting
ordinary stack. Compare Variety at 0% and 100% over untouched first-generation
branches with the loss values at 0% and condition at 100%. For rolls with a
compatible alternative, confirm a one-unit substitute from the original
child list, then reopen and reload. The bag's separate stocks stay available.
The substitutions require an actual in-game publication to verify.
[Substitution adapter](../atom/src/loot/native/variety.rs), [Native recursion evidence](../analysis/radare2/output/gameplay/fnv_loot_nested_and_exposure.txt)

The leveled publisher also reduces positive generated stacks on eligible
authored corpses. It requires dead life state, zero authored base health,
and a base with no script, template, or separate death item. Super mutants
use the ordinary rates, and other creatures use the creature factor for
aid and miscellaneous. Counts never go to zero on this corpse path.
Carried combat stock has a separate adapter. Combat drops and death-item
grants still have separate boundaries.
The Legionary `001547BE` in Nipton House (`NiptonHouse8Paranoid`) has native
leveled weapon entries and a separate fixed ear. Compare its generated worn
weapon condition across untouched save branches and verify the ear stays
available at either condition setting.

### Carried stock on combat death

The common kill owner at `0x0089D900` takes the victim in ECX, then the
killer and a float stack word, and returns with `RET 8`. Both ordinary
damage and explicit native kills enter it. It dispatches the player's
perk at `0x0089DB45`, and the ordinary kill requests life state 1 at
`0x0089EA4A`. The original runs through its death and equipment handling
before ATOM commits any inventory changes. ATOM requires an alive actor at entry and
the same registered actor in life state 1 or 2 after return, on the
gameplay thread. Active container, pickpocket, barter and loading menus
veto the change.

The adapter admits ordinary authored creatures and NPCs with a living
base and no script, vendor, companion, ownership, or quest protection.
For a concrete template chain it checks each registered same-type donor
and requires the native resolved bit at every inheritance link. Inherited
stock is copied at `0x00604D51` for NPCs and `0x005FB5D2` for creatures;
the engine sets the resolved bit after processing inherited components.
The native base-container accessor reads the effective live base, which
ATOM also uses as the recipe.

Native leveled actors commonly have an authored persistent reference and a
temporary live base. The kill adapter requires `ExtraLeveledCreature` from
the native selection at `0x004217F3`, a registered original spawner of the
same type with an authored actor list, a registered respawning selection,
and a materialized live base. It applies script, essential, and other base
protections to the original, selected and live actor data. Separate authored
death-item recipes must agree with the live recipe or be absent. Exact
origin and inventory are rechecked after the kill. Persistent references
outside this leveled route keep native loot. Runtime-spawned reference IDs
still require a separate durable identity. The co-save permits one decision
per authored reference, including these actors. A later respawn keeps native
loot until a durable native respawn generation can be verified.
[Template resolution evidence](../analysis/radare2/output/gameplay/fnv_loot_source_admission.txt), [Leveled actor provenance](../analysis/radare2/output/gameplay/fnv_encounter_roster_provenance.txt)

The [encounter registry](../atom/src/encounters/actor_reload.rs) supplies
one narrow exception for dynamic victims. Only an approved ATOM member
with a live binding, matching native start record, registered actor and
base, and a nonzero serial can participate. A private copy also requires
its exact live base instance and validated donor. The version 9 encounter
record saves a monotonic counter and unique member serials. The loot ledger
keys the decision by remappable donor base and serial. A base FormID and a
placed reference cannot share the same ID. No raw address enters the save.
The existing gameplay-thread kill adapter rechecks identity after the native
call and before edits. Stock authority lapses on detachment or load until
a verified rebind. Ambiguous ownership, old records, registry contention,
exhausted serials, protected stock and unrelated dynamic actors keep native
loot. Dynamic victims do not enter menu-source tracking.

For gameplay acceptance enable both systems. Compare two approved actors
from one donor, a private copy, a protected source and an unrelated runtime
actor. Check death during NPC combat, save/load before death, reopening
the same corpse and loading after retirement. Each eligible lifetime has at
most one reduction. Native equipment, death rewards and outside runtime
stock must survive unchanged. Existing authored corpse policy still applies.

The adapter reads the existing inventory through
`0x00418520` on the extra-data list at reference `+0x44`; this lookup
cannot initialize a missing inventory. Direct carried stock is in the
actor base container at `+0x64` with its list head at `+0x68`. A candidate
must have a single plain authored row, no native instance entry, and no
possible overlap with the winning leveled stock or the authored death-item
recipe. A form list or unsupported death recipe supplies no proof of
separation. This preserves perk items already merged into instance
entries, equipment instances and separately spawned drops. The same
unscripted item checks and creature rates apply as for other loot paths.

The generated path copies plain multi-unit stacks before the call. It
requires a single instance list, a matching positive native delta, and
extras limited to `ExtraLeveledItem` and `ExtraCount`. The ordinal refers
to the winning `TESLevItem` rows in `0x004D1440`; the publisher attaches
that ordinal at `0x00482831` and publishes the stack at `0x00482881`.
After the call, the actor must still own the same inventory entry,
instance list, marker and count. The marker's root must contain the live
form, with no overlap from other carried rows or the separate death-item
recipe. This admits ordinary ammo, aid and miscellaneous supplies.
Single items, merged stacks and thrown equipment stay native.

Fallout's shared `RemoveItem` virtual at `+0x17C` owns the inventory delta
and persistence. Generated edits pass the exact instance list, which
FNV compares at `0x004C3CAA`. The partial branch at `0x004C40AA` updates
the delta and the instance count together. ATOM retains at least one
unit to preserve the native ordinal marker and verifies the result.
The adapter rechecks the registered corpse and its current Data around
each removal. The co-save closes the authored source once, so an already
processed reference cannot roll again after reanimation or reload. The
hook adds no polling, TLS, heap allocation or save format. Inventory and
recipe walks use bounded scratch storage.

The original kill adapter supported fixed stock only.

```mermaid
flowchart LR
    Reset[Full reset] --> Stock[Fixed-stock checks]
    Death[Completed native kill] --> Stock
    Stock --> Inventory[Native removal]
```

The kill adapter now also verifies generated instances across the native call.

```mermaid
flowchart LR
    Reset[Full reset] --> Stock[Fixed-stock checks]
    Alive[Alive inventory copy] --> Death[Completed native kill]
    Death[Completed native kill] --> Stock
    Death --> Carried[Retained leveled instance checks]
    Stock --> Inventory[Native removal]
    Carried --> Inventory
```

For the vanilla fixture, the Crashed Vertibird sentry bot `001745CE` has
40 authored Electron Charge Packs and one missile. Its separate
`DeathItemSentrybot75` list can yield Scrap Metal. Compare untouched
branches with Custom Ammo Loss at 0% and 100% and other scarcity rates at
0%. Kill it before it can spend the carried ammo. Expect only distinct,
untouched carried ammo to disappear at 100%. Verify native death loot and
equipment across reopen and reload, and check that perk rewards and
protected actors remain intact. The TTW master makes this particular
reference persistent, so it exercises the pass-through there. Save to
check the combat loot line for a confirmed reduction or a skip reason.

For a vanilla generated-stock fixture, the Crazed Chem Addict `00160845`
in the El Rey Motel has `CapsChange50` as a carried root and no separate
death item. When its native roll has multiple caps, compare save branches
with Custom Misc Loss at 0% and 100%. Keep other rates at 0%. The 100%
branch should retain one cap and leave the actor's equipment unchanged.
Open, save, reload and reopen the body with the remaining cap still in
place. The save log should confirm a generated carried-stock reduction.
For the leveled-actor route, choose an ordinary authored spawner from the
active load order. Museum Station contains one reproducible example in TTW.
Test a save branch before the kill, with a native roll that has a distinct
multi-unit supply stack. Compare 0% and 100% Custom loss for that category.
At 100% expect the verified generated instance to retain one unit, native
equipment and death grants to stay available, and the log to report fewer
rolled supplies. Verify the remaining count after reload. This checks
the first decision for that authored reference. Fallout chooses the
archetype from the winning leveled list, including overrides and mod-added
actors. ATOM verifies the live origin, template, inventory and death state.
[Death adapter](../atom/src/loot/native/fixed/death.rs), [Kill evidence](../analysis/radare2/output/gameplay/fnv_loot_combat_corpse.txt), [Generated instance evidence](../analysis/radare2/output/gameplay/fnv_loot_carried_instances.txt)

### Reading the loot log

Filter `atom-latest.log` for `[LOOT]`. Startup shows the chosen preset,
loss and condition rates, protection counts, and which game events ATOM
can handle. The load message explains whether ATOM restored loot history
and whether it will only handle new loot rolls and verified gameplay events.

Save to report activity since the previous save, load, or settings change.
Generated loot reports how many container and placed-corpse rolls ATOM
edited before passing them to Fallout, with separate counts for reduced
stacks, aid swaps, and gear condition changes. It also reports saved empty
rolls that stayed empty, or why no edits reached Fallout. Combat loot
reports confirmed fixed and generated stock reductions and groups unchanged
kill checks by reason. Container refills, directly placed gear, mine break
requests, and verified Director pickups appear when they occurred. The
Director expresses its effect on future ammo rolls in percentage points.
Callbacks accumulate counts during gameplay and emit no per-item messages.
Generated inventory and combat checks report one source example per outcome
when available, with reference, base and cell FormIDs. Names are looked up
from authored bases at save. The initial fixed-stock probe has its own lines
and records observations without changing inventory.

With ATOM as the sole scavenging modifier, open an eligible container, kill
an eligible actor and save. Compare the counts with the inventories. A second
save with no further loot activity should skip the first save's messages.
An unresolved template or a persistent reference without native leveled
provenance should give a readable skip reason if it passes the earlier
reference protection checks.

### Authored mine disarm

The `BGSProjectile` activation slot at `0x010252D0` chains native activation.
ATOM admits authored, unowned and unlinked mines for player activation. It
verifies that the registered reference survived and that the native disarm
changed its state. The Mine Break roll can then queue the ordinary non-fading
Disable operation and show a HUD message. FNV owns the disarm, XP, and saved
disable state. Player-placed mines and scripted traps stay native.

For the empty roll, enter Nipton Road General Store from an untouched save
with Ammo Loss at 100%. Ammo Box `00151F96` contains one leveled ammo root.
Verify that it stays empty through reopen and reload. Vault 11 Lower Level
has authored frag mines `000EA807` and `000EA808`. With Mine Break at 100%,
compare the disarm and reload result with a player-placed mine, whose native
pickup stays available. [Native publication and disarm evidence](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)

## Ownership and integration

The generated adapter originally owned native item classification. With
authored condition and same-list substitution, all three paths use the same
guarded item facts. The native module remains the only owner of hook arguments
and mutation.

```mermaid
flowchart LR
    subgraph Before
        P[Generated publication] --> I[Item checks inside publication]
    end
    subgraph After
        G[Generated publication] --> V[Same-list substitution]
        G --> F[Native item checks]
        V --> F
        A[Authored publication] --> F
    end
```

```mermaid
flowchart LR
    Engine[FNV loot boundaries] --> Adapters[ATOM loot adapters]
    Atom[Other ATOM subsystems] --> Manager[Loot Manager]
    Adapters -->|Source and inventory facts| Manager
    Manager -->|Bounded plan| Adapters
    Adapters -->|Confirmed scavenging| Manager
    Manager -->|Exposure and acquisition history| Director[Loot Director]
    Director -->|Bounded weight bias| Manager
    Manager --> State[xNVSE co-save records]
    Director --> State
```

Put policy and native boundaries under `atom/src/loot/`. Define plain Rust
values for source identity and generation, provenance, protection, item
category, budget, outcome and acquisition. Keep native pointers, offsets,
hooks and mutation in the adapters. Run policy with copied facts. Reuse
libpsycho guarded reads and transactional hook installation. Capture the
live predecessor and chain it once through each applicable boundary. An
unavailable or displaced hook disables only the affected capability.
[ATOM compatibility contract](atom_compatibility_contract.md)

Use a small crate-internal interface at first. Files within `loot/` can
follow the ownership split once the first production path needs them.

| Operation | Caller and limit |
|---|---|
| Submit context for a source | An ATOM subsystem can identify an owned encounter, attach a source theme or protect its rewards. Facts expire with that source generation. Source hints cannot confer permission to edit protected content. |
| Request a loot plan | A verified adapter or owning subsystem requests a deterministic plan for an admitted source and budget. Native adapters apply it. Encounter Director can opt its generated actors in after supplying provenance. Scripted objectives and explicit rewards bypass the pool. |
| Observe an acquisition | A verified adapter publishes a completed, source-attributed acquisition. Director history is updated once per transfer, including each unit taken in a partial transaction. |
| Read aggregate state | Encounter pacing can request a coarse, immutable snapshot of scavenging pressure when it needs it. Encounter difficulty and loot weighting do not drive each other in the same update. Begin with one-way encounter context and add a consumer of pressure only when needed. |

ATOM's inventory and actor encounter owners stay independent. An encounter
may supply habitat, provenance and a budget hint. It cannot choose an item or
bypass protection by writing loot policy. Loot changes cannot spawn enemies.
There is no initial public script or C ABI. If future external integration
needs source protection, define an explicit capability contract at that time.

## Loot Manager policy

1. **Require positive evidence of eligibility.** Start with ordinary
   playable ammo, generic aid, and proven discretionary stacks generated by
   each source. Preserve player, companion, vendor, barter and storage
   inventory, equipped gear, authored quest and perk rewards, unique items,
   keys/notes/progression records, scripted or linked references, player
   deposits/drops, scripted grants, and ambiguous origins. Use actual
   merchant relationships, native ownership, base and instance flags,
   scripts, extra data, links and provenance. Prefer an explicit protect
   decision on uncertainty. Add a protection-only override by stable form or
   reference identity only if the corpus demonstrates a case the engine
   relationships cannot express. An override cannot weaken native vetoes.
2. **Keep the native result as the starting point.** Eligible slots are
   kept, reduced, or substituted under separate policies. Keep the native
   chance-none and level gates. Use the source's own allowed list family
   first, then a contextual pool built from eligible entries in similar
   sources from winning live forms. Empty, unknown or exhausted pools keep
   native loot. Respect nested-list level, flags, and multiplicity. Apply
   ATOM selection to admitted slots without a second native roll or use
   of FNV's random stream. Never edit a global leveled list.
3. **Spend the budget in useful units.** Quantities, economic value,
   usefulness and source rarity need separate ceilings. Swapping cheap
   ammo for powerful ammo, a healing consumable for a premium chem, or
   thinning by stack count alone can all change the economy dramatically.
   Begin within narrow categories. Use approved substitutions of similar
   value and role. Protect the lock/risk premium and keep gear believable.
   Preserve a source's authored meaning and a supported floor for
   deliberately rewarding caches. Do not require every ordinary source to
   yield something. Verify native persistence before allowing the last
   eligible stack to be removed.
4. **Finish once per source generation.** Validate the reference, state,
   mutability, distinct stacks, capacity and persistence before applying a
   plan. Preserve metadata such as ownership, count and condition when it
   matters. Mutation uses proven native lifetime/ownership boundaries. If a
   projected second step cannot be guaranteed, decline that operation or
   scope the first implementation to operations that can commit safely.
   Close the opportunity after exposure, commit or an ambiguous partial
   effect. Record the confirmed result before accepting another attempt.

Reuse native list results and build a bounded cache of sanitized candidates
from observed sources. Key it by proven source family and list context.
Validate a candidate's count and cost against the current slot and remaining
source budget before drawing. Sample admitted alternatives in stable order,
using disjoint random draws for thinning and substitution so enabling one
does not shift the other's random stream. Keep authored multiplicity when
building weights, and bound repeated finds across the same new source when
there are eligible alternatives. Broad appearance, generic item type, low
price and EditorID naming alone do not establish a source theme. Examples
include compatible rounds in an ammo box, common aid in a medical container,
and spare consumables in ordinary humanoid inventories. Qualify condition
changes separately. Cross-location redistribution and wider categories can
follow the replacement candidate.

## Loot Director policy

### Confirmed loose ammunition

The player pickup virtual at `0x0108AE0C` enters `0x00953FF0` with
the reference, quantity and a flag on the stack. It returns with
`RET 12`. The ordinary route calls the transfer owner `0x00574B30`,
which reaches the inventory operation at `0x004C1C90`. That operation
increments the existing form delta at `0x004C2326` or inserts a new
entry at `0x004C289F`. The player route also owns removal of the original
world reference.

ATOM chains the player virtual once. Before the call it requires a plain,
unowned authored ammunition placement targeted by the gameplay crosshair.
The expected whole stack is one unit or exactly the positive native
`ExtraCount`. Source protection, non-playable ammo, other reference
metadata, missing inventory and ambiguous placement state veto observation.
After the call ATOM checks the same player inventory, an increase by the
exact requested amount, and an unregistered, deleted or disabled original
reference. The campaign epoch must match across the call. Dropped dynamic
references and inventory-only grants cannot satisfy this contract. Neither
the pickup nor any other engine data is changed by the observer.

The pickup adapter keeps the native form address for the inventory lookup
and requires the same load interval on return. The Director checkbox gates
collection and application. An ammo
pickup reserves an independent ledger key for its authored source so
history remains deduplicated after window eviction, reload or FormID
remapping. The first six pickups establish a baseline. Across the last
twelve pickups, each supplies at most five units of surplus credit.
Sixteen credited units are enough to start raising scarcity by one
percentage point per later confirmed pickup, up to five points. Smaller
offers can displace surplus in this window. Generated container ammo uses
this adjustment while the Director is enabled and the live slot is owned
or a chained call proved the current target reached ATOM this load.
Configured zero and 100% settings and native retention floors
still apply. This path observes successful acquisitions, so it supplies no
evidence for dry spells or unobserved categories.

With ATOM as the sole scavenging modifier, take the two loose 10mm stacks
`0013A196` and `0013A197` in Nipton Town Hall and the four loose 5.56mm
stacks `000F90B1` through `000F90B4` in Vault 3. Each qualifying pickup
should add its native units and advance the save log. Another ordinary
pickup, such as `000E9AE5` in REPCONN Headquarters, should produce a
100-basis-point adjustment on those branches. Dropping and reacquiring
the ammo, reopening a container and reloading without a new pickup should
credit zero new units. The next new qualifying pickup can advance the
restored history. Check the same fixtures in TTW with their winning
records and run a separate check with the Director disabled.
[Pickup adapter](../atom/src/loot/native/pickup.rs), [Native evidence](../analysis/radare2/output/gameplay/fnv_loot_ammo_pickup.txt)

### Broader observation

The first ordinary menu observer records eligible ammo from the active,
visible source-side list. It observes initial list construction and
rechecks the source side when the player takes an item. The single-item
hook wraps the native call at `0x0075E030`. The Take All hook at
`0x0075C05A` supplies a callback with the original cdecl signature around
the stock `0x0075DA60` row callback. Both forward the original action once.
Each Take All walk binds its observation to the starting menu, registered
source, attached inventory, saved generation and load interval. A reentrant
walk or a changed source retires attribution when the original callback
can no longer be isolated.
The three direct call sites install together from DeferredInit, with the
verified vanilla ABI as the admission condition. Unknown providers keep
their native calls. Saving or loading with tracking unavailable retires
the outstanding quantities while retaining which offers were already seen.

The observer requires a registered authored container or corpse, an
ordinary ammo form and one provable original stock quantity. It shares
the winning fixed-recipe and solitary native leveled-instance checks
with stock reduction. A separate reference-backed row uses the world
pickup route. The menu observer compares the source's signed debit and
the player's credit after the action, on the same load interval and
inventories. An attached inventory with a null entry list has zero
change entries. A deposit uses the source snapshot even when the
player's balance is unavailable. Fallout leaves filtered rows in the
list. The native walker tests the `0xFAC` list index. The observer requires
an actual finite nonnegative index and keeps independently verified positive
rows when another row is filtered, reference-backed or ambiguous. A repeated
form cannot earn credit through either duplicate row. Unmatched counts, changed provenance,
successful deposits and reentrant menu transfers lose attribution.
Turning Loot or the Director off retires outstanding attribution.
The observer reports positive offers and confirmed takes. Empty offers,
quick loot and the use of menu observations for adaptive odds await
separate qualification. Equal substitutions outside the observed
inventory actions can leave the same balance. Such scripts and native
providers need independent transfer provenance before their results
can inform adaptive odds.

```text
Before
  loose pickup -> campaign -> adaptive ammo history

With ordinary menu tracking
  loose pickup -> campaign -> adaptive ammo history
  native menu  -> campaign -> saved menu offers and remaining counts
```

The read-only native adapter owns transient pointers. The campaign owns
the observation receipts and saves no native pointer. Scope checks and
source reads are bounded. An already observed generation, a full ledger
or an unavailable native path cannot open a second offer. Summaries are
written only when the user saves. The summary counts views, offers and
matched rounds. The per-reason lines explain which boundary stopped
attribution and include one example source and item when available. Compare
them against the first view and actual player inventory in a gameplay run.
[Ordinary menu adapter](../atom/src/loot/native/menu.rs)
[Transfer attribution](../atom/src/loot/native/menu/transfer.rs)
[Native call and list evidence](../analysis/radare2/output/gameplay/fnv_loot_observation_boundaries.txt)
[Offer accounting](../atom/src/loot/campaign/menu_history.rs)

Start with recent, credible scavenging results by useful category, source and
area. Keep a short and a longer rolling history indexed by **eligible
opportunities**, independent of the wall clock. Count a source once when it is
actually exposed. Count a dry spell only when an eligible opportunity lacks
a qualifying find. Skipping an offered item cannot manufacture a drought,
and a new cell load or a failed pickup supplies no evidence of scarcity.
Credit successful withdrawals once with bounded quantity influence. Add a
sparse inventory or equipped ammo signal only after its classification and
provenance are qualified. It can add context to a sustained trend.

A sustained surplus can apply a small downward weight to repeated common
finds. A sustained dry spell can gently bias a future contextual roll toward
an ordinary alternative. Apply the bias inside the manager's eligibility and
budget, and bound the final odds after renormalization. Preserve the no-find
case and the source's hard floors and ceilings. Apply per-category and local
cooldowns, opportunity-based decay, and rate limits to prevent oscillation or
a predictable payout. The policy remains neutral during grace, incomplete
observation and unusable settings. It cannot conjure a reward where the
pool has none.

The director should never refill the container just opened because the player
is hurt, place matching ammo in every next box, or punish passing on loot or
carrying a reserve. Dropping and reacquiring an item, re-opening a menu,
waiting, fast travel, or deliberately firing ammo must not advance a catch-up
cycle by itself. After several real searches with little common healing aid,
an unopened suitable source can lean slightly toward a
basic healing item. An opened locker, a non-medical cache and a scripted reward
are unaffected. Valve's use of designed loot opportunities is a useful
precedent for preserving the environment's authored meaning.
[Mike Booth, The AI Systems of Left 4 Dead](https://cdn.cloudflare.steamstatic.com/apps/valve/2009/ai_systems_of_l4d_mike_booth.pdf#page=75)

## Persistence, startup and performance

- The engine owns durable world/inventory changes. The xNVSE co-save owns the
  ATOM campaign seed, committed and exposed source generations where needed,
  and compact director history and cooldowns. Derive private, domain-separated
  randomness for each source generation. Persist or remap authored reference
  identity so a load-order change cannot be misread as a fresh source.
  Determinism before exposure requires the same native inputs and campaign
  history. After exposure, persist the actual outcome or prove that the native
  save preserves it. Dynamic reference IDs alone cannot prove identity.
  Record confirmed terminal results
  where replaying a roll could duplicate a mutation. A real engine reset can
  create a new generation. Time, transitions and repeated callbacks cannot.
- ATOM registers one xNVSE pre-load reader and save writer. They route the
  versioned `ENCT` and `LOOT` chunks independently. Encounter payload
  versions and remapping are preserved. The loot record stores the campaign
  seed, bounded closed generations and optional director history. It remaps
  authored IDs. Version 4 introduced saved plugin names and verified
  container refill generations. Version 5 adds winning-recipe evidence
  to empty-roll receipts. Version 6 adds ordinary menu offer receipts
  and remaining attributable ammo counts. Version 7 persists the refusal
  to assume an initial generation after an untracked refill. Readers for
  earlier versions still accept their original layouts. A verified full refill
  retires the prior receipt. The reader checks that saved menu counts
  fit native stacks and that each offer matches its recorded generation.
  On load, ATOM matches owners with the active
  plugin table and checks live identities against xNVSE's remapping.
  The table is captured independently of the rule loader.
  Verified removals discard only the affected entries. A category with a
  removed Director sample starts at neutral bias and retains its valid
  observations. An unverified live identity or structural error rejects
  the record. Versions 1 through 3 keep their legacy remapping behavior.
  Pre-load clears the previous loot
  timeline. A successful load adopts staged data. Verified native generation
  can supply an opportunity before the next input sample, while ordinary
  gameplay access checks the gameplay frame. New Game and exit clear
  state. The callbacks register during plugin load, while loot state
  is initialized only from a verified gameplay boundary. Cold startup
  acceptance is pending for this loader-visible registration change.
  [ATOM co-save router](../atom/src/cosave.rs)
  [xNVSE callbacks and remapping](../libnvse/xnvse/nvse/nvse/Serialization.cpp)
  [ATOM encounter record](../atom/src/encounters/cosave.rs)
  [Startup contract](nvse_startup_phase_safety.md)
- A save without loot history follows conservative adoption, with or
  without a physical co-save. A serialization fallback `NewGame` message
  during an active load preserves the pending load until the engine
  reports its outcome. Adopted timelines admit
  only results proved to be newly generated or verified gameplay events.
  Version 2
  persists this restriction so a later reload cannot make old sources
  eligible by itself. A present record that fails validation keeps the
  timeline native. If a source requires a durable
  marker, prove the marker's native lifetime before shipping that adapter.
  Never evict the only write-once record for a still-live source to free
  capacity. Saturation falls back to native for new ambiguous work. Turning
  loot off stops future decisions. It does not repopulate committed inventories,
  and turning it back on does not replay their rolls.
- Log optional bounded summaries for admission, protection, budget use,
  commits, reloads and the magnitude and reason for odds changes. No per-item
  logging.
- Use event-scoped work and bound candidates, reference visits, list
  expansion depth, temporary snapshots, and persistent state. Runtime hooks
  may queue only copied, bounded main-thread work where the engine ordering
  permits it. No native pointers cross threads or frames. No per-frame
  global form scans, and no regular I/O, blocking locks, or allocation inside
  the per-item hook path. Measure peak and p95 cost at cell entry and first
  access in representative TTW cells before selecting fixed limits.

## MCM presets

The **Loot** page provides **Enable Loot**, **Loot Preset**, and the
independent **Loot Director** switch. Loot and the director default off.
Hard is the default selection. Custom sliders range from 0 to 100 percent and
start at the Hard values. Switching presets preserves them. MCM Extender owns
the INI, and ATOM publishes one coherent snapshot through the existing
menu-close `MCMExtUpdate` path after it saves. A valid update applies to future
admitted sources. The source-generation ledger keeps previously exposed
results fixed. [ATOM config ownership](atom.md#mcm-extender-and-configuration-ownership)

| Setting | Hard | Hardcore |
|---|---:|---:|
| Aid removal | 66% | 90% |
| Ammo removal | 33% | 70% |
| Misc removal | 50% | 80% |
| Thrown removal | 33% | 70% |
| Locked removal factor | 50% | 75% |
| Loose removal factor | 100% | 100% |
| Creature aid and misc removal factor | 75% | 90% |
| Armor condition retained | 50% | 20% |
| Weapon condition retained | 33% | 10% |
| Flora unavailable | 33% | 70% |
| Mine break on disarm | 45% | 80% |
| Compatible substitution | 15% | 15% |

Hard is the standard scarcity and condition preset. The Hardcore values
raise scarcity and lower retained condition. Protection and provenance gates
apply to every preset, including Custom at 100%.

## Delivery order and acceptance

### Current evidence and limits

The December 10 Hardcore TTW session reached the ordinary menu observer.
Across three save summaries it checked 19 source views and nine ammo
actions. It accepted zero offers and credited zero rounds. The views
and actions are callback counts. The log does not identify the rejected
source, its stock or the reason each observation was skipped. No loose
pickup credit, confirmed combat reduction or full refill was reported.

The same session submitted edits for 29 generated container rolls
across four summaries, with 28 stacks reduced, three condition edits
and zero aid substitutions. It submitted zero placed-corpse roll edits.
Forty-seven combat checks kept native stock. Twenty-nine cited reference
metadata and 18 cited runtime-spawned identity. Five initial-stock
probes saw inventory data attach. These are observations at the logged
boundaries. They supply no first-view comparison or positive result for
the uncredited routes.

The two latest paired saves in that capture contain version 6 loot
records with 214 saved plugin owners and four empty-roll receipts each.
They contain no menu offers, refill generations, closed source keys or
Director history. The save evidence agrees with the menu summary. It
also confirms that the co-save writer ran on that session.

The December 9 Hardcore TTW playtest recorded 63 edits to newly generated
container rolls across five save reports, with 63 stacks reduced, six gear
condition edits and zero aid swaps. All 13 logged combat checks passed
through to Fallout. Seven cited actor or inventory protection and six
cited runtime-spawned identity. There were zero edits to pre-placed corpse
rolls and zero verified Director pickups. The latest quicksave and
autosave in that capture held 52 empty-roll receipts across 28
references, up from 26 receipts in the manual save loaded on that branch.
They held no closed source keys or Director history. This verifies saved
container receipts. It leaves first-view contents, successful corpse
reductions and Director adaptation to targeted cases.

After two loads, Fallout produced about 26,600 callbacks each in the
combined protection bucket. That bucket includes reference and base flags,
ownership-related extras and explicit reference protections. A single
reference can contribute more than one callback. The session also reported
43 off-thread callbacks and seven initial fixed-stock observations. The
current probe only proves that Fallout attached inventory data in those
seven cases. The save summary cannot connect a viewed inventory or
completed withdrawal to a particular generation.

Read-only records put the initial-stock gap in context. Of 2,478
non-deleted `FalloutNV.esm` container bases with installed DLC recipes
resolved, 212 hold only fixed rows and 199 mix fixed and leveled rows.
These are base recipe counts. The placed references and winning overrides
on the full load order determine what the player encounters.

The installed TTW master overrides some raider bases with inherited
inventory, while retaining a separate death-item list. Their live
materialized recipe and exact stack origins determine combat eligibility.
The aggregate protection messages cannot identify every rejected actor or
prove every rejection reason. Keep the existing El Rey Motel and TTW
leveled-actor fixtures when verifying a successful reduction.
[Actor flag layout](../libnvse/xnvse/nvse/nvse/GameForms.h)
[Native stock evidence](../analysis/radare2/output/gameplay/fnv_loot_carried_instances.txt)

### Current audit and implementation order

The December 10 capture establishes a real observation gap on the user's
mod list. Collect a reason for each skipped operation before blaming a
particular hook or broadening eligibility. An ordinary positive control,
a protected control and a native-content comparison are the first tests.
The existing [runtime acceptance matrix](#runtime-acceptance-matrix) owns
the fixtures for each route.

#### Confirmed defects and contract gaps

The implementation adds the menu diagnostics, positive-row admission,
reset-scoped proof and durable refill state described below. Empty offers
still require evidence of a genuinely eligible presentation. Gameplay
acceptance needs an ordinary menu run and both full and partial resets.
The table records the original findings and their acceptance cases.

| Priority | Evidence | Required correction and acceptance |
|---|---|---|
| P0 | **The menu report cannot explain a zero.** The view counter increments before admission. The action counter increments before finding an outstanding offer. The adapter drops distinct failures on the same return path. The December 10 log shows both counters advancing without credit. | Report distinct outcomes for source protection, no eligible ammo, incomplete view, ambiguous stock, no current offer, verified zero transfer, unmatched debit and credit, scope change and unavailable route. Keep one bounded example per relevant reason with source, generation and item. Resolve names at save. Compare the logged reason with a known six-round offer, an empty eligible box and a protected source. [View scan](../atom/src/loot/native/menu.rs), [Transfer admission](../atom/src/loot/native/menu/transfer.rs) |
| P0 | **An unsupported ammo row discards the rest of the offer.** The view scanner aborts if any ordinary ammo row is hidden, reference-backed, mixed or has a discrepant count. This also drops separately attributable rows from a source the player actually opened. | Keep verified positive rows from admitted sources. Track whether the scan was complete separately. Only a complete, presented scan with established category eligibility may establish an empty offer. Exercise a mixed box with one independently verifiable ammo stack, then check hidden or filtered rows and a malformed list. [View scan](../atom/src/loot/native/menu.rs) |
| P0 | **Fixed refill writes can run without a newly proved generation.** The rebuild observer and authored stock hook install independently. The latter accepts the generation in the campaign, which can be an implicit zero or an older generation when the rebuild observer never ran for this call. Empty-roll replay also relies on retirement at the rebuild boundary. | Bind retirement, generated replay and fixed edits to the same native rebuild evidence. Require a receipt for the current full rebuild and validate the exact registered owner, attached Data and load interval at commit. Audit capability loss independently from an ordinary protected reset. In a user run where generation tracking is unavailable, retain the native new stock. With both paths armed, confirm exactly one new generation per full reset through reload. [Refill installation](../atom/src/loot/native/fixed/mod.rs), [Reset capture](../atom/src/loot/native/fixed/reset.rs) |
| P1 | **Refill tracking can forget that it lost evidence.** A failed allocation before the hard cap sets the saturation flag, while the writer saves only the per-reference map. The reader restores the flag as false, so the next load can admit an implicit generation zero for an untracked reference. | Persist the conservative admission state or record an equivalent durable terminal state. Confirm that a timeline which lost a generation remains conservative across save and reload while it still accepts independently proved generations. Use a production co-save regression for the failed-admission state. [Refill generations](../atom/src/loot/generation.rs) |
| P1 | **Mine feedback precedes confirmed breakage.** The adapter validates disarm, queues a disable request and immediately displays that the mine broke. The callback also carries a decision across the native call without a load-epoch check. | Revalidate the live placement and load interval before any write. Verify the native disable or reward commit and report breakage after it. Confirm intact pickup at 0%, no pickup after confirmed breakage at 100%, and native XP and callbacks in both. Track a queued request separately from a confirmed result. [Mine adapter](../atom/src/loot/native/mine.rs) |
| P1 | **Loose Factor and Flora Loss are exposed without active adapters.** The MCM sliders are editable and the settings are parsed. The loose source policy has no native placement caller, and no harvest adapter consumes Flora Loss. | Surface actual availability through the existing MCM ownership and save diagnostics, while preserving Custom values. Activate the settings when their respective native boundaries are qualified. The 0% and 100% endpoints must produce distinct outcomes on an eligible placement or harvest. [MCM](../atom/mcm/Atom.json), [Loot config](../atom/src/loot/config.rs), [Installed routes](../atom/src/loot/native/mod.rs) |

#### Native invariants to close before expanding coverage

- **A transfer needs an actual debit and receipt.** The current before/after
  balances cannot distinguish an equal-count replacement, an unrelated
  same-form grant or a deposit followed by a script removal. Version 6
  keeps the form and remaining count, with no winning stock identity or
  cumulative withdrawal totals. Bind each normal menu action to the
  actual inventory debit and receiving operation. Keep generation and
  attached inventory in the Take All scope so a rebuild of the same
  reference cannot make old rows current. Carry only copied facts out of
  the native call. Validate first-view and after-reload provenance, including
  a winning override that swaps source stock while preserving the same
  form and count. Preserve the seen marker from older offers with ambiguous
  stock. Submit observations to adaptive policy only after actual gameplay
  confirms unique credit. [Current offer record](../atom/src/loot/campaign/menu_history.rs)

- **Qualify the receiving branch locally.** The supported executable's
  `0x004C37D0` operation dispatches receiver slot `+0x190` at multiple
  branches, including `0x004C5345` and `0x004C675E`. The stock player
  and Character slot reaches `0x00892520`, which forwards to
  `0x00574FA0`. That wrapper retrieves the receiving Data and passes
  the item, instance and count to `0x004C29A0`. The ordinary reference
  receiver reaches the same wrapper. This narrows where to prove the
  committed units. Branches may split one request, and the outer
  removal result is a reference pointer. Trace the debit, count
  adjustment, receiving commit, callback ordering and co-save boundary
  before selecting an intervention. For quick loot, qualify a shared
  native transaction or equivalent documented provider capability.
  Unknown routes keep their normal behavior. Measure large Take All
  operations. The current view scan repeats recipe and inventory
  searches by ammo form. Share proved source facts within one
  synchronous observation when the native lifetime permits it.
  [Receiver disassembly](../analysis/radare2/output/gameplay/fnv_loot_observation_boundaries.txt)

- **An empty-roll receipt needs a confirmed publication.** The current
  publisher records a fully empty result before applying scratch edits and
  calling Fallout's predecessor. The report confirms submissions, with no
  read-back of the published result. Separate reserving capacity from
  recording a confirmed empty result. Confirm exact root and generation
  ownership at commit, plus the same winning recipe and protections on
  replay. Audit save or load reentry, a chained publisher, repeated
  initialization, and worker publication before widening the hook.
  Preserve a native positive marker on routes where a fully empty
  publication cannot be verified and saved.
  Keep native conditions for unsupported worker schedules. Measure the
  representative large-modlist workload at first access and cell entry.
  [Publisher and replay](../atom/src/loot/native/container.rs)

- **Prove rule and save recovery independently.** A malformed rule file
  currently makes new loot adapters unavailable. A bad file can contain
  necessary protections. Keep owner remapping and valid saved results
  independent of rule parsing. Show the exact offending file and lost
  feature, then verify recovery after correction. Preserve conservative
  admission where an active protection could not be read. Exercise
  same-ID overrides, plugin removal, moved slots, missing and malformed
  history, a filled ledger, duplicate payloads and failed loads.
  Check that the shared router handles the two subsystems independently
  when only one payload is malformed. The engine owns already-saved
  inventory effects. Test load, Off, re-enable and removal with paired
  save branches, including the loss of an empty-roll receipt. Verify
  deterministic keys for surviving unopened sources when their plugin
  slots move. Retain stable saved outcomes for already exposed sources.
  [Rules](../atom/src/loot/protection.rs)
  [Save router](../atom/src/cosave.rs)

#### Remaining feature work

1. **Qualify ordinary menus and the existing loose observer.** Start
   with the diagnostics and native transaction fixes above. Verify the
   six-round safe, partial take, Take All, reload, cancelled action,
   deposit, settings pause and a genuine body. Separately verify the
   authored loose 10mm and 5.56mm pickup fixtures, including a failed
   pickup and a player drop. Separate unsupported path, skipped candidate,
   verified acquisition and actual applied bias in save logs. Establish
   whether zero credit came from admission or a wrong native assumption
   before widening either observer.
2. **Finish static containers and corpses.** Prove a private first
   publication point for literal authored stock, across native,
   scripted and quick-loot views. Validate fixed and mixed recipes,
   spawned and pre-placed corpses, and native full refills. For combat
   bodies, qualify authored and leveled stock against death-item and
   perk grants, single and multiple instances, equipped gear and
   combat drops. Require a real native respawn generation. An
   Encounters integration must receive its stable identity and
   lifetime from the spawn owner. No dynamic ID or named actor can
   stand in for that proof.
3. **Finish loose placements, harvest and mines.** Extend confirmed
   world observations by category only where the reference and
   player credit agree. Qualify loose scarcity and condition before
   both render and targeting, including exterior neighbors, fast
   travel, reattachment and restore. Handle dropped gear only with
   an originating instance. Prove harvest rewards and regrowth for
   native plants and equivalent scripted routes. Keep quest plants,
   player drops and mines, linked references and unverified scripted
   rewards native. Apply item protections to the actual recoverable
   mine item as well as the placement before qualifying breakage.
   `Script::AddPendingDisabledReference` enqueues non-fading disables at
   `0x005AA547`. A later `RunDelayedScriptActionsOnReferences` call removes
   the list entry before invoking `TESObjectREFR::Disable` at `0x005AA793`.
   Revalidate the same registered placement and load interval at the
   later commit before reporting breakage. Qualify the ordering against
   the player's next pickup and confirm that native disarm XP still fires.
   [Disable queue disassembly](../analysis/radare2/output/gameplay/fnv_loot_observation_boundaries.txt)
4. **Enable adaptive categories and complete variety.** Start with
   proven ammo exposure and acquisition, then qualify food, drink,
   healing and expendables from live form and effect data. Distinguish
   a skipped offer from an eligible empty one. Persist deduplication,
   confirmed quantities and source generations. Keep the policy
   neutral without qualified data. Advance bounded histories through
   real eligible opportunities, with category and local cooldowns and
   rate limits for future sources. Test item multipliers, source settings,
   retention floors and the final bias. Qualify existing same-list
   aid substitutions, then extend compatible ammo, supply and corpse
   variety within winning recipes and fixed unit and value budgets.
   World replacements need separate model, collision and activation proof.
   Other ATOM subsystems can submit verified context through a narrow
   internal API when they have it.
5. **Qualify the standalone candidate.** Use native, static ATOM and
   Director branches in clean FNV and the large TTW profile. Cover
   Hard, Hardcore, Custom and Off, native and quick-loot menus,
   the bundled and user-supplied exception cases, and authored and
   mod-added content. Record exact first-view and received counts,
   persistence after reload, and zero protected edits. Use the
   measured loot distributions to calibrate preset settings and the
   Director's small adjustments. User gameplay confirmation is the
   acceptance gate for each behavior change.

### December 9 audit

The retained December 9 startup snapshot shows Hardcore, active exception
lists, the new refill hook's installation message and a successful
loot-history load. It contains no save activity summaries. The quicksave
and autosave retained at that point predate that session and contain
version 3 loot records. The earlier container results establish that
generated scarcity reached Fallout. The startup snapshot establishes
initialization and load only. Version 4 migration, full-reset generations
and live Director adaptation lacked gameplay acceptance at that point.
The current implementation order above governs the remaining work.

#### Defects in the audited revision

The correction now uses distinct types for inventory addresses and rule
identities, carries the load interval across native callbacks, and
checks recipe evidence in version 5. The reset write path verifies the
registered reference, attached inventory, active source and generation
around removals. A verified full reset retires old empty results even
when the source has become protected. Save reports distinguish submitted
edits from confirmed changes and include a line for a quiet interval.
Gameplay acceptance is pending for the native changes.

| Priority | Defect and observable consequence | Code and engine evidence |
|---|---|---|
| High | **Loose-ammo pickup credit is broken.** The pickup snapshot passes a FormID to an inventory lookup whose entries contain `TESForm*`. On ordinary valid inventory data both lookups miss the entry. The delta stays zero, and the Director discards the pickup even though Fallout gave the player the ammunition. | [Pickup proof](../atom/src/loot/native/pickup.rs#L141), [Inventory lookup](../atom/src/loot/native/inventory.rs#L59), [EntryData ABI](../libnvse/xnvse/nvse/nvse/GameExtraData.h#L336) |
| High | **Fixed and combat stock miss per-item rules.** These routes pass a native form address to the rule lookup. A configured zero or fractional multiplier therefore normally has no effect on fixed refills, direct carried stock or isolated leveled combat stacks. Generated containers already use the copied FormID. | [Fixed stock](../atom/src/loot/native/fixed/mod.rs#L96), [Combat stacks](../atom/src/loot/native/fixed/death/generated.rs#L77), [Classification and FormID](../atom/src/loot/native/item.rs#L47), [Generated policy](../atom/src/loot/native/container.rs#L589) |
| High | **A save without its entire xNVSE co-save can leave Loot inactive.** The normal load's later xNVSE serialization pass emits `NewGame` when it cannot open the co-save. ATOM replaces the pending load with a fresh new-game state. The ensuing successful `PostLoadGame` expects a pending load and discards that state. A valid co-save that simply lacks a `LOOT` chunk takes the intended adoption path. | [xNVSE fallback](../libnvse/xnvse/nvse/nvse/Serialization.cpp#L793), [Native hook order](../analysis/radare2/output/crash_20261020_inventory_reset_review_load_scope.txt#L1472), [ATOM load state](../atom/src/loot/session.rs#L67) |
| High | **An empty receipt can suppress a different winning recipe.** Replay matches reference, base, list ID, ordinal and count. Those fields survive an override that changes the list's entries or a source becoming protected. Replay also bypasses current source protections. Version 4 verifies plugin ownership during remap and still lacks the recipe and replay checks. | [Marker hook](../atom/src/loot/native/container.rs#L185), [Receipt fields](../atom/src/loot/receipt.rs#L15), [Source admission](../atom/src/loot/native/container.rs#L442) |
| Medium | **Aid substitution uses a different loss rate.** The swap planner evaluates scarcity using category and source rates alone. The reduction branch uses the item multiplier. A zero-loss item can be preserved at the reduction stage while a compatible swap was vetoed by the unscaled loss chance. At equal candidate counts the policy already prevents substitution when the scarce roll retained fewer units. | [Aid swap branch](../atom/src/loot/native/container.rs#L304), [Native pool selection](../atom/src/loot/native/variety.rs#L247), [Normal decision](../atom/src/loot/policy.rs#L198) |

#### Risks that need targeted verification

- **Reset write lifetime.** The fixed reset handler gives the multi-row
  remover a closure that always returns the captured inventory pointer.
  The remover consults that closure before each native call and before
  read-back. A chained remove provider can invalidate the inventory while
  that check still succeeds. Compare the corpse adapter, which rechecks
  the registered actor, live admission and current inventory. This audit
  found an invalid lifetime assumption in the reset caller. A resulting
  stale access has no runtime reproduction in the retained evidence.
  [Reset caller](../atom/src/loot/native/fixed/reset.rs#L130)
  [Removal boundary](../atom/src/loot/native/fixed/mod.rs#L226)
  [Corpse revalidation](../atom/src/loot/native/fixed/death.rs#L236)
- **Receipt lifecycle and workers.** Both the marker replay and fresh
  publication skip non-gameplay threads. An earlier session observed 43
  off-thread publications. It did not show markers for those same
  references. A confirmed full reset currently clears history only after
  passing fresh scarcity admission. Ownership, script and lock changes
  can therefore prevent retirement of the prior generation's receipts.
  Prove separate boundaries for verified retirement, replay and a new
  edit. Audit partial resets and deduplicate any chained reset callback.
  [Marker and publisher](../atom/src/loot/native/container.rs#L185)
  [Reset gate](../atom/src/loot/native/fixed/reset.rs#L94)
- **Capability loss and diagnostics.** The pickup availability flag
  reflects installation. If a later provider bypasses that hook, an
  existing Director bias can still affect generation. A chained hook can
  also remain callable after the slot target changes. Use execution
  evidence and verified ownership where applicable. A quiet save
  currently gives no loot summary, and the generated counters describe
  scratch edits submitted to Fallout. Distinguish unavailable, idle,
  submitted and confirmed effects. Confirm mine disable separately from
  its queued request and feedback.
  [Pickup availability](../atom/src/loot/native/pickup.rs#L40)
  [Hook ownership contract](../atom/src/integrity.rs#L1)
  [Mine request](../atom/src/loot/native/mine.rs#L133)
- **Load-order and rule failure isolation.** A single invalid TOML prevents
  the rules snapshot and selected plugin table from being published, so
  all new native loot services are unavailable and version 4 cannot use
  that table to remap history. Stopping new edits without reliable
  protections is intentional. Validate and publish the live plugin
  namespace independently, keep rule errors attributable to the file,
  and recover safe history where proven. Test the distinction between
  a malformed subsystem payload and a malformed shared co-save stream.
  Deterministic roll keys currently contain runtime FormID bits. Test
  moved slots and keep previously exposed results independent of those
  bits. Use supported live file enumeration throughout.
  [Rule loading](../atom/src/loot/protection.rs#L218)
  [Shared router](../atom/src/cosave.rs#L43)
  [Roll key](../atom/src/loot/manager.rs#L74)

#### Fix order and verification

1. **Fix form identity and use one policy calculation.** Carry the live
   form address for native inventory access and the copied FormID for
   rules and policy. Use the existing typed FormID boundary where
   possible and make the inventory reader's pointer requirement explicit.
   Resolve per-item scarcity once for each eligible stack. Compute the
   surviving count first and offer a compatible alternative only within
   that budget. Run the fixed and isolated-combat stock cases with a
   zero multiplier and a fractional multiplier. On the real pickup
   path, take an authored ammo stack and verify the full observed count,
   then save, reload and verify no repeat credit. Use the untouched
   flat and nested aid fixtures with Custom Variety at 100% and compare
   0% and 100% category loss, including a zero item multiplier.
2. **Fix lifecycle adoption and protect old results.** Preserve an
   active load transaction across the verified xNVSE fallback message
   while handling actual New Game, failure, exit and successful restore
   explicitly. Test the production lifecycle with a true new game, an
   existing save paired with a valid co-save containing no loot record,
   an existing save with no physical co-save, a rejected loot payload,
   and failure followed by a different successful load. Verify that
   adopted saves can make a new roll while previously exposed inventory
   keeps its contents. Store only enough versioned evidence to prove
   replay of the same winning recipe and generation. Preserve readers
   for versions 1 through 4. For legacy receipts whose recipe or
   protection cannot be proved, retain the valid history and let Fallout
   handle the ambiguous roll. Show that same-ID list overrides and new
   exceptions preserve newly protected stock. Keep replay for a
   verified old result while Loot is disabled.
3. **Prove the native commit and observation paths.** Revalidate the
   registered source and attached inventory after the original reset
   walker and around each removal. Keep the source inventory native
   from the first unproved operation onward. Carry a load epoch distinct
   from the campaign seed where snapshots cross native calls that can
   reenter. Verify two full resets of one container, a neighboring
   container with its own receipt, a partial reset and an ordinary
   reload. Only the full resets should start new generations. Qualify
   save-time reports and hook loss before enabling more writes. Prove
   off-thread ownership and ordering before admitting worker edits
   or receipt replay.
4. **Complete the feature routes below.** Validate real first exposure
   for fixed containers and pre-placed bodies. Add proven combat and
   refill lifetimes, dropped and loose loot, harvest and regrowth, and
   committed mine breakage. Then implement read-only transfer observation
   for individual takes, Take All and quick loot and extend the Director
   and contextual variety. Use the same source contracts for base and
   mod-added content. Finish with stock and TTW modlists, paired saves
   across install and removal, and Hard, Hardcore, Custom and Off.

### Next candidate for menus, corpses, world loot and fixed stock

1. **Observe ordinary menu looting, starting with ammo.** Scope the
   source-side list build to an ordinary container or an admitted dead
   actor. Record the full eligible offer after the native result is
   presented on the source side. Building a hidden side, rebuilding a
   filtered list, hovering without an offer, or loading a save supplies
   no exposure.
   Use bounded copies of form identity, offered count and attributable
   origin. A failed scan or an unqualified source supplies no sample.
   A zero offer counts only when the complete view was presented and
   the live recipe or a recorded native outcome proves that the category
   was genuinely possible for this generation.

   Observe the outer single take or Take All row and verify the source
   debit and player credit around the actual native transfer. Trace the
   receiving branch of the shared removal operation to establish when
   its units commit. Credit the agreed quantity only when both sides
   refer to the same original stock and the call's identity and load
   epoch still match. A nested callback or the reference-backed Take All
   branch can reach another observer. Attribute each committed transfer
   to one route. Cancelled operations, deposits, barter, pickpocket,
   crafting, quest grants and moves between companions supply no credit.
   For a verified six-round offer, take two rounds, save and reload,
   then take the rest with Take All. Expect one exposure and six
   total credited units. Exercise a nested callback that moves the
   same form, and verify ambiguous movements earn zero credit.
   [Native menu and iterator evidence](../analysis/radare2/output/gameplay/fnv_loot_observation_boundaries.txt)

2. **Keep offer tracking distinct from loot edits.** Use the existing
   reference and generation identity and keep a saved indication that a
   generation was already observed, independent of the Manager's
   decision receipt. Reopening that source after the rolling history
   expires still supplies no new exposure. Bound cumulative withdrawal
   by the attributable original quantity of each form. If a deposit,
   scripted addition or stack merge obscures provenance, stop crediting
   that form for the offer. Persist incomplete accounting needed for
   later takes and retire it on a verified reset. If saved state is
   missing, unreadable or above capacity, require a new provable
   opportunity before resuming that route. Preserve readable old
   records and remap the form IDs needed by any new payload.

   Qualify quick loot against the same view and transfer contract. A
   provider that shares the native commit needs proof of the view and
   source context. A provider with a different path needs equivalent
   presented-offer and completed-transfer evidence. Use capabilities and
   live records, with one admission path for every provider. A provider
   that exposes only an activation or generic item-added callback leaves
   that route unobserved. A skipped offer remains an offer in history.
   Keep adaptation neutral until enough verified history accrues and
   apply any bias to later eligible rolls only. Log viewed sources,
   confirmed takes and quantities, and unavailable paths at save time.
   [Director history](../atom/src/loot/director.rs)
   [Campaign serialization](../atom/src/loot/campaign/mod.rs)

3. **Prove initial fixed stock before permitting edits.** Trace the
   generation owner past the leveled, authored and scripted walkers
   called from `InitItem`. The last call is at `0x0055E139`. Prove
   whether the completed stock is still private there. Use the ordinary
   list build as an ordering check and trace earlier script reads,
   quick loot, restoration and off-thread paths independently. An
   edit at first access requires both proof of initial stock for the same
   reference and proof of no prior exposure. The shared getter also runs
   in the menu and removal paths, so an attachment, empty change list,
   or first visit since installing ATOM cannot establish that condition.
   If earlier reads cannot be excluded, keep the native quantities for
   that generation. The existing full-reset route supplies a separate
   verified generation.

   Reuse the fixed-stock planner and native removal bookkeeping for
   unique, plain authored rows. Revalidate live ownership, untouched
   quantity and absence of overlap with generated stock, grants,
   deposits and protected forms. The removal must publish its signed
   per-reference delta before enumeration, with the engine owning save
   and reload. Preserve all other placements using the same base.
   Once a view is presented, seal that generation against edits and
   keep observation independent. Compare the Vault 11 footlocker's exact
   first view at 0% and 100% Aid Loss. Expect the four authored stacks
   of two at 0% and no eligible aid left at 100%. Then reopen, reload,
   check a previously exposed save and exercise one distinct native refill.
   Repeat with a mixed stock mod-added container, a deposit and a
   pre-placed body.
   [Fixed stock and probe](#fixed-stock-and-caesars-favour)

4. **Extend corpse coverage by proving what the body carried.** Verify
   one authored and one leveled actor through the existing kill adapter
   before broadening the sets it can edit. Compare the stock immediately
   before death and after the original death handler. Extend reductions
   to a single generated unit, multiple instances and thrown weapons
   only where the original instance can be isolated from death-item
   grants, perk grants, equipped gear and drops. Track eligible takes
   from the resulting body through the menu observer, including bodies
   whose inventory reduction was declined for an unrelated reason.
   Unknown provenance stays out of Director observations.

   Prove the native respawn caller and fresh inventory for the same
   reference before opening another generation. The level-up flow also
   invokes actor inventory refresh, so observing that refresh alone
   cannot establish a respawn. Verify one true respawn against save
   restoration, detach and reattach, revive, reanimation and ash-pile
   handling. A future handoff from Encounters must attest durable
   source identity and lifetime. Its owner controls spawn, restore and
   retirement. Treat disarmed or dropped gear as world loot and require
   a link to its originating inventory instance before editing or
   counting it as original scavenged stock.
   [Combat adapter](#carried-stock-on-combat-death)
   [Actor refresh callers](crash_20261020_levelup_inventory_plan.md#why-done-reaches-another-npc)

5. **Extend world observations before changing world placement.** Start
   from the confirmed authored ammo pickup path. Extend by category only
   when the original world reference and player credit prove the same
   committed units. Trace partial pickups separately, and keep the
   pickup identity and deduplication independent of placement scarcity.
   A failed pickup, player drop, scripted reward or unidentified
   reference supplies no sample. Test ordinary pickups, attempted
   reacquisition and save/reload with stable identities. A visible
   loose item does not need a synthetic exposure for each cell visit.

   Qualify whole-placement scarcity separately. Prove one native
   per-reference commit before both model publication and interaction.
   The queued path checks a previously captured disabled or deleted
   result after acquiring its lock. A later flag change can therefore
   miss in-flight publication. Trace both first render and targeting on
   interior entry, exterior approach from a neighboring cell, fast
   travel and save restoration before choosing the owner. Use the
   engine's persisted state on eligible authored references and require
   independent model, collision and activation proof before replacing a
   form. Keep loose scarcity unavailable on unproven paths. Flora needs
   its own harvest and regrowth contract.
   [Loose-ammo adapter](../atom/src/loot/native/pickup.rs)
   [World attach and queue evidence](../analysis/radare2/output/gameplay/fnv_loot_nested_and_exposure.txt)

The first implementation slice is read-only observation of authored ammo
on ordinary container and corpse takes, including Take All. Verify it on
clean FNV and the large TTW load order before enabling menu-derived
adaptive bias. Initial fixed stock, expanded corpse reductions and
placement scarcity each need their own native timing and gameplay checks.
Use the [runtime acceptance matrix](#runtime-acceptance-matrix) and compare
what the player sees and receives with the save summary. Test record IDs
are fixture locations. Production eligibility comes from winning live
records and the existing exception rules.

### Implementation sequence

The focused sequence above sets the order for this candidate. This
broader checklist also tracks migration, protections, harvesting,
mines and loot variety.

1. **Verify a readable baseline for each path.** Save summaries now
   distinguish save restoration, off-thread generation, explicit
   exceptions, protected flags and reference metadata. Keep the save summary
   and bounded examples from `native/report.rs`. Separate checks from
   edits and confirmed commits. Separate loading work, ordinary gameplay,
   and off-thread pass-through. Within a route, report explicit exceptions,
   protected flags or ownership, unknown identity, unavailable campaign,
   unsupported recipes and safe retained rolls as distinct outcomes where
   the adapter can prove the distinction. Record a source generation only
   where the native owner proves it. Read names and emit logs at save.
   First reproduce one ordinary container and one authored combat case from
   untouched branches. Compare the native result at 0% with the exact
   eligible quantity and read-back at 100%, then save and reload. Report
   directory resolution, inactive rule files or groups when relevant,
   quiet saves, and the exact capability lost if a native hook cannot chain.

2. **Verify save and rule handling for new sources.** Reuse
   `SourceKey`, the receipt store and the xNVSE router. Distinguish a
   verified new source generation from a loaded, already exposed one.
   Save only identities and terminal decisions whose native lifetime needs
   a record. Keep readers for versions 1 through 6. Add a record version
   only for facts older payloads could not encode. Version 4 uses saved owner names to
   distinguish deliberate content removal from malformed data and ambiguous
   mappings. This supplies the distinction that xNVSE's `ResolveRefID`
   result alone cannot make. Verify the migration on user playtests.
   Revalidate empty-roll receipts against winning recipes:
   matching reference, base, root, ordinal and count can survive an override
   that changed entries under the same list ID. Establish which replay
   proves the same old result before suppressing any new roll. Exercise
   reorder, overrides, removed content, duplicate keys, truncation,
   saturation, and paired saves with missing or unreadable co-saves.
   [Resolver source](../libnvse/xnvse/nvse/nvse/Serialization.cpp#L640)
   [Loot record](../atom/src/loot/campaign/mod.rs)
   [Empty receipt](../atom/src/loot/receipt.rs#L71)

   The rule loader supports zero and fractional per-item loss multipliers,
   with protection precedence and conflict reporting. Verify overlapping
   user and bundled rules,
   missing dependencies, split mod records, low-value ammo and repair
   ingredients and valid condition-only cases. Test item and source
   protections together at Custom 100%. All engine admission continues
   to use winning live records and the same rules for every provider.

3. **Finish containers and pre-placed bodies.** `InitItem` calls the
   inventory getter before the leveled, authored and scripted walkers.
   Getter reuse and attachment are different branches. Attachment alone
   cannot establish first exposure. Trace the inventory's owner and callers
   through first construction, save reconstruction, the ordinary menu,
   scripted opens, and quick-loot preview. Select the earliest
   source-owned point after verified generation and before any consumer
   can see the result. Reuse the fixed-stock planner and native removal
   bookkeeping for admitted fixed quantities. Keep fixed and generated
   ownership separate for mixed recipes. Apply this also to fixed stock on
   authored bodies. Verify the distinct full-reset generation and empty
   receipt retirement at the native inventory boundary.
   Verify normal unlock, special-lock pass-through, private storage and
   deposits, reopen, loading, resets, and previously exposed stock.

   Trace the worker publication callers independently. If a route can
   prove private ownership and publish the edited result in order, admit
   it under that route's thread and lifetime contract. Otherwise retain
   the native result. A later rewrite of visible stock cannot recover a
   missed publication. Keep a bounded per-route count even if a worker
   path stays unsupported.
   [Inventory evidence](../analysis/radare2/output/gameplay/fnv_loot_boundary_anchors.txt)
   [Read-only initial probe](../atom/src/loot/native/fixed/initial.rs)

4. **Finish combat corpses and dropped gear.** Start with a confirmed
   reduction on an existing authored and an authored leveled actor. Then
   establish a native reset or respawn proof that distinguishes real
   inventory regeneration from reanimation, detach, revive, and load.
   Use that proof for one decision per generation. Compare stock before
   death and after the native death handler, including the separate
   death-item and perk grant paths. Extend eligibility to single generated
   items, multiple instances and ordinary unequipped thrown weapons only
   where the adapter can isolate the original instance. A full removal
   needs a proven saved result. Follow dropped weapons through their own
   instance and world publication route before applying worn condition.
   Test ash piles, disarm, player and NPC kills, and creatures, with a
   native count comparison for equipment and protected rewards.

   Encounters retains ownership of spawn, restore and retirement. Propose
   a small internal handoff that supplies a durable source identity and
   current lifetime once Encounters can prove and restore them. Loot
   owns the decision and validates normal protections. Test two spawns
   sharing a base, a retired or reused runtime ID, a live restore and a
   corpse restore before accepting the handoff. Apply the same admission
   contract to any other source with equivalent proof. Plain runtime IDs,
   including dynamic IDs passed through by xNVSE, carry no lifetime
   evidence by themselves. Changes to Encounters belong to its owner.
   [Death adapter](../atom/src/loot/native/fixed/death.rs)
   [Encounter ownership](atom_encounter_director_plan.md#ownership-across-saves-and-transitions)

5. **Add loose scarcity and harvesting, then close mine coverage.** For
   loose placed items, trace the attach and queued completion paths through
   both visibility and targeting. The queued path can read the disabled
   bit before acquiring the cell reference lock. Prove the result precedes
   both consumers, including exterior neighbors, fast travel and
   reattachment. Use one engine-owned, persisted result for the whole
   placement per proven generation. Begin with scarcity for ordinary
   placements and privately owned condition state. Test linked objects,
   player drops, ownership and quest items as protection cases. Require a
   separate proof of model, collision and activation compatibility before
   replacing a form already represented in the world.

   For flora, trace vanilla and scripted harvest availability, the
   successful reward, regrowth and presentation together. Start with the
   native available-to-depleted transition and only add script families
   with proven equivalent transitions or an explicit provider capability.
   Use the winning live forms and scripts, with punga's quest branch as a
   protection fixture. Exercise 0% and 100% Flora Loss at first visit and
   after one actual regrowth. Verify that search, activation, animation and
   reward agree at both settings.

   For mines, first prove successful disarm, breakage and reload on an
   eligible authored mine. Verify native XP, callbacks and intact pickups
   at 0%. Linked mines need a verified reward or disable transaction
   before widening admission. Preserve the enable link and native
   behavior of player-laid mines and unverified scripted traps. Surface
   actual runtime availability for Loose Factor, Flora Loss and Mine
   Break in MCM and logs as each adapter is qualified, preserving stored
   Custom values. [World publication evidence](../analysis/radare2/output/gameplay/fnv_loot_nested_and_exposure.txt)
   [Mine adapter](../atom/src/loot/native/mine.rs)

6. **Observe ordinary looting before extending the Director.** Start with
   single-item menu takes, then Take All, then qualify quick loot under
   the same downstream commit or a proven equivalent. Use separate entry
   scopes to identify endpoints and the current offer. Credit the actual
   committed units once from the source's original stock. Snapshot
   bounded facts while they are valid; inventory references stay with
   their native call. Prove partial takes, cancelled and failed takes,
   player deposits, nested callbacks, reopen, and reload. Exclude grants,
   barter, crafting, companion moves and player drops. Keep the observer
   read-only. The existing loose-ammo observer remains independent.
   [Menu transfer disassembly](../analysis/radare2/output/gameplay/fnv_loot_menu_transfer.txt)

   Start applying the new observations to future ammo rolls. Extend to
   healing, food, drink and supplies after proving their classifications.
   Use the existing bounded history for verified exposures and cumulative
   withdrawals. An eligible source actually seen with zero qualifying
   stock can contribute to a drought. Skipped loot and elapsed game time
   alone contribute nothing. Restore deduplication and use stable,
   rate-limited adjustments within configured floors and budgets. Verify
   surplus, dry streaks, insufficient evidence, Director off, and save
   restoration with comparable untouched branches. Keep player-facing
   results contextual and free of adaptation announcements. Other ATOM
   subsystems may submit source context through the internal API.
   Introduce aggregate pressure reads when an actual consumer needs them,
   with one-way updates and no dependency on Encounters internals.
   [Director observation policy](#broader-observation)

7. **Widen variety within the winning loot pool.** Confirm the current
   flat and nested aid swaps with independent untouched 0% and 100%
   Variety branches. Reuse the source-scoped substitution planner for
   compatible ammo and supplies. Preserve the native roll's absence,
   recipe level restrictions, relative entry weights, quantity and value
   budget, and category meaning. Verify ammo compatibility from live
   weapon and ammo data. Qualify stock isolation for corpse variants and
   model and activation safety for loose variants before enabling them.
   Exercise overridden, nested, and mod-added lists, positive and
   protected recipes, and two placements of a shared base.
   [Substitution contract](#same-list-aid-substitution)

8. **Qualify the complete replacement on real saves.** Use the matrix
   below on clean FNV and the large TTW profile, with ATOM as the only
   scavenging modifier. Test cold startup, capability loss, active bundled
   and custom exceptions, ordinary mod overrides, scripted and player
   storage, save migration, and disabled, Hard, Hardcore and Custom paths.
   Compare gameplay inventory, save summaries and persisted outcomes.
   Define route-level scarcity and variety criteria from the native
   baseline before balancing. Verify the workload at first access and
   cell entry using the same mod profile and route. User acceptance
   closes the runtime gate.

### Runtime acceptance matrix

| Route | Concrete case and pass condition |
|---|---|
| New and already materialized containers | TTW's `Fallout3.esm:03405A` first-aid kit at `FFEnclaveCamp16` appears in the current receipts. Test it from a branch predating generation, plus Nipton's level-50 gun cabinet and Vault 11's fixed food footlocker. Verify exact counts at 0% and 100%, ordinary and quick-loot first views, initial fixed stock, locked discount, deposit protection, reopen, native refill, save and reload. Compare the already materialized branch for stability. |
| Worker publication | Revisit a route that reports off-thread generation. Verify any supported worker result is final before the first inventory view and stable across saves. Verify that unsupported callbacks preserve the native result and have their own summary count. |
| Templated and ordinary corpses | TTW `Raider1GunHFDC` and `Raider2GunAFDC` retain separate native death grants while admitted carried supplies use the policy. Include the El Rey Motel caps case, an authored corpse, a runtime encounter with a proven lifetime, and a creature with protected perk ingredients. Verify distinct behavior after a native respawn and no repeat change after looting or reanimation. |
| Loose loot, flora, mines and condition | Compare authored ammo and worn gear in an exterior and interior, vanilla Broc Flower, TTW Harvestable Fungus, the punga quest branch, and ordinary, player-laid and linked mines. Verify visibility, activation, appearance, animation, disarm feedback, actual acquired units, regrowth and persistence. |
| Protection and mod rules | With ATOM as the sole scavenging modifier, Raven Rock returns the taken gear. The Statesman robot, Office ID and other quest forms keep their native outcomes. Qualify Sweet Perk Overhaul and optional skill book and Cyberware records when those providers are installed. Include winning list overrides, scripted storage, merchant stock, mod-added ammo and two placements of a shared base. Check a zero and a fractional item multiplier, with a hard protection on one of the effective items. |
| Save migration | Compare a fresh route, a prior ATOM save, and a save with loot changes from an earlier mod. Reload after a load-order reorder, removal of a former source's plugin or override of a winning recipe. Verify valid histories survive supported remaps and that incompatible or ambiguous state falls back to native behavior at the relevant boundary. |
| Director | Repeat single-item, Take All and quick-loot takes across saves and partial withdrawals. Verify credit only for observed original loot, stable contents on the current offer, neutrality without sufficient history, and gradual changes on later sources. Include a skipped offer, a genuinely empty eligible offer, a cancelled transfer and the same place reopened after reload. |

For the ordinary menu observer, enable the Director and set Custom Ammo
Loss to 0%. The vanilla Nipton House 8 safe (`00139523`) holds six 40mm
grenades (`0007EA26`). From an untouched branch, take two and save. Reload
that save and use Take All. Expect one new container offer and two rounds
on the first save, then zero new offers and four rounds on the second.
Repeat on an ordinary corpse with a verified ammo row and on the large
TTW profile. In separate branches, cancel a quantity selection, then
deposit ammo that matches an offered form. Neither operation earns
scavenging credit, and a later take of the mixed stack earns none.
For the settings transition, disable the Director after the two-round
take, replace ammo while tracking is off, then re-enable it. The same
source generation supplies zero new offers and zero attributed rounds.

Use an actual placement of `LootAmmoBoxGeneric` for the nested-list fixture
after verifying its winning reference and native life cycle. Keep Caesar's
Favour, the Raven Rock inventory return, the Statesman Protectron and its
quest item, and TTW's Office ID as protected cases. Include a mod-added
ordinary cache whose same base is reused by two placements, plus a modified
leveled pool and multiple concrete stacks with the same form in one source.
These cases distinguish reference identity, winning pool data and
per-stack provenance from simple base-form or class checks.

Compare native Fallout, static ATOM, and ATOM with the Director in separate
save branches. Include clean FNV and the user's large TTW profile. Exercise
saves with previously modified loot in the migration tests. Compare acquired
units and value per eligible source and route, repeat finds, dry spells,
locked versus unlocked outcomes, and reuse across reloads. ATOM uses
stochastic rounding for stack counts. Compare both the average loot and
the spread of outcomes when calibrating Hard.
Before tuning, set the target magnitude of a *slight* scarcity shift and
director cap from the measured FNV/TTW baseline, then hold those criteria for
the A/B runs. Require zero protected edits and duplicate or reprocessed
grants, stable already exposed sources, unchanged native outcomes when
disabled, and distinct but source-appropriate distributions across character
seeds. In unlabeled director-on/off runs, ask the player to mark any visible
pop, suspiciously timed aid, or implausible reward before revealing settings.
Voluntary observations accompany distribution and cost metrics.

For offline qualification, exercise the production Rust policy and actual
versioned serialization with evidence-backed cases from native records and
verified inputs. Test deterministic replay, distinct seeds, bounded odds
and budget, protection dominance, bounded traversal, remapping, stream
compatibility and missing/truncated records. Trace engine-side differences
through user runtime evidence at the actual transfer, display and save
boundaries. Run focused tests, the ATOM suite, release build for
`i686-pc-windows-gnu`, architecture scan, formatting and diff checks.
The user alone deploys and confirms the runtime results, including the cold
Proton startup gate. The required native timing and quantitative balance
remain open as of this plan.
