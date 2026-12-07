# Atom encounter director

Status: the first playable exterior implementation is in the regular
ATOM build. The engine and gameplay acceptance checks remain user-run.
Later design milestones below cover broader actor pools, groups, interiors,
and durable save history.

The director uses no plugin-file scans, mod inspection, authored encounter
profiles, fixed content identities, precomputed rosters, or static spawn
points. It resolves required interfaces at runtime and keeps world, actor, and
location decisions independent of plugin or record names. The native
audit guides capability discovery. The director adds no fixed engine-address
bindings.

## Player experience

Long stretches of quiet travel and runs of repetitive, low-pressure fights
should sometimes lead to a new situation. A player can hear fighting beyond a
ruined block, spot a scout move across a side road, or discover that a route
they crossed safely before now has a small patrol. They can investigate,
detour, sneak past, or fight. Some stretches stay quiet despite a favorable
roll window. An encounter should feel like something happening in the
wasteland when the player arrives.
Use world cues for the reveal, such as footsteps, an actor's silhouette, or
native combat audio from a side street.

Atom supplies additional encounters and counts authored fights toward its own
pacing. The game continues to own quests, encounter triggers, leveled lists,
respawns, faction reactions, detection, and combat. A recent vanilla fight
buys the same recovery as an Atom fight of comparable intensity. Safe areas,
story sequences, unknown environments, and active fights take precedence over
a pending director opportunity. This keeps the system useful in the unmarked
space between destinations, where a surprise can change the player's route.
[Atom architecture](atom.md) and
[Atom AI behavior research](atom_ai_behavior_research.md).

## Pacing and variety

| State | Admission and effect |
|---|---|
| Ineligible | Menus, loading, fast travel, wait/sleep, death, dialogue, VATS, scripted/control-locked scenes, protected areas, or an unverified world context suspend scheduling. Discontinuous travel earns zero progress. Reacquire a stable context on arrival. |
| Quiet travel | Accumulate eligible unpaused movement time and meaningful route progress since the last high-pressure episode. A short stop to survey the road can retain earned opportunity while the context is still valid. Standing still, circling, and repeatedly crossing the same small area earn little or no further progress. |
| Repetitive combat | After a series of demonstrably low-pressure contacts, bias the next eligible lull toward a contrasting situation. Similar recent enemy families and setups increase that bias. Continuing to kill enemies in one camp keeps its area limits in effect. |
| Opportunity | At spaced checks, quiet progress or a proven repetitive run can raise the chance of an encounter. A repetitive run still requires a stable, eligible lull after combat. Cap the chance and allow an empty result. Missing safe content or placement yields a bounded retry delay and no queued debt. |
| Active | Any verified player or party combat suppresses new director placement, including brief fights. Allow one live Atom encounter at a time. A distant encounter that the player skirts or never pursues can resolve without a fight. |
| Recover | A sustained or costly fight earns a longer pause. A brief contact earns short spacing and can contribute evidence of repetition. A bypassed encounter also earns spacing so the next corner does not immediately roll another. |

Track **pressure** and **repetition** separately. Use verified player and
companion combat relationships, pursuit duration, hostile damage, and nearby
threat density to judge pressure. Track recent combat episodes by family or
faction and setup where observed. A string of short fights against the same
family, with little hostile damage and no sustained pursuit, is evidence for
a change of pace. Several kills in one fight count as one episode. Enemy
families with missing observations stay unknown, and incomplete combat
evidence does not qualify an episode as easy. A stray detection blip, a
distant fight between unrelated actors, and Atom's own spawn success do not
count as player combat. Validate melee, ranged, and companion-led combat
separately. Valve's intensity-driven build-up and recovery are a useful
pacing precedent. [Mike Booth, The AI Systems of Left 4 Dead](https://steamcdn-a.akamaihd.net/apps/valve/2009/ai_systems_of_l4d_mike_booth.pdf#page=79).

Choose a situation and composition together. Require evidence that the actor
belongs in the current worldspace and near the destination, then filter by
habitat, faction relationships, and threat budget. Prefer eligible options
that differ from what the player recently faced. A different dog base still
reads as dogs. After several quick, easy dog fights, an eligible lull might
lead to a small raider patrol or a territorial threat on a side route. Vary
the behavior and the decision facing the player before raising difficulty.
Local ecology sets the ceiling. Charge the budget for capabilities that
change the fight, such as ranged reach, pursuit speed, toughness, and
expected approach geometry. Quiet and repetitive stretches use the same
placement, recovery, and local limits. Update the player's
variety history on contact, discovery, or another verified player-facing
signal. Keep that history bounded. Exact thresholds and weights are
playtest tuning.

| Situation | Example player-facing result | Prerequisite |
|---|---|---|
| Lone threat | A suitable feral or raider is already beyond an occluded corner and can notice the player through native perception. | One actor with a verified native idle or wander behavior and a valid approach and bypass. |
| Small patrol | Two compatible actors move across a side route. Waiting or taking a parallel route can avoid them. | Proven navigation between runtime-selected points and a package or existing behavior that stays within the allowed area. |
| Territorial threat | A rare, strong local creature occupies a visible side route after the reveal. The player can turn back. | A suitable habitat and threat ceiling, with enough approach distance for a decision and a real exit. |
| Crossfire | A short exchange between two locally plausible factions pulls attention toward a side street. | Later milestone. Prove both faction relationships, nearby civilian and quest safety, and bounded native group behavior. |

The examples describe candidate behaviors. Initial product limits are one
live encounter, one actor in the placement prototype, and at most three total
actors when small groups qualify. A group divides the same threat budget
across its members. Encounters inherit ordinary native rewards from eligible
actor forms. Spot and area reuse limits and admission that excludes
reward-heavy forms protect against turning a route into a repeatable loot
source. A safe cleanup path preserves what the player already took.

## Habitat and placement

Start with exterior discovery on naturally populated outdoor routes. Draw
all eligibility and geometry inputs from the current engine session. A later
interior milestone needs verified topology, placement distances, and evidence
of its resident population. A sewer also needs positive checks for actor
clearance and habitat.

### Automatic local population discovery

Use the live worldspace form attached to the exterior cell as the world key.
The player and destination must match at selection and again at commit.
Identical coordinates and shared terrain or LOD across worldspaces grant no
membership. Invalidate pending placement on a world change. Start outdoors.
For later interior support, use evidence from the cell and verified connected
rooms. Multiple or ambiguous entrances grant no exterior actor membership.

Inspect a bounded set of loaded cells at a verified world-ready boundary.
Find out whether live references retain a trustworthy original world or cell,
starting position, and actor or placement lineage after overrides and
template resolution. Use nearby leveled actor templates to discover
candidate pools, alongside directly placed actors. Keep a bounded in-memory
index of the evidence.
Resolve the exact effective actor variant and revalidate its identity before
placement. The same rule applies when a new worldspace or creature appears
in the running game.

| Evidence | Effect |
|---|---|
| Runtime proof of same-world origin and local population | Establish candidate membership for the concrete base. Require relevant spatial evidence near the destination so a distinct pocket does not supply the whole worldspace. |
| Same creature family in multiple worlds | Require independent runtime evidence for the exact concrete variant in each world where it can spawn. |
| A foreign actor appears in a live list or as a replacement base | Require independent proof of local origin for the resolved actor. The currently effective list or placement alone cannot establish it. |
| A live actor wandered in, arrived through scripted behavior, or was created by ATOM | A verified sighting can inform variety and pressure. These sightings cannot establish eligibility. |
| The local roster is empty, evidence conflicts, or lineage remains unresolved | Let the opportunity pass. |

Place a concrete, independently eligible base or let the engine roll an
intact leveled template after every reachable outcome passes the same
admission checks. If a list has an ineligible or unresolved branch, consider
only its independently eligible concrete entries. Recheck every group member
against the current world and local area at commit. Selective
inheritance can make a model or trait donor differ from the concrete actor.
Verify full effective identity before admitting templated candidates. Start
with direct, script-free creature bases. Rebuild locality evidence from the
runtime for a new session and revalidate it on world transitions.

The vendored engine declarations expose starting-position and
starting-world-or-cell metadata for some references. xNVSE's permanent-base
helper can recover a base for some leveled references. These are candidate
observations. Whether they can distinguish an original local placement from
a foreign override is still open. If the engine reports only the winning
placement and effective base, those two cases can be indistinguishable.
The exterior implementation checks the actor's separate native starting
world before admitting its concrete base. The authored reference and base
must also have a single contributing source and originate from the current
worldspace's source namespace.
A missing capability leaves the candidate ineligible.
[xNVSE reference declarations](../libnvse/xnvse/nvse/nvse/GameObjects.h)
and [xNVSE reference helpers](../libnvse/xnvse/nvse/nvse/GameObjects.cpp).

### Habitat and safe placement

Use generic habitat, protection, and encounter composition rules over the
live world. Select actual encounter spots from live game geometry. Use
authored regional boundaries where their game semantics are established.
When protection cannot be evaluated for the player or destination, defer.

Use live cell and worldspace identity, effective encounter zone, and nearby
protected context. An encounter zone helps identify a leveling boundary.
Use authored population and live terrain to establish habitat. Require
positively known mobility, collision size, and native behavior, with a
suitable threat and reward tier. Effective aggression, combat reaction,
factions, and player state determine whether an actor behaves as hostile.
Require verified live relationship evidence and preserve native detection.
Skip unique, essential, companion, scripted, or quest-dependent candidates
when reuse safety is uncertain. Check the player and destination for
protected areas, entrances, arrivals, and nearby friendly traffic.
Use the engine's live script, ownership, enable-parent, linked reference, and
package state where its semantics are proven. Arbitrary scripts can compute or
change state at runtime. Unknown protection or native intent keeps the
candidate ineligible. Check effective records and runtime relationships again
even when revisiting a known spot.
[GECK Encounter Zone](https://geckwiki.com/index.php?title=Encounter_Zone)
and [GECK AI aggression](https://geckwiki.com/index.php/AI_Data_Tab).

At an eligible opportunity, probe a bounded set of points on the live
navmesh in attached cells within a distance band from the player's current
route. Sample across different approaches where available. Require usable
collision in the same supported traversal context. Check floor, slope, water,
actor clearance, occupancy, and a validated navmesh approach and bypass.
Reject disconnected rooftops, sealed doors, and dead ends that remove the
player's escape. Enforce upfront distance and time-to-contact bounds using
playtest tuning. Verify occlusion for the actor's volume from the current
gameplay camera, including third person and scoped views. Before creation
recheck camera, cell readiness, protected context, and occupancy. Movement
toward discovery can start after placement through verified native behavior.
The native point initializer carries XYZ and obtains navigation context from
a worldspace and coordinate key or from an explicit cell. The engine
separately resolves the triangle. The native distance query delegates to the
path solver and uses `FLT_MAX` to indicate failure, so require a result
that represents a successful path. Resolve both capabilities through a
verified live interface before using them.
It still needs a live test of the ownership phase, full path versus partial
path, actor radius, and door/water policy. A triangle hit proves surface
membership. Route reachability and an escape option require separate checks.
[Native navigation evidence](../analysis/radare2/output/gameplay/fnv_encounter_navigation_and_lifecycle.txt)
and [GECK Navmesh Creation Workflow](https://geckwiki.com/index.php/Navmesh_Creation_Workflow).

ATOM's camera already has an admitted synchronous world collision query
and a read of the committed gameplay camera origin. The current query uses
the projectile collision layer and its callers have a scoped lifetime.
Use this as an ABI and ownership reference for the placement preflight.
An occlusion query needs its own collision and material semantics. Verify
opaque cover, see-through collision, open doors, scoped views, and quick
camera turns against actual rendered frames before admitting placement.
[ATOM camera implementation](../atom/src/camera/third_person/native.rs#L1645).

### Runtime spot cache

| Decision | Rule |
|---|---|
| Identify a spot | Store a committed point with worldspace or interior cell identity, its validated spatial context, last use, and a bounded reuse count. Check nearby cache entries across exterior cell and bucket boundaries. Points a few steps apart on the same approach count as the same spot. Keep proven separate floors and disconnected approaches distinct. |
| Record use | Reserve the candidate during commit, then record the spot when a live reference actually entered the world, including a partially successful group. Failed probes and candidates considered in observation mode do not become permanent marks. Cache geometric rejection only briefly within the current attachment context when it saves repeated work. |
| Limit density | Give each local area a bounded number of remembered spots, a shared placement cooldown, and a recent-use budget. Once the area's slots are full, allow a rare reuse or defer. An eligible slot can be replaced after an extended absence or if the spot is invalidated. Keep recent neighborhood coverage through replacement so slight coordinate shifts and adjacent-cell crossings cannot reset the area's history. Bound the total cache and reclaim expired entries at capacity. Protect active and recent area history independently of individual points. If nothing can safely be reclaimed, defer. |
| Allow rare reuse | Require the point and its neighborhood to cool down, genuine departure and return after meaningful travel, and a fresh successful preflight. Give a known spot a low chance even on eligible revisits, with further penalties for repeated use. When the rare reuse wins, favor a different situation from the prior visit. Leave the opportunity empty when nearby ground is saturated and the reuse roll fails. |
| Revalidate a cached point | A cache entry records past use. Check current attachment, navmesh, worldspace, local population evidence, geometry, visibility, and protection before using it again. Drop or reclassify unusable records as their context changes. Store no borrowed native pointers. |

A city block should accumulate a small pool of possible encounter sites over
many visits. Each visit can produce quiet, a new site within the area's
budget, or a rare return to a familiar site. Separate limits on remembered
spots and recent placements prevent a new site on every lap and a permanent
ban on a street that has already seen action.

## Vanilla and xNVSE capabilities

Prefer the public command table, script interface, event manager, and
serialization interface already wrapped by libnvse. Resolve commands by
name, check their parameters and return types, and compile small typed
in-memory functions once at the approved runtime boundary. Use xNVSE
`CallFunction` with a result for actor and array returns. The no-result
`CallFunctionAlt` path cannot confirm creation. Calling a raw command
handler would require a valid engine script context and encoded arguments.
Keep the compiled calls behind small ATOM adapters and keep policy in Rust.
[Command lookup](../libnvse/src/api/command_table.rs),
[script interface](../libnvse/src/api/script.rs), and
[xNVSE native plugin API](../libnvse/xnvse/nvse/nvse/PluginAPI.h).

| Need | Existing capability and use |
|---|---|
| Find nearby references | xNVSE `GetRefs` and `GetRefsInCell` return references from loaded cells, with actor, cell depth, distance, and other filters in the vendored implementation. `GetParentCell`, `GetParentWorldspace`, `GetBaseForm`, and vanilla `GetStartingPos` give identity and position observations. Starting XYZ alone cannot supply provenance. Use bounded scans and copy values from the returned references. |
| Read local candidate lists | xNVSE `GetLevCreatureRefs` and `GetLevCharacterRefs` enumerate form IDs for a known list. The returned arrays omit level, count, and chance metadata. The remaining discovery gap is a verified runtime link from a nearby placed base/template to that list. The public `GetActorTemplate` command belongs to another extender. |
| Assess pressure | Use vanilla `IsInCombat`, `GetCombatTarget`, and the available faction and actor-state queries. xNVSE `OnStartCombat`, `OnCombatEnd`, `OnHit`, and `OnDeath` help assemble episodes. Let native AI handle perception, pursuit, and fighting. |
| Preflight a discovered spot | For an existing reference selected at runtime, `player.GetLOS` gives a candidate camera-relative visibility veto. It answers a reference-based field-of-view query. A hidden result still needs valid cover, clearance, pathing, and a final camera recheck. The native point and path functions remain useful where the supported command surface has no suitable query. |
| Create an actor | Vanilla `PlaceLeveledActorAtMe` uses a calling reference and accepts an actor base, level modifier, and optional encounter zone. It can reuse the engine's leveled selection when the entire eligible outcome set is proven. Use `PlaceAtMe` with an eligible concrete base when ATOM selects the variant itself. Verify the resulting reference and its position. |
| Retire and persist | Vanilla `Disable` and `MarkForDelete` provide native operations for owned references. xNVSE co-save callbacks persist director history. Ownership on restoration and completion of deletion still need live proof. |

[xNVSE loaded-cell queries](../libnvse/xnvse/nvse/nvse/Commands_MiscRef.cpp),
[xNVSE leveled-list commands](../libnvse/xnvse/nvse/nvse/Commands_Misc.cpp),
[GECK GetStartingPos](https://geckwiki.com/index.php/GetStartingPos),
[GECK GetLineOfSight](https://geckwiki.com/index.php?title=GetLineOfSight),
and [GECK PlaceLeveledActorAtMe](https://geckwiki.com/index.php?title=PlaceLeveledActorAtMe).

For the first placement experiment, pick a suitable reference from the
current route at runtime and preflight its position as a spot. This can use
the reference-based vanilla placement commands without an ESP or an authored
ATOM marker list. Use only location references whose live placement context
and result can be verified. If a route has no qualifying reference, skip its
opportunity. Free-coordinate placement remains useful where suitable
references are sparse. GECK documents unreliable distance and direction
arguments on `PlaceAtMe`. Exact XYZ placement and point-in-navmesh
commands exist in other extenders. Resolve these capabilities through
approved engine interfaces if they are needed beyond reference-backed
spots.
[GECK PlaceAtMe](https://geckwiki.com/index.php?title=PlaceAtMe),
[GECK PlaceAtCell](https://geckwiki.com/index.php/PlaceAtCell),
[GECK GetActorTemplate](https://geckwiki.com/index.php?title=GetActorTemplate),
and [GECK GetPointInNavMesh](https://geckwiki.com/index.php?title=GetPointInNavMesh).

The supported executable registers `PlaceLeveledActorAtMe` as a vanilla
command. It constructs an actor reference, applies the level and zone inputs,
obtains placement context from the calling reference, and reaches the same
lower placement routine as `PlaceAtMe`. The script form result is constructed
from the allocated reference. Confirm that it really entered the intended
cell before committing the encounter and cache entry.
[Leveled-placement disassembly](../analysis/radare2/output/gameplay/fnv_encounter_leveled_command.txt).

## Runtime ownership and engine evidence

```mermaid
flowchart LR
    A["xNVSE lifecycle and native observations"] --> B["ATOM pacing and history"]
    B --> C["Habitat, composition and runtime spot"]
    I["Discovered local roster"] --> C
    H["Bounded spot and area history"] --> C
    C --> D["Native placement preflight"]
    D --> E["Owned reference ledger"]
    D --> F["Native actor AI"]
    E --> H
    E --> G["xNVSE co-save and retirement"]
```

- Add the feature under `atom/src/encounters/`, with policy, world observation
  and native lifecycle boundaries. Wire independent deferred admission into
  `atom/src/runtime.rs`, lifecycle dispatch into `atom/src/lib.rs`, and settings
  into `atom/src/config.rs` and `atom/mcm/Atom.json`. Use a cheap disabled or
  cadence guard. Keep selection data and borrowed native state separate.
  Run bounded candidate and query work over attached context. Derive and cache
  locality evidence through bounded in-game observation. Admit candidates
  only after the relevant runtime discovery is ready. Index committed
  spots by traversal space and neighborhood, and update the index on commit
  or eviction. Measure discovery, native pathing, and collision costs on a
  populated playable route. Use reason counters and one opt-in decision trace
  for pacing, locality, spot reuse, and placement rejections.
- The vendored xNVSE source dispatches recurring `MainGameLoop`
  after the initial `DeferredInit` walk and before
  `EventManager::Tick` drains deferred events. Atom already receives the
  message and several reset messages. Use it to schedule quiet-travel and
  episode processing. Existing Atom AI research proves worker combat
  execution. Prove the allowed owner phase and lifetimes separately before
  running native navigation or placement. Recheck live combat at commit.
  Keep only copied values between callbacks.
  [xNVSE main-loop source](../libnvse/xnvse/nvse/nvse/Hooks_Gameplay.cpp),
  [Atom dispatch](../atom/src/lib.rs), and
  [Atom AI ownership evidence](atom_ai_behavior_research.md#ownership-threading-and-strategy-authoring).
- The vanilla command table exposes `IsInCombat` and `GetCombatTarget`
  for verified actor-state reads at the active combat gate. The vendored xNVSE
  event path delivers two pointers for classic game events, deduplicates
  contact events, and defers worker callbacks to the main thread. For
  `OnHit` they identify victim and attacker. There is no damage value, and
  native `Actor::ApplyHit` owns the later health commit. Use events as
  contact and transition hints. Distinguish costly from easy episodes only
  after coverage for party combat and hostile damage is proven. If needed,
  research a read-only observer at the proven damage-commit boundary. The
  existing ballistics and last-hit records alone cannot provide complete
  committed combat history.
  [xNVSE classic event delivery](../libnvse/xnvse/nvse/nvse/EventManager.cpp),
  [ATOM damage and health commit contract](atom_combat_engine_contract.md#enemy-damage-handling-and-final-reactions),
  and [native combat evidence](../analysis/radare2/output/gameplay/fnv_encounter_navigation_and_lifecycle.txt).
- The vanilla `PlaceAtMe` path has distinct NPC and creature allocation
  branches. Its lower placement operation takes the actor base, position,
  orientation, and either a cell or a worldspace for exterior grid lookup.
  It is a candidate only if a verified live interface can expose that
  operation and its publication phase. The command can return success
  without a reference. Require the live, registered result to confirm
  creation. A multi-actor operation requires its own failure handling.
  [Placement disassembly](../analysis/radare2/output/gameplay/fnv_encounter_placement.txt)
  and [concrete-form caller](../analysis/radare2/output/gameplay/fnv_encounter_navigation_and_lifecycle.txt).
- xNVSE's `PlaceAtMeAndKeep` calls `AddCreatedForm` after placement.
  The native function checks the generated ID and deduplicates an entry
  in its created-form list. The vanilla `MarkForDelete` command rejects a
  null or player reference, marks through a virtual operation, and may
  append a reference to the native delete queue. Native code consumes
  that queue later. This identifies the retirement candidate and separates
  a command return from completed deletion. Verify the interaction with
  native disable, cell transitions, combat controllers, and corpses. Use
  the engine's deletion path and confirm retirement before releasing
  capacity. Calling the destructor or queue directly would skip native
  command checks. [xNVSE placement wrapper](../libnvse/xnvse/nvse/nvse/Commands_MiscRef.cpp),
  [GECK MarkForDelete](https://geckwiki.com/index.php/MarkForDelete),
  and [native retirement evidence](../analysis/radare2/output/gameplay/fnv_encounter_navigation_and_lifecycle.txt).

## Ownership across saves and transitions

Store bounded scheduling state, a private random stream position, encounter
history, committed spots, and recent area-use records in versioned xNVSE
co-save records per save timeline. Restore random state, cooldowns, and the
departure history used for reuse without a fresh roll or loading-time credit.
Resolve cached locations after a successful load and revalidate them against
the live game when considered for reuse. Uncommitted placement candidates
expire at transitions. A new character starts with its own history. The
libnvse plugin context already owns xNVSE save/load callbacks. Read restored
data into a pending state, then use the `PostLoadGame` success result to
decide whether it can be adopted. A dynamic FormID passes through xNVSE's
remapper unchanged, so a matching dynamic ID and base alone cannot prove
ownership. The ordinary placement path and the explicit `AddCreatedForm`
operation have distinct evidence. Test ordinary owned placement first,
including native cell reset and respawn flags. The native
`MarkAsTemporary` helper also calls through save-related state and sets
the temporary flag. The flag alone does not establish the lifetime of an
attached actor. If the ordinary actor persists into
the main save, prove a native ownership marker that can be independently
recovered after co-save loss before permitting repeated creation. A proven
native lifetime with no retained encounter actor on restore would allow a
lighter design. Until one of those paths passes, suppress new placement when
an ambiguous save is loaded and leave unowned references to the engine.

Suspend before load, keep restored state pending until load success and a
stable playable world, and validate each actor before adoption. After the
native recovery path establishes clean ownership, pre-feature saves enter
through a fresh grace period. New game and exit clear session
ownership according to the proven native lifetime. Menu disable stops new
encounters while existing owned actors drain safely. Retirement waits until
the references are outside player interaction, out of sight, and out of
combat, at a verified safe boundary. Never delete unrelated native actors or
anything picked up by the player. An unresolved old actor still consumes
the director's budget. Validate all positions before a group operation and
reserve capacity for its members. On partial creation, retain ownership of
every successful reference until safely retired. Publish active scheduling
state once the intended commit outcome is known.
[xNVSE serialization contract](../libnvse/xnvse/nvse/nvse/PluginAPI.h),
[xNVSE FormID remapper](../libnvse/xnvse/nvse/nvse/Serialization.cpp), and
[Psycho startup phase safety](nvse_startup_phase_safety.md).

## Qualification gaps

| Boundary | What is established | What must still be observed or proved |
|---|---|---|
| Local roster | The live worldspace, starting-location metadata, and effective actor state provide candidate observations. | Prove that live data can distinguish an actor originally intended for this world from a moved reference or a replacement base. When evidence is insufficient, verify that placement stays disabled for that candidate. |
| Hostility, quest ownership, and habitat | Native AI owns hostility, detection, and packages. Authored placement, template flags, base health, enable parents and other fields can narrow candidates. | Establish a live admission rule for actor type, player reputation/faction, protected context, and usable mobility. Prove that the admitted creature reacts naturally and that protected locations and actors remain untouched. |
| Pathing, visibility, and world mutation | Native point/path functions and direct actor placement have concrete entries. The current camera has a collision query precedent. | On one actual exterior route, observe the active native phase and cell lifetime, successful and rejected path cases, stable camera occlusion, and one registered actor appearing at the intended position. |
| Pressure, repeat detection, and pacing | Native combat state and contact events are available. xNVSE's recurring callback can schedule policy. | Record clear episodes for solo, companion, melee, ranged, and short combat, including missed/coalesced hits. Verify pause and travel exclusions. Tune from real routes and compare downtime, episode variety, and player ability to bypass. |
| Save and retirement | xNVSE can persist director state. Vanilla queues deletion, and explicit created-form registration is distinct. | Prove one ownership solution with paired and missing co-saves, load failure, actor unload and reattachment, transition during cleanup, corpse loot, disable, and native cell reset. Confirm when a reference is gone before releasing the budget. |
| Cost and larger scenes | Index and recent history can be bounded. Native path queries have a distinct solver and failure result. | Measure engine-thread work on a populated route. Qualify multi-actor partial creation, patrol package lifetime and paths, faction crossfire, and interior visibility separately before enabling those behaviors. |

## MCM Extender configuration

ATOM exposes an `Encounters` submenu on the existing MCM page. Each row
writes one setting to `Atom.ini`.

| Row and help text | INI key | Values and default | Effect |
|---|---|---|---|
| `Enable Encounters` / `Dynamic encounters` | `Encounters:bEnabled` | Toggle. Default off (`0`). | Enables the director after its runtime capabilities are ready and a grace window has passed. |
| `Encounter Pace` / `Encounter frequency` | `Encounters:iPace` | `Sparse` (`0`), `Standard` (`1`, default), `Frequent` (`2`). | Adjusts how often eligible travel and repetitive-combat lulls yield an opportunity. Genuine combat recovery, active encounter limits, and area spacing still govern placement. |
| `Threat Level` / `Enemy difficulty` | `Encounters:iThreat` | `Low` (`0`), `Standard` (`1`, default), `High` (`2`). | Biases the threat budget for new encounters within the proven local choices and release limits. Higher settings still require the same world, habitat, placement, and escape checks. |

Use MCM type `4` for the toggle and type `1` for each choice. Add typed
encounter settings to the unified `AtomConfig` snapshot, with the same
defaults in Rust and JSON. Missing keys in an older INI keep the feature
off. Reject invalid recognized values through the existing loader, preserving
the previously published snapshot during a live reload. MCM Extender owns
`Data/config/Atom/Atom.ini` and triggers ATOM's existing `MCMExtUpdate`
handler after saving. The handler publishes settings. The next eligible
gameplay update consumes them, including any enable or disable transition.

Disabling cancels uncommitted opportunities and closes admission for new
ones. The runtime continues to own and safely retire any live encounters.
Changing pace or threat affects the next decision while the active encounter
retains its captured plan. Preserve spot history, recovery, and random
state across setting changes. The INI owns preferences. Spot selection,
locality, and reuse remain automatic. The initial implementation preserves
history across up to eight saves created and reloaded in the same game
process.
[Shipped MCM schema](../atom/mcm/Atom.json),
[ATOM configuration ownership](atom.md#mcm-extender-and-configuration-ownership),
and [existing reload path](../atom/src/runtime.rs).

## Implemented exterior encounters

The normal ATOM DLL initializes the director on the game thread after
`DeferredInit` when the player enables it. It samples the player about once
per gameplay second. Quiet travel needs continued movement and net progress.
Short fights with little health loss can increase pressure when the same
opponent base repeats. Longer or damaging fights reset pressure and extend
recovery. Player and teammate combat suppress placement. The first tuning
values give sparse, standard, and frequent play 240, 150, and 90 seconds of
quiet movement before checking for an opportunity. These are gameplay
parameters for the first playtest. Native AI retains detection and combat.

A local scan reads loaded actors in the current exterior cell and attached
neighbors. It admits concrete creature bases witnessed on local authored
actors. The effective reference must be unscripted through its concrete
base, non-essential, non-persistent, aggressive, and outside owned cells.
The reference's live world and native starting world must agree. ATOM uses
both the authored reference and base record's runtime source metadata to
exclude overrides and foreign provenance. It never opens a plugin file.
For an engine-resolved leveled actor, `GetBaseForm` can supply its permanent
concrete base. Unresolved bases and leveled-list forms remain outside the
spawn pool.

Spots come from a native creature's position or a recently vacated position
in the same cell. A live actor must have already stood at a vacated point.
ATOM checks distance, nearby actors, and cover through the admitted camera
collision query. Vanilla `GetLOS` checks the placement anchor again before
`PlaceAtMe`. ATOM relocates only its newly created reference and verifies
the resulting base, world, cell, and position. This checks a local
ground witness. Full route and escape-path validation still needs native
navigation qualification. The implementation permits one live ATOM
creature, keeps a three-spot neighborhood limit and 128-spot cache, and
rolls for reuse only after departure, return, and cooldown. Cache entries
record native placement. Current cover and occupancy are checked again
when an old point is considered.

The native `Creature` vtable points to the starting-location getter at
`0x0087F920` for this supported executable. Its XYZ return agrees with the
separate native `GetStartingPos` path. The getter reads the live actor's
starting world or cell pointer at `+0x170`. ATOM copies that identity from
the xNVSE-resolved creature and validates the cell or world type before use.
No native address is used as a new call target. The vanilla relocation
handler checks the newly allocated reference's `0xFF` FormID class and
passes XYZ offsets to the move routine. ATOM uses the command surface for
that operation.
[Native origin and relocation evidence](../analysis/radare2/output/gameplay/fnv_encounter_origin_and_relocation.txt).

Save notification snapshots are in memory and keyed to the engine-provided
save path. A successful reload can adopt the matching snapshot after
checking the owned actor's identity and observed position. Persistent
cross-process history needs ATOM's own xNVSE opcode base. Release xNVSE
skips the co-save write callback for a plugin with no registered base.
The implementation uses ordinary native placement and tracks cleanup
only for references it can identify as its own. Native save retention
after a game restart remains a user-run check.
[xNVSE serialization](../libnvse/xnvse/nvse/nvse/Serialization.cpp).

### First gameplay acceptance

Enable Encounters in the MCM menu and choose Frequent for a shorter test
route. In an exterior with native creatures, travel until a qualifying
encounter occurs. Verify that the actor is from the local population,
appears away from the player and out of view, and uses normal detection,
movement, and combat. Compare quiet travel, repeated easy fights, a costly
fight, and a pause. Visit a sewer and a second worldspace and verify that the
sewer stays excluded and the second world only admits native local sources.
Save with an encounter present, reload in the same process, disable the
feature, and leave the area. Verify that existing combat and corpses nearby
are left alone, the owned creature retires when safe, and nothing new
spawns after disable.

Filter `atom-latest.log` by `[ENCOUNTERS]`. The log records MCM settings,
exterior transitions, combat recovery, and pacing progress every 30 active
gameplay seconds. Each opportunity reports its trigger and roll. An accepted
roll records the selected actor and spot or summarizes the failed locality,
level, variety, occupancy, history, and cover checks. Placement logs identify
native vetoes, verified spawns, and rollback. Save reload and ownership
messages show whether ATOM recovered a prior encounter.

## Implementation and acceptance

1. **Build the read-only runtime slice.** Add `atom/src/encounters/` and
   wire it into ATOM's existing lifecycle in `atom/src/lib.rs` and
   `atom/src/runtime.rs`. Use xNVSE command lookup and compiled in-memory
   calls for supported queries. Use an isolated base-game session to verify
   worldspace, placement provenance, effective actor identity, combat, and
   movement. Discover local leveled templates automatically and select
   reference-backed spots from the live route. Record the accepted evidence
   and rejection reasons. The pass condition is a local roster and at least
   one reachable, occluded spot discovered without actor creation.
2. **Prove one owned actor end to end.** Let ATOM select a valid exterior
   spot at runtime. Call vanilla placement for a qualified concrete actor,
   or use the leveled command after the possible outcomes pass admission.
   Observe one actor enter the right cell, navigate naturally, detect the
   player through native AI, and remain avoidable. Exercise collision,
   ownership, failure after creation, cell unload, departure, corpse looting,
   safe retirement, and save recovery before permitting repeated creation.
3. **Add director policy and persistent spot history.** Repeat the same
   routes with the director enabled and disabled. Compare a hard vanilla
   fight, a quiet trip with a short stop, a run of easy same-family fights,
   and idle or repetitive movement near one camp. Verify recovery after the hard fight,
   a chance of action after quiet travel, and a changed situation after the
   repetitive run when an eligible lull and suitable spot exist. Confirm that
   ATOM keeps its local limits, preserves opportunities to bypass, and avoids
   encounters during active combat. Revisit one block enough to fill its
   cache, cross its cell boundary, save and reload, and return after a long
   excursion. Verify bounded local and global history, near-point
   deduplication, blocked immediate reuse, and occasional reuse after a
   qualified return. Track time between fights, family and setup diversity,
   placement density, reuse frequency, peak live actor counts, and native
   query time. Verify that a world transition discards pending placement
   and that locality proof never carries over to an unrelated space.
   Establish tuning thresholds from the runs.
4. **Qualify the opt-in MCM slice.** Add the `Encounters` submenu and typed
   settings. Open the shipped ATOM menu in the runtime test, save each choice,
   close it, and observe the new settings at the next eligible decision.
   Verify a legacy INI, matching defaults, persistence across restart,
   enabling, disabling during a pending encounter and while an actor is live,
   and separate effects for pace and threat. Confirm the menu fits the
   viewport and safe retirement continues after disable.
5. **Expand after the exterior slice qualifies.** Introduce small groups
   and patrols after their native pathing and partial-creation gates. Add
   interiors after topology and local discovery are proven, and crossfire
   after its faction and civilian-safety gate.

Use actual ATOM and game data for acceptance. Exercise a known sewer,
settlement, quest scene, open terrain with no occlusion, unreachable terrain,
and a continuous exterior cell crossing. Verify rapid camera turns, VATS,
fast travel, wait/sleep, disable with active actors, load of older and failed
saves, absent co-save, and a partial group commit. Test the runtime selection
and placement boundary with confirmed local actors, scripted and quest-owned
actors, and candidates whose locality is unresolved. Verify local variants
of shared families where observable, pending work during world changes, and
reference identity after load. Run the affected ATOM suite, supported
32-bit release build, and required Proton load-to-gameplay playtest before
qualification. The first gameplay gate is one correctly placed, avoidable
actor whose observed save and cell lifecycle satisfies its ownership
contract. Update the shipped menu and gameplay documentation when this
slice qualifies.
