# Atom encounter director

Status: the regular ATOM build includes the expanded exterior candidate.
The [implementation plan](#implementation-plan-and-acceptance) defines the
remaining work and the user-run gameplay acceptance gates.

The director uses no plugin-file scans, mod inspection, authored encounter
profiles, fixed content identities, precomputed rosters, or static spawn
points. It resolves required interfaces at runtime and keeps world, actor, and
location decisions independent of plugin or record names. Native calls use
verified bindings for the supported executable. Content discovery uses
the running game's forms and relationships.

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

Atom observes activity regardless of origin. The game continues to own
quests, encounter triggers, leveled lists, respawns, faction reactions,
detection, and combat. The [coexistence checks](#coexistence-with-existing-encounters)
also cover activity independent of the party. Safe areas, story
sequences, and unknown environments take precedence over a pending director
opportunity. This keeps the system useful in the unmarked
space between destinations, where a surprise can change the player's route.
[Atom architecture](atom.md) and
[Atom AI behavior research](atom_ai_behavior_research.md).

## Pacing and variety

| State | Admission and effect |
|---|---|
| Ineligible | Menus, loading, fast travel, wait/sleep, death, dialogue, VATS, scripted/control-locked scenes, protected areas, or an unverified world context suspend scheduling. Discontinuous travel earns zero progress. Reacquire a stable context on arrival. |
| Quiet travel and downtime | Track movement and route progress separately from calm time. Automatic placement requires fresh movement and at least 256 units of net travel. Crossing the same small area does not earn the quiet-travel signal. |
| Repetitive combat | After a series of demonstrably low-pressure contacts, bias the next eligible opportunity toward a contrasting situation. Similar recent enemy families and setups increase that bias. Continuing to kill enemies in one camp keeps its area limits in effect. |
| Opportunity | Draw the next pacing window from the configured range. Repeated easy fights affect variety after recovery. When safe content or placement is missing, recheck the current context after ten eligible samples. The director holds one opportunity and starts a fresh interval on a committed encounter. |
| Active | Automatic scheduling yields to local battles, conversation, traffic and live hostile pressure. Manual requests can overlap. All party fights require recovery. Corpses remain owned for looting and safe retirement. |
| Spacing | A committed ATOM encounter starts the next spacing window. Brief easy fights can contribute evidence of repetition. |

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
reads as dogs. After several quick, easy dog fights, an eligible opportunity might
lead to a small raider patrol or a territorial threat on a side route. Vary
the behavior and the decision facing the player before raising difficulty.
Local ecology sets the ceiling. Charge the budget for capabilities that
change the fight, such as ranged reach, pursuit speed, toughness, and
expected approach geometry. Quiet and repetitive stretches use the same
placement, spacing, and local limits. Update the player's
variety history on contact, discovery, or another verified player-facing
signal. Keep that history bounded. Exact thresholds and weights are
playtest tuning.

| Situation | Example player-facing result | Prerequisite |
|---|---|---|
| Lone threat | A suitable feral or raider is already beyond an occluded corner and can notice the player through native perception. | One actor with a verified native idle or wander behavior and a valid approach and bypass. |
| Small patrol | Two compatible actors move across a side route. Waiting or taking a parallel route can avoid them. | Proven navigation between runtime-selected points and a package or existing behavior that stays within the allowed area. |
| Territorial threat | A rare, strong local creature occupies a visible side route after the reveal. The player can turn back. | A suitable habitat and threat ceiling, with enough approach distance for a decision and a real exit. |
| Crossfire | A short exchange between two locally plausible factions pulls attention toward a side street. | Mixed size, two independent routes, a shared threat budget and positive native attack decisions in both directions. Gameplay qualification pending. |

An active hostile nearby or targeting the party blocks automatic scenes.
An active friendly group prevents another friendly group. A manual request
can add another encounter. Each qualifying placement can add up to three
actors. A group divides a shared threat budget across its members. Encounters
inherit ordinary native rewards from eligible actor forms. Spot and area
reuse limits and reward-aware admission protect against turning a route into
a repeatable loot source. Safe cleanup preserves what the player already took.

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
The exterior implementation requires a nearby authored reference whose
native starting world matches the current worldspace. Direct placements
provide their effective authored base. Leveled placements provide the exact
concrete entry selected by the engine. The concrete base must resolve back
to the same authored form in the engine. This permits a placement to use a
base from a plugin dependency and requires independent witnesses in every
world. A missing origin or concrete selection leaves the candidate ineligible.
Reference persistence controls the placed reference's lifetime. Roster
admission uses evidence about the base, which ATOM instantiates separately.
After the native protection checks, an NPC base can enter the roster through
an engine-selected leveled entry, the base's Respawn flag, or two distinct
authored hostile placements of that exact base in the current exterior scan.
The scan never counts a repeated row for the same reference as corroboration.
An NPC without this evidence reports `unproven_npc_reuse`.
[xNVSE reference declarations](../libnvse/xnvse/nvse/nvse/GameObjects.h)
and [GECK reference semantics](https://geckwiki.com/index.php/Reference).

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
  running native navigation or placement.
  Keep only copied values between callbacks.
  [xNVSE main-loop source](../libnvse/xnvse/nvse/nvse/Hooks_Gameplay.cpp),
  [Atom dispatch](../atom/src/lib.rs), and
  [Atom AI ownership evidence](atom_ai_behavior_research.md#ownership-threading-and-strategy-authoring).
- The vanilla command table exposes `IsInCombat` and `GetCombatTarget`
  for observing active fights and their opponents. The vendored xNVSE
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
| `Encounter Pace` / `Scene frequency` | `Encounters:iPace` | `Sparse` (`0`), `Standard` (`1`, default), `Frequent` (`2`). | Sets the chance to act on a suitable opportunity and the repetition threshold. The configured minimum interval still applies. |
| `Threat Level` / `Enemy difficulty` | `Encounters:iThreat` | `Low` (`0`), `Standard` (`1`, default), `High` (`2`). | Biases the threat budget for new encounters within the proven local choices and release limits. Higher settings still require the same world, habitat, placement, and escape checks. |
| `Minimum Interval` / `Gameplay seconds` | `Encounters:iMinInterval` | Integer seconds, default `120`. | Lower bound for a new automatic opportunity. |
| `Maximum Interval` / `Gameplay seconds` | `Encounters:iMaxInterval` | Integer seconds, default `180`. | Upper bound for the random draw. Encounter spacing and placement eligibility can defer the opportunity. |
| `Encounter Size` / `Group variety` | `Encounters:iSize` | `Solo` (`0`), `Pairs` (`1`), `Mixed` (`2`, default), `Squads` (`3`). | Prefers the selected group size when placement and the shared threat budget allow it. |

Use MCM type `4` for the toggle, type `1` for each choice, and type `2`
for each interval. Accept bounds from 15 through 1800 seconds, including equal
bounds for a fixed interval. Add typed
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
retains its captured plan. Preserve spot history, spacing, and random
state across setting changes. The INI owns preferences. Spot selection,
locality, and reuse remain automatic. The initial implementation preserves
history across up to eight saves created and reloaded in the same game
process.
[Shipped MCM schema](../atom/mcm/Atom.json),
[ATOM configuration ownership](atom.md#mcm-extender-and-configuration-ownership),
and [existing reload path](../atom/src/runtime.rs).

## Situation-first implementation

Keep the existing opportunity scheduler and the manual `atom surprise`
request. An opportunity chooses a situation before it chooses actors and
sites. Automatic activity yields to ongoing encounters. Explicit manual tests
retain their combat timing override. The game owns detection,
pursuit, and combat throughout.

| Situation | Native behavior and placement |
|---|---|
| Lone threat | One eligible local actor at a hidden point on an approach. For far sites, validate a native Travel leg toward a nearer waypoint so the actor can enter detection range. Use ordinary AI and native detection throughout. |
| Squad | Two or three instances of a proven local base on one approach. Each member has its own hidden, grounded, navigable position. Distant members can travel to the same validated waypoint under native AI. |
| Split encounter | Two independently validated sites in the same opportunity. Each site has a local behavior and can resolve on its own. Start with two sites and qualify three through the same path. |

Keep a single live encounter in the current world for automatic scheduling.
Retain ownership separately so older corpses can remain available to loot.
Allow manual requests to add to the actors already tracked. Each opportunity
can spawn at most three actors, and one site can accommodate multiple
actors. All sites share the same pressure budget, including actors
already targeting the party.
Use the existing per-actor level ceiling and observed nearby threat
for the first pass. Verify capabilities before charging for equipment,
range, speed, or toughness. Record actual contacts separately from
spawns, so unseen activity does not consume the player's variety history.
Native combat targets and contact events can confirm engagement. Sight
and detection checks are proxies for the player's attention.

### Discovery and placement

Keep the concrete authored base and starting-world provenance checks in
`native.rs`. Keep a bounded roster of hostile sources per world and qualify
each site through native traversal and protection checks. Friendly patrols
still need a nearby witness. For pairs, classify
compatibility from positive native evidence, such as compatible actors
observed together with no hostility between them. A negative
`GetShouldAttack` result alone does not establish alliance. Keep
independent groups on separate approaches when a relationship cannot
be established. [Native hostility query](../analysis/radare2/output/gameplay/fnv_encounter_hostility.txt).

Use the proposed 1,500-3,000, 3,000-4,500, and 4,500-6,500 unit bands as
initial tuning. Extend the anchor query along with placement eligibility.
Choose a weighted band suited to the situation, then select among valid
points with the director's private random stream. Use a valid nearer band
if the far band is unavailable and the situation still works. Thin the
shortlist by geometry, witness locality, occupancy, and history before
issuing expensive native navigation and visibility queries.

`GetRefs` enumerates the exterior worldspace cell map. Use the native
active grid and cell readiness separately. The cell state accessor reads
`+0x26`. The stricter native predicate at `0x004511E0` accepts states 5
and 6, and the native attachment follow-up requires state 6. Use grid
membership and stable attachment as prerequisites. Prove navmesh and
collision readiness at the chosen callback before admitting placement.
The existing navmesh point and distance candidates require separate
verification of full-path success, actor clearance, and phase ownership.
A patrol needs a usable path from each start to its destination. A split
encounter needs distinct approaches and a usable bypass. Keep distance,
path, and cover checks separate. Revalidate all of them on commit, with
scoped and third-person camera coverage. Expand beyond runtime-discovered
reference anchors only after the native placement and relocation boundary
is qualified for the new points.
[xNVSE cell scan](../libnvse/xnvse/nvse/nvse/Commands_MiscRef.cpp),
[active grid contract](fnv_runtime_occlusion_plane_implementation_plan.md#241-the-native-visibility-pass-covers-the-whole-loaded-grid),
[native navigation](../analysis/radare2/output/gameplay/fnv_encounter_navigation_and_lifecycle.txt),
and [native cell readiness](../analysis/radare2/output/gameplay/fnv_encounter_travel_and_cell_readiness.txt).

### Native movement

The supported executable already constructs a reference-target Travel
package at `0x00953E00`. It requests package type 6 through `0x00670B90`,
configures a near-reference destination through `0x0067F3C0` and
`0x00671D30`, and publishes through actor slot `+0x2F4`.
`Character` and `Creature` both use `0x0087EAC0` at that slot. This
provides a DLL-only route to an ATOM-owned runtime Travel leg with a
destination selected in a live cell. Prove which thread may publish,
what the actor process retains and releases, how save/load and cell detach
treat the package and destination, and how combat interrupts it. Use the
native caller as a contract reference. Configure the encounter behavior
after those checks, including normal combat interruption and expiry.

Vanilla `AddScriptPackage` accepts a package form on an actor reference.
xNVSE `SetPackageLocationReference` mutates the supplied package and
`GetCurrentPackage` reads the actor process. Shared package forms and
unchecked clones are unsuitable for private destinations. Native
`Patrol` follows a linked-reference chain. Start with the single Travel
leg and existing runtime-selected destination references to avoid a
chain of owned markers. Observe package and position to confirm arrival,
since package completion can also signal path failure. Leave vanilla AI
in charge when a Travel leg ends or is interrupted.
ATOM reads the live actor process at `+0x68` and dispatches its verified
`GetCurrentPackage` slot at `+0x27C`, the same dispatch used by the vanilla
actor wrapper and xNVSE. The native read retains the package pointer even
when its FormID is zero. Publication checks the factory, location setter
and publisher. ATOM matches the native caller's flags at package `+0x1C`.
The package clears Must Reach Location and sets Must Complete before
publication.
[Native Travel evidence](../analysis/radare2/output/gameplay/fnv_encounter_travel_and_cell_readiness.txt),
[xNVSE package commands](../libnvse/xnvse/nvse/nvse/Commands_Packages.cpp),
[GECK Patrol Package](https://geckwiki.com/index.php/Patrol_Package),
and [GECK OnPackageDone](https://geckwiki.com/index.php/OnPackageDone).

### Commit, persistence, and rollout

Replace `Option<Owned>` with bounded per-encounter member records. Reserve
capacity and every proposed site before creation. Validate both the anchor
and final member positions. Create through the current concrete-base
`PlaceAtMe` path in one eligible update, capturing each returned FormID
immediately. Keep verified members when a later member fails. Track any
rollback until native deletion is confirmed. Charge each occupied site
once. The current per-site history applies the local cooldown immediately
after one successful placement. Evaluate an entire proposed split
against prior history and its own reservations before publication.
Count all occupied sites toward area density and apply the cooldown once
per encounter. Retain rare reuse, departure, and a separate split cooldown.

Replace the fixed 4,096-unit retirement distance with encounter lifetime
and departure criteria that account for the intended spawn range. A
new far actor needs time to become discoverable. Retire only verified
owned references after confirmed departure and safe interaction, visibility,
and combat checks. Keep retiring members tracked until their native
lifetime ends. Persist committed sites and members through versioned xNVSE
co-saves, using a stable assigned opcode base. Resolve authored IDs after
load, and require saved identity evidence beyond a dynamic FormID and base
before adopting or deleting an actor. Test the ordinary placement save
lifetime first. If it persists without the co-save, qualify independent
ownership recovery before enabling repeated creation after an ambiguous
load. Persist destination intent and recover native packages only through
their verified lifetime contract.

The consolidated [implementation plan](#implementation-plan-and-acceptance)
orders these gameplay and lifecycle changes against the existing exterior
implementation.

## Implemented exterior encounters

The normal ATOM DLL samples eligible exterior gameplay. Automatic pacing
uses calm time, travel, repeated easy fights, observed party threats,
fight duration, and damage relative to health at the start of the fight.
After quiet travel, the inclusive MCM draw opens the normal opportunity
window. One pacing roll chooses quiet or permits one weighted selection.
The [strategies](../atom/src/encounters/director/strategies.rs) propose a
goal, cast, formation and approach. They include friendly and hostile
patrols, passing travelers, roadside rests, search parties, territorial
creatures, sentries, aftermath investigations, changes after repeated
fights, rival crossings and rare split approaches.

A change from a hostile sentry to a hostile patrol used to count as
variety even when both went straight for the party. The director now
also considers the latest committed outcome in this world. After an
ordinary hostile encounter, a new draw with eligible alternatives
chooses among peaceful scenes and rival crossings. This preference
expires after the maximum configured interval plus 240 gameplay seconds.
Without alternatives the ordinary hostile strategies remain eligible.
The quiet roll, recovery and activity checks still apply. An available
source is not a guarantee of a safe site or a successful commit.
A failed placement search or a momentarily empty cast roster keeps the
intent and level draw within the current 90-second retry window. A
separate spatial seed allows new probes without changing the draw. An
expired window, changed settings, or a failed context check starts a new
interval. Manual requests use their own random stream and reach the same
planner. A successful commit starts the next automatic interval.
Every party fight restarts pacing. Complete evidence of an easy fight can
still change the next cast. Area spacing and elite spacing still apply.
Automatic pacing treats a surviving hostile encounter as current pressure
while it targets the party or has a live member within 4,096 units.
An actor pending retirement still contributes pressure while it targets
the party. Active peaceful travelers reserve the same local radius for
friendly admission. A patrol left behind elsewhere in the world no
longer blocks every friendly proposal. Manual requests continue to use
their own pacing rules.

Encounter Size selects Solo, Pairs, Mixed, or Squads. In Mixed, lookouts
can use pairs, passing patrols and changes after repeated fights can use
three actors, and investigations can use a solo. Rare split approaches
use distinct sites. Mixed and Squads can also send two opposing pairs
on a [rival crossing](#p2-give-actors-a-reason-to-be-there).
Formation checks use individually probed offsets. All hostile members
share one level budget. Support can use a different reusable actor
base when the authored pool or family gives a connection and the native
base factions and aggression agree. Each group counts as one spot.
Automatic actors require a full goal. A flexible formation can shrink
to a pair or solo when a larger group has no complete route.

Committed profiles reduce repeats in the current world. The same goal
and allegiance still count when a prior scene used a different band
or committed a smaller group. NPC display names and creature models
group casts for variety. Recent families rank behind equally eligible
fresh families before sorting by proximity to the preferred challenge
level. Each eligible family gets one random ticket at equal rank, even
if it covers several bases or witnesses. The bounded resident sample
covers the full roster instead of a contiguous slice of discovered
placements. Native fallback still favors the strongest level, with
variety breaking ties. Replacements use the same ranking. A reuse point
must satisfy the cooldown and chance of every cached spot it overlaps.

```mermaid
flowchart LR
    subgraph Before
        A[Automatic interval] --> B[Independent cast, goal, shape and distance rolls]
    end
    subgraph Current
        D[Automatic interval and observations] --> E[Quiet or one weighted scene intent]
        M[Manual command] --> F
        E --> F[Validate local witnesses and reserve sites]
        F --> G[Place and track each actor]
        G --> H[Native Travel or ordinary AI]
    end
```

ATOM normalizes embedded UDF text to CRLF before sending it to xNVSE.
The runtime compiler passes the supplied text through to a preprocessor
that finds line boundaries using CRLF.
[xNVSE runtime compiler](../libnvse/xnvse/nvse/nvse/GameScript.cpp)
and [xNVSE preprocessor](../libnvse/xnvse/nvse/nvse/ScriptUtils.cpp).

ATOM copies ready cells within two layers of the player from the engine's
attached grid and calls xNVSE `GetRefsInCell` at depth zero in each.
The xNVSE multi-cell scan uses signed 8-bit coordinates and sign-extends
negative Y into the packed key's X word. The native engine masks Y into
the low 16 bits. Actor and marker observations use the current parent cell
for world identity because the xNVSE reference worldspace command can
prefer an extra persistent cell. The actor query caps the copied sample
at 96 references across those cells. The director also observes the grid
after the player changes cells between regular scans. The local grid
supplies live fight observations, terrain heights, occupancy, and
navigation. Actor source admission uses the entire current worldspace.
A truncated observation cannot authorize placement. More than 96 actor
references, unavailable observations or an incomplete local survey defer
the attempt. Active legs cannot publish a new package on a truncated scan.

ATOM samples Fallout's in-memory runtime records on the main gameplay
thread. Each worldspace provides its persistent cell, and the engine's
exterior grid provides every attached cell in that same world. Roster
sampling covers the full attached grid regardless of the narrower
terrain scan around the player. It retains eligible sources as ordinary
cells stream out. Temporary references enter the pool when the engine
makes them resident. Thus the in-memory roster can cover distant
persistent placements and explored cells, with coverage dependent on
which references the game has materialized.

In FNV 1.4.0.525, `TESWorldSpace +0x34` owns the persistent cell, and
`TESObjectCELL +0xAC` holds the native reference list. The engine's
visitor at `0x0054AF4A` accesses that list through `0x009604F0` between
`CellRefLockEnter` and `CellRefLockLeave`. The latter use the owner and
depth words at `CELL +0x80`. ATOM follows the verified native ownership
protocol and retries a busy cell on a later sample. It copies reference
IDs during the list walk and qualifies bounded batches after releasing
the lock. The native adapter checks page permissions with `VirtualQuery`
where it needs a mapping check. Fallout's ownership and cell locks govern
the lifetimes of the borrowed records. Each new save session learns its
rosters from the current engine state. [Native reference list and lock](../analysis/radare2/output/gameplay/fnv_encounter_runtime_roster.txt),
[xNVSE layouts and cell scan](../libnvse/xnvse/nvse/nvse/Commands_MiscRef.cpp),
and [persistent-cell accessor](https://github.com/jazzisparis/JIP-LN-NVSE/blob/main/functions_jip/jip_fn_worldspace.h).

    Fallout persistent cell + attached cells --> World roster
    Local terrain and navigation             --> Safe spawn sites
    World roster + safe spawn sites          --> Encounter plan

The game thread uses effective actor forms, native levels, and typed
leveled lists. Reference origin wins when the engine has recorded one.
The persistent cell supplies world provenance for actors whose starting
world is still unset. Each world keeps distinct eligible bases and
rotates through them independently of their distance from the player.
When region data is available, most draws favor proven sources whose
authored cell shares a runtime region with the player's cell, after threat
and allegiance ranking. The other draws preserve wider worldspace variety.
In Fallout New Vegas 1.4.0.525, `ExtraRegionList` construction at
`0x0040EF00` assigns extra type 4 and stores `TESRegionList` at `+0x0C`.
The list constructor initializes its inline head at `+0x04` as two pointer
slots. ATOM reads the IDs synchronously and retains no pointers. Same-world
provenance and destination safety apply to every draw.
[Native region constructors](../analysis/radare2/output/gameplay/fnv_encounter_cell_regions.txt),
[xNVSE region layout](../libnvse/xnvse/nvse/nvse/GameForms.h).
Live observations use party targeting, `GetShouldAttack`, aggression and
faction relation. Friend, Ally, and neutral NPCs with aggression 0 or 1
and no territorial aggro radius can supply a friendly encounter when
Fallout reports no party targeting or attack. For dormant sources, native
base aggression gives a provisional reaction and the spawned actor must
pass the live check.
Local admission and spawn verification use the same reaction policy.
Confirmed live reactions give exact authored bases a three-minute
observation in the current world's roster. A matching live witness or
confirmed base wins comparable choices. A confirmed opposite reaction
can populate the other roster. A missing or inconclusive reaction can
exclude a candidate for the current attempt. Provisional candidates need
a site with cover for safe rollback.
The current opportunity can try up to three replacements using its proven
site and route. It preserves the encounter budget and group clearance.
A failed placement must be safely retired before replacing it at that
site. The log records the observed relation, aggression, and attack
decision for verification failures.
Quest, script, teammate, and essential protections still apply. Creature
variants using the same model share repetition history.
[Native roster provenance](../analysis/radare2/output/gameplay/fnv_encounter_roster_provenance.txt)
and [GECK aggression levels](https://geckwiki.com/index.php/AI_Data_Tab).

Friendly actors keep their native levels and use a separate actor-count
budget of up to two compatible members. Passing travelers cross to one
stop before departure, while patrols have an additional waypoint. Rest
and Investigate use their own holds. Each requires a complete route.
`atom friendly` requests a patrol through the existing command slot.
Quiet automatic opportunities can also choose one when a
friendly scene is locally supported. A peaceful active patrol can coexist
with a hostile encounter. ATOM leaves faction memberships, reputation,
and combat decisions to the game.
[Native relation evidence](../analysis/radare2/output/gameplay/fnv_encounter_goal_readback_and_reaction.txt),
[GECK actor faction relation](https://geckwiki.com/index.php/GetFactionRelation).

The director expands concrete entries in the leveled-list tree attached to
the original base recorded by an observed authored actor. The native
selector at `0x0047CE68` reads the template field via `0x0059BB30` and uses
the list component at `+0x30`. The list resolver at `0x00487F70` recurses
through nested lists and skips entries that contribute no actors. ATOM
follows lists of the root's actor type. It verifies each form in the runtime
table, skips lists already visited, and requires the observed concrete
selection to be reachable from the root. Expansion matches
the live base's aggression and faction ranks and checks each candidate's
protections. The pool accepts inherited actor data after native resolution
and skips expansion from a witness with per-reference faction overrides. The
pool retains the authored witness for revalidation at placement.
The live scan checks up to four source roots per attempt and rotates its
starting witness. A root walk visits every reachable entry once up to the
malformed-list guard of 16,384 nodes. Resident sampling rechecks roots
on a later sweep. Candidate selection and commit confirm that a cached
concrete donor still belongs to the live root, so runtime list edits take
effect without restarting the game.
Resident witnesses in attached or persistent cells are rechecked against
the original placement and leveled root. A stale witness or root excludes
only that provenance from the current opportunity. Other live sources for
the same base can still supply it.
These reads occur on the gameplay thread and retain no native pointers in
the roster. The regular witnessed roster remains available independently.

Vanilla `GetLevel` calls `0x0087F9F0`, which passes the actor's base data to
`0x0047DED0` in ECX and returns the level in AX. The getter applies the
current player multiplier and native minimum and maximum. ATOM uses this
read-only calculation for scaled concrete bases after verifying the entry
and active player. For fixed levels it reads the same base-data level word.
The resulting reference's level and relative threat cost are checked at
creation. When the draw is above an eligible source's native level, ATOM can
copy a concrete, script-free NPC or creature into a dedicated runtime base
and set its fixed level before native placement. The copy retains ordinary
equipment and loot rules. NPC and creature template resolvers set bit 15 of
the template word through `0x0047CCC0` after applying inherited actor data.
ATOM checks that flag on each inherited link in an authored same-type donor
chain. The bounded walk rejects missing forms, cycles and donors that still
require a leveled-list selection. A recorded level mismatch queues retirement.
Fallout's regular `SetLevel` writes the
actor base through `0x0047DFE0` and can affect every reference using that
base. ATOM writes the new base's level only. Fixed health and damage fields
still follow the authored record and Fallout's own actor initialization.
[Native level evidence](../analysis/radare2/output/gameplay/fnv_encounter_pool_levels.txt),
[nested pools and SetLevel](../analysis/radare2/output/gameplay/fnv_encounter_nested_pools_and_setlevel.txt).

`actor_scaling` uses the verified 1.4.0.525 PE32 native factory `0x00465110`,
NPC and creature CopyFrom slots at `+0x108`, and DataHandler registration at
`0x004603B0`. It copies bounds and writes the signed fixed-level word in
TESActorBaseData at base `+0x3C`, clearing PC Level Mult and Respawn. The
authored template link records the source. The copy carries the native
resolved flag with inheritance bits clear. Roster deferrals report whether
scaling is available and summarize source rejection reasons when it is.
`actor_reference` owns the placement and native identity readback.

```text
Previous   Director -> native placement and actor inspection
Current    Director -> actor_reference -> native placement and form access
           Director -> actor_scaling   -> native form access
                       actor_reference -> actor_scaling for copy identity
```

The modern save writer reads the actor's base at `0x0084EE72` and encodes
its ID at `0x0084EED8`. The created-base writer at `0x00861820` belongs to
the legacy test save path reached from `0x008620BE`. ATOM's version-7
co-save stores the private base ID, authored source ID and fixed level. The
existing xNVSE preload callback at `0x00847FD9` restores a free base ID
through `0x00485C10` before reference loading. It leaves occupied IDs alone
and resolves authored IDs through the load-order mapping.

The modern reference reader at `0x0084F8E0` normally clears a runtime base
ID at `0x0084F93C`, before lookup at `0x0084F956` and attachment at
`0x0084FB0F`. ATOM installs one direct-call hook at `0x0084F92D` during
xNVSE `DeferredInit`. The adapter reads the decoded reference ID from
`[EBP+8]`, takes the base ID from the original stack argument and preserves
the native byte-returning thiscall contract. It exempts the exact pair in
the active ATOM record only while the live base matches its native source
and fixed level. The native predicate handles other IDs. The reader has two
callers (`0x00849EEA`, `0x00852EFE`), so the pair remains available for
reference creation after the initial load. Access is synchronized across
native reads and session changes. The hook retains no engine pointers and
calls the form lookup after releasing its registry lock. A missing co-save,
missing source or ID collision leaves that reference subject to Fallout's
ordinary load handling. Existing co-save versions remain readable.

Each base is registered on the gameplay or save-load thread in the native
created-base list at `0x011DE45C + 0x2C`. A streamed-out actor can still have
a change record. ATOM preserves its reconstruction data across saves and
checks `0x0084AAD0`, the same native change map consulted by the ID allocator
at `0x00469785`, before treating a missing pointer as final destruction.
Retirement checks the native deleted flag after the script requests it and
retries if a saved retirement resumes with an unmarked actor. The native
list head at save-owner `+0x2C` is embedded. Its nodes carry a FormID at
`+0` and the next pointer at `+4`. ATOM unlinks only its own base ID on the
gameplay thread, promotes the successor when removing the embedded head,
and detaches the freed node from any successor before calling its native
deleting destructor at `0x004702F0`. It verifies the ID is absent before
destroying the base. ATOM walks that same bounded list for membership
before registration, during restore and after unlink. An unreadable list
is an unknown result. Private scaling and restore use the verified list
contract independently of the shared lookup and removal entry points.
Placement verifies the created reference's actual base, level, allegiance
and pose before approving it. `BuildRef` combines the 8-bit module and
24-bit form arguments, including runtime forms. For a private base, the
ownership script reads the attached base through xNVSE `GetBaseObject`.
`GetBaseForm` remains the authored identity query for ordinary actors
because it can resolve a leveled runtime base back to its authored form.
Baseline saves without scaled actors allocate no copies.
[Private actor base evidence](../analysis/radare2/output/gameplay/fnv_encounter_private_actor_bases.txt).

An opportunity keeps one weighted preferred offset across retries. The
director looks for local hostile bases and leveled-list variants from +1
through +7 before applying the preference. Lower tiers can fill gaps in the
target tier, and a higher tier can qualify when the lower tiers cannot support
a site. A mixed roster admits +8 through +10 only on an elite draw. If the
usable challenge tiers contain only elites, the director can plan a solo
elite once the same spacing gate opens. Committing an elite starts a
600-sample cooldown and persists it in the co-save. Ordinary encounters can
use native hostiles at or below the player level when the preferred tiers
cannot support a site. Among suitable fallback leads for the planned group
size, the director prefers the highest native level. A fallback member
costs the same as a +1 member. A failed private-base creation or placement
can retry the selected actor at its native level after any private copy is
reclaimed. Explicit level requests require the exact offset. Squads and
splits retain their +7 ceiling and can use native fallback members.
Deferral logs report the local level distribution and effective hostile limit.
They also show the count of scalable sources. Spawn logs include the authored
level, verified level, native fallback status, source and runtime base IDs,
and starting health.

The selected scene supplies its preferred distance band. Passing patrols
favor forward and side approaches from observed movement. A manual band
command requests an exact band. Spatial selection shuffles eligible points
with the attempt seed. Actor creation uses independent ground points.
Hostile ground probes use terrain heights from
local observations and probe open directions at the player's elevation
within the existing budget. Source and site qualification are independent.
Friendly ground probes use the same local terrain samples as hostile probes.
If local terrain observations support only the outer band, an ordinary
hostile search can extend from 6,500 to 8,192 units using the very-far
probe budget.
Raw ground probes compare the collision Z
against the engine's resolved water plane, which allows dry ground in
cells containing water. Ground and clearance casts use the collision
filter from native `PlaceAtMe` and the native cast output's hit-body
field. ATOM verifies active-grid membership and stable attachment before
the engine resolves each navmesh triangle from its navigation map.
Route, occupancy, and actor bounds still apply. Each site spends its
clearance probes on distinct radius and height pairs, so several records
with the same footprint share one probe. Distance bands use the
horizontal distance from the player. A placement outside the view plane
must leave the full actor bounds and a margin behind the live world
camera. Placements in front of that plane require physical cover.
The spawn path repeats the actor-specific visibility and clearance checks
immediately before creation. A split encounter also needs a separate
usable bypass.
[Native placement collision filter](../analysis/radare2/output/gameplay/fnv_encounter_placement_collision.txt)
and [world camera and axis evidence](graphics_fnv_omv_ao_blink_research_plan.md).
The native coordinate path uses the internal placement operation called
by vanilla PlaceAtMe. ATOM records the native ID on return, verifies the actual
actor, and checks that XYZ resolves to the planned unowned exterior cell.
Automatic goals can travel laterally. When traveling alone, automatic
hostile and rival starts and waypoint targets stay at least 3,000
horizontal units from the player's sampled position. The two distant
bands split the original total ground probe budget. Peaceful travel
can still use nearer terrain. These are planning distances. Neither
movement during the encounter nor native detection has a fixed radius
under ATOM's control. Manual distant approaches retain their nearer
waypoint test.
When a nearby living teammate is present, an ordinary hostile start
must instead be at least 4,500 horizontal units from the player and
each sampled teammate. Placement gives priority to points at least 6,500
units from the party when the attached grid can support the route.
Hostile waypoint targets also stay at least 3,000 units from the party.
The first leg can take a lateral route if it passes the native
connectivity and bypass checks. Explicit manual distance requests retain
their requested bands. A single-band search can spend the same total
route budget as a search over all bands.

Teammate classification reads the live byte used by vanilla
`GetPlayerTeammate`. In FNV 1.4.0.525 its evaluator at `0x005A4820` checks
that the reference is an actor and calls the accessor at `0x00566950`,
which reads `Actor +0x18D`. ATOM checks the accessor bytes, then copies
positions from the same attached exterior snapshot used for occupancy.
Both the scan and the checks run on the game thread. Native detection
and companions' combat decisions still govern contact.
[Teammate accessor disassembly](../analysis/radare2/output/gameplay/fnv_encounter_teammate_flag.txt).

The waypoint scan reserves AI markers and looks for small independent
scenery references for native Travel.
If the leg cannot be planned, placement can use a nearer band with its
own route budget and a denser set of ground probes. Waypoint search and
formation routing have separate budgets from the main approach. Each split
site gets its own bounded searches, must remain distinct, and must preserve
a usable bypass with every other site. Split leads favor families and
waypoints unused by earlier sites while retaining the strongest native
fallback. The route search can return to an alternate stop or patrol
waypoint when a later leg fails within the same path-query budget. A goal
request without a fixed formation can keep a valid solo route if the support
cannot join it. The
placement log distinguishes a missing waypoint, a failed route, an
exhausted route budget, and no bypass. `travel_mismatch` records the first
unavailable native Travel entry, or zero when its entries match.
Escape probes use native ground and navmesh queries. The approximate route
length is compared with the minimum distance a route through a reserved
spawn or activity point would require. Native detection still governs
contact.
The spawn log records the request type, the actor's display name and
reference and base FormIDs, verified world, cell, XYZ, source cell and
distance, and Travel waypoint.
An attempt reports one committed or deferred summary. Spawn lines record
individual references. Automatic retries reuse the opportunity record,
and temporary suspension in the same world leaves the world log alone.
The first party contact is logged once per member.
Cross, Patrol, and Guard use verified reference-backed Travel legs. A
Patrol pauses at its first stop, visits a second waypoint, and leaves.
Guard assigns a local post to the lead and a separate, reachable post to
each lookout. Lookouts hold longer, then use the shared exit. The planner
keeps a player bypass around the full set of reserved points. Automatic
goals take precedence over head count. Explicit manual requests that allow
a simple approach retain that option. Recent scene profiles influence goal selection. A hold
only completes if the actor stays within its goal's
radius at each sample. Drifting outside restarts the approach and hold.

Fallout New Vegas 1.4.0.525 initializes the registered XMarker and
XMarkerHeading base pointers at `0x011CA244` and `0x011CA248`.
ATOM uses both to reserve positions. See the
[route checks](#coexistence-with-existing-encounters) for the active policy.
[Native marker bases](../analysis/radare2/output/gameplay/fnv_encounter_waypoint_bases.txt).

Investigation can use a recent exterior fight as its destination. Two
consecutive complete scans must see an authored, unprotected opponent
fighting while alive and then dead in the same cell. The scene
expires after 240 gameplay samples. At a later opportunity ATOM checks
the same body, position, cell and eligibility again. A neutral landmark
within 900 units supplies the Travel stop. The waypoint must be connected to the body, the group's
approach, and a separate exit, with a player bypass available. The group
starts outside the scene, visits the waypoint, waits briefly, and leaves.
Only one successful investigation can use an observation.
The search still requires an opportunity and at least 12 calm samples.
Native perception and combat search continue to govern what the
actors detect and fight.
[GECK Combat Search](https://geckwiki.com/index.php/Combat_Search).

Combat pauses Travel. Lost route coverage can cause withdrawal or safe retirement. Full goals
and simple approaches use the same Travel state. Attached actors can
receive validated requests even in lower process. The activation clock
charges eligible attached samples while waiting for package readback.
The movement clock charges high-process samples only while the package
is active. Leg observations start fresh on reload. The high-process
level is zero in the native process word at
`BaseProcess +0x28`. [xNVSE process layout](../libnvse/xnvse/nvse/nvse/GameProcess.h).
A group loss or severe injury
can send survivors or an injured actor to the exit when their combat
ends. Ordinary departures do not trigger casualty withdrawal for the
rest of the group. If Travel ends before arrival, the actor can retry
the checked leg within the activation budget. A failed leg sends a full
goal to its planned exit or queues a simple approach for safe retirement.
An owned route can continue through the distant-actor cleanup threshold
until its finite lifetime expires. Verified movement toward the target
keeps a leg active. A bounded native path recheck can account for a detour
when straight-line progress stops. In Fallout New Vegas
1.4.0.525, the generic
`RemoveScriptPackage` handler at `0x005CC7C0` also changes package-list
and process state. Goal transitions publish the next verified Travel leg
through the existing engine path. The `LocationData` constructor at
`0x0067F030` and setter at `0x0067F140` write an 8-bit kind. Radius and
target are at offsets `+0x04` and `+0x08`. ATOM reads the tag without its
alignment padding and logs package activation, physical waypoint arrival,
and the completed hold separately. A hold counts consecutive observation
samples within the station radius outside combat. An actor that wanders
outside the radius reapproaches the station using Travel. Leg state logs
the validated initial path cost, remaining straight-line distance,
activation and movement sample counts, and the terminal reason.
Each route stage searches further waypoints while reserving path queries
for its remaining legs and members. The spawn log shows role, route
reference IDs, actual level, and offset alongside the chosen goal and
group.
[Native package interruption evidence](../analysis/radare2/output/gameplay/fnv_encounter_package_interruption.txt),
[native package readback](../analysis/radare2/output/gameplay/fnv_encounter_goal_readback_and_reaction.txt).
An encounter the player never approaches becomes eligible for retirement
after three minutes of gameplay sampling. Retirement still checks cover,
distance, and the actor's own combat state.
Validated group centers are the history locations, including after a
partial commit. Admission counts recent spots and spots the player has
yet to leave toward the neighborhood cap. After departure and the reuse
cooldown, a fresh committed site can replace an older one. ATOM evicts
the oldest eligible entries needed to fit the committed sites. A failed
attempt keeps existing history. Each created reference enters cleanup
ownership immediately. Only a verified actor commits a site and starts
encounter spacing. The result reports `Partial` with actual and planned
actor counts if verification leaves fewer actors than requested.
Unverified actors stay out of the live encounter count. A retiring actor
still targeting the party contributes to automatic pressure.
The native path length and triangle checks are static evidence. Actor
movement, bypass quality, and camera presentation still require gameplay
acceptance.
[Native placement and Travel evidence](../analysis/radare2/output/gameplay/fnv_encounter_travel_and_cell_readiness.txt).

Co-save records are versioned and preserve the random stream, interval,
cooldowns, spots, contact history, and active members. The expanded record
uses the existing one-byte count for up to 255 tracked actors and reads
versions 1 through 10. Version 3 adds the legacy pending level draw, elite spacing,
last contact goal, and each approved member's level, starting health,
goal route, and phase. Version 4 adds the actor's role and the extra
Patrol waypoint. Version 5 adds the committed Investigate goal. Version 6
stores whether a member was admitted as friendly. Version 7 adds private
base reconstruction and deletion tracking. Version 8 saves the eight most
recent committed scene profiles and the timestamp of the last fight episode.
Version 9 adds Rest, Territory and Rival routes, the last issued inventory
generation and one serial for each tracked member when a director exists.
Version 10 expands each history row from three to four family slots for
opposed patrols. Actor rows are unchanged. Versions before 9 keep zero
inventory authority. Older DLLs reject version 10, so use a separate
save for testing and keep the original save and co-save together.
Loading preserves history and starts fresh admission timing. Profiles
contain actual cast keys, goal, whether the entire scene was friendly,
site and member counts, and the lead's distance band. Confirmed party contact also updates the
existing cast and goal history. A pending strategy uses fresh observations
after a load. A missing route reference
on load keeps the actor in the ownership record for safe retirement. If a
member's base, world, or cell can no longer be remapped, ATOM skips that
member after validating its complete record. Remaining members and director
history are still read and verified.
The save callback captures live poses for registered, verified actors.
During ordinary gameplay, ATOM resolves the ID again and matches its
registered actor instance, exact base, and known native start before
issuing AI or retirement commands. A private base additionally keeps its
verified native registration address for the current session. The saved
identity stores values only. The existing native reference allocator and
change-map reader establish the dormant check. An intact change record
allows an unavailable actor or a verified actor with incomplete data to
wait for reattachment. A conflicting FormID or type terminates ownership
and records the actual FormID and numeric type. Neither actor commands nor
a co-save record target the conflicting form.
The preload callback stages copied records. After successful
`PostLoadGame`, ATOM checks reference type, base and world, then verifies
each actor independently against its native starting location or its
saved pose. The native actor starts with a null starting location.
Fallout New Vegas 1.4.0.525 can rebuild it from the current pose through
actor vtable slot `0x11B` and `0x0087F800`. The rebuilt origin must match
the stored pose exactly. If one origin is unavailable and the other
does not establish identity, the cell and current pose must match the
stored values exactly. A matching origin still requires a nearby live
pose in the same world.

The first playable sample rechecks any remaining unverified members.
Unprovable entries are reported once and removed from ATOM's ownership
list before it issues any AI or cleanup command to them. Verified peers
and director history continue independently. Existing native Travel
packages remain engine-owned and can be read back against saved intent.
A transient runtime call failure defers that sample or member. Gameplay
sampling and eligible cleanup retry without reinitializing the director.
When a private reference loses ownership, ATOM withdraws its exact
reference/base pair from the native reader and holds the private base for
cleanup. Cleanup requires the original base registration, no owned member
using it, and both the old reference and its native change record to be gone.

```text
Previous   Live actor / streamed actor / loaded actor -> one restore branch
Current    Live actor -> live identity checks -> AI or safe retirement
           Streamed actor / save restore -> native rebind -> live actor
           Terminal mismatch -> revoke the pair -> deferred private-base cleanup
```
A malformed co-save still blocks encounter work for that load and does
not admit a same-process fallback snapshot. Native orphan recovery
after removing a co-save remains unqualified. The examined
`MarkAsTemporary` implementation unregisters the form and is unsuitable
for a member that must remain resolvable by FormID.
[xNVSE serialization](../libnvse/xnvse/nvse/nvse/Serialization.cpp),
[save/load callback boundaries](../libnvse/xnvse/nvse/nvse/Hooks_SaveLoad.cpp),
[native starting location evidence](../analysis/radare2/output/gameplay/fnv_encounter_restore_pose.txt),
and [native retirement and lifetime evidence](../analysis/radare2/output/gameplay/fnv_encounter_travel_and_cell_readiness.txt).

### Manual request and gameplay acceptance

Enable encounters in MCM. In the console, run `atom surprise` and close the
console. The command queues one attempt for the next playable sample.
Multiple commands entered in the same console session run in arrival
order, one per playable sample, with room for eight pending commands.
The request can run during combat or while ATOM tracks an earlier
encounter. It skips automatic pacing and the short area cooldown, and
can choose a recently fought actor family when other local bases are
unavailable. It keeps protection, local-roster, threat, cover, spot
reuse, and area history limits.
On load, a first attempt may rebuild its roster from authored actors
whose bases come from dependencies. Run a second request with the first
encounter still active and room for another site. Verify both attempts
log their actors under `trigger=surprise` with distinct reference IDs
and coordinates. Save and reload with both encounters still active and
verify both are counted and tracked through retirement. Verify a far
spawn logs its waypoint and starts Travel, followed by native detection
if the paths intersect.
Subcommands share a single provisional opcode, `0x64A7`. It lies above the
published registry's allocations and below the repository's PsychoInfo
slot. xNVSE requires the registration during plugin load. ATOM checks its
command name and slot before registration and checks the dispatch entry
again at `DeferredInit`. If the short command is unavailable, use
`DispatchEventAlt "Atom:Command" "surprise"` in the console. Public
registration still requires an assigned slot.
[xNVSE opcode registry](https://geckwiki.com/index.php/NVSE_Opcode_Base) and
[xNVSE registration contract](../libnvse/xnvse/nvse/nvse/PluginAPI.h).

`atom` and `atom help` print usage immediately, including with encounters
disabled. The Fallout New Vegas 1.4.0.525 default parser at `0x005B1BA0`
writes the supplied argument count as a 16-bit value. The command reads at
most two length-prefixed strings from the live script buffer. The console
callback uses the verified native formatter at `0x00703C00` with a fixed
format string. The `Atom:Command` event accepts the same words as a single
string, including `"level 5"`, and writes feedback to the log.
[Native console evidence](../analysis/radare2/output/gameplay/fnv_atom_console_help.txt).

| Command | Requested behavior |
|---|---|
| `atom surprise`, `atom friendly` | Ordinary hostile encounter or a friendly patrol. |
| `atom cross`, `atom patrol`, `atom guard`, `atom investigate` | Require the named goal. Investigation needs a recently confirmed fight scene. |
| `atom solo`, `atom pair`, `atom squad` | Require a plan for one, two, or three hostiles at one site. |
| `atom split`, `atom split3` | Require two or three valid sites, each with one hostile. |
| `atom medium`, `atom far`, `atom veryfar` | Restrict placement to the requested distance band. |
| `atom level 5` | Request one hostile with the exact native level offset. The supported offsets are 1 through 10, with the existing elite cooldown for 8 through 10. |
| `atom withdraw` | Send current-world owned actors with goals to their planned exits when their native combat permits. |
| `atom status`, `atom roster`, `atom spots` | Write live pacing and actor ownership, world roster coverage and live witnesses, or nearby spot history to `atom-latest.log`. |

Close the console to process a request. The gameplay tick uses the same
world, roster, protection, path, bypass, and ownership checks as ordinary
encounters. A request with no valid plan defers and logs the failed stage.
If the engine rejects a member during placement, only approved actors
commit. The log records their actual count and coordinates.

Load an exterior save in the world that reported an empty roster. Use
`atom roster` after returning to gameplay. The log reports the
number of resident references examined in the current sweep and separate
observed and resident counts. Use `atom surprise` and `atom friendly`
from the same area after the roster has populated. Successful placements
show the actor's name, coordinates, source cell, and the
`resident_source` indicator. A deferral identifies the roster or placement stage. Ground
probe failures include the cell, ray, water, or navmesh check.
Repeat in a second world and a sewer to verify separate native populations
and interior suspension.

For a level-17 player in the reported level-9/13 roster, use `atom surprise`
and close the console. If the stronger tiers cannot support a safe site,
expect the highest eligible native level that can. A level-13 fallback
logs `level=13 offset=-4 native_fallback=true`. Run `atom level 4`
and close the console. An eligible local copy should log `level=21` and
`offset=+4`, with an authored lower level and a separate `FF` base. Save
with the actor alive, restart the game, and load that save. Verify the same
reference ID and level with the game console and check `atom status` for
ownership. Also save again after loading from a cell outside the encounter's
grid, then return to the encounter after loading that second save. The
authored source actor should retain its original level.

For timing, set both intervals to 60 and check the logged fixed draw.
Then set a range such as 45 to 90 and check that each logged draw lies
inside it. Confirm that the menu pauses time. Run `atom surprise` during
ordinary combat with no ATOM creature already active. Expect
`Opportunity trigger=surprise active_combat=true` while the fight continues,
followed by placement or a roster or spot rejection. Let an automatic
interval expire during a sustained fight and verify that the next attempt
waits for recovery. Check a quiet walk, a sustained quiet stop, and a run
of repeated easy fights for their logged opportunity reasons. After an
automatic placement rejection, verify that a retry keeps the current
window and that a successful spawn starts a fresh one. Select Squads and
verify separate positions and reference IDs for each member, then reload
the active group and verify normal ownership and retirement.
Kill an ATOM encounter and keep its corpse nearby while traveling within
the same world. The corpse should remain lootable and should no longer
produce the `live_encounter` pacing state. Fill a neighborhood's spot
history, leave it, and return after the reuse window. Confirm that an
eligible new site logs `Reclaimed spot` before recording its own entry.
Save with an ATOM creature present, reload in the same process,
then disable encounters and leave the area. Verify that the owned actor
retires when safe and new placement stops.

Filter `atom-latest.log` by `[ENCOUNTERS]` for interval draws, the
opportunity trigger, roster and placement rejections, verified spawns,
cache reuse, and ownership changes.

## Implementation plan and acceptance

### Coexistence with existing encounters

The director can spend a whole journey observing existing encounters and
create nothing. It does not detect specific mods or recruit their actors.
The following behavior is implemented in the offline candidate. Tuning,
in-game encounter frequency and compatibility still need user verification.

```text
Previous   Interval -> party pressure -> markers and ground -> spawn
Current    Traffic and recovery -> intent -> independent ground and routes
           -> fresh survey -> owned actors -> native Travel or withdrawal
```

#### P0. Let existing activity consume the opportunity

The [actor query](../atom/src/encounters/scripts/actors.gek) separates
combat, current target, party targeting, teammate status and talking from
permission to copy a base. [Traffic](../atom/src/encounters/director/activity.rs)
compares successive complete samples. A nearby fight counts even with no
target. A distant attacker targeting a local actor also counts. Residents
and old corpses alone do not restart time. Moving groups, new groups,
near or dynamic arrivals, fresh deaths and conversations can do so.
The local radius is 4096 units. Movement uses a 256-unit displacement.
Quiet travel normally samples every five gameplay ticks, with additional
queries for cell changes, player combat, placement and active routes.

Activity cancels pending plans, clears travel credit and requires a new
interval and at least 30 samples of recovery. A peaceful crossing reduces
the relative weight of another peaceful scene for 240 samples. A loaded or
suspended session needs fresh travel. Manual requests keep their own timing.

#### P1. Protect authored scenes and complete the route

[Native sampling](../atom/src/encounters/native.rs) uses the existing
game-thread cell reference try-lock. The callback copies values into bounded
storage. The REFR base, position, scale and extras are at +0x20, +0x30,
+0x3C and +0x44 in GameObjects.h. The six signed bounds start at +0x24
in TESBoundObject in GameForms.h. Only a small, enabled, nonpersistent,
unlinked authored static with scaled bounds inside the 160-unit arrival
radius is a candidate. Ground ownership and navmesh checks still apply.
No new package ABI or engine hook is required.

[Clearance](../atom/src/encounters/goal/clearance.rs) reserves doors, idle
and map markers, teleport points, primitives, linked and patrol references,
registered XMarkers and disabled actors. A scan retains up to 12 candidate
landmarks per cell and 2048 reservations. Reservation overflow or a busy
cell defers the survey. Each corridor checks attached cell coverage and
a 768-unit exclusion using approximate native path length. A reservation
around a trigger origin cannot model an arbitrary trigger volume. Script
dependencies, remote package targets, events between scans and future
route changes can escape observation.

[Placement](../atom/src/encounters/placement.rs) repeats player, actor,
attachment and route checks before creation and between automatic members.
A new conflict stops additions. Owned legs check traffic and their target,
then resurvey before publishing a new package. A failed leg can lead to
withdrawal along a checked exit. Combat retains control. Retirement still
requires safe removal. An existing native package may run until the next
safe handoff. No outside package, faction or combat target is changed.

#### P2. Give actors a reason to be there

Friendly travelers can pause with a separate lookout or search a witnessed
aftermath. Creatures can hold territory. Rest, Territory and Rival use timed
Travel stops, native perception and separate departure logic. A rest is a
pause with a location check. It does not use furniture or add animations.
The director can also choose a friendly patrol. Neither a recent fight nor
a friendly observation guarantees another encounter.

Mixed permits a duel between two player-hostile witnesses. Mixed and
Squads can also pair a player-friendly patrol with a hostile patrol.
The original shared 1,800-second split cooldown excluded duels after
any split. Rival crossings now use 240 seconds of same-world
history independently of the split cooldown. Spot spacing still applies.

At most six local witness pairs are tested for
[mutual hostility](../atom/src/encounters/scripts/rivals.gek) per search.
The first four probes favor opposing patrols and the other two favor
duels. Either can use unused probes. The two witnesses must be living,
eligible, observed locally and from different families. Neither can be
fighting or talking at selection. A retry
must preserve their identities and sides. Each patrol uses its own
witness for its lead and support. A patrol crossing needs four free
slots, the usual two-person peaceful budget and a legal non-elite
hostile pair. Solo and Pairs do not request patrol battles.

The first stop needs a possible second start and meeting point before
spending native queries on the stop. Starts remain separated, stops converge
to within 256 to 768 units and exits diverge. Both groups need full
routes and a common bypass. ATOM places the friendly side first and
rechecks both witnesses before each placement. Every new copy must
match its expected reaction to the player. Both native attack decisions
must be positive across sides and zero between squadmates. Missing or
one-way evidence fails verification. A full four-actor commit adds up
to four witness rechecks and six copy-pair checks after selection.
A partial crossing orders withdrawal. Each patrol responds to its own
losses. Duels retain shared withdrawal. Combat interrupts Travel and
Fallout chooses detection, engagement and the winner.

The user confirmed playtest acceptance of the encounter variety and
opposing patrol changes on 2026-12-30.

For regression checks, repeat a long exterior route at the same pace and
intervals, alone and with a companion. Check automatic commits in
`atom-latest.log` against `atom roster` and `atom status`. Look for passing
travelers, rest and patrol routes, and a `rival_crossing` with
`allegiance=mixed`, two sites and four approved actors. Observe the
approach without intervening, then save and reload during travel and
check that both groups retain their sides and leave or retire safely.
Compare the first observed combat target with each spawned ID. A planned
waypoint or attack prediction cannot establish the actual opponent.

#### P3. Carry consequences across the journey

A witnessed death can seed a single search after recovery, including when
neither side fought the player. Repeated observations of a body cannot
create new evidence. Local scene and cast history survive reload. Live
traffic and unconsumed casualty observations expire across suspension.
Only a verified owned actor with a saved generation can enter the
[combat stock adapter](atom_loot_manager_plan.md#carried-stock-on-combat-death).
A witness or a body used for placement grants no inventory authority.

#### Previous blind spots

The earlier query dropped independent fighting and current target identity.
A position-only fallback could cover a truncated scan and one brief party
fight could allow an automatic patrol. The previous marker query accepted
idle markers, XMarkers and heading markers. xNVSE
[GetScript](../libnvse/xnvse/nvse/nvse/Commands_Script.cpp) checks the
resolved form. A script on a different form can still use that marker.

#### Observed routes and authored uses

Match `[ENCOUNTERS] Spawned` fields `travel_to`, `patrol_to` and `exit`
against reference records, incoming links, package locations and script
references. The following are offline examples from local records and logs.
IDs use the captured load order. They are unsuitable as runtime rules.
Record matches establish authored uses. They cannot establish the winning
overrides or quest state in a past save, who started a fight, or whether a
quest was disrupted.

| Evidence | What the selected point was for |
|---|---|
| Primm, December 28 gameplay log at 15:40:16 UTC | Two feral ghouls in `PrimmNCRBase` had real Guard routes. Both the base and TTW copies of FalloutNV.esm identify `000CDE25` as the location of `PrimmPatrolPackage5` and a linked target of two deputy references. `000BA0F6` belongs to a resident route and exit `000CDE1D` to another patrol. Both ghouls entered the first Travel observation in combat with zero activation samples. The logged Travel target is a waypoint. The combat opponent is unknown. |
| `.reports/20261214-160755-crash/atom-latest.log`, Radscorpions | `06060A3C` matches `MQ11PrimeWaitGate01`, the location in the TTW Fallout3.esm package `MQ11PrimeToGatePKG01`. |
| `.reports/20261225-004015Z-audio/atom-after-exit.log`, Enclave | BrokenSteel.esm's `DLC03PrimeScript` references `090026FC` (`DLC03PrimeTunnelFire`) as a weapon target. The two encounter witnesses also match linked, enable-parented actors in the sequence. |
| `.reports/freeze-20261225-0232Z/atom-latest.log`, Super Mutants and Centaurs | World, cells, witnesses and waypoint local IDs match DCAnniversary.esm. Map markers for Convention Center and LOB Enterprises link to the selected heading markers `6A004E87` and `6A004C99` respectively. Neither destination needs its own outgoing link. |

#### Engine evidence

Source audit of the local `fnv_decomp` revision `091be58e`, FalloutNV
1.4.0.525. Paths below are relative to its `src/`. These observations
support design decisions. New native bindings still require binary,
ABI, lifetime and thread verification.

- `fallout/interface/menus/mapmenu.cpp` at `0x00798A00` puts the fast-travel
  marker into the position request. In `fallout/ai/playercharacter.cpp`,
  `0x0093BEA0` follows its linked reference when present and passes that
  destination to `0x0093CDF0`, which teleports to its position and angle.
  Protect incoming links. `fallout_shared/extradatalist.cpp` exposes
  linked children and patrol data at `0x0041E500` and `0x0041FE90`.
  Absence of a reverse link during streaming cannot prove a point is free.
- `fallout_shared/havok/testraplistener.cpp` at `0x0062CC90` processes
  collisions and posts trigger flags. TTW Fallout3.esm's `FFETriggerScript`
  can follow a chain of seven markers on player entry before rolling an
  encounter. In the inspected TTW Fallout3.esm, 321 references use the
  three trigger bases carrying this script. Following up to seven links
  from each, stopping at other triggers, yielded 790 distinct heading
  markers. These counts describe the master file before later overrides.
- `fallout_shared/tesobjectrefr.cpp` at `0x00573F40` propagates
  enable state to children. `fallout_shared/tesscriptfunctions.cpp` at
  `0x005D9810` creates leveled actors. A dormant group, an enabled group
  and a newly created group can all appear at the same location over time.
  The Searchlight ambush script in TLD_Travelers.esm uses load and trigger
  events to enable references. Mojave Wildlife.esm includes a group spawn
  script that calls leveled placement on load. The encounter zone supplies
  level and reset policy in
  `bgsencounterzone.cpp`. It does not establish scene occupancy.
- [Combat command disassembly](../analysis/radare2/output/gameplay/fnv_encounter_navigation_and_lifecycle.txt)
  and `fallout_shared/tesconditionfunctions.cpp` distinguish player and
  actor combat checks (`0x005A3180`). A current target is one observation.
  `IsCombatTarget` at `0x005A53E0` calls `Actor::IsInCombatWithActor`
  (`fallout/ai/actor.cpp`, `0x008BC700`), which checks a target array.
  A missing current target cannot clear a fight. Talking and current
  procedure are additional observations, with no guarantee of quest intent.

#### User acceptance

Enable encounters, choose Mixed and retain the same save and load order.
Approach Primm, arrive at a linked map marker, walk into a delayed ambush,
follow a peaceful caravan and watch a non-party fight while hidden. Compare
with encounters disabled on the same routes. Verify no added interruption, pursuit, immediate
follow-up or stolen destination, including after save/load. On a separate
quiet exterior route verify independent activities can still complete.
Repeat with a group entering after placement and with a crowded scan.
Record the original scene, ATOM decision, first actual target and outcome
separately. The user confirmed playtest acceptance on 2026-12-28.

### Engine source audit for routes and allegiance

The local `fnv_decomp` reconstruction at `091be58e` covers the supported
Fallout New Vegas 1.4.0.525 executable. Its `build/units.json` binds the
entries below. Cross-check the source by address because local declarations
can use placeholder names.

- `Pathing::ComputeTeleportDoorPathLength` at `0x006D4EB0` routes between
  spaces. `TeleportPath::ComputeLength` at `0x006F49C0` returns the chord
  when the route contains no teleport doors. ATOM now uses
  `Pathing::ComputeApproximatePathingDistance` at `0x006D5490`, the native
  melee VATS query. It searches loaded navmesh triangles and measures the
  resulting points. A failed search can write a straight-line fallback,
  so callers require a successful return as well as a finite distance.
  The chord supplies the lower bound for a successful single-triangle
  path. The query uses default traversal settings and approximate costs.
  It does not establish that a particular actor can traverse every edge.
  Placement keeps its existing query budgets and compares the measured
  approach against its distance ceiling. Live Travel readback and movement
  remain necessary to establish that an actor can complete the leg.
- `Actor::PutCreatedPackage` at `0x0087EAC0` clears combat when publishing
  a current Travel package. ATOM checks the same actor combat accessor as
  vanilla `IsInCombat` after route validation and before package creation.
  `BaseProcess::SetCurrentPackageAndTarget` takes the package into the
  process, but publication has no activation result. A lower-tier process
  with no matching native readback stays on the bounded retry path. An
  active leg in a lower-tier process waits for continuous observations.
- `GetShouldAttack` at `0x0059ED30` and `Actor::GetShouldAttackActor` at
  `0x008B06D0` account for live combat and perk overrides. ATOM confirms
  hostility from a positive native attack result or an active target in
  the player's party. A witness with indeterminate allegiance needs the
  same cached evidence or covered verification as any provisional source.
  Allied and friendly relations and the existing quiet neutral NPC policy
  qualify for friendly casting. The spawned copy still requires its own
  live reaction and pose verification.

```text
Before   Placement and Travel -> teleport route -> space-to-space distance
         Live attack result + aggression -> inferred allegiance

After    Placement and Travel -> loaded navmesh route -> approximate distance
         Live attack and faction observations -> confirmed or provisional cast
```

Runtime acceptance uses an exterior route around a physical obstruction, a
route with disconnected terrain, and a friendly/hostile encounter near an
active fight. Check that invalid routes defer or fall back, moving actors
read back their Travel leg, and combat resumes or proceeds under native AI.

### Follow-up for distant exterior encounters

The changes below are implemented. Sampling suspension and resumption
are reported automatically. Menu and focus transitions have a two-second
grace period. A ten-second watchdog distinguishes a missing gameplay
callback from callbacks that admit no gameplay observations. It samples
the existing xNVSE `OnFramePresent` notification and recognizes loading,
menu, and focus context. Render checks are decimated and rate-limited.
If neither callback runs, a long gap is reported when sampling returns,
with the cause left unknown. `atom status` reads the same cached evidence
on demand. The table preserves the baseline observations for the gameplay
recheck. [xNVSE Present and gameplay dispatch](../libnvse/xnvse/nvse/nvse/Hooks_Gameplay.cpp).

The companion-aware playtest committed a solo, a pair, and two three-actor
squads. The logged player distances were 6,587 to 7,128 units. The two
squads that made contact first did so after 36.2 and 62.8 seconds. Target
distance and formation work now have gameplay evidence. The same run
exposed remaining issues in route execution, encounter sampling, and
allegiance selection.

| Finding | Evidence and boundary |
|---|---|
| The same movement deadline applies to every leg. | The Enclave Officer and three Super Mutants all logged active Travel, then `Goal leg expired` with `stalled=false`. Goal advancement gives every leg 45 high-process samples and starts counting before package activation. The planner discards the native path result after checking that a route exists. The log has no path cost or remaining distance, so it cannot show why each actor was still short of its target. |
| A fallback leg can fail silently. | The two Talon actors kept the verified first waypoint without full goals. The log has no Travel request or activation for either. The same reference and base pairs appear later in the loot kill-entry reports. Those reports identify kill-path entry, without a killer or exact death time. Combat, process readiness, changed navigation, and package publication remain distinct possible explanations for the missing Travel records. |
| Route clocks disagree. | Full goals and simple approaches have separate retry state. A failed path check latches a simple approach's request flag in lower process, and a full goal can enter `Deferred` there. Neither necessarily retries until conditions change. The full route can time out before its package activates. Its stall check accepts any sufficiently large displacement, including wandering that gains no ground. Independent age and distance rules can retire an actor before the route finishes. |
| The director can become unobservable while the game continues. | Encounter entries end at 02:27:22 UTC. Loot menu and save work continues until 02:52:25. The encounter heartbeat counts completed gameplay observations and should still run during a combat wait. Input context, session state, the player UDF, and attached-grid admission can all return before that heartbeat. Because those exits share no suspension reason, this log cannot establish the gate that stopped observations. |
| The resident roster can spend the whole retry budget on ineligible reactions. | An Outcast Mister Gutsy failed hostile verification before the Officer committed. A later attempt rejected a friendly Paladin and three Brotherhood Outcast copies, used all three replacements, and retried successfully with Radscorpions ten seconds later. Base aggression is provisional. The current ordering gives recently verified candidates no advantage over provisional candidates. A missing or indeterminate reaction also takes the same quarantine path as a confirmed mismatch. |

The native Travel publisher takes a reference-backed waypoint and returns
no activation result. The current package readback, physical arrival, and
route completion are separate observations. The live faction evaluator
`0x005A46D0` calls `0x008B87A0` with actor references. That function reads
reference-level faction changes through `0x0042E800` and includes
player-specific relationship handling. Base factions and aggression alone
cannot substitute for a live reaction. For playable state, the supported
executable's `MenuMode` path at `0x00702360` reads InterfaceManager's active
byte and mode word. xNVSE extends the vanilla control gate at
`0x005A03F7` and exposes a read-only combined player-controls query.
[Native Travel and path evidence](../analysis/radare2/output/gameplay/fnv_encounter_travel_and_cell_readiness.txt),
[faction evaluator](../analysis/radare2/output/gameplay/fnv_encounter_goal_readback_and_reaction.txt),
[runtime context disassembly](../analysis/radare2/output/gameplay/fnv_encounter_runtime_context.txt),
and [xNVSE control ownership](../libnvse/xnvse/nvse/nvse/Hooks_Gameplay.cpp).

```text
Before   Full goal -> goal timer -> native Travel
         Simple approach -> member timer -> native Travel
         Cached input frame -> silent early exits -> director heartbeat

After    Full goal or simple approach -> shared Travel leg -> native Travel
         Current game context -> observable admission -> director heartbeat
```

1. Make suspension observable before tuning pacing. Share the already
   verified live menu and focus predicates with encounters so they can
   decide eligibility at the xNVSE gameplay boundary. Keep distinct results
   for session load, menu and focus, control locks, missing player, protected
   area, and a grid awaiting attachment. Use the read-only control mask.
   Record the last callback and admitted sample and log state transitions
   once. Have `atom status` report cached admission even when it cannot
   run an encounter sample. Ordinary combat recovery and active-encounter
   pacing are separate from sampling suspension. A fresh sample restores
   observation automatically when its native context becomes eligible.
2. Unify movement on owned actors. Keep one Travel leg state for goals and
   fallback approaches. Distinguish waiting for a process or cell, failed
   path validation, publication, active readback, arrival, combat
   interruption, stalled movement, and timeout. Use a bounded activation
   budget and retry eligible requests at the existing cadence. If a lower
   process cannot report continuous movement, recheck on process promotion
   or attachment change. Leave cell-streaming and combat pauses out of the
   movement budget. Extend an active leg past the old deadline only when
   there is evidence of useful progress. Reuse the native path measure
   from admission or revalidation and use bounded rechecks for detours
   instead of assuming a speed for each actor type. Keep a finite cleanup
   bound and make it cooperate with active Travel. Restore durable route
   intent from existing saves and revalidate transient leg state on load.
   Log initial route cost, remaining distance, and the terminating reason.
   Record a fallback as an approach without claiming the full goal ran.
3. Promote verified casting evidence. Rank a current matching live witness
   or a recently verified copy of the exact authored base ahead of an
   otherwise comparable provisional source. Learn from successful
   verification as well as confirmed mismatches. Keep observations scoped
   to the world and save session, and expire or refresh them as native
   relationships change. Handle unreadable or indeterminate reactions
   as unverified attempts without recording a contradictory allegiance.
   An otherwise eligible provisional source needs a site where the
   existing safe rollback can run if verification fails. Keep the
   placement-time check authoritative and report the authored base,
   evidence source, and rejection reason. Shared names and leveled-list
   entries remain useful for variety and formation, with live reaction
   evidence required for allegiance.

Exercise the shipped admission, retry, movement timing, and co-save paths
offline where they consume copied values. Check that an active progressing
leg survives the former deadline, that a stalled or unactivated leg has a
bounded failure path, and that suspended samples advance neither pacing nor
route time. Check evidence precedence and expiry for confirmed and unknown
reactions. The user then verifies natural arrival and departure on the
same exterior route, a fallback approach with a readable outcome, resume
after a menu or area transition, and friendly and hostile selection after
a relationship change. Compare squad size and party contact with the
companion-aware baseline. Native route execution and the cause of the
observed sampling gap still require gameplay evidence.

### Scope and ownership

The intended result is an additive encounter director. Travelers, patrols,
guards, and other local hostiles have goals that can play out while the
player watches, avoids them, or continues traveling. Quiet stretches remain
possible. The director chooses when pressure makes sense, what the actors
are doing, and where the player might intersect with them. FNV owns native
movement, perception, combat, and authored quests and encounters.

The existing exterior build provides manual and automatic opportunities,
solo and grouped placement, spot history, and co-save ownership. Available
playtest logs for the earlier build show manual and automatic solo spawns,
native party contact, and retirement. The expanded candidate adds local
leveled-list variants, weighted levels, a relative threat budget, a bypass
check, and staged Crossing and Guard goals with withdrawal. The pacing,
new goals, squads, split sites, reclamation, and save/reload behavior still
need explicit gameplay acceptance.

```mermaid
flowchart LR
    A[xNVSE and native observations] --> B[Director chooses opportunity and goal]
    C[Local population and routes] --> B
    B --> D[Select levels, members, sites and exit routes]
    D --> E[Revalidate and commit owned actors]
    E --> F[Native AI runs each action]
    F --> G[Observe progress, contact and outcome]
    G --> B
    E --> H[Co-save ownership and goal state]
    G --> H
```

Keep pressure policy and goal choice in the director. Keep spatial search
and reservations in placement. Engine and native adapters own reads,
validated game calls, and temporary package publication. The session owns
committed actors and group progress. The co-save owns copied IDs and state
across launches. Add a module only where it clarifies those responsibilities.
Log through the existing encounter logger. Keep initialization and all
gameplay mutation at the established lifecycle boundaries on the game thread.

### 1. Discover the local population and protection context

- Keep the bounded scan of attached cells and the existing direct-placement
  path. Trace a local authored spawn reference through its effective actor
  base and template inheritance to its native leveled list. Use xNVSE to
  enumerate the contents of a known list and verified engine reads for any
  needed entry metadata. Treat list entry rank and effective actor level as
  separate fields. Preserve the locally observed concrete selection when the
  full list lineage is unresolved.
- Record reusable evidence for each result. Include the source reference or
  local template, its native starting world or cell, the concrete candidate,
  the neighborhood, and the observations used to establish eligibility.
  Resolve inheritance relevant to factions, stats, inventory, scripts, and
  native behavior before treating a candidate as interchangeable with its donor.
  An actor moved from elsewhere or created by ATOM can inform pressure and
  variety. Hostile eligibility requires positive authored evidence in the
  destination world. Site geometry and protections qualify the habitat
  independently. Apply the same rules to dependency records and to
  mod-added worldspaces discovered in the live game.
- Resolve protection before content enters the roster or a site is selected.
  Use established runtime ownership, essential and teammate flags, quest and
  script state, protected entrances and arrivals, encounter zones where their
  semantics are verified, and current nearby friendly traffic. Use native
  hostility, affiliation, movement capability, and collision evidence. Defer
  ambiguous identity, overrides, scripts, ownership, or placement context. Keep quest
  actors and shared authored records game-owned.
- Keep candidate and lineage work bounded and reusable across nearby scans.
  Invalidate stale evidence on context or load changes. Recheck concrete
  eligibility for the actual destination at commit. Log whether a candidate
  came from a direct placement, a witnessed leveled choice, or a verified
  local list entry. Runtime inputs drive every content decision.

Exit gate. On base-game and modded routes, observe multiple hostile families
in one world and enter an area populated by a single family. Check that a
safe later encounter can use a previously observed family from that world.
Repeat in a separate world and a protected context. Check low- and
high-density routes and an area with no eligible world population. The player
provides the runtime evidence. [xNVSE leveled-list queries](https://geckwiki.com/index.php/GetLevCreatureRefs)
and [GECK leveled character semantics](https://geckwiki.com/index.php/LeveledCharacter).

### 2. Replace the level ceiling and group threat budget

Draw a weighted preferred offset from player level +1 through +10 once per
opportunity. Native levels at or below the player can fill ordinary
encounters when the challenge tiers are unavailable.
Keep the draw for the life of that opportunity, including all fallback
sites and retries. Rebase selection on a fresh opportunity when the player
levels or changes encounter context. A failed search or a menu pause gives
no reason to redraw an otherwise valid opportunity.

Proposed Standard weights per opportunity before local selection and pacing.

| Level above player | +1 | +2 | +3 | +4 | +5 | +6 | +7 | +8 | +9 | +10 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Probability | 26% | 22% | 16% | 12% | 9% | 6% | 4% | 3% | 1.5% | 0.5% |

For a level-20 player, a +5 draw prefers an eligible level-25 hostile. Level
23 or 26 can fill a gap if local or placement evidence precludes the target.
The same preference applies to `atom surprise`. Local levels, pressure, and
geometry can shift the realized distribution. Separate elite eligibility and
spacing keep high-level encounters rare.

- Start by selecting verified native effective levels. Include fixed levels,
  player-scaled bases with their native limits, and the effective result of
  template inheritance. Validate actual `GetLevel` at creation and recheck
  the summed encounter cost. Register each returned actor before fallible
  verification so a mismatch uses safe rollback or retirement.
- Use a private fixed-level actor base for supported concrete sources below
  the target. Verify the native level after placement and on quickload and
  a full restart. Confirm that faction, equipment and loot follow the local
  source and the source actor keeps its original stats.
  [GECK fixed and scaled levels](https://geckwiki.com/index.php/Stats_Tab_-_NPC)
  and [SetLevel side effects](https://geckwiki.com/index.php/SetLevel).
- Remove the current shared cap based on summing absolute levels. That cap
  prices two level-21 hostiles out of a level-20 Standard encounter. Keep a
  separate per-actor level contract and budget the situation by headcount,
  relative level, and positively verified combat capabilities. Add effective
  health, damage resistance or armor, movement, ranged reach, equipment, and
  native attack capabilities in the order their observations qualify. Charge
  the budget across all simultaneous sites and account for existing party
  pressure. Favor a single elite at +8 to +10. Squad support normally stays
  at +1 to +3. Shrink the group before
  exceeding its budget. Retain native loot and account for repeat farming
  through reward and area admission.
- Use the existing MCM Threat Level choice for range-preserving weight and
  budget tuning. The candidate draws +8 through +10 in 3.5% of Low draws,
  5% of Standard draws, and 8% of High draws before spacing and local
  eligibility are applied. Pace still governs timing, and Encounter Size still
  governs preferred composition. Preserve saved INI values and defaults.
  Keep proposed tuning separate from verified engine behavior.

Exit gate. Verify exact actual levels in mixed native pools and at low,
middle, and high player levels. Exercise missing tiers, empty eligible
pools, fixed and scaled bases, partial group commits, and save/reload. Check
the draw distribution through the production selector separately from the
observed spawn distribution, which is filtered by local availability.

### 3. Plan complete situations, including where they end

- Plan the goal, approach, destination, exit, group positions, and player
  bypass before creating actors. Keep randomized distance bands and bounded
  independent budgets for near ground, distant waypoints, formations, and
  routes. Reuse the proven native collision and navigation queries. Verify
  attachment, world or interior identity, water and floor access, actor
  bounds, reachable paths, camera cover, occupancy, and protected context.
  Revalidate before creation. At a farther distance, require a usable
  native route and goal between the spawn point and the area of activity.
- Extend bypass checks to solos and single-site groups as well as splits.
  Check from the player's route and consider all committed sites together.
  When a candidate fails, search other permitted positions or use a smaller
  situation with a plausible goal. Use a nearer band when a distant group
  cannot reach its destination. Reject the attempt when all valid choices
  are exhausted. Report the actual bottleneck, including roster, protection,
  waypoint, navigation, cover, budget, or spacing.
- Count a cohesive group as one site. Keep rare split encounters at two or
  three independently validated centers with one shared threat and member
  budget. Match revisits by world and verified spatial context. Replace
  old departed spots after the existing cooldown and preserve rare reuse
  with a finite cache. Prefer a different goal on a reused site. Account
  for separate floors and disconnected paths when their topology is known.
  Record only occupied sites and preserve a group's validated center on
  partial creation. Keep any short-lived rejection cache local to the live
  attachment and navigation context.

Exit gate. Revisit the previous sparse-waypoint failure route and exercise
open visible terrain, inaccessible floors, water, narrow approaches, rapid
camera changes, occupied approaches, and stale cells. Verify all three
bands, each size fallback, and at least one traversable bypass for each
offered situation. A safe skip is an expected result on unsuitable terrain.

### 4. Give hostiles goals and roles

Choose an intention before selecting its members and start positions. A
goal has a purpose, a group and roles, validated route or targets, a current
phase, completion conditions, and an interruption or exit policy. Use
existing native actions on references ATOM owns. Give players a chance to
notice real footsteps, activity, sight lines, or combat and decide whether
to intervene. An undisturbed group can finish its task and leave while the
player does something else.

| Goal | Behavior | Required evidence before enabling it |
|---|---|---|
| Cross or patrol | A scout or squad takes two or more connected legs, pauses at a waypoint when appropriate, and exits. A patrol can pass the player without contact. | Verified Travel publication and readback, private route selection, and distinct usable approaches. Qualify package startup and cancelation before using native linked Patrol. |
| Guard or territorial defense | A sentry watches an approach or a creature remains in its local territory. Native AI reacts to intrusion. The site has a way around it. | A justified local territory or post, native Guard or constrained idle behavior, and valid mobility and detection. Verify the hold radius and the conditions for returning or leaving. |
| Regroup or withdraw | Surviving members move toward safe cover or leave along a cached exit when losses or pressure make the original goal untenable. | Confirmed member loss or combat state, a reachable retreat target, and native handoff that avoids fighting the active combat controller. |
| Scavenge or rest | A squad searches a small area or pauses at a suitable place, then departs. Local affordances drive visible idles and limited interactions. | Verified idle markers or safe unowned affordances and a bounded native Sandbox or equivalent package. Qualify object use, dialogue, and reward effects before admitting them. |
| Investigate | An actor checks an area around a verified disturbance, then resumes its task or leaves. | Native sound, detection, or combat evidence with a bounded search area. Validate the observation before assigning an investigation. |
| Crossfire | Two locally hostile groups cross paths while pursuing independent goals. Off-course players can hear or see the fight and choose whether to intervene. | Independent admission for each group, positive native mutual hostility, verified combat behavior, civilian safety, separate approaches, and a shared encounter budget. |

Start with Cross, Guard, and Withdraw. Use bounded sequences of the existing
reference-target Travel operation where possible. Advance a leg after
checking both native package state and actual arrival. Classify blocked,
expired, interrupted, and completed actions separately. After combat, choose
whether to resume, regroup, withdraw, or finish based on survivors,
destination validity, and available routes. Native AI keeps tactical
combat control. Re-publish a package only on a verified transition or a
bounded recovery path. Stop activity cleanly when the route unloads or the
goal becomes invalid. On return, revalidate the last confirmed goal phase
and current actor position before continuing.

Add mixed squads after proving that compatible local actors can share a
goal. Derive lead, support, and lookout roles from observed equipment,
affiliation, mobility, and location. Use native accompany or verified
separate destinations when role-specific movement adds value. Keep a
same-base formation available where the local pool supports it. Revalidate
faction compatibility before mixing bases, and let the smallest viable
surviving unit determine whether the task can continue.

Exit gate. Follow a squad unseen as it completes its route and leaves. Then
repeat the encounter and engage partway through. Verify native combat
interrupts the route, a valid response follows, and the player can leave
without triggering pursuit across unrelated cells. Save and reload during
travel, at hold, in combat, and during withdrawal. Validate each later
goal in isolation before adding it to the director's choices.
[GECK Patrol](https://geckwiki.com/index.php/Patrol_Package),
[Sandbox](https://geckwiki.com/index.php/Sandbox_Package),
[Accompany](https://geckwiki.com/index.php/Accompany_Package), and
[package completion](https://geckwiki.com/index.php/OnPackageDone).

### 5. Strategy director and acceptance

A strategy is a function registered in `encounters/director/strategies.rs`.
It reads the sampled context and returns a positive weight and one scene
intent. The director owns the clock, draw, history and retry state. The
session supplies actual observations and commits. Placement reads the
intent and returns a plan using its existing native checks. Successful
commits update site and scene history. Failed searches leave both intact.
Only the placement seed changes on a retry. Once a scene has committed,
its native route and ownership continue under the usual actor lifecycle.

Incomplete combat evidence cannot establish an easy fight. Every fight
requires fresh recovery under the
[coexistence rules](#coexistence-with-existing-encounters). A lookout
needs a guard route. An investigation requires the reobserved
fight site and a complete route. Split approaches require distinct sites
and retain the shared threat and bypass checks.

Exit gate. Follow a passing patrol without engaging. Compare a quiet walk,
a sustained pause, circling one block, repeated easy fights, and a prolonged
fight. Check the selected strategy, quiet and expired outcomes, and whether
placement retries retain the same scene. Run `atom split3`, `atom friendly`,
and `atom level 4`, then save and reload while actors remain active. Verify
distinct approaches where supported, native allegiance, the exact level
offset, retained ownership and scene history. Load a v7 save with an active
scaled actor as a separate compatibility case.

### 6. Make commits, saves, and cleanup durable

- Keep ownership reservations up front and track every native result before
  further checks. Validate actual base, world, cell, position, level,
  package eligibility, and committed threat before activating the planned
  goal. Retain valid members on a partial commit, then reassess whether the
  reduced group can still perform the goal. Use the native safe retirement
  path for failed members and preserve ownership until deletion is confirmed.
- Extend the versioned xNVSE co-save with committed group identity, members,
  role and phase, verified route reference IDs, departure and expiry state,
  level and threat plan, and the history needed to resume policy without
  rerolling. Read older records, resolve authored IDs on load, and qualify
  the identity of dynamic actor references beyond an ID match. Restore
  intent and revalidate it against the live world before publishing any
  native action. Persist copied data and IDs, with all native pointers
  confined to synchronous engine calls.
- Exercise disable and re-enable, world changes, disappearing members,
  player death, and cell unload. Combat and loot remain engine-owned.
  Preserve corpses for safe looting and keep them out of the active-threat
  count. On a missing or ambiguous co-save, admit only independently
  verified owned references. Establish the safe recovery behavior for
  orphaned actors before relying on any recovery in a new placement path.

Exit gate. Verify partial placement, combat interruption, loot retention,
safe retirement, quickload, full restart, legacy and damaged co-saves, a
missing co-save, and reload with several manually spawned encounters.
Check that no unrelated reference is adopted or removed and that the
director resumes only when the live state permits it.

### 7. Expand the usable world and qualify the complete build

- Qualify the exterior path across separate native and mod-added worlds
  first. Add interiors after proving room connectivity, cell ownership,
  indigenous actor eligibility, occlusion, usable route and escape, and
  clearance for the concrete actor. Use interior cell and connected-room
  evidence for sewers and other interiors. Protect transition doors,
  arrivals, public or owned spaces, and scripted sequences. Keep interior
  encounters deferred until their own acceptance conditions pass.
- Deliver goals and environmental support through the normal ATOM DLL.
  Exercise live reload and saved values for Enable Encounters, Pace,
  Threat Level, minimum and maximum intervals, and Encounter Size via
  `MCMExtUpdate`. Use the existing `atom surprise` entry point and namespace.
  Each attempt should be traceable by trigger, goal, level draw and actual
  levels, locality evidence, world and site, actor name and reference ID,
  XYZ, path progress, outcome, and cleanup reason. Keep retry logs bounded
  and identify the failed stage so a rejection can be investigated.
- Validate a populated route under the normal gameplay tick. Measure actor
  scans, candidate counts, collision and path queries, package transitions,
  peak owned actors, and history growth against the existing bounded
  exterior path. Qualify additional budgets from actual work and observed
  engine time. Run focused applicable offline checks, the affected suite,
  formatting, `git diff --check`, the architecture review, and the
  optimized `i686-pc-windows-gnu` build. Game launch, deployment, and
  gameplay acceptance are user-run. Close each runtime gate with explicit
  confirmation on the production candidate.

### Rollout order

1. **Comparable exterior baseline.** Reproduce the earlier successful and
   rejected routes in the normal build, and capture the current log and
   gameplay acceptance for manual overlap, solo, squads, split sites,
   pacing, cache reclamation, and current ownership. Use those cases to
   compare behavior as each implementation slice is qualified.
2. **First expanded exterior slice.** Implement local leveled-pool proof,
   weighted +1 to +10 selection, the replacement group budget, and complete
   placement and exit checks. Deliver Cross, Guard, and Withdraw through the
   verified package and lifecycle paths. Run them through the current
   director and manual entry point to qualify real placement and movement.
3. **Full exterior director.** Add goal-aware pacing, roles and mixed squads,
   safe ambient goals, territory and rare elites, and the completed
   group/co-save lifecycle. Qualify independent split situations and
   crossfire once native affiliations and civilian protection are proven.
4. **Interior extension and final qualification.** Qualify native topology
   and population discovery for interior types, finish tuning MCM and
   runtime budgets, and run the cross-world, gameplay, and save matrix on
   the supported production build.
