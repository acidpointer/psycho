# Atom third-person camera and 360 movement plan

Status: **static correction implemented; Proton acceptance pending** on the
supported 32-bit target. The previously reported camera-position jump was
partially improved at runtime, but diagonal movement remained unstable and
third-person bob regressed. The changes below address both proven production
paths; no release is accepted until the required gameplay gate passes.

## Intended result

Atom will provide one ESP-less third-person system with two coordinated parts:

1. a responsive free-orbit camera whose chase distance follows the player with
   controlled lag without letting locomotion steer the view axes; and
2. camera-relative 360-degree locomotion in which view direction, movement
   direction, actor facing, animation, aiming, and native camera ownership stay
   consistent through every state transition.

Manual mouse or stick look must affect the view immediately. The word
"smooth" applies to how the camera catches up with player motion, how actor
facing follows locomotion, and how the view optionally recenters after manual
input. It must never mean filtering mouse deltas into a delayed view.

The feature will work from native runtime type and state, not form IDs or
plugin names. It will add no ESP, ESM, ESL, quest, reference, animation event,
or required skeleton node. Mod-added weapons and projectiles will participate
through their normal engine capabilities when Atom later owns aim convergence.

This plan covers the player. It does not redesign NPC locomotion, replace the
animation graph, or alter first-person camera behavior. Those are separate
systems.

## Implemented result

The production implementation lives under `atom/src/camera/third_person/` so
it can coexist with Atom's separately owned render-scoped first-person
viewmodel system. It implements the complete researched path:

- a `Native -> Acquire -> Explore/Combat -> Release` epoch machine with one
  stable no-write frame before every acquisition;
- fresh hard-owner checks for POV state, every VATS mode, TFC, menus, combined
  xNVSE/vanilla disabled controls, furniture, scripted animation, life,
  ragdoll, process, cell, collision owner, active 3D, and external ownership;
- compatibility with xNVSE's published predicate-only player-controls
  interface, using one combined-mask any-intersection query when its optional
  complete-mask slot is null;
- analytic follow springs, dead/soft-zone shaping, bounded lookahead projected
  onto the current view axis, teleport/cell/discontinuous-time reset, and
  native collision;
- immediate logical yaw and pitch, scoped camera-only axis publication,
  paired local-input/world-heading recentering, camera-relative movement,
  complete native flag preservation, and post-setter raw-`rotZ` compensation
  around the live virtual yaw setter;
- independently admitted third-person gait generation, render bob, and
  collision-cleared post-solve translation, so a compatible owner of the
  shared collision-world accessor cannot disable render-only bob;
- constant-step third-person wheel zoom that retains native desired-distance,
  collision, clamp, POV, and direction-specific multiplier ownership;
- the native ViewCaster aligned independently to the rendered camera for
  crosshair/object selection, with optional real-projectile-node muzzle
  convergence when the launch call is available. Interaction remains bounded
  to activation reach; convergence uses one separate projectile-layer depth
  query per input frame and preserves the exact native spread delta and
  projectile class, range, collision, and impact ownership;
- one documented C interop entry point,
  `AtomCamera_SetExternalOwner(nonzero_token, active)`, for vehicle or scripted
  camera providers whose ownership cannot be inferred from base FNV state.

Follow-only mode deliberately retains vanilla actor/view axis coupling. Follow
and movement settings and native capabilities are otherwise independent. Atom
diverts horizontal look only when the complete movement and facing capability
is enabled, which closes the Phase 2 stationary/free-orbit ambiguity without
silently narrowing movement correctness. Reticle alignment is enabled after
the movement group is available when its call still targets vanilla. Optional
projectile convergence additionally requires the spawn call to target vanilla;
the stack-owned combat-ray contract must also validate. An existing spawn owner
does not disable independent object alignment.

Configuration is MCM-owned and atomically published. Bounds are `1..20` follow
speed, `0..48` soft zone, `0..32` lookahead, `0..5` seconds center delay,
`15..360` degrees/second center speed, and `90..1080` degrees/second actor turn
speed. Fine zoom is `1..10` world units per notch and defaults to `2`. Camera
and movement toggles default off. Auto-center also defaults off and has no
effect until follow and movement are active.

The implementation uses fixed atomics plus one nonblocking `UnsafeCell` lease
for main-thread temporal state. Lease contention, reentrancy, invalid pointers,
non-finite values, mismatched combat-depth samples, unsupported projectile
capabilities, and native-owner transitions all chain the current predecessor
unchanged. Hook paths perform no routine allocation, blocking lock, file I/O,
or logging. The interaction ViewCaster is never duplicated. Only the first
admitted launch in an input frame performs the synchronous projectile-layer
world ray; subsequent pellets reuse its pointer-free depth.

## Executive decision

Atom must not reproduce the installed 360 Movement mod as native code. That
mod rotates presentation-only skeleton correction nodes while the player,
camera, aiming, interaction, and VATS retain different authoritative headings.
Its main script has no VATS-mode gate and its interpolation is a fixed fraction
per GameMode update. The resulting split ownership directly permits the two
reported bug classes: stale orientation through VATS and a body pointing away
from its logical action direction.

Atom's design instead separates four values and gives each one an explicit
owner:

- **view heading**: where the camera and crosshair look;
- **movement intent**: the camera-relative world direction and magnitude;
- **actor heading**: the authoritative gameplay-facing direction;
- **aim target**: the view ray target with muzzle obstruction accounted for.

The camera module will consume Atom Input's coherent frame rather than poll
devices again. It will divert normal horizontal look from actor yaw only while
Atom owns the free-orbit state, publish its view heading into the normal camera
construction, compose a damped follow target before native camera collision,
and drive authoritative locomotion/facing at the proven native boundaries.
VATS and other native camera states receive exclusive ownership, with a
transactional release and reacquisition protocol.

## Evidence and confidence

### Supported executable

| Property | Value |
|---|---|
| Game | Fallout: New Vegas 1.4.0.525 |
| Path | `fnv_reverse/FalloutNV.exe` |
| Format | PE32 x86, image base `0x00400000`, non-PIC |
| SHA-256 | `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c` |
| Primary tool | radare2 MCP, analysis level 2 |

The raw address and installed-mod audit is
[fnv_third_person_camera_contract.txt](../analysis/radare2/output/perf/fnv_third_person_camera_contract.txt).
The input side is already established by
[fnv_actor_input_contract.md](fnv_actor_input_contract.md) and
[atom_input_wrapper_design.md](atom_input_wrapper_design.md). This document
does not duplicate their device acquisition and input-latency analysis.

### Confidence terms

- **Proven** means direct executable disassembly, repository-owned xNVSE
  layout/source, or an installed artifact establishes the fact.
- **Derived** means the conclusion follows mechanically from proven behavior.
- **Corroborated** means a read-only third-party implementation demonstrates
  the same problem or viable boundary but does not establish FNV's contract.
- **Design** means Atom's selected behavior, not a claim about vanilla.
- **Playtest** means runtime evidence under the user's Proton setup.

## What vanilla does

The normal player update orders the relevant work as follows:

```text
Atom/native input frame
        |
        v
0x009445B0 camera/input helper
        |
        +--> 0x00945F90 -> 0x00931D30 changes authoritative actor yaw
        |
        v
0x0093FA08 -> PlayerCharacter::UpdateCamera (0x0094AE40)
        |
        +--> snapshots authoritative pitch/yaw
        +--> builds third-person shoulder target
        +--> resolves native camera collision/distance
        +--> commits the camera transform
        |
        v
0x0093FC57 commits actorMover movement flags
```

`0x00931D30` calls the actor's current-yaw virtual function, adds the supplied
delta, and calls its yaw setter. Normal horizontal look is therefore actor
rotation first and camera construction second. That coupling is why vanilla
third person feels rigid: looking and gameplay facing are the same operation.
For PlayerCharacter the current-yaw result is adjusted heading: raw Actor
`rotZ` plus the camera-only scalar at `+0x6E4`. Consequently an AIM handoff
must first set raw Actor yaw to the existing logical view and then recompute
`+0x6E4` from the live post-setter state. Leaving the old offset in place
doubles the separation; retaining camera-only input during AIM leaves the body
behind until native camera ownership snaps back to it.

`PlayerCharacter::UpdateCamera` calls player virtual `+0x2BC` and stores its
adjusted horizontal heading at `0x011E076C`. It then calls `0x00931D70`, the
raw Actor `rotX`/pitch getter, and stores pitch at `0x011E0764`. The normal
matrix path closes those meanings: `0x011E076C` feeds the native Z/yaw matrix
builder while `0x011E0764` feeds the X/pitch builder. Its normal third-person
branch consumes native shoulder settings such as `fOverShoulderPosX`,
`fOverShoulderPosZ`, and
`fOverShoulderRotMult`. It calls `0x0094A0C0` before final construction. That
helper reads the player's collision world at `+0x21C`, casts between prepared
camera points, records collision at `0x011E07C2`, and updates the current
third-person distance at `0x011E0768`.

This produces two hard rules:

1. free orbit must supply a camera-only heading before native third-person
   matrices are built; and
2. follow offsets must be composed before native collision, not applied to the
   completed camera afterward.

### VATS is another camera owner

The VATS singleton is `0x011F2250`; its mode is at `+0x08`. Mode 4 causes
`UpdateCamera` to construct the third-person view from VATS camera data instead
of the normal shoulder route. Modes 1 through 3 already own target selection,
zoom/limb selection, and transition behavior in player input and camera state.

Atom will therefore treat every nonzero VATS mode as native-owned. Checking
only playback mode 4 is too late. On VATS entry Atom must stop all camera,
movement-remap, and facing writes in that same update, discard temporal follow
state, and never attempt to correct the VATS camera. On return to mode 0 it
must observe one stable normal third-person frame, seed every Atom state from
the native result, and only then reacquire ownership. No stale spring velocity,
view offset, recenter timer, or actor-turn target may cross that boundary.

### Movement vector and flags share one native boundary

The final player movement flags are committed through `actorMover` virtual
slot `+0x0C` at `0x0093FC57`. Direct branches in `PlayerCharacter::Update`
prove low bits `0x01`, `0x02`, `0x04`, and `0x08` as forward, backward, left,
and right. The same bits are produced by keyboard and controller paths. The
native analog scalar is `0x011A3B3C`; it multiplies native speed before the
movement request is assembled.

The resulting three-float movement vector is local `var_1E0` in
`PlayerCharacter::Update`. At `0x0094280B`, `0x009EA570` copies that vector to
`PlayerMover +0x88`; the immediately following virtual `+0x14` update consumes
it. `0x009E9E50` normalizes the override direction but restores the magnitude
of the native vector and applies its low-bit diagonal policy.

The first coherent seam is PlayerCharacter virtual `+0x250`, called at
`0x009EA232` with the finalized post-`PlayerMover` actor-local vector and
complete flags. The PlayerCharacter slot is `0x0108AC8C`; its supported native
target is `0x008A62B0`. That wrapper consumes flags at `0x008A62E8` before it
later calls `0x0092F260` at `0x008A6339`. Splitting correction between the
earlier flags getter and that later nested request is therefore invalid.

Atom chains the live `+0x250` slot target and receives vector plus flags in one
transaction. For the live player, downstream
`0x0092F260` reads raw Actor `rotZ` through `0x0080F790`, builds the native Z
matrix, and rotates the local vector into world space. The same function copies
the complete flags argument into native movement request objects before their
downstream consumers. The flags are therefore engine-owned physical request
input, not an animation-only field. Reclassifying the low nibble from the
turning Actor yaw makes an unchanged held diagonal change flags at a sector
boundary without any input edge. Atom must preserve all 32 bits exactly in
both the stateful and retained-gap paths and transform only the vector. The
subsequent masked write to `PlayerMover +0x94` remains invalid because it occurs
after the current update's last read and becomes stale input to the next one.

A chained entry hook on `PlayerMover::Update` at `0x009E9E50` opens a
stack-scoped, main-thread movement token only when its `this` equals the current
player's mover at `+0x190` and the ownership snapshot is current. The nested
player `+0x250` call may transform only while that token is active. Reentrancy
or a second entry fails native. RAII clears the token on every return path, and
the token contains no retained engine pointer.

Define FNV's proven local-to-world matrix as
`E(h) * (x, y) = (cos(h)x + sin(h)y, -sin(h)x + cos(h)y)`. For native local
input `L` with local heading `l`, desired world travel heading `m`, and the
actual Actor heading `a'` that will reach `0x0092F260`, Atom passes
`E(m - a' - l) * L`. Native then applies `E(a')`, producing the original
magnitude at exactly `m`. Normal camera-relative movement derives `m` from the
logical view; active recentering retains the paired world heading instead.
Both paths resolve against observed post-setter raw `rotZ`, preserve Z, and
pass the complete original flags unchanged.

## Why the installed 360 Movement fails

The installed package is Nexus mod 71940, version 1.2.0.0. Its ESP SHA-256 is
`c9dba22b490a22488c2853a84f48a9c6590f93a45ea15f9d6c3e59e4d4d50c7d`.
The ESP contains the source of an auto-start `Begin GameMode` quest script.

The script calculates a movement angle, then rotates `360Corr0`, `360Corr1`,
`360Corr2`, `HHRoot`, pelvis, spine, neck, and head NIF blocks. It reads the
player's world angle to preserve a visual offset but does not make that offset
the actor's authoritative heading. It requires a compatibility skeleton and
ships an ESP plus animation overrides.

Its state handling has four structural faults:

- no `GetVATSMode` gate covers VATS selection, transitions, or playback;
- visual correction and logical actor facing can disagree;
- node and interpolation state are not one symmetric enter/exit transaction;
- turn and lean updates use fixed per-execution fractions, so their real-time
  response changes with frame rate.

It also detects `Diagonal movement.esp` by filename. Atom compatibility must be
based on hook capability and native state, never a mod identity.

The fix is not a longer blacklist of states. The fix is one authoritative
state machine which knows whether Atom or the engine owns each output and which
can neutralize its state without touching skeleton correction nodes.

## Lessons from current camera systems

This research uses modern engine documentation as design guidance, not as
evidence for FNV internals.

[Unity Cinemachine Third Person Follow](https://docs.unity.cn/Packages/com.unity.cinemachine%406.6/manual/CinemachineThirdPersonFollow.html)
uses a target, shoulder pivot, vertical arm, and camera distance; provides
per-axis damping; separates steady aim from noisy camera motion; and resolves
collision with distinct damping into and out of obstruction.

[Unity Position Composer](https://docs.unity.cn/Packages/com.unity.cinemachine%406.6/manual/CinemachinePositionComposer.html)
uses dead and soft zones to let the target move before the virtual operator
reacts. It also warns that raw animation motion makes predictive lookahead
jitter, and supports ignoring vertical movement in lookahead.

[Unity Orbital Transposer](https://docs.unity.cn/Packages/com.unity.cinemachine%402.6/manual/CinemachineBodyOrbitalTransposer.html)
models manual orbit separately from automatic recentering, including a wait
after user input and an accelerated/decelerated return.

[Unreal's spring arm](https://dev.epicgames.com/documentation/unreal-engine/API/Runtime/Engine/GameFramework/USpringArmComponent)
maintains distance, retracts for collision, springs back after collision, and
offers lag substeps specifically for fluctuating frame times.

[Fortnite's orbit camera](https://dev.epicgames.com/documentation/fortnite/using-orbit-camera-devices-in-fortnite-creative)
explicitly lets the view rotate without turning the character and distinguishes
camera orbit from movement direction. Its control guidance separates facing a
movement direction from facing a target.

These sources converge on the same design:

- input controls a view axis immediately;
- the camera follows a stable target through a bounded rig;
- target motion, not look input, is damped;
- collision contracts quickly and recovers more slowly;
- dead zones suppress animation noise;
- user orbit and automatic recenter are separate policies;
- movement, facing, camera, and aim are separate intent channels.

### Fallout 4 comparison

The user-supplied Fallout 4 executable is version 1.10.163.0, SHA-256
`5b2a58004f1856e51235132ab304b20c1434017067703e4282e8b0d5bc539623`.
Its strings expose `ThirdPersonState` plus settings for third-person angular
acceleration, free rotation, first/third transitions, collision rig cast length
and radius, collision spring/recovery, chase speed, combat and melee shoulder
profiles, and third-person aim distance/FOV.

That is direct evidence of a richer explicit state and tuning vocabulary. It
does not prove Fallout 4's formulas or that any single setting explains its
subjective responsiveness. Atom will reproduce the useful architecture:
direct view control, separate state profiles, explicit collision recovery, and
separate character-facing policy. It will not advertise an unproven exact
Fallout 4 camera clone.

## Atom ownership model

### State machine

Atom will classify one state once per player update and publish one ownership
decision for all camera/movement consumers.

| State | Camera | Movement | Actor facing | Aim |
|---|---|---|---|---|
| `Native` | Engine | Engine | Engine | Engine |
| `Acquire` | Engine | Engine | Engine | Engine |
| `Explore` | Atom follow | Atom relative | Movement | View target |
| `Combat` | Atom follow | Atom relative | View/target | View target |
| `Release` | Engine | Engine | Engine | Engine |

The classifier samples the following native values once near the start of the
player update, before any Atom output. All addresses and offsets are for the
supported executable:

| Native owner | Proven predicate | Atom decision |
|---|---|---|
| POV/stable third person | player bytes `+0x64A`, `+0x64B`, and `+0x64C` | Atom requires all three to be nonzero. Any mismatch is a native POV transition. `0x00950BE0` proves `+0x64B` selects the active first- or third-person 3D. |
| Special camera | byte `0x011E07B8` | Any nonzero value is native-owned. |
| VATS and kill camera | `VATSCameraData` mode from `0x011F2250` via `0x0044DDC0` | Every nonzero mode is native-owned. Kill camera enters mode 4 through `0x009CA2C0 -> 0x009C6C30`, so it is covered by the same predicate. |
| TFC | `(*0x011DEA0C)->isFlycam` at `+0x06` | Nonzero is native-owned. |
| Controls and Pip-Boy | player disabled-control flags at `+0x680`: movement `0x01`, look `0x02`, Pip-Boy `0x04`, fight `0x08`, POV `0x10` | Movement, look, Pip-Boy, or POV disabled is native-owned; combat admission also rejects disabled fight control. Atom queries the xNVSE combined player-controls interface so per-mod disables are honored as well as this vanilla byte. |
| Blocking UI | `InterfaceManager` global `0x011D8A80`, active byte `+0x00`, mode `+0x0C` | Atom reproduces the exact side-effect-free `MenuMode` predicate: an active manager outside gameplay mode 1 is native-owned. The live `0x00702360` helper entry is not fingerprinted or called because it is mutable by `DeferredInit`. This covers Pip-Boy, dialogue, loading, pause, console, and text-entry menus without inspecting another provider. |
| Furniture | process virtual `+0x4BC` | Every sit/sleep state 1 through 10 is native-owned; only state 0 is normal. |
| Scripted animation | process virtual `+0x3E4` | animation actions `0x0D` and `0x0E` are native-owned. |
| Death/ragdoll | life state at player `+0x108`; process `GetKnockedState` virtual at `+0x40C` | Any nonzero life or knocked state is native-owned. Actor `+0x0AC` owns a persistent `bhkRagdollController` allocation and is not a state predicate. |
| World readiness | process `+0x68`, parent cell `+0x40`, selected 3D from `0x00950BE0`, collision owner `+0x21C` | A missing value is native-owned. A parent-cell identity change forces `Release` and one stable frame before reacquisition. |

Base FNV exposes no general predicate saying that an arbitrary vehicle mod owns
the player. The installed camera preset package confirms this is normally an
external capability (`*_TFinVehicle`), not a vanilla player state. Atom will
therefore accept an explicit vehicle-owner interop token/service and release
ownership while it is set. It will not guess from animation, inspect a named
plugin, or claim automatic compatibility with otherwise unknown vehicle mods.
Without that interop signal, the camera feature must remain off for a vehicle
profile.

Pip-Boy close does not expose a synchronous animation-complete bit. Exact
executable inspection of `FOPipboyManager` close at `0x007F8170` shows native
animation calls at `0x007F81D8..0x007F8263`; the Pip-Boy/menu byte at
`0x011DB378` is cleared later at `0x007F82F2`. A cleared UI predicate can
therefore precede the visual return animation. Atom treats that edge as native
for a further 150 ms of consecutive normal gameplay. Any hard-owner flap,
invalid time, or world transition restarts the interval; the existing
no-write seed frame follows only after it completes.

`Native` includes disabled Atom, first person, every predicate in the table,
and an asserted external vehicle-owner capability. Predicates are evaluated
before output admission in the same player update. A newly observed native
owner enters `Release` immediately; no Atom write is allowed later in that
frame.

The snapshot is not permission to ignore a transition that occurs later in
the call chain. Every mutating wrapper performs a final allocation-free hard
owner check immediately before its write: live player/mover identity, the
three POV bytes, special-camera byte, VATS mode, TFC, blocking menu/control
state, life/knocked state, process/cell/3D, and its scoped token/epoch. Any mismatch
chains the native predecessor unchanged and invalidates the epoch before
another Atom output can run. This is the same-update transition guarantee for
VATS, POV, death, menu,
load, and lost-world states.

`Acquire` follows 150 ms of uninterrupted normal third-person state and then
requires one additional stable frame. It samples the native camera and
authoritative actor values and seeds view yaw/pitch, follow position, spring
velocity, actor target, and recenter time. It performs no output writes.

### Runtime admission correction

The 2026-08-16 Proton summary disproved the initial ragdoll predicate before
any camera feel could be evaluated. A normal live player was reported as
`Rejected by ragdoll`, so the ownership machine remained native and every
follow/movement detour forwarded unchanged. Successful hook installation had
been logged as feature availability even though no output was admitted.

Repository xNVSE layout and the executable contract separate allocation from
state: Actor `+0x0AC` owns a `bhkRagdollController` which may persist in normal
gameplay, while the live process exposes `GetKnockedState` through virtual slot
`+0x40C`. Atom now gates death with player life state `+0x108` and active
knockdown/ragdoll with that signed 32-bit thiscall result. The process pointer
is copied and used only inside the current main-thread callback.

Camera startup logs now say only that hooks were installed. With telemetry
enabled, a requested MCM summary separately reports third-person hook calls,
ownership admissions and rejections, nonzero follow offsets, and movement
overrides. Runtime execution, rather than patch success, is the acceptance
boundary.

`Explore` is the free-orbit 360 state. The view is independent. Movement is
camera-relative. A moving actor faces movement intent through a bounded turn
rate; when stationary it holds its last valid heading.

`Combat` starts from proven gameplay intent, not merely the presence of a
weapon model. Aim, fire, melee, block, and other actions whose correctness
depends on facing make the actor converge on view/target heading while movement
becomes strafing around that heading. Weapon-drawn relaxed 360 behavior is
admitted only after its animation and projectile transitions pass Phase 4.

`Release` stops Atom output before native special-state code consumes the
frame. It discards temporal state and transitions immediately to `Native`.
There is no blend across VATS, kill camera, free camera, loading, or first-person
ownership. The native camera performs its own transition and retains ownership
through the consecutive-normal-state handoff above. On later camera-only
reacquisition, live nonzero Actor `rotX` independently requests one pitch
neutralization; cleanup does not depend on a temporal flag surviving Release.

### Ownership epoch

Every transition into or out of Atom control increments an ownership epoch.
All temporal values carry that epoch. A spring, recenter timer, or movement
target from an older epoch is invalid even if the player returns to the same
mode in the next frame. This prevents stale VATS offsets and delayed callbacks
from resurrecting prior state.

State is fixed-size and player-main-thread owned. Hooks do not allocate, lock,
perform I/O, reload configuration, or emit routine logs. Atomic configuration
publication remains outside the hot path.

## Follow-camera design

### Rig

The desired camera is built from four components:

```text
logical player position
        |
        +--> stable stance pivot
        |
        +--> bounded horizontal lookahead
        |
        v
dead/soft-zone target -> per-axis follow spring
        |
        +--> native/base shoulder and height
        +--> Atom view yaw and pitch
        +--> desired camera distance
        |
        v
native FNV collision and distance solver
        |
        v
native final camera construction
```

The follow target uses the player's logical transform, not head, pelvis, or
gait-animation nodes. Crouch and other proven stances add an explicit pivot
offset. This prevents breathing, footfall, and animation corrections from
becoming camera noise.

The base shoulder, height, and distance are sampled from the final native game
settings. That makes Advanced 3rd Person Camera a compatible static profile
provider: it may transition those settings while Atom adds dynamic follow
motion. Atom will not overwrite the same globals every frame.

### Direct view input

Atom Input already owns the final horizontal and vertical heading callsites.
The camera module will integrate with those existing detours rather than hook
Atom's own hook:

- when camera ownership is native, call the captured predecessor exactly as
  today;
- in non-aiming `Explore`, apply the selected Atom Input transform directly to
  logical view yaw/pitch without sending either delta to Actor rotation;
- on sampled aim/block intent, native AIM, or in `Combat`, retain FNV's Actor
  yaw and pitch routes, adopt
  raw Actor `rotZ` plus clamped `rotX` as the logical axes, and immediately
  compensate `+0x6E4` so the view cannot blink during the ownership handoff;
- before the first stationary AIM/Combat camera update, align Actor yaw to the
  existing logical view through live virtual `+0x2C4`, publish logical pitch
  through the absolute `0x00931D90` clamp, adopt its live result, and recompute
  the camera offset from the post-setter state;
- preserve all first-person, menu, free-camera, wheel, inversion, and disabled
  control behavior already defined by Atom Input.

No follow parameter multiplies or smooths relative mouse counts. Controller
look retains its configured response curve, but camera follow does not add a
second deadzone or temporal filter.

### Dead and soft zones

The player pivot is projected into the view-horizontal, view-vertical, and
view-depth axes around the current follow target. Motion inside a small dead
zone produces no target displacement. Motion through the surrounding soft zone
gradually increases the correction. Motion outside the hard bound moves the
target enough to keep the player inside it.

Horizontal and vertical zones are independent. Vertical tolerance is larger
by default so stair steps and gait do not bob the camera. Teleports, cell
changes, load completion, and implausibly large per-frame position deltas reset
the target immediately rather than asking the spring to traverse the world.

### Lookahead

Lookahead is derived from low-pass logical horizontal velocity, clamped to a
small distance, and attenuated at low speed. Vertical prediction is disabled
by default. Direction reversals decay the prior prediction before building the
new one. Animation-node velocity is never an input.

Lookahead is an optional composition aid, not input prediction and not a way to
hide latency. Its default must remain subtle; the camera should feel operated,
not dragged ahead of the player.

### Frame-rate-independent spring

Each follow axis uses an analytic critically damped spring. For current
position `x`, velocity `v`, target `t`, angular rate `w`, and step `dt`:

```text
e  = x - t
c  = v + w * e
q  = exp(-w * dt)
x' = t + (e + c * dt) * q
v' = (v - w * c * dt) * q
```

Horizontal, vertical, and depth response use separate rates. The analytic
update avoids the fixed-frame interpolation defect in the installed mod. Atom
holds the last valid pose when elapsed time is zero or non-finite and bounds the
integration step for a long finite frame without treating the hitch as a
camera reset. Velocity observation still uses the real finite elapsed time so
a hitch cannot manufacture a large follow target. Pause/load/teleport ownership
changes and invalid geometry remain explicit resets.

### Manual orbit and recenter

Any manual look input cancels recenter immediately and refreshes a no-input
timer. Auto-center is opt-in. After a configurable delay, and only while
movement magnitude exceeds a threshold, it latches the current local input
heading and world-space travel heading as one `RecenterIntent`. Camera yaw,
Explore facing, and compensated physical movement all use that fixed world
heading while the same local input remains held. A true local input-direction
edge cancels the pair and starts a new delay. This prevents a diagonal request
from being recomputed through a camera basis that is itself moving toward the
prior world target.
Recenter has bounded angular speed plus acceleration and deceleration; it never
snaps and never changes pitch.

Aim, fire, VATS, free camera, and native-owned states suppress auto-center.
Manual look, stationary input, Combat/ADS, disabling auto-center, POV/menu/VATS
handoff, cell changes, lifecycle reset, and external ownership clear the pair.
A feature-only observation gap may retain an existing pair but cannot advance
or reseed it. Stationary players keep their chosen view. Recenter is a policy
toggle, not a requirement for 360 movement.

### Collision

Axial follow is composed at the proven pre-collision seam, then the native
distance helper runs unchanged. Procedural translation is applied separately
at the final position setter. Before that bounded translation is committed,
Atom calls the lower native collision query `0x00620BC0` over only the short
resolved-position-to-motion-position segment and clips the endpoint by half of
`fCameraCasterSize:HAVOK`. This preserves FNV's world filters while keeping
procedural motion out of persistent chase-distance state `0x011E0768`.

Gait generation and render-only rotation are admitted from the controller
motion contract independently of positional translation. Translation further
requires the lower query, hit constructor, caster setting, final setter, and
installed final-setter hook. The collision-world accessor `0x00559450` is a
shared live entry also called internally by the lower query, so Atom does not
fingerprint its entry bytes. Each translation still calls the live accessor
and requires a valid world before casting. If the positional contract or hook
is unavailable, translation remains native while render bob continues.

Collision response is asymmetric:

- contraction toward the player must be immediate enough that the camera never
  eases through a wall;
- recovery after obstruction may be damped and monotonic;
- follow spring velocity cannot push the camera past the native resolved
  distance;
- shoulder offset must collapse or recenter when native clearance cannot
  support it.

If native behavior cannot provide clean recovery, a later refinement may hook
the proven resolved-distance seam and damp only outward recovery. Atom does not
replace the native cast or alter the player-root pivot. Failure of the bounded
final-motion query falls back to the untouched native position for that frame.

### Shake and visual noise

Camera shake is a final visual perturbation. It must never feed back into the
follow target, movement axes, auto-center heading, crosshair ray, or actor
facing. Compatibility with a separate shake mod requires playtest because an
ESP script may write the same camera settings; Atom will not detect that mod by
name.

## 360-movement design

### Intent mapping

Atom consumes one coherent movement vector from Atom Input. Digital diagonals
are bounded to prevent a speed boost. Controller magnitude remains radial and
continuous. With horizontal camera basis `forward` and `right`:

```text
world_intent = forward * input_forward + right * input_right
speed        = clamp(length(input_vector), 0, 1)
direction    = normalize(world_intent) when speed is nonzero
```

FNV builds both keyboard and controller intent into the same native vector and
uses `0x01/0x02/0x04/0x08` for forward/back/left/right. Its heading transform
uses the engine rotation matrix with the negative authoritative horizontal
heading. Atom reuses that convention and rotates only the finalized vector at
the scoped PlayerCharacter `+0x250` wrapper; it does not synthesize a new
speed. The wrapper copies the complete flags into native request objects, so
Atom preserves every flag bit exactly; it does not derive a new low nibble from
Actor-relative sectors.

### Facing policies

| Intent | Facing policy | Locomotion |
|---|---|---|
| Explore moving | Movement heading | Native request |
| Explore idle | Hold heading | Idle |
| Aim/fire | View target | Strafe/backpedal relative to aim |
| Melee/block | View or attack target | Combat-relative |
| VATS/native | Engine | Engine |

Facing turns through the live player's virtual slot `+0x2C4`, never raw
transform storage and never skeleton correction nodes. The slot resolves to
`0x008A6A00`, which gates the actor state and calls absolute-heading setter
`0x00931B60`; that setter normalizes the angle and routes it through the
native actor/3D update. Calls are admitted only from the scoped
PlayerCharacter `+0x250` context, before the captured wrapper predecessor,
with explicit reentrancy protection. Shortest-angle wrapping,
maximum turn speed, and acceleration prevent visual snapping while the
separately rotated movement vector remains authoritative.

Weapon-drawn relaxed movement is staged separately. Holstered 360 is the first
admitted route. Drawn guns, sneak with a weapon, melee, jump, falling, swimming,
and scripted idles each enter only when their animation and gameplay behavior
is proven. The final feature goal includes them where native semantics permit;
the staged rollout is not a permanent coverage reduction.

### Animation ownership

Atom will initially use the game's active animation providers and alter only
the admitted movement vector, authoritative facing, and native low direction
nibble passed into the existing animation/movement request. It will not bundle
animation files or require kNVSE. Enhanced Animations' base locomotion package
can remain installed. Its separate patch specifically made for legacy 360
Movement must be removed while
Atom 360 is active because it assumes that mod's skeleton-node convention.

If a directional animation gap remains, it needs its own runtime-capability
design. Atom must not silently install asset overrides as part of the native
movement feature.

## Aim convergence

Changing camera orbit and shoulder position makes FNV's existing third-person
crosshair error more visible. The view ray and muzzle ray cannot be left as an
undefined side effect.

The installed Third Person Aim Fix NVSE 1.2.1 is native and ESP-less. Its public
design moves hitscan origin toward the camera and uses a view tracer plus a
visual zero-damage projectile for physical projectiles, with a later raycast to
prevent shooting around cover. Its installed PDB confirms camera, projectile,
aim, and point-to-point raycast boundaries. This is useful corroboration, not
code Atom will copy.

Atom's eventual convergence policy is:

1. replace only the native reticle call at `0x0070C130 -> 0x00631D60` while
   Atom owns stable third person, supplying Atom's logical view origin and
   direction to the existing `ViewCaster`;
2. capture its target distance/hit result with the current camera ownership
   epoch and logical-view snapshot, so crosshair interaction and projectile
   aim use the same native collision filter without performing an additional
   hot-path cast;
3. at `0x005245BD -> 0x009BCA60`, resolve the real `##ProjectileNode` muzzle,
   point the shot from that muzzle at the captured target (or the effective
   projectile-range endpoint when the view cast has no hit), and call the live
   native spawn predecessor;
4. recover the native unspread base angles, retain the exact sampled angular
   spread deltas already present in the spawn arguments, and reapply those
   deltas around the converged muzzle-to-target direction;
5. preserve native projectile class, hitscan/physical flag, velocity, gravity,
   range, ownership, collision, and impact. The visual and damaging shot remain
   one native projectile launched from the real muzzle, whose native collision
   makes near cover win; Atom does not need an approximate second muzzle cast;
6. fail to the original call unchanged if any required node, context, matching
   ownership/view snapshot, finite result, or chain capability is absent.

`0x00631D60` has the proven ABI
`thiscall(ViewCaster*, Vec3 *start, Vec3 *direction, float max_distance,
float *out_distance, bool *out_alternate_hit) -> TESObjectREFR*`. It constructs
`start + direction * max_distance`, performs the native Havok query, excludes
the player, filters reticle candidates, and writes the nearest distance. The
camera collision helper `0x00620BC0` is camera-specific and is not an admitted
aim ray.

The native caller later publishes the selected references at
`InterfaceManager +0xFC/+0x100` and the exact
`start + direction * out_distance` world point at `+0x104`
(`0x0070C2E8..0x0070C345`). `out_distance` begins as `FLT_MAX`; Atom treats only
a finite value in `[0, max_distance]` as a hit and otherwise extends the same
logical view ray to the effective projectile range. The spawn wrapper accepts
only the latest completed sample whose player, ownership epoch, origin, and
direction match the current logical view. If player-update/UI ordering makes a
fresh sample unavailable, that shot remains native; Phase 5 cannot enable by
default until telemetry proves the sample-age policy across input and frame
rates.

The first projectile group is ranged weapon types 3 through 9 whose effective
projectile reports native type `0x10000` (`MissileProjectile`). Its native
flags continue to select hitscan or physical behavior. Native type `0x40000`
(`BeamProjectile`) is a separate reviewed group. Grenade, flame, continuous
beam, thrown, mine, melee, NPC, first-person, VATS, and TFC routes stay native
until separately admitted. This classification includes mod-added standard
weapons without a form list.

Camera motion or shake never changes the logical aim ray after view heading is
resolved. Standard mod-added weapons participate by projectile/weapon
capability, not a form list.

Atom may coexist with Third Person Aim Fix while Atom's aim capability is off.
Two plugins cannot safely own the same projectile call without an explicit
interop ABI; when Atom aim convergence is enabled, another uncoordinated aim
fix must be disabled. Atom will report the ownership conflict from hook
capability, not scan for a named DLL.

## Native hook plan

Every address below belongs only to the supported executable identity. Phase 0
has closed argument, ABI, lifetime, and semantic ownership. Implementation must
still validate the actual live hook instruction and executable predecessor at
`DeferredInit` before enabling each hook.

| Capability | Candidate boundary | Plan |
|---|---:|---|
| Horizontal view | existing Atom hook at `0x00945F90` | Own the normal standing Actor-yaw route. The other `+0x6E4` branch is sitting-only and remains native. |
| Vertical view | existing Atom hook at `0x00945FD8` | Preserve the native actor-pitch route or update Atom logical pitch without adding a second input filter. |
| Camera-update scope | shared complete entry at `0x0094AE40` | Chain the complete UpdateCamera predecessor for all eleven native callers while publishing a matching-player scope only during admitted normal third person. |
| Camera heading | PlayerCharacter vtable slot `0x0108ACF8` (`+0x2BC`) | Always call the live predecessor; substitute Atom view heading only inside the admitted UpdateCamera scope. |
| Camera pitch | call at `0x0094AE94` | Always call the live raw-pitch predecessor; substitute Atom logical pitch only inside the admitted UpdateCamera scope. |
| Follow target | call at `0x0094B7D2` | Compose proven vector arguments, then call the exact captured native collision predecessor. |
| Player movement scope | entry `0x009E9E50` | Chain `PlayerMover::Update` while opening a stack-scoped token only for the current live player mover. |
| Complete player movement | PlayerCharacter vtable `+0x250`, slot `0x0108AC8C` | Chain the live wrapper target; transform its finalized vector and complete flags together, advance facing, re-read raw Actor `rotZ`, preserve magnitude/high flags, and map only the Explore low direction nibble from that same yaw. |
| Directional animation | call `0x009422D9` to `0x00894F90` | Chain the current-invocation group selector and substitute only body-relative Explore direction. Never write the result to PlayerMover state. |
| Actor facing | live player virtual `+0x2C4` | Call the absolute native yaw route from the scoped complete-wrapper seam and the stationary AIM/Combat camera handoff with shared reentrancy protection; sample raw `rotZ` after its void return. |
| Reticle/view target | call at `0x0070C130` | Substitute Atom's logical view ray only while owned, chain the live `ViewCaster` predecessor, and capture its result by ownership epoch. |
| Projectile convergence | call at `0x005245BD` | For admitted projectile capabilities, preserve native sampled spread and spawn the native class from the real muzzle toward the captured view target. |

The direct `0x0094AE94 -> 0x00931D70` call is explicitly not a camera-yaw
boundary: it reads Actor `rotX`/pitch. Returning view yaw there caused
horizontal input to drive the vertical camera axis. It is, however, the exact
camera pitch snapshot. Atom chains its live predecessor and substitutes
logical pitch only inside the same complete UpdateCamera scope used by the
adjusted-heading vtable hook. Calls outside that scope always return the
chained predecessor result, leaving AI, gameplay, interaction, VATS, and other
callers untouched.

The follow detour must call the target present at `DeferredInit`, not assume the
vanilla displacement remains. Immutable caller bytes prove context; the live
target becomes the typed predecessor. The shared UpdateCamera entry,
first-person render group, follow call, complete movement/facing group, and aim
pair use separate rollback-capable transactions. Each capability fails closed
without suppressing an independent capability, but no partial combination may
advertise 360 movement if view, movement, and facing ownership are incomplete.

No hook is installed in `DllMain`, query, load, or before `DeferredInit`. Before
implementation, the agent must read
[nvse_startup_phase_safety.md](nvse_startup_phase_safety.md) completely and
compare the final DLL's complete pre-deferred footprint with the accepted Atom
playtest baseline. New imports, statics, TLS, dependency features, or layout
changes count even when first execution is deferred.

## Implemented source ownership

| Path | Ownership |
|---|---|
| `atom/src/camera/mod.rs` | Shared UpdateCamera admission, independent first-person render admission, lifecycle, and external-owner routing. |
| `atom/src/camera/third_person/mod.rs` | Third-person API, lifecycle, and fixed temporal state. |
| `atom/src/camera/third_person_config.rs` | Shared Serde/serini settings, validation, bounds, and coherent atomic publication. |
| `atom/src/camera/third_person/ownership.rs` | Pointer-free state classifier, ownership epochs, handoff timing, and world and cell continuity. |
| `atom/src/camera/third_person/look.rs` | Look routing, angle continuity, native rotation compensation, and recentering policy. |
| `atom/src/camera/third_person/presentation.rs` | Axial follow projection, translation composition, and collision-limited endpoints. |
| `atom/src/camera/third_person/scope.rs` | Native camera and mover output admission, generation checks, and scoped publication and cleanup. |
| `atom/src/camera/third_person/framing.rs` | Pending configuration updates and ownership-aware writes and restoration of native framing. |
| `atom/src/camera/third_person/targeting.rs` | Native reticle reach and epoch-bound projectile convergence. |
| `atom/src/camera/follow.rs` | Dead/soft zones, lookahead, analytic spring, recentering, and reset behavior. |
| `atom/src/camera/movement.rs` | Immutable camera-relative intent, post-setter resolution, vector/flag policy, and bounded authoritative-facing math. |
| `atom/src/camera/third_person/zoom.rs` | Pure constant-step conversion and fractional wheel-unit retention. |
| `atom/src/camera/aim.rs` | View direction and spread-preserving muzzle-convergence math. |
| `atom/src/camera/third_person/native.rs` | Audited addresses, layouts, hard predicates, virtual calls, and muzzle reads. |
| `atom/src/camera/third_person/hooks.rs` | Live capability checks, typed predecessors, scoped detours, and independent rollback transactions. |
| `atom/src/input/hooks.rs` | Final heading detours dispatch through the camera policy selected by Atom at installation. |
| `atom/src/runtime.rs` | Deferred admission order, subsystem fallback, logging, and MCM update routing. |
| `atom/mcm/Atom.json` | Complete laconic camera, framing, motion, and movement configuration. |

Public Rust APIs and modules will have doc comments describing ownership,
units, valid states, and failure behavior. Complex comments will explain why a
native seam or reset rule exists. All Rust comments and docstrings remain
ASCII. Errors use `thiserror`; diagnostics use `libpsycho::logger::Logger` and
the `log` facade.

## MCM Extender plan

MCM Extender remains the only settings UI and INI writer. Settings apply from
the existing `MCMExtUpdate` event after its INI save. Atom will deserialize one
coherent candidate through Serde/serini, validate it, and atomically publish it.
It will not poll pause state or read the INI each frame.

Proposed visible copy is deliberately short:

| Page | Setting | Choices or unit |
|---|---|---|
| `Camera` | `Follow Camera` | `Off`, `On` |
| `Camera` | `Follow Speed` | scalar |
| `Camera` | `Soft Zone` | scalar |
| `Camera` | `Look Ahead` | scalar |
| `Camera` | `Zoom Step` | world units |
| `Camera` | `Auto Center` | `Off`, `On` |
| `Camera` | `Center Delay` | seconds |
| `Camera` | `Center Speed` | degrees/second |
| `Movement` | `360 Movement` | `Off`, `On` |
| `Movement` | `Turn Speed` | degrees/second |
| `Movement` | `Drawn 360` | `Off`, `On` |

Every title, description, help value, status, and choice remains one to three
words. The shipped-menu artifact test must continue rejecting longer copy.
Advanced safety policy, VATS ownership, collision behavior, and aim obstruction
are invariants, not toggles.

Camera and 360 movement default off until their respective runtime acceptance
is complete. A malformed live candidate keeps the last coherent configuration.
Disabling either feature uses the same `Release` protocol and returns exact
native behavior without a restart.

## Compatibility contract

| Component | Policy |
|---|---|
| Legacy 360 Movement | Must be disabled while Atom 360 is active. Both own facing/presentation and cannot chain safely. Atom does not detect it by name. |
| Advanced 3rd Person Camera | Compatible as a static native-setting profile. Atom samples final offsets and does not compete for their globals. |
| Enhanced Animations | Base locomotion may remain. Remove its legacy 360-specific patch. |
| Enhanced Movement | Preserve coherent input magnitude and action semantics; chain live hook capabilities without name checks. Requires a joint playtest matrix. |
| Third Person Aim Fix | Compatible while Atom aim ownership is off. Only one aim-convergence owner may be active. |
| Camera shake mods | Noise must remain visual-only. Shared setting writers require playtest; no filename policy. |
| Mod-added weapons | Classify by runtime weapon/projectile behavior. Never require an Atom patch ESP. |
| Mod-added actors | Player feature does not enumerate actor forms. NPC behavior remains native. |

Hook compatibility is capability-based: validate the caller, capture the live
predecessor, preserve its ABI, and chain it. If a predecessor is unsafe or the
caller contract is no longer recognizable, log the unavailable capability and
leave native behavior intact. Never inspect, patch, reorder, or disable another
mod as a compatibility strategy.

## Failure and logging policy

Examples of stable subsystem tags are `[CAMERA]`, `[MOVEMENT]`, and `[AIM]`.

- `debug`: validated address, fingerprint, admitted predicate, or captured
  predecessor detail;
- `info`: feature ready, configuration applied, ownership summary requested by
  the user, or clean live disable;
- `warn`: a recoverable capability is unavailable and the resulting native
  fallback;
- `error`: a requested feature cannot preserve correctness and is disabled.

Routine per-frame state, camera coordinates, and spring values are never
logged. Optional bounded diagnostics may count state entries, rejected `dt`,
teleport resets, and capability failures, then emit a user-requested summary
outside the hot path. There are no direct file writes, overlays, or custom
ImGui telemetry.

## Implementation phases

The code for Phases 1 through 6 is now present. The phase lists below remain
the authoritative runtime acceptance sequence; implementation completion does
not convert any unrecorded Proton observation into evidence.

### Phase 0: close the native contract

Static research is complete against the identified executable. The raw ledger
records the direct disassembly and the proof/inference boundary. Closure is:

1. `0x0094A0C0` receives mutable desired endpoint `var_12C`, read-only pivot
   `var_138`, and a mode byte. It casts pivot-to-desired and writes only the
   resolved endpoint back through argument 1.
2. `0x0094BB61 -> 0x00440460` commits the resolved position to camera
   `0x011E0C20 +0x58`; rotation follows through `0x00A59C60`. Lower query
   `0x00620BC0` clips an independently supplied segment without touching chase
   distance `0x011E0768` or collision-result byte `0x011E07C2`. Its aligned
   hit record is 0x70 bytes, constructed by `0x00621C40`; the native caster
   radius is half of setting `fCameraCasterSize:HAVOK` at `0x011E0934 +4`.
   The outer helper still owns contraction and outward distance recovery.
3. Direction bits, analog carrier, native heading transform, vector setter,
   coupled vector/flag wrapper, and `PlayerMover` lifetime are closed.
   PlayerCharacter vtable `+0x250` at slot `0x0108AC8C` is a coherent movement
   seam. The current-invocation directional animation selector is the call at
   `0x009422D9` to `0x00894F90`.
4. The native ownership table above closes every base-game state. Arbitrary
   mod vehicles have no base-game predicate and require an explicit external
   ownership capability; this is a proven compatibility boundary, not a
   guessed offset.
5. The authoritative absolute heading route is live player virtual `+0x2C4`,
   resolving through `0x008A6A00` to `0x00931B60`, called from the scoped
   complete-wrapper context before the captured predecessor.
6. Native reticle casting, muzzle lookup, base and spread angles, spawn ABI,
   projectile subtype dispatch, hitscan/physical ownership, continuous types,
   range, and obstruction ownership are closed. The admitted Phase 5 seams are
   `0x0070C130` and `0x005245BD`.

Gate correction, 2026-08-19: movement presentation and horizontal-yaw dispatch
are not closed. No further locomotion or horizontal-view mutation may proceed
until the two open contracts above are proven. This does not invalidate the
unrelated camera, collision, or aiming contracts.

### Phase 1: lifecycle and passive observer

Implement the camera module, configuration model, native readers, and state
classifier without modifying camera, actor, or movement outputs. Publish fixed
state snapshots only to the main thread and bounded diagnostics.

Acceptance:

- every native/Atom transition is deterministic from observable input;
- all VATS modes enter native ownership before any future output site;
- one stable frame is required before reacquisition;
- live disable produces `Release` and cannot leave state behind;
- no hot-path allocation, lock, I/O, or log;
- the supported release target builds and the existing input behavior is
  unchanged.

### Phase 2: follow position

Install the scoped adjusted-heading and pre-collision follow hooks, but retain native
actor-facing and native locomotion. Add direct manual orbit only if the actor
remains stationary or Phase 3's movement seam is already available; otherwise
ship follow-position behavior first with native view coupling.

Implement stable pivot, dead/soft zones, bounded horizontal lookahead, analytic
per-axis spring, teleport/load reset, native collision composition, and live
configuration.

Acceptance:

- manual look reaches the next camera update without follow smoothing;
- follow response is equivalent across 30, 60, 120, and unstable frame rates;
- camera never enters tested geometry;
- collision contraction is prompt and recovery is monotonic;
- VATS, POV, TFC, menus, load, and death transitions have no snap-back or stale
  velocity;
- Advanced 3rd Person Camera preset transitions remain coherent.

### Phase 3: holstered free orbit and 360 movement

Connect Atom Input's existing heading detours to the camera state. Inject the
proven camera-relative direction and magnitude at the native locomotion seam.
Drive authoritative actor facing toward movement through the proven setter.
Admit normal holstered standing/crouched movement first.

Acceptance:

- all eight digital directions and the full analog circle map correctly at
  camera yaw 0, 90, 180, and 270 degrees;
- analog magnitude and walk/run/sneak speed remain unchanged;
- no diagonal speed boost;
- actor visual forward, interaction forward, and locomotion agree;
- stationary orbit never turns the actor;
- auto-center cancels instantly on manual look and uses shortest-angle wrap;
- transitions to every native state are symmetric.

### Phase 4: complete locomotion and combat transitions

Add weapon-drawn relaxed 360, aim/fire strafing, reload, melee, block, sneak
with weapons, jump/fall/landing, swimming, auto-move, and proven scripted-idle
routes. Each route uses explicit state policy; none is enabled by a generic
"not VATS" fallback.

Acceptance:

- drawing, holstering, aiming, firing, reloading, melee, and blocking cannot
  leave actor facing behind movement or crosshair intent;
- repeated enter/cancel/confirm/playback VATS cycles recover exactly;
- jump, landing, slopes, stairs, water, furniture, and ragdoll do not preserve
  a stale turn target;
- Enhanced Movement and base Enhanced Animations pass the joint matrix;
- the legacy 360 animation patch is absent from the test profile.

### Phase 5: aim convergence

Implement native `ViewCaster` reticle alignment plus real-muzzle projectile
convergence at the two proven callsites. Preserve native spread, native muzzle
collision, and physical projectile behavior. Admit weapon classes by capability
in small reviewed groups.

Acceptance:

- close, medium, and long-range crosshair convergence is correct within the
  weapon's native spread;
- a nearby wall is hit by the native muzzle-origin projectile even when the
  camera can see around it;
- hitscan and physical projectiles retain correct visual and damage ownership;
- NPC, first-person, VATS, TFC, thrown, mine, and unsupported continuous routes
  remain exact native behavior;
- representative mod-added standard weapons need no form list or patch ESP;
- another aim-fix owner cannot be active simultaneously without an explicit
  interop contract.

### Phase 6: release hardening

Tune only from recorded behavior and playtest feedback. Run the full artifact,
behavior, build, startup, compatibility, and runtime matrix. Update this
document from planned to implemented ownership with exact final source paths,
configuration bounds, hook fingerprints, and accepted playtest artifact hash.

The feature remains off by default until its load-to-gameplay, transition, and
behavior acceptance is complete.

## Behavioral test plan

Tests exercise public behavior or shipped artifacts. They must never inspect
implementation source text, textual call order, or symbol-name presence.

### Deterministic camera tests

- analytic spring endpoints and velocities match a high-precision reference;
- one `1/30` step, two `1/60` steps, and four `1/120` steps produce equivalent
  state within a documented floating-point tolerance;
- response is finite, critically damped, and non-overshooting for valid ranges;
- dead-zone motion produces no correction; soft/hard-zone motion is continuous;
- vertical noise does not enter horizontal lookahead;
- teleport, invalid `dt`, pause, and ownership epoch reset all temporal state;
- collision contraction clamps before smoothing and outward recovery is
  monotonic;
- arbitrary follow lag is projected onto the logical 3D view axis, then
  composed only as distance along FNV's exact native shoulder ray; lateral
  lag cannot change framing and a pivot-crossing request fails closed;
- angle wrap chooses the shortest path around `-pi/pi`;
- manual input cancels recenter in the same update.

### State and movement tests

- a table-driven state harness covers VATS modes 0 through 4, POV transition,
  TFC, menus, dialogue, furniture, ragdoll/death, load, missing 3D, and live
  enable/disable;
- native-owned states produce no camera, movement, facing, or aim write intent;
- reacquisition seeds from native output and rejects stale epochs;
- digital and analog movement mapping covers all quadrants and magnitudes;
- Explore and Combat preserve the complete native flags for every Actor and
  camera heading; a held diagonal retains one world heading while paired
  recentering turns both the camera and Actor;
- explore and combat policies produce their documented facing behavior;
- Explore vertical look is camera-only, while Combat or live native aim chains
  Actor pitch and synchronizes the clamped result; disabled movement and every
  unowned state stay exact native;
- non-aiming Explore yaw remains camera-only; AIM entry aligns Actor yaw while
  preserving world camera heading, and subsequent native horizontal input
  keeps raw Actor yaw, logical view, and compensated adjusted heading coupled;
- a Pip-Boy/native-owner return remains native through a continuous quiet
  interval plus the no-write seed frame, while any interrupted sample restarts
  the interval;
- camera-only reacquisition clears observed nonzero Actor pitch even when the
  prior native-owner epoch discarded the original pending-pitch flag;
- draw/aim/fire/reload/holster and VATS transition sequences are replayed as
  observable state traces, not source-structure tests.

### Aim and artifact tests

- the Atom-aligned native reticle ray selects the target while the native
  muzzle-origin projectile still hits near cover;
- native spread and projectile characteristics pass through unchanged;
- shipped MCM copy remains one to three words;
- the built Atom package contains no ESP, ESM, or ESL;
- configuration is a strict behavioral round trip through shipped INI fields;
- malformed live configuration keeps the prior coherent settings.

## 2026-08-16 control-axis correction

The installed `3b78b995...` artifact is rejected. The user observed that it
could look only vertically, horizontal look also drove the vertical axis, and
movement directions became diagonal or otherwise incoherent. Exact radare2
closure found two implementation defects matching those symptoms:

1. the artifact hooked `0x0094AE94 -> 0x00931D70` as camera yaw even though
   that function is the raw Actor `rotX`/pitch getter; and
2. it compensated local movement against the old actor heading, then changed
   actor heading before the native request applied its raw-`rotZ` matrix.

The retained Atom log proves the defective paths were live: it captured
`yaw=0x00931D70` at startup and later counted 1,499 consumed horizontal inputs,
4,845 camera overrides, 4,845 nonzero follow offsets, and 4,849 movement
overrides. No additional diagnostic playtest is needed to identify the fault.

The retained log also rejects a single-caller scope: the former `0x0093FA08`
wrapper recorded zero calls while the UpdateCamera interior executed 10,542
adjusted-heading calls. The corrected implementation therefore reuses Atom's
complete `0x0094AE40` entry wrapper, which covers all eleven native callers,
and chains PlayerCharacter vtable slot `0x0108ACF8` (`+0x2BC`). That slot is
the adjusted horizontal-heading capability and resolves to `0x00953F20` in
the supported executable. The detour always calls its live predecessor and
substitutes logical view heading only for the matching player inside the owned
UpdateCamera scope. The pitch call and both native pitch clamps remain exact.

Movement now derives desired world heading from the original actor-local
input, advances and invokes the authoritative actor-facing setter, re-reads
the resulting raw Actor `rotZ`, and only then compensates the movement vector.
This remains correct if the void setter normalizes or rejects the request. A
public regression covers nonzero,
opposing, diagonal, and wrap-boundary headings by composing the output with
FNV's exact native matrix and requiring the intended world vector. This is
static and automated evidence; no corrected runtime result is claimed here.

### Comprehensive ownership correction

The unaccepted static correction still coupled independent capabilities and
published temporal state from multiple callbacks. The implementation now uses
the following complete boundary:

- install the complete `0x0094AE40` entry independently of first-person render
  hooks, so third person is not contingent on first-person caller ownership;
- admit follow and the complete heading/movement/facing group separately;
- treat `bFollowCamera` and `b360Movement` as independent at configuration,
  ownership, and output gates, with aim depending on movement rather than
  follow;
- before native UpdateCamera, apply recenter and follow once per input frame
  using finite `TimeGlobal::secondsPassed`, then publish one immutable snapshot
  used by both adjusted-heading calls, the raw-pitch snapshot, and the native
  collision call; and
- bind camera and mover scopes to thread, receiver, scope generation, and reset
  generation so a reset or reentrant call cannot expose stale payload.

The movement path now separates immutable intent from native resolution. It
calculates the desired world vector and facing target without writing engine
state, invokes the live yaw setter, reads raw `rotZ`, and resolves the local
vector only against that observed value. If any post-setter observation is
invalid, Atom resets the epoch and chains the original native request.

Internal behavioral tests require temporal state to advance only once for
duplicate UpdateCamera callers and require follow-only mode to track changing
native heading. Public regressions require independent toggle combinations,
follow lag/settle/teleport behavior, and exact native-matrix output when a yaw
setter is rejected or normalized. This closes the repository-proven defects;
it does not claim an installed artifact, Proton startup acceptance, or visual
gameplay acceptance.

The completed static gate passes all 87 Atom tests under Wine staging 11.15 on
explicit `i686-pc-windows-gnu`, including 43 internal tests and 11 focused
public third-person tests. Atom all-target Clippy passes with warnings denied,
the Atom release build passes, and the complete supported five-package release
build passes. The resulting 6,801,376-byte `atom.dll` has SHA-256
`d0604bc6137e6b3e1cb84db80c1426dffccdfae86890e56066bdddf82f84a43b`.

Compared with the retained load-to-gameplay `e34c81bf...` artifact, the 29
import descriptors and 320 imported symbols are identical and ordered. The
same three exports, nine section roles, import/export/TLS directory sizes,
eight-byte `.tls` section, and four TLS callback roles/order remain. The new
scope owners and capability groups change final code/data/relocation layout and
image size to `0x445000`; this remains a material pre-Deferred footprint delta.
Static artifact agreement does not establish startup or corrected gameplay
acceptance.

### Complete free-orbit axis and control ownership correction

The 2026-08-17 gameplay report exposed four remaining implementation defects.
They are closed at existing proven boundaries:

- The vertical input detour always called `0x00931E50`, which adds the look
  delta to authoritative Actor `rotX`, and then copied that result into logical
  pitch. Stable Explore free orbit now consumes the delta without the actor
  write. Combat and native aim retain that predecessor and resample its
  clamped Actor pitch so character aim stays correct. The independently
  admitted `0x0094AE94 -> 0x00931D70` call chains its live predecessor and
  substitutes the finite logical pitch only inside the matching complete
  UpdateCamera scope. Native, first-person, VATS, menu, transition,
  external-owner, and contended calls remain unchanged.
- The follow solver published its complete world-space lag vector into FNV's
  desired camera point. Lateral player motion therefore displaced the camera
  sideways and visibly steered the view even though logical yaw did not
  change. Published follow response is now projected onto the current 3D view
  axis. It may adjust bounded chase distance but cannot change yaw or pitch;
  FNV retains player translation and collision ownership.
- Recenter used a camera-relative world movement heading which was recomputed
  after every camera turn. For any lateral or backward component, the target
  moved by the same turn and could never converge. A local direction change
  now restarts the delay, and recenter latches one fixed world-space target for
  that direction. Auto-center is opt-in and defaults off, so normal 360
  movement cannot rotate a free-orbit view.
- Fight-control disablement incorrectly revoked the camera in every state.
  Movement, looking, Pip-Boy, and POV remain hard camera gates; fighting is a
  gate only when the current weapon/configuration state requests Combat. Fine
  zoom follows the same decision.

The added pitch callsite container is initialized and enabled in the existing
DeferredInit movement transaction. It adds no dependency, import, TLS owner,
thread, worker, configuration field, parser, file scan, or earlier engine
operation, but it is still a material final-DLL layout delta. Static proof and
the supported release build cannot accept it: Proton must reach gameplay with
BaseObjectSwapper, then verify Explore vertical orbit, stationary Actor pitch,
planar movement without view-axis motion when auto-center is off, bounded axial
follow distance, aim/fire direction, disabled-fight-control Explore behavior,
POV/VATS handoff, and camera collision.

### Aim-release, interaction-ray, and heading-handoff correction

The 2026-08-17 follow-up gameplay report and matching runtime log closed three
additional defects at existing native seams:

- Combat/native aim correctly retained Actor `rotX`, but no handoff cleared it
  when the same ownership epoch returned to Explore. Atom now records native
  pitch ownership and, on the first camera-only Explore update, calls the
  live `0x00931D90` setter with zero. Logical camera pitch is retained,
  so releasing aim neutralizes only character presentation.
- Reticle and projectile convergence had been admitted as one transaction. The
  runtime's spawn predecessor was already owned, so Atom disabled its otherwise
  native `0x0070C130` reticle call and left `InterfaceManager +0xFC` driven by
  vanilla axes. Reticle admission is now independent. Its existing ViewCaster
  starts at the completed native render camera position committed at
  `0x011E0C20 +0x58` and follows Atom's logical yaw/pitch; the returned native
  reference still owns crosshair selection and activation. Optional projectile
  convergence remains disabled when another spawn owner is present.
- Player adjusted heading is the native base plus camera-only scalar `+0x6E4`.
  Explore locomotion changes the authoritative base heading as the actor faces
  movement. Atom now compensates `+0x6E4` both before UpdateCamera and in the
  same scoped callback after every actor-yaw write, keeping the native adjusted
  heading equal to logical camera yaw. This closes the delayed lateral-movement
  feedback path without enabling auto-center.

Focused behavioral contracts exercise these production decisions and were
mutation-checked against the stale-pitch handoff, paired reticle admission,
vanilla-eye ray, and uncompensated sustained actor turns. This remains an
unaccepted candidate until Proton verifies the fixed-address native calls and
object selection against the rendered crosshair in gameplay.

### Reticle publication and POV yaw-release correction

The 2026-08-18 gameplay report exposed two native-state leaks that the earlier
math-only contracts did not cover:

- The reticle detour supplied corrected temporary vectors only to
  `0x00631D60`. Direct disassembly of its exact caller proves that
  `0x0070C2E8..0x0070C345` later reuses the original `var_70h` origin and
  `var_7Ch` direction to publish `InterfaceManager +0x104`. Selection used the
  Atom ray, but character/weapon aim and a compatible downstream convergence
  owner could still consume the vanilla world point. The detour now validates
  both caller pointers and writes the corrected ray into those caller-owned
  locals before chaining the native ViewCaster, preserving one ray through
  selection, publication, activation, and convergence.
- Atom's compensated PlayerCharacter `+0x6E4` offset is persistent engine
  state, while the old release path cleared only pointer-free temporal state.
  A rapid third-to-first-person transition could therefore build the native
  camera from adjusted yaw while movement still used old raw Actor `rotZ`.
  Native horizontal look could then feed that stale offset back into raw yaw,
  producing the observed orthogonal movement and unstable camera rotation.
  Atom now records the exact player whose offset it owns. Before native look,
  a native UpdateCamera, or the raw-yaw movement request, it publishes the
  current adjusted heading through the authoritative Actor setter and clears
  `+0x6E4`. The marker intentionally survives resets until this handoff
  succeeds, while RuntimeStore contention alone never triggers a release.

The primary executable evidence remains the radare2 MCP analysis of
`fnv_reverse/FalloutNV.exe`: `0x00953F20` proves adjusted heading is raw Actor
yaw plus `+0x6E4`; `0x00931D30` consumes that adjusted value before the Actor
setter; `0x0092F260` uses raw yaw for movement; and the reticle caller reuses
its stack vectors after `0x0070C130`. These corrections add no new address,
hook, import, configuration, allocation, lock, or startup operation. One
fixed zero-initialized atomic player-token marker joins the existing
third-person state; it has no constructor, TLS callback, or pre-Deferred first
touch. The prior and candidate release artifacts retain identical ordered
imports/exports, section roles, TLS data, and four callback roles. The changes
remain an unaccepted candidate until Proton repeats rapid POV switching and
aim/object-selection checks with the representative downstream aim owner.

### First-sample AIM ownership correction

The 2026-08-18 gameplay retest proved that established process aim was too
late to classify a stationary AIM entry. Direct disassembly of
`PlayerCharacter::Update` shows camera/input helper `0x009445B0` running at
`0x0093F8D9`, before action 6 is queried at `0x00941F4F` and `0x00941F5F`.
Consequently the camera could enter the aimed presentation while Actor yaw and
pitch stayed in Explore ownership; the next nonzero look sample then performed
the missing handoff visibly.

The look and camera seams now combine the current coherent post-sample
aim/block action with established native process aim. The first AIM sample
therefore selects the native-and-synchronize route, folds any camera-only yaw
offset into Actor facing before the chained horizontal setter, and publishes
logical pitch before the incremental `0x00931E50` setter can read stale Actor
rotX. A stationary UpdateCamera applies the same pitch handoff and adopts any
native clamp. The process virtual continues ownership through native transition timing.
No new hook, address, persistent state, allocation, import, or startup work is
introduced. This remains an unaccepted candidate until Proton verifies first
stationary AIM entry, held AIM with tiny look input, aim release, and rapid POV
switching.

## Build and runtime validation

For each code phase:

```bash
cargo test --target i686-pc-windows-gnu -p atom
cargo build --release --target i686-pc-windows-gnu -p atom
git diff --check
```

Run the broader supported release build once after all affected crates are
stable. Formatting and linting are useful but do not replace behavioral tests
or the release build.

Any change to Atom's pre-`DeferredInit` footprint additionally requires the
repository startup-safety artifact checks and an explicit Proton
load-to-gameplay playtest with BaseObjectSwapper installed. Static validation
cannot prove that compatibility boundary.

Correction evidence on 2026-08-16 is 8 focused public third-person tests and
all 75 Atom tests passing under Wine staging 11.15 on
`i686-pc-windows-gnu`: 35 library/ABI/state tests, 5 Ballistics tests, 11
first-person tests, 14 Input tests, 2 shipped-MCM tests, and 8 third-person
tests. Atom-only Clippy passes for all targets with warnings denied, formatting
passes, and the explicit-target Atom release build succeeds.

The corrected `atom.dll` is 6,790,904 bytes with SHA-256
`3917d677700814aa982cf1577e7f5a7c90af6770d3ba4c74fa98d9bbef4a739e`.
Against the runtime-observed broken `3b78b995...` footprint, all 320 imported
DLL/symbol pairs remain identical and ordered; the same three exports, nine
section roles, `0x2B04` import directory, `0x8C` export directory, `0x18` TLS
directory, established TLS callback roles, and eight-byte `.tls` section are
retained. The replaced hook ownership changes layout: `.text` is `0x2A3870`,
`.data` `0x1D50`, `.rdata` `0x121C18`, `.eh_fram` `0x4F0F0`, `.bss`
`0x1B38`, `.reloc` `0x2201C`, and image size `0x443000`.

The adjusted-heading pointer-slot container and three scope atomics replace the
invalid pitch-call container as zero/const loader-mapped owners first touched
during the established `DeferredInit` hook transaction. The complete-entry
owner already belongs to the first-person camera system. The correction
adds no import, export, TLS callback, configuration field, parser, logger start,
thread, worker, file scan, or pre-deferred engine operation. The layout delta
is still a material startup-footprint change, so these static results do not
claim Proton startup or corrected gameplay acceptance.

### Runtime matrix

Test at 30, 60, 120, and fluctuating frame rates with mouse/keyboard and a
controller:

- interior/exterior, narrow rooms, corners, doorways, low ceilings, stairs,
  slopes, ledges, and rapid wall approach/exit;
- walk, run, sneak, auto-move, sprint provider, jump, fall, land, and swim;
- idle orbit, forward/back/strafe/diagonal motion, rapid reversal, and analog
  circles at different magnitudes;
- holster, draw, aim, fire, reload, melee, block, weapon switch, and unsupported
  weapon types;
- VATS enter, cancel, confirm, playback, rapid repetition, and return to both
  moving and idle states;
- POV switch, Pip-Boy, pause, console/text entry, dialogue, furniture, TFC,
  kill camera, ragdoll, death, load, fast travel, cell change, and alt-tab;
- Advanced 3rd Person Camera, Enhanced Movement, base Enhanced Animations,
  Third Person Aim Fix before Atom aim ownership, and representative camera
  shake;
- mod-added hitscan and physical-projectile weapons after Phase 5.

### Acceptance targets

- manual look changes the next normal third-person camera update;
- no Atom spring or input history is applied to manual view deltas;
- no wrong-direction interaction, shot, melee, or body orientation;
- no stale offset or snap after any VATS/native ownership cycle;
- deterministic spring state differs by no more than `0.01` world unit and
  `0.01` degree across the reference frame partitions;
- no tested camera geometry penetration;
- no diagonal speed gain and no analog magnitude loss beyond quantization;
- zero routine allocations, locks, I/O, and logs in the per-frame hook path;
- initial follow adds zero collision casts beyond native;
- camera/facing math, excluding the native cast and chained owners, stays below
  `25 us` p99 on the user's runtime telemetry profile;
- shipped package remains ESP-less and requires no per-mod form patch.

## Remaining risks

The largest remaining technical risk is runtime animation compatibility, not a
missing locomotion carrier. Static evidence proves that the admitted movement
seam remains upstream of native animation, physics, and root-motion handling;
only the Proton matrix can prove that every installed directional animation
looks correct through diagonal turns, jumps, slopes, swimming, and combat.

Camera collision semantics and the final commit are closed. The remaining
collision risk is behavioral: native outward recovery and shoulder collapse
must remain monotonic when the desired follow pivot itself is moving. Phase 2
must measure that under real interiors before considering any recovery
refinement.

Third-person aim has closed static seams but remains a separately admitted
Phase 5 capability. Runtime tests must prove same-epoch reticle capture,
spread preservation, native hitscan/physical impact ordering, near-cover
behavior, and safe coexistence with a chained hook owner. Camera and movement
can operate while aim remains native or is owned by the installed aim fix.

Unknown vehicle mods remain an explicit interoperability limit. Base FNV has
no universal vehicle-owner flag, so safe automatic admission is impossible
without a capability signal from the vehicle provider or user profile.

Finally, the subjective target is a human-operated camera. Static evidence can
prove ownership and eliminate structural delay; it cannot choose the final
follow rate, zone size, recenter delay, or turn acceleration. Those values need
repeatable A/B playtests after the solver is correct. Tuning will not be used
to conceal an ownership, collision, frame-rate, or input-latency defect.

## Rejected eight-way flag remap and retained fine zoom extension

The user accepted the installed `fa919484...` third-person artifact as working
well and requested two refinements on 2026-08-16: natural diagonal movement and
more selectable camera distances. The later eight-way flag remap is rejected:
the wrapper treats complete flags as physical request input, and runtime still
showed diagonal instability. Fine zoom remains independently valid.

### User-visible behavior and configuration

Explore locomotion transforms only the finalized native vector. Magnitude, Z,
and the complete flags are unchanged. During auto-center, one paired local
input and world travel heading keeps physical movement, facing, and the camera
target coherent instead of recomputing diagonal travel through a turning view
basis.

`Camera:fZoomStep` is owned by the shipped MCM Extender menu as `Zoom Step`, in
world units per conventional 120-unit wheel notch. It defaults to `2.0`, is
bounded to `1.0..10.0`, and applies from the established `MCMExtUpdate` event
after the INI save. At the native normal range of 30 to 120 world units, the
default provides roughly 45 intervals instead of distance-proportional jumps.
Fine zoom is active only while either Atom third-person feature is requested;
otherwise the wheel value is passed through unchanged.

### Movement ownership and invariants

All flag bits remain owned by FNV. The exact three-component movement vector,
analog magnitude, vertical component, native speed selection, physics, root
motion, and animation graph also remain native except for the researched
horizontal compensation. The yaw setter executes outside the nonblocking
runtime lease, and compensation uses the raw Actor `rotZ` observed afterward.
Lease contention or a retained gap either reuses the same paired recenter
heading or passes the native request unchanged; it never falls back to a
second sector policy.

### Zoom native contract and intervention point

The independently admitted direct call at `0x009459BB` reads DirectInput
axis 3 through `0x00A239E0` inside normal `UpdateCamera`. Offline disassembly at
`0x009459B3` and `0x009459C0` proves the axis argument, receiver setup, and result
store. Runtime admission chains the live target without matching those bytes. FNV then uses
the desired distance at `0x011E0B5C` and direction-specific setting values at
`0x011CDC9C` (`fVanityModeWheelInMult`, default `0.05`) or `0x011CD2B0`
(`fVanityModeWheelOutMult`, default `0.10`):

```text
desired -= raw_delta / 120 * desired * multiplier
```

Atom passes `raw_delta * zoom_step / (desired * multiplier)` to that existing
formula. It therefore produces a constant world-unit step without writing an
engine global or bypassing native range clamps, POV change, endpoint building,
or collision. The conversion deliberately uses desired distance, not the
collision-contracted realized distance at `0x011E0768`, so a nearby wall cannot
erase native outward-recovery history.

Fractional native wheel units are rounded to the nearest integer and their
signed residual is carried in one lock-free 32-bit atomic. This prevents
high-resolution and batched wheel input from being lost or systematically
biased. The residual is cleared on configuration, lifecycle, external-owner,
POV/native-owner, and ownership-epoch boundaries. A concurrent residual update
passes the raw sample through rather than blocking or overwriting another
owner.

The zoom contract and hook are admitted after the established follow,
movement, and aim transactions during `DeferredInit`. Invalid values, missing
memory, an unchainable hook, contention, a menu/VATS/POV/loading or
disabled-control state, explicit external ownership, or a zero live multiplier
leaves the raw wheel delta and all other third-person capabilities intact. A
zero multiplier notably respects an Advanced 3rd Person Camera profile that
has taken distance ownership. Menus, hotkeys, and other mouse consumers are
not hooked because Atom owns only this one camera callsite.

The hot paths allocate no memory, take no blocking lock, perform no I/O, and
emit no routine log. Movement adds bounded angle math and a best-effort runtime
lease; zoom adds one existing native-state observation, two additional
volatile float reads, and one atomic compare-exchange per nonzero eligible
wheel sample. Persistent movement memory is the paired recenter intent.

### Automated and runtime acceptance

Public behavioral support tests cover exact flag preservation, native matrix
composition, a fixed diagonal world heading across changing camera/Actor yaw,
constant two-unit in/out notches at 30, 60, and 120 distance, batched samples,
high-resolution reversal, configuration bounds, and the shipped MCM default
and laconic-copy contract. Runtime acceptance still requires ordinary Proton
load-to-gameplay followed by forward/back/side/diagonal motion, analog circles,
turn-boundary stability, wheel travel in both directions, collision contraction
near a wall, POV/VATS/menu transitions, and coexistence with the installed
camera and animation providers. No diagnostic-only playtest is required.

The final static gate passes all 97 Atom tests through Wine staging 11.15 on
explicit `i686-pc-windows-gnu`: 46 library/ABI/state tests, 5 Ballistics tests,
15 first-person tests, 14 Input tests, 2 shipped-MCM tests, and 15 public
third-person tests. Atom-only all-target Clippy passes with warnings denied and
dependencies excluded; the broader dependency lint reaches three unrelated
pre-existing `libpsycho` findings. Formatting, `git diff --check`, and the
explicit-target Atom release build pass.

The resulting 6,800,988-byte `atom.dll` has SHA-256
`cc0e4e236343eed71efcae4bf761d59b0450f49d289a16b0766cb53997f95704`.
Compared with the accepted 6,802,607-byte `fa919484...` artifact, all 29 import
descriptors and 320 imported symbols are identical and ordered, including no
new CRT `round` import. The same three exports, nine section roles, `0x2B04`
import directory, `0x8C` export directory, `0x18` TLS directory, five TLS
sentinel/callback symbols in the same order, and eight-byte `.tls` section are
retained. The new sections are `.text 0x2A67F0`, `.data 0x1F88`, `.rdata
0x1229B8`, `.eh_fram 0x4F4EC`, `.bss 0x1AD8`, and `.reloc 0x22440`; image size
is `0x447000`.

The historical rejected candidate's added configuration value, hook container,
residual atomic, runtime sector, code, data, and appended `DeferredInit`
validation/hook transaction are a
material pre-Deferred footprint delta even though imports, exports, TLS roles,
threads, workers, and logging initialization are unchanged. Static evidence
therefore does not promote this artifact to the load-to-gameplay baseline. It
requires the ordinary Proton/BaseObjectSwapper load-to-gameplay and behavioral
acceptance described above.

## 2026-08-18 framing, reach, and motion candidate

Status remains unaccepted pending the runtime gates below. This candidate adds
no new native hook. It extends the existing complete `UpdateCamera`, collision,
and reticle seams and preserves every established predecessor transaction.

### Camera stability

Horizontal free orbit already has a durable native representation in player
camera-heading offset `+0x6E4`. Logical pitch does not: if the nonblocking
runtime store is temporarily busy while an `UpdateCamera` scope is prepared,
the pitch detour can otherwise expose Actor rotX, normally zero in Explore, for
one call. Atom now publishes one last-safe pitch snapshot bound to player,
thread, Atom input frame, and reset generation. Only an internal same-frame
scope miss may consume it. A completed native-owner rejection, configuration
reset, POV/menu/load boundary, different thread, or later input frame invalidates
it and uses the live native result.

Runtime acceptance then reproduced a separate yaw reset with Auto Center
disabled. The cause was the fail-native movement path folding `+0x6E4` into
Actor yaw for every ownership miss. The first retention fix reduced the reset
rate but Proton still reproduced it on travel: the horizontal-input detour
could fail feature admission, skip Atom, and invoke native look after the same
fold. Once the offset was cleared, ordinary movement-facing updates dragged
the camera toward the actor before Atom could reacquire.

Feature admission and visible-view ownership are now separate. Missing mover,
process, cell, collision owner, active 3D, action frame, disabled controls, or
gameplay context may reject follow/movement work, but do not by themselves
transfer view yaw. The last finite `+0x6E4` representation remains bound to the
live player and reset generation for the entire internal gap. Explore input
continues to advance and republish that camera-only heading without calling
the native incremental look routine. Only POV, menu, VATS, free/special
camera, scripted action, death/knockdown, furniture, explicit external
ownership, player mismatch, invalid perspective, or lifecycle reset performs
the native handoff.

Automatic recentering now fades between 70 and 82 degrees absolute pitch and
stops at the upper boundary. Manual look remains immediate. This prevents a
hidden yaw change at the vertical pole from appearing as a sudden actor-facing
reset when the player lowers the view. Requested diagnostics count last-safe
pitch holds and vertical recenter suppressions without logging in camera hooks.

### Player-reach selection

The native InterfaceManager cast uses `iActivatePickLength`, default 150, as
its distance. Moving the ray origin from the native eye to a distant render
camera while retaining 150 shortens or eliminates player-space interaction.
Atom now intersects the rendered cursor ray with a sphere of that native radius
centered on the original eye origin. It casts no farther than the ray's exit
from the sphere and accepts a selected reference only within the inside-sphere
interval. A closer camera-side obstruction blocks selection but cannot become
an out-of-reach interactable.

When the rendered ray does not enter the reach sphere, or ViewCaster returns a
hit before entry, Atom publishes the exact researched ViewCaster no-hit ABI:
null reference, alternate-hit zero, and `FLT_MAX` distance. Native candidate
filtering, corpse/object ownership, activation sphere behavior, and downstream
InterfaceManager publication remain intact. This changes no global activation
distance and performs at most the existing single ViewCaster call.

### Framing ownership

The existing Camera page in `Atom.json` owns Distance, Position, and Motion
controls alongside follow, orbit, and movement. `MCMExtUpdate` parses and
coherently publishes the single saved `Atom.ini` after MCM saves it. Missing
values keep framing and motion off. No secondary Atom menu is permitted.

Opt-in framing captures `fVanityModeWheelMin`, `fChaseCameraMax`,
`fVanityModeWheelMax`, `fOverShoulderPosX`, and `fOverShoulderPosZ`, then writes
the configured profile once at DeferredInit or MCM update. Initial acquisition
sets desired distance to Start Distance; later updates clamp the live desired
distance without erasing wheel history. Disable or explicit external ownership
restores only fields which still equal Atom's last write, so a newer provider
is not overwritten. Atom never writes these settings each frame and does not
touch `fVanityModeForceDefault`.

### Third-person motion

The motion generator samples the already-proven native character-controller
support state, support-relative velocity, and committed directional movement
word. The last gate prevents platforms and physics pushes from manufacturing
footsteps. It derives stride continuously from speed, analytically filters
cadence, integrates phase by distance, and uses separate attack/release and
one-shot landing envelopes. Output is a bounded camera-right, camera-forward,
and world-up translation with enough world amplitude to remain perceptible at
normal chase distances. The later adaptive-presentation correction adds only
bounded render-scoped roll/pitch; there is no procedural yaw, random noise,
skeleton dependency, allocation, lock, I/O, or hot-path diagnostic.

Motion is exactly zero while aiming and eases back after aim release. Its
world-space cap remains small while desired-distance scaling keeps comparable
screen-space weight across the configured zoom range. The translated endpoint
is composed after the native follow/collision/distance solve at the final
position setter. A separate native query clips only the short procedural
displacement and never mutates persistent chase distance. The outer native
collision segment keeps its exact actor-derived pivot: moving or rotating that
segment changes its world-space hit set and makes interior clutter behave as
camera obstructions.
Axial follow projects only horizontal player lag. Actor Z tracks every terrain
contour, so admitting vertical pivot lag as chase distance made holes and small
road rocks lengthen a downward or skyward camera ray and repeatedly trigger
native contraction. Terrain height now moves the native camera and pivot
together without entering Atom's chase arm.

The first runtime performance report had both first- and third-person motion
enabled. Static call-chain review found that each subsystem independently
invoked support-relative velocity wrapper `0x00812B00` around the same native
`UpdateCamera` call. That wrapper locks the character controller, reads its
Havok rigid-body velocity, unlocks it, subtracts transformed support velocity,
and converts the result. Atom now carries third-person's validated pointer-free
velocity, locomotion, and direction sample across the chained camera call and
reuses it in the post-update first-person generator. Combined motion performs
one controller query; either subsystem alone retains its existing one-query
path. The carrier is stack-owned by that exact `UpdateCamera` invocation and
retains no controller or engine pointer. Transient missing controller
observations retain the last finite pose instead of creating a one-frame jump
to zero. Unsupported controller states and real ownership transitions still
reset motion deterministically. Runtime frame-pacing recovery remains an A/B
acceptance item rather than a static performance claim.

### Automated behavior gate

Tests call the production policies and math used by the hooks. They reject a
soft-gap yaw reset before 120 ms, stale pitch admission across player, thread,
frame, or reset epochs, movement fallback that changes the intended world
direction, and automatic recentering at skyward pitch. Reach tests place the
rendered camera 240 units behind the eye, require the cast interval to enter and
exit the unchanged native reach sphere, reject nearer and farther hits, and
preserve native no-hit outputs. Motion tests require visible gait on all three
translation axes, exact aim identity, bounded output, analytic settling,
frame-partition stability, one landing compression, camera-basis composition,
native collision ordering, and reuse of a shared locomotion carrier without a
second native query. Configuration and artifact tests enforce all framing/motion
bounds and defaults, ownership-safe restoration, and exactly one MCM menu named
`Atom.json`.

### Remaining acceptance

Static tests and a release build cannot accept camera images or runtime
ownership. Acceptance requires three representative Proton cold starts with
BaseObjectSwapper present, normal gameplay entry, and no startup fault. In
game, test steep up-look while moving with auto-center both off and on; wheel
and collision recovery at 30, 120, 170, 240, and 300 units; object and corpse
selection inside native player reach and rejection outside it; walls and low
ceilings; gait starts/stops, walking, sprinting, jumping, landing, aiming,
VATS, menus, and POV transitions at stable and irregular frame rates. The
expanded `Atom` Camera page and saved values also require direct MCM inspection.

The 2026-08-19 terrain-collision correction remains an unaccepted candidate.
Static inspection proves that Atom previously projected vertical follow lag
onto the three-dimensional chase axis before `0x0094A0C0`; the reported road
surface changes therefore could alter available camera distance even though
FNV already translated the camera with the actor. The correction removes only
that duplicate vertical contribution. Atom retains the exact native pivot,
endpoint ordering, single collision cast, wall contraction, and native outward
recovery.
Acceptance must repeat rough-road, rock, hole, steep up-look, wall, low-ceiling,
and slope traversal with Follow Camera both off and on.

## 2026-08-18 hip-fire lifecycle correction candidate

Status remains unaccepted pending Proton behavior. With `Drawn 360` enabled,
Atom previously classified Combat only from the physical attack, block, or
ready button. A buffered fast attack can remain a native pressed edge after the
button is no longer down. After admission, the native attack animation can also
remain in attack, follow-through, latency, throw-attach, or throw-release while
the physical edge has ended. Returning to Explore during either interval lets
movement-facing rotate the actor before the late animation event launches the
shot.

The corrected classifier enters Combat from held or buffered-pressed input and
retains it while the already-read player-process action is 2 through 6. The
existing Combat handoff aligns Actor yaw and pitch to the logical view and
preserves native strafe presentation. The action itself remains entirely
native: Atom does not force ADS, delay a shot, modify spread or cadence, select
an animation, or create a projectile. This classifier stage adds no hook,
extra virtual call, allocation, lock, raycast, configuration value, or MCM
control; the separately documented pose adapter owns presentation after it.

Projectile convergence remains an exclusive capability. When the launch seam
has another owner, Atom continues to decline its own muzzle transform and must
not stack another camera-ray projectile over the predecessor. Runtime acceptance
must cover fast semi-automatic taps, held and automatic fire, movement with the
view 90 and 180 degrees away, thrown-item attach/release, ADS, near cover,
first person, VATS, menus, reload, jam, equip, and holster. Before firing, the
relaxed pose remains available; during every committed shot the actor and
weapon must be view-facing without a camera snap or sideways/backward visible
projectile; Explore may resume only after the authored attack action ends.

## 2026-08-19 hip-fire release correction candidate

The first release correction was disproved by Proton playtest. At the 800 ms
boundary it changed AimIS to Aim while the camera-facing Combat envelope was
already ending. Aim and AimIS are both upper-body combat sequences, so the
graph remained visibly in combat while movement-facing Explore could rotate
the actor opposite the camera; Actor pitch was also cleared to zero in one
write.

The direct native stop/fade correction at `0x004994F0` was also disproved by
Proton playtest: the last shot still remained in Combat until the user produced
a real aim-on/aim-off edge. Static engine research explains that result. Atom's
pose adapter never sets process IsAiming, so ordinary `Actor::AimWeapon(false)`
returns at its same-state guard and a direct type-4 stop omits the actor-owned
sighting, state, and graph reconciliation performed by a real aim transition.

The current correction stops Atom's group remapping after the quiet interval
and calls `Actor::AimWeapon(false, true, false)` at `0x008BB650`. Its true middle
argument bypasses only that same-state guard; desired aim remains false, so no
ADS state is granted. The call runs outside Atom's runtime-state lease because
the native animation path may reenter the morph detour. A player/frame/ownership
epoch token prevents it from crossing lifecycle or ownership boundaries, and
the request is consumed before the call so reentry cannot repeatedly issue it.
Only a transient safety rejection can restore the bounded 750 ms request.
Physical ADS and hard camera-owner, holster, POV, menu, VATS, world, cell,
lifecycle, and external-owner transitions cancel it without a synthetic false
edge. Camera-facing Combat remains retained through this transaction and the
existing 650 ms grace; only then does Actor yaw blend into Explore over 350 ms.
The later correction below removes timer-driven pitch blending entirely.

This remains an unaccepted candidate. Proton acceptance must cover single
shots, paced follow-up shots on both sides of the quiet interval, held fire,
reload immediately after fire, weapon switch, holster, ADS takeover, custom
kNVSE animations, POV and menu interruption, and movement in every direction
with the camera offset by 90 and 180 degrees. Idle observation must prove that
the pose, pitch, and facing return once without a snap, reversal, or later
oscillation.

## 2026-08-19 adaptive presentation correction candidate

The live log disproved admission of the preceding hip-fire adapter: mutable
bytes at `0x004948C0` already belonged to another animation entry hook, so Atom
rejected the capability before any pose smoothing could run. The supported
body still exposes immutable group decode at `+0x09` and its sole `ret 8`
epilogue at `+0xCE`. Atom now fingerprints those interior instructions and lets
the existing inline-hook mechanism chain a compatible complete entry jump.
The complete actor release owner at `0x008BB650` is validated through immutable
same-state-guard, process-setter, and epilogue instructions. Its lower-level
stop owner at `0x004994F0` retains the existing sequence-slot and epilogue
validation. No provider is identified by filename, version, or plugin name.

One pose epoch now combines buffered/held attack, native actions 2 through 6,
and transition edges from a live Attack-family sequence in one of the eight
current `AnimData` slots. Inactive sequence states are ignored. An unchanged
sequence identity is not an event: `AttackLoop` can remain a live ready slot
after the last shot and therefore cannot keep Combat or the pose alive. Graph
edges are admitted only for the first 350 ms after live input or process fire;
that hard bound also prevents a provider which churns sequence objects from
sustaining the pose. The default 800 ms quiet window learns an observed
inter-shot gap and may extend to 1.4 seconds, so replacement automatic and
burst animations do not cross the release boundary between shots. The graph
scan runs only inside that bridge while attack begins or a session is already
active. Weapons with `No3rdPersonISAnims` retain camera-facing Combat but never
have a missing IS group forced into their graph.

Physical aim remains an immediate native handoff. A process-only IsAiming value
is admitted only after 120 ms of stable non-fire state. If that value remains
set during hip fire, Atom quarantines it until it clears or a new physical aim
edge proves a fresh transition. Atom owns no head, neck, spine, hand, or weapon
node, so installed skeleton/animation providers retain their transforms; this
filter removes the Atom-side route by which a retained process flag could keep
native head/body look biased to one shoulder after firing.

The previous timed pitch recovery is removed. It interpolated Actor `rotX`
toward zero while yaw was returning to movement-facing Explore, producing the
reported downward look and apparent turn opposite the camera. Native Combat
look now retains the last pitch, and the established CameraOnly ownership edge
performs the single neutralization. Only Actor yaw uses the 350 ms recovery.

Third-person motion uses bounded post-solve translation, clipped by the lower
native collision query, and adds a sub-degree gait/landing roll and pitch
around the complete world-render route.
The pose composes onto the live predecessor camera and restores the exact
native transform after rendering. Terrain collision can still contract the
endpoint, but it cannot erase this rotation, which makes the configured motion
perceptible without changing the logical cursor ray or collision geometry.
Combat-ready and hip-fire states no longer suppress it; effective ADS does.
The render path adds fixed pointer/state checks and one nonblocking lease, with
no allocation, graph traversal, controller query, I/O, or diagnostic.

Projectile correctness remains the existing exclusive real-muzzle convergence
capability. Atom does not translate the Actor or rotate skeleton nodes to fake
registration. When Atom owns the native launch seam, the visible and damaging
projectile is the same native instance directed from `##ProjectileNode` to the
camera-ray target with sampled spread preserved. If another launch owner is
present, Atom retains the reticle and pose capabilities but leaves that owner
exclusive.

This candidate passes static compilation and the existing Wine-hosted Atom
suite but is not behaviorally accepted. Proton acceptance must verify the
adapter is admitted with the installed animation stack; single, paced,
automatic, burst, low-frame-rate, and reload-interrupted fire; no pose family
chatter; one authored fade after the adaptive quiet interval; physical and
toggle ADS; no persistent left head bias; visible but restrained walk, sprint,
jump, and landing motion; rough-road collision; exact cursor/tracer/impact
agreement; and clean POV, VATS, menu, holster, cell, and external-owner handoff.

## 2026-08-19 camera-yaw and coherent-locomotion correction candidate

Status: **rejected by Proton behavior**. The candidate makes lateral movement
and camera stability worse and must not be released. No MCM page or setting is
added; all eventual corrections remain under the existing `Atom.json` Camera
configuration.

### Correct intervention points

Direct executable evidence closes the stale-input cause. The formerly
suspected state-4 horizontal path is sitting-only and does not explain normal
travel. `PlayerMover::Update`
reads and branches on its low direction nibble at `0x009E9F95` and
`0x009EA062`, including left/right vector preparation beginning at
`0x009EA11B`. It then calls the live movement-flags getter at `0x009EA20D` and
immediately passes that result with the finalized vector to the player movement
virtual at `0x009EA232`. Atom's nested movement request at `0x008A6339` was
therefore too late to change the locomotion family seen by the complete player
wrapper.

The first correction incorrectly used `PlayerMover +0x88` for early facing.
Proton disproved that assumption with a constant 90-degree body error. Direct
disassembly shows that PlayerMover initializes and mutates a different local
vector from global/native helpers; `+0x88` participates only in its
magnitude/override normalization and is not the final wrapper direction.

The corrected seam is PlayerCharacter vtable `+0x250`: slot `0x0108AC8C`,
whose supported native target is the complete wrapper at `0x008A62B0`. This is
the first boundary where the finalized post-PlayerMover Vec3 and complete flags
exist together, before the wrapper consumes either. Atom chains the live slot
target so another compatible provider remains in the predecessor chain. The
outer `PlayerMover::Update` scope admits only the live player's nested call.

Atom leaves `PlayerMover +0x88` and its complete preprocessing untouched.
Within the admitted `+0x250` call, it derives world intent, advances facing,
reads the actual resulting raw Actor yaw, and compensates the vector. Vector and
the exact complete native flags then reach the captured wrapper predecessor
together.

The added post-update write to `PlayerMover +0x94` is now disproven. No code in
`PlayerMover::Update` reads `+0x94` after the nested `+0x250` call, so the write
cannot change that invocation's animation. It instead survives until the next
update, where `0x009E9F95` consumes it as movement input and the native lateral
and diagonal paths can feed it into vector preparation. Repeated or overlapping
A/D input therefore exposes stale direction feedback. This write is removed.
Later evidence also proved that the complete wrapper copies its flags into
physical movement request objects, so the correction does not relocate the
derived nibble to another hook.

The rejected terrain-clearance change translated both collision endpoints by
the shoulder offset. Equal translation preserves segment length, but it moves
the segment through a different set of world objects. Proton showed exactly
the resulting regressions: tables, cups, actors, walls, and other close-interior
clutter contracted the camera, while the reported heading reset remained. The
native helper owns distance and collision, not view yaw. The rejected candidate
was reverted to the original native pivot and no extra clearance query; its
desired endpoint still contained both bounded follow and motion, which left
procedural motion able to rotate the persistent collision ray. The current
correction keeps only axial follow in that endpoint and clips motion later with
an independent short native query.

The travel reset is handled as a yaw-ownership failure. An internal feature
miss of any duration is not a camera-owner transition and therefore cannot
fold or clear Atom's persistent camera-only heading. The horizontal-input hook
consumes Explore input from the retained heading during such a gap and
republishes `+0x6E4`; it must not call native look because that routine starts
from adjusted heading and would apply the old offset a second time. Real
ownership transitions still release through the established POV, VATS, menu,
scripted, death, furniture, knockdown, and external-owner gates. This separates
collision contraction from view-yaw lifetime instead of trying to repair one
with the other.

The apparent second normal-look path is not a terrain path. Player virtual
`+0x214` resolves to the sit/sleep-state query, Actor `+0x1AC` is its state,
and value 4 is sitting in the matching xNVSE headers. The direct
`0x00945E81..0x00945EF1` `+0x6E4` update is therefore outside normal standing
travel and must not motivate a broad helper hook.

The remaining standing gap is inside Atom's own scope lifecycle. Cell changes
and transient missing mover/collision/process/active-3D observations reject
feature work while the same player still owns logical yaw. The rejected build
then ran that `UpdateCamera` invocation without a scope, allowing an intervening
Actor-yaw or `+0x6E4` change to reach the native adjusted-heading read. The
candidate now publishes a retained scope after the current callback proves
stable third person and no real camera owner. It retains logical yaw, pitch,
the last complete pre-collision follow contribution, and post-solve motion only
for the capabilities that were active. The native helper remains in control of
its collision and persistent distance; the independent final hook owns only
bounded motion presentation.

Auto-center no longer latches a hidden target while pitch is inside its
vertical suppression zone. Suppression clears the target and restarts the
configured idle delay, so returning from a long skyward or groundward look
cannot execute a deferred yaw correction immediately.

### Behavioral acceptance matrix

Repository policy prohibits adding or rewriting Rust/gameplay tests. The
existing Wine-hosted suite validates reusable policy math but cannot observe
FNV animation selection, collision geometry, chained providers, or camera
images. The following Proton gameplay scenarios are therefore the required
behavioral tests; every row must pass on the same release artifact.

| Scenario | Procedure | Pass condition | Current result |
|---|---|---|---|
| Rough terrain | At 30, 120, 170, 240, and 300 units, walk and sprint both directions over cracked roads, loose rocks, holes, and a mountainside; hold level, steep up, and steep down views for 20 seconds each. Repeat with Follow Camera off and on. | View yaw never resets to Actor facing. Camera distance changes only when the unchanged native segment encounters visible geometry. Motion remains continuous. | **FAIL:** 2026-08-20 Proton report says behavior is better but the camera-position glitch remains. |
| Close interior | Walk through a furnished room beside tables, loose objects, NPCs, door frames, and walls at practical interior distance. | Atom behaves like the native collision route: no new contraction from a translated collider, and ordinary navigation remains usable. | **FAIL:** current report says A/D can stick or rotate the camera in complex geometry. The earlier translated-pivot candidate also contracted against clutter. |
| Real obstruction | At every practical distance, back into a wall, cross a doorway, pass under a low ceiling, and circle a narrow pillar. | The native camera contracts before geometry, never clips through it, and returns monotonically without popping after clearance. | Not run on current candidate. |
| Recenter isolation | Repeat rough-terrain travel with Auto Center off. Then enable it, hold above the suppression pitch longer than Center Delay, return to level, and keep moving. | Off never changes view yaw. On waits one complete fresh Center Delay after leaving the pole, then turns smoothly at the configured rate. | **FAIL:** camera reset remains with Auto Center off on the current rejected candidate. |
| Axis identity | Align camera and actor, start from rest, and press forward, backward, left, and right separately at world headings 0, 90, 180, and 270 degrees. Repeat with Actor yaw held 90 degrees from camera yaw before each input. | Each cardinal input preserves its camera-relative world direction. No input adds a constant 90-degree body rotation and no cardinal collapses into a diagonal. | **PARTIAL:** 2026-08-20 Proton report confirms sole LEFT and RIGHT now select LEFT and RIGHT animations. The complete heading matrix was not reported. |
| Camera/body quadrants | Holster or draw a weapon without aiming. Place the camera at 0, 45, 90, 135, and 180 degrees from actor yaw; press every keyboard direction and diagonal, then trace slow and fast full circles on a controller. | World travel follows the camera, while the visible locomotion family matches travel relative to the Actor's actual post-turn yaw. Body-forward travel uses forward animation; actual body-left travel uses left animation. Sector boundaries do not chatter. | **PARTIAL:** sole LEFT and RIGHT animation identity passes on the 2026-08-20 candidate; the remaining quadrant and controller cases were not reported. |
| Combat isolation | From every camera quadrant, hold ADS or sustained hip fire while moving through every cardinal and diagonal direction, then release combat and continue moving. | Combat preserves native strafing and firing presentation; camera-relative Explore movement resumes once, with no direction flash, body reversal, or camera snap. | Not run on current candidate. |
| Ownership transitions | During movement enter and leave first person, VATS, Pip-Boy, pause, console, loading/cell transition, scripted animation, knockdown, and an external camera-owner token. | Native ownership is immediate; reacquisition has one stable frame and no stale direction nibble, recenter target, collision distance, or spring state. | Not run on current candidate. |
| Provider compatibility | Repeat camera/body quadrants and obstruction tests with the intended third-person animation/camera stack, then with each provider independently disabled. | Results remain geometrically and directionally correct. A provider may keep its authored style, but Atom does not double-turn, overwrite later movement flags, add a cast, or oscillate ownership. | Not run on current candidate. |
| Frame pacing | Repeat rough terrain, quadrant circles, and obstruction recovery at capped 30, 60, and 120 FPS and uncapped irregular load. Compare Atom Camera enabled/disabled over the same route. | No new recurring hitch or degradation appears. Telemetry shows one admitted complete-wrapper decision per player movement call and zero per-frame log spam. | Not run on current candidate. |

Three cold Proton starts with BaseObjectSwapper present must reach normal
gameplay before this matrix. A recorded failure in any row leaves the artifact
an unaccepted candidate. Static tests, compilation, and telemetry alone cannot
substitute for these observations.

### Rejection tests added from the lateral regression

These are real Proton behavioral tests, not Rust models. Repository policy
prohibits adding or rewriting gameplay tests, and a host process cannot render
FNV's animation graph or exercise its native collision world. Each test is
therefore a deterministic playtest procedure with a visible oracle. A
controlled recording must reproduce the marked failures on the rejected
2026-08-19 artifact; the replacement must pass every row on one unchanged
artifact.

For camera tests, disable Auto Center and do not touch the mouse after placing
the view. Use a distant fixed landmark where possible so ordinary translation
parallax cannot be mistaken for yaw. Record at 60 FPS or higher from five
seconds before input until five seconds after release. Any uncommanded yaw,
instant return toward Actor facing, reversal, oscillation, or failure to settle
is a failure.

| ID | Setup and stimulus | Observable oracle | Rejected-candidate result |
|---|---|---|---|
| `LAT-01` | Flat exterior, holstered, camera held 90 degrees from Actor. Hold A for one second, release for 250 ms, hold D for one second, release for 250 ms. Repeat 30 times without mouse input. | Travel reverses cleanly. Camera world yaw remains fixed. Actor and animation change direction once per edge and settle after release. | **FAIL:** user reports incorrect 90-degree walk presentation. |
| `LAT-02` | Same setup, but perform `A -> A+D -> D -> none`, 250 ms per phase, for 50 cycles. Repeat with the order reversed. | The overlap phase produces no stale motion. Releasing both keys stops directional locomotion and camera motion. The next sole key always owns the correct side. | **FAIL:** user reports severe A/D camera sticking and rapid rotation. This sequence directly stresses the persisted `+0x94` feedback. |
| `LAT-03` | Repeat `LAT-01` and `LAT-02` in a furnished interior beside walls, tables, loose clutter, door frames, and NPCs at 30, 120, and 240 camera units. | Collision may change distance only. It never changes yaw, input ownership, direction family, or settling. | **FAIL:** user reports the lateral camera defect is easier to reproduce in complex geometry. |
| `YAW-01` | Flat exterior negative control, Auto Center off. Choose an arbitrary nonzero camera/body offset, then travel forward, backward, left, and right for 60 seconds each without look input. | Camera world yaw stays at the chosen value for the full run. | **FAIL:** rare reset remains according to the 2026-08-19 report. |
| `YAW-02` | Walk and sprint a fixed route over rocks, holes, slopes, and a mountainside for ten minutes. Alternate 20-second level, steep-up, and steep-down views. Auto Center remains off. | No frame resets, clamps, or eases yaw toward Actor facing. Native collision changes distance only. | **FAIL:** resets are less frequent but still present. |
| `YAW-03` | In both flat and cluttered locations, repeat `LAT-02` while beginning at camera/body offsets of 45, 90, 135, and 180 degrees. | With zero mouse input, each run retains its initial world-view yaw through every input edge and overlap. | **FAIL:** combines both currently reported regressions and catches branch-dependent yaw divergence. |
| `ANIM-90` | At each 90-degree camera/body relation, choose the camera-relative cardinal that moves along Actor visual forward, then the one that moves along Actor visual left. Repeat holstered and weapon-drawn without ADS. | Physical Actor-forward travel uses forward locomotion; physical Actor-left travel uses left locomotion. No diagonal or side family persists after raw Actor yaw aligns. | **FAIL:** current animation family remains wrong at 90 degrees. |
| `OWNER-01` | Repeat `YAW-03`, interrupting separate cycles with POV, menu, VATS, console, furniture, knockdown, and an external-owner token. | Native owner takes control immediately. Atom reacquires only after the established stable interval and restores no pre-owner input or yaw. | Not run on rejected candidate. |
| `PROVIDER-01` | Run `LAT-02`, `YAW-03`, and `ANIM-90` with the intended animation/camera providers, then with each provider independently disabled. | Geometry and direction stay correct in every profile; only authored visual style may differ. | Not run on rejected candidate. |

The flat/cluttered pairs are intentional controls. If both fail identically,
the defect is input/yaw ownership rather than collision. If only cluttered
geometry fails, the next run must capture native rejection counters before any
collision change is proposed. The overlap phase is also essential: ordinary
single-key tests did not expose the future-frame `PlayerMover +0x94` feedback.

### Candidate correction and remaining gate

The rejected artifact already fails the explicit `LAT-02`, `YAW-01..03`, and
`ANIM-90` behavioral oracles above. Repository policy prohibits adding or
rewriting native/gameplay test programs, so these deterministic Proton
scenarios are the acceptance gate. The candidate implementation is:

1. Remove the post-`PlayerMover::Update` low-nibble publication completely.
   `PlayerMover +0x94` returns to exclusive native/chained-owner control. Do
   not replace it with an earlier write.
2. Leave `0x009422D9 -> 0x00894F90` under native/chained-owner control. Its
   current-invocation direction bits already represent the sole cardinal input;
   recomputing them from a pre-update Actor yaw manufactured the diagonals.
3. On a feature-only rejection, publish retained view axes, the last complete
   pre-collision follow contribution, and bounded post-solve motion only when
   the current observation proves the same player, stable third person, and no
   native or registered external view owner. Keep native chase-distance
   collision intact; the final hook owns only independently clipped motion.
4. Retain the state-0 normal horizontal hook. Leave the sitting-only state-4
   branch native instead of broadening Atom ownership from a disproven terrain
   theory.
5. The 2026-08-20 Proton check confirms sole LEFT/RIGHT animation identity but
   still reproduces the camera-position glitch. Preserve this snapshot as a
   rejected partial candidate. The user authorized the next correction from
   static evidence because this failure is random and prohibitively expensive
   to reproduce. Run the existing suite and explicit 32-bit release build, but
   keep the complete Proton matrix and three cold BaseObjectSwapper starts as
   unresolved release gates. Static validation is not behavioral acceptance.

## 2026-08-20 camera-position continuity correction

Status: **implemented from static evidence; runtime unverified**. This change
does not claim that the random Proton symptom is fixed until the existing
behavioral matrix is eventually run.

### Root cause

Atom added bounded gait/landing translation to `var_12C` before native helper
`0x0094A0C0`. The helper normalizes the player-pivot-to-desired vector, queries
collision, and immediately updates persistent chase distance `0x011E0768`.
Even a small procedural offset therefore rotates the long collision segment,
admits a different hit set, and can turn nearby clutter into an immediate
large camera contraction. This is a structural mismatch: motion presentation
was coupled to persistent chase-distance policy.

Two deterministic continuity defects independently produced instantaneous
position changes. A frame over 100 ms was converted to zero elapsed time, and
both follow and motion interpreted zero as an instruction to reset their pose.
A transient missing controller or desired-distance observation also reset
motion. Either transition could remove several world units of motion or the
entire accumulated follow offset for one frame.

### Complete change set

1. Keep axial follow at `0x0094B7D2 -> 0x0094A0C0`, but remove all procedural
   motion from that desired endpoint. Preserve the exact native player pivot,
   mode byte, predecessor chain, collision solve, and distance recovery.
2. Hook final position call `0x0094BB6A -> 0x00440460` independently. Apply
   bounded motion to the already-resolved position and chain the live setter
   predecessor exactly once.
3. Before committing nonzero motion, call native lower query `0x00620BC0` with
   the resolved native position as origin and proposed motion position as the
   mutable destination. Construct its aligned 0x70-byte hit record through
   `0x00621C40`, use collision owner accessor `0x00559450`, and stop half of
   `fCameraCasterSize:HAVOK` before a hit. Fingerprint the lower query and hit
   constructor, not the shared accessor entry; still require its live result
   to be valid. Any pointer, finite-value, contract, or query failure commits
   the untouched native position.
4. Admit gait generation and render rotation before the independent
   final-position capability. A collision/final-position incompatibility must
   not disable render bob, and neither motion capability may disable axial
   follow.
5. Hold finite follow/motion state across zero or non-finite elapsed time,
   clamp only the integration step on a long finite frame, and use real elapsed
   time for follow velocity observation. Reset only for invalid geometry,
   teleports, unsupported controller state, or real ownership transitions.
6. Treat a transient unavailable controller or distance observation as a
   missing sample, not a state transition. Retained scopes publish follow and
   motion only when each capability was active in the last complete sample.
7. Keep motion translation capped, finite, allocation-free, and free of
   hot-path logging. Apply no procedural yaw and make no change to MCM ownership.

Static acceptance requires the focused Atom suite, the supported release build,
unchanged pre-DeferredInit import/TLS footprint, and a clean scoped diff. The
Proton obstruction, clutter, frame-pacing, ownership, and cold-start rows remain
the behavioral release gate.

## 2026-08-24 epoch-flapping correction

Status: **implemented from static evidence and code-trace proof; runtime
unverified**. Travel pops are reduced but not eliminated on installed
candidates; this section documents the remaining mechanism and its fix. No
runtime result is claimed.

### Root cause

The follow solver, zone shaping, retained-scope publication, and post-solve
motion are all continuous. The residual instant position changes come from
ownership-epoch flapping. `OwnershipMachine::advance` releases on the first
frame whose input is ineligible, and `clear_temporal` then discards the follow
solver *and* every retained offset. That frame's camera scope never activates,
so `scoped_follow_offset` returns none and the follow detour chains the native
desired endpoint unchanged: the camera steps instantly by the full live axial
delta (lookahead plus zone residual plus spring deflection, routinely more
than ten units). Reacquisition requires 0.15 seconds of continuous clean
state and re-seeds the solver at zero offset, so each flap is one hard step
followed by a rigid interval and a soft ramp.

Three trigger classes fire during ordinary travel:

1. World-validity gaps: a single frame with a missing mover, process,
   collision owner, active 3D, action frame, or non-finite sampled value.
   Rough terrain produces these routinely; the retained-view scope already
   publishes last-complete output for such frames but only while ownership
   survives, which it did not.
2. Parent-cell swaps at exterior grid borders revoke immediately even though
   the crossing is continuous movement with clear owners.
3. Per-frame flicker of owner predicates (per-mod disabled-control bits,
   non-gameplay action context) releases exactly like real owners.

### Change set

1. `NativeFrame.world_valid` separates capability-input validity from owner
   evidence. A new fixed `WorldGapGuard` holds an owned epoch across invalid
   frames for up to 0.25 seconds of accumulated gameplay time; genuine owners
   short-circuit the guard and release immediately as before. Held frames
   keep publishing through the existing retained-scope machinery.
2. `resolve_cell_observation` adopts a parent-cell swap only under the full
   continuity contract (same player word, stable third person, all owner
   predicates clear, both tokens non-zero); adoption updates the stored token
   via `OwnershipMachine::adopt_cell` without an ownership boundary.
   Loads, player swaps, and owner takeovers revoke exactly as before.
3. Every owned-epoch release now records its class (owner predicate /
   persisted world gap / identity swap) plus the dropped axial distance in
   the requested `[CAMERA_TELEMETRY]` summary, attributing any residual pop.
4. Post-solve motion re-expansion after a collision clip is rate-limited
   (~0.12-second recovery) while clipping stays immediate, so a grazing
   obstruction clearing cannot step the presented position.

Static acceptance: focused third-person unit tests (gap hold/persist matrix,
cell-adoption contract, drop projection, recovery rate), the full Atom suite,
strict Clippy, formatting, and the supported release build. Runtime
acceptance remains the existing behavioral matrix — rough terrain, close
interiors, ownership transitions — plus straight-line sprint across at least
two exterior cell borders with Diagnostics enabled. Pass requires no visible
position step and zero world-gap/identity release counters; VATS, Pip-Boy,
and death handoffs must remain immediate native transitions.

## 2026-12-12 shot punch candidate

Status: offline-qualified candidate; runtime acceptance pending. No hook,
seam, or ownership rule changes.

`third_person/motion.rs` consumes the global player-shot sequence, the latest
effective projectile count, and the equipped weapon's presentation profile
(`camera/weapon_profile.rs`, read through `native::player_weapon_profile`; see
the first-person weapon rig section for field evidence). Each new shot adds a
weapon-scaled impulse to damped pitch and yaw punch springs (16 rad/s at unit
mass, damping 0.65, golden-angle horizontal pattern). The result is added to
the existing render-only rotation, bounded to 0.03 rad, and scaled by
`Camera:fMotionStrength`. It stays active in ADS. It never changes the
translated chase endpoint, so native collision, the reticle ViewCaster, and
projectile convergence are unaffected. The first step of an epoch only seeds
the sequence, so shots from first person or before a reset never punch this
camera.

Tests: the punch is visible while aiming, returns exact zero translation,
settles to exact identity, ignores pre-epoch shots, and never fires for melee
or unarmed profiles.

Runtime acceptance (user-only): with Motion enabled, hip and ADS shots punch
the view up and recover, heavier weapons punch harder, and the reticle and
interaction selection stay aligned.

Aim framing, shoulder swap, and eased recovery were implemented afterwards;
see the next section.

## 2026-12-12 aim framing, shoulder swap, recovery, and hit candidate

Status: offline-qualified candidate; runtime acceptance pending. One new
hook (the player `HandleHealthDamage` vtable slot, shared with first person;
evidence in the first-person design's hit section). No new third-person hook;
the existing follow callsite `0x0094B7D2` carries the new distance work.

Ownership and order. `third_person/aim_framing.rs` owns the temporal state;
`framing.rs` keeps ownership of `fOverShoulderPosX`. `prepare_camera_frame`
advances `FramingDynamics` once per native camera frame when `Enable Framing`
is admitted, and sets `CAMERA_SCOPE_FRAMING_ACTIVE` when the follow hook is
installed. `Follow Camera` is not required: the follow hook is installed
independently of its setting and chains native values when neither follow nor
framing owns the call. The scope publishes the dolly scale and the configured
minimum distance and carries both through the retained-view path, so a
feature-only observation gap keeps the last request.

- Aim dolly. In `follow_detour`, after the follow offset is composed,
  `compose_aim_dolly` shortens the requested endpoint along the exact
  pivot-to-camera ray to `scale * length`, never below `fMinDistance` and never
  longer than the request. `UpdateChaseCamera @0x0094A0C0` then solves the
  shorter segment: its persistent distance `DAT_011e0768` snaps in when the
  request is shorter (`len <= persistent`) and otherwise grows by
  `fChase3rdPersonZUnitsPerSecond` (setting `0x011CD288`, default 300.0) times
  frame time, and its cast clips the result. The dolly therefore cannot move
  the camera into geometry. The scale follows a critically damped spring
  (10 rad/s) toward `1 - Camera:fAimZoom` while `motion_aiming` (physical ADS
  or settled process aim) is true, bounded to `[0.4, 1]`.
- Eased recovery. After the native solve, `ChaseRecovery` presents the native
  distance through a critically damped follower (10 rad/s, exact step). A
  native result at or below the presented distance is adopted the same frame;
  one shorter than the request by more than one unit marks a clip. Only
  re-expansion after a clip is eased, and the presented distance never
  exceeds the native one, so the written point stays on the native cleared
  segment. Zoom and dolly release stay native. The follower resets on a snap
  request (`mode != 0`), when framing does not own the call, on degenerate or
  non-finite geometry, on a pivot jump above 200 units, and at every lifecycle
  reset. The written endpoint does not feed back into the next solve: FNV
  rebuilds the request from the pivot and offsets every frame.
- Shoulder swap. `Camera:iShoulderKey` selects Off, a mouse button (middle,
  X1, X2 by DirectInput button index), or one of Q, X, C, Z, B, G, H by `DIK_*`
  scancode; MCM has no keybind control type, so the list is a fixed choice.
  A rising edge while the action context is Gameplay toggles a process-lifetime
  choice; the first frame after a reset only records the held state. The side
  blends through a critically damped spring (9 rad/s), and `framing.rs` writes
  `side_offset * shoulder` only while the live value still equals Atom's last
  write. `UpdateCamera` applies `fOverShoulderPosX` to the camera and the
  collision pivot together, so native collision covers the shifted camera.
- Hit reaction. `third_person/motion.rs` observes the shared hit mailbox (first
  observation seeds) and adds a directional jolt (13 rad/s, damping 0.5,
  bounded 0.05 rad) to the render-only rotation, scaled by `Camera:fHitMotion`.
  It never changes the translated chase endpoint.

Settings: `Camera:fAimZoom` (`Aim Zoom`, `0..0.6`, default 0.30),
`Camera:iShoulderKey` (`Shoulder Key`, `0..10`, default Off, larger values
rejected), and `Camera:fHitMotion` (`Hit Reaction`, `0..2`, default 1.0).

Costs. All state is fixed-size: atomics and the existing nonblocking runtime
lease. Per frame the work is two spring steps, one vector normalize in the
follow detour, and two atomic loads; nothing allocates, locks, or logs.

Tests: dolly monotonic settle, NaN and excessive zoom bounds, floor and exact-ray
composition, shoulder edges only in gameplay with a pop-free blend and reset
adoption, binding list mapping, recovery never passing native with an eased
start and stop, same-frame re-clip, native growth without a clip, hit jolt
direction and endpoint identity, zero hit gain, and configuration bounds.

Runtime acceptance (user-only), with `Enable Framing` on and `Follow Camera`
both off and on:

- hip-fire and ADS aiming dolly in smoothly and release smoothly, including
  next to walls, in corridors, and under ceilings, with no clipping;
- the shoulder key swaps in the open and against a wall without a pop, and
  presses in menus, the console, or dialogue never swap;
- stepping out of a corner or from under a ceiling eases the camera back out
  with no hard stop and no clipping during the ease;
- hits from each direction jolt the view away from the attacker and recover,
  and the reticle and interaction selection stay aligned;
- cell changes, loads, VATS, Pip-Boy, death, and POV switches show no
  replayed dolly, swap, or recovery motion.
