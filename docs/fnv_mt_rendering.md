# Fallout New Vegas multithreaded rendering contract

Psycho Engine Fixes offers an experimental override for the engine's
multithreaded scene culling (`bMTRendering`). It is off by default. This document
records the native mechanism, the obligations it places on code that hooks the
render frame, the configuration switch, and the static audit of Psycho, OMV
and Atom against it.

Evidence comes from radare2 on the supported `FalloutNV.exe`. Decompiled
source under `.research/fnv_decomp` was used only to locate functions; every
fact below was confirmed against disassembly. Raw call-graph and RTTI
products are not retained.

## Setting and activation

- `bMTRendering:Display` is a `Setting` at `0x011C710C`. Its initializer at
  `0x00F40FC0` passes a default of 0. The constructor `0x0045CF30` registers
  it in the collection returned by `0x0044F560`; that object's RTTI is
  `INISettingCollection` (vtable `0x0101772C`). The launcher never writes
  the key.
- `Renderer_Init` `0x004DA670` copies the value to the runtime flag
  `0x011F94B4` at `0x004DBE59`. A search of executable sections finds no
  other writer. Readers: DrawScene (`0x008733B1`, `0x008741E6`) and the
  `MTRenderingSystem` functions at `0x00BA2D80..0x00BA3722`.
- Startup order: `0x0086B028` reaches `Renderer_Init` through
  `TESMain_InitRenderer` `0x0086D500`; `0x0086B071` then calls
  `Main::InitSceneGraph` `0x0086D590`, whose call at `0x0086D695` reaches
  `BSShaderManager::Initialize` `0x00B57420`. That function calls
  `MTRenderingSystem::CreateThreads` `0x00BA3720` at `0x00B57750`.
- `CreateThreads` creates one worker, "Rendering Task Thread 2", when the flag
  is set. Its entry is `MTRenderingSystem::TaskThreadCallback` `0x00BA3190`.
  The hardware-thread hint (`iRenderingThread2HWThread:General`, default 1)
  is passed to `0x00AA6550`, which is an empty stub on PC (`ret 4`). The
  thread is created at normal priority.

**Psycho activation.** `[performance].mt_rendering` defaults to false in the
core, the shipped TOML and the in-game dashboard. Existing explicit values
remain in effect. Changes apply on the next launch. When enabled,
`psycho-engine-fixes/src/mods/perf/mt_rendering/mod.rs`
replaces `mov dl,[eax]; mov [0x011F94B4],dl` at `0x004DBE57` with
`mov byte [0x011F94B4],1; nop`. The patch is applied at the pre-CRT barrier,
which precedes `Renderer_Init`, so an INI value of 0 is overridden. When the
setting is false, the entire MT transaction and its optional list/pass patches
are skipped; the game's `bMTRendering` INI value remains in force and startup
logs `[MT_RENDERING] Disabled by config; the INI bMTRendering value remains`.
A signature mismatch or failed transaction leaves the INI value in force. The
setting object itself is unchanged, so console `GetINISetting` still reports
the INI value.

## Worker protocol

`MTRenderingSystem` is the static at `0x01200088`; `0x004EA970` returns it.

| Function | Address | ABI | Effect while the flag is set |
| --- | --- | --- | --- |
| `AddAccumTask` | `0x00BA3390` | thiscall, 9 args | Stores the task in slot `stage`. The compound frustum is copied (`0x00C477F0`) so that the worker owns its active-plane state. When the flag is clear, the task is culled immediately on the caller. |
| `SetThreadStage` | `0x00BA30F0` | thiscall(system, thread, stage), `ret 8` | Releases one token on semaphore `thread`. The stage argument is not used. The main thread signals with `thread` 0. |
| `WaitOnThreadStage` | `0x00BA3130` | thiscall(system, thread, stage), `ret 8` | Acquires from semaphore `thread` until its consumed count reaches `stage`. The worker waits with `thread` 0 (`0x00BA31D7`); the main thread waits on completions with `thread` 1. |
| `StartThreads` | `0x00BA2F30` | thiscall | Resets both counters and releases the worker. |
| `WaitForThreads` | `0x00BA2FA0` | thiscall | Waits for the worker to finish its stage loop. |

The worker runs stages 1 through 23 (slots `0x012000F0` to `0x012003D0` in
`0x20` steps). For each stage `i` it waits until it has consumed `i` tokens,
culls the task in slot `i` if one is present, clears the slot, and then
releases one completion (`0x00BA3355`). Signals are counted rather than
labelled, and both semaphores keep their counts across brackets; only the
consumed counters are reset by `StartThreads`. Each frame bracket must
therefore issue exactly one signal per stage, in order:

- A missing signal blocks the worker, and the bracket's final wait, or the
  next main-thread wait, never returns.
- An extra signal starts the next bracket's worker one stage early. It then
  culls each slot before or while the main thread writes it, and it
  accumulates into lists that the main thread is rendering. The surplus
  persists for the rest of the session.

`Main::Swap` `0x0086FF70` calls `StartThreads` unconditionally (`0x00870063`)
and `WaitForThreads` unconditionally (`0x00870426`). Before the final wait it
pads the stages through `0x17` (`0x008702D8`/`0x008702EA`). The loading
menu, the menu background and save screenshots each have their own bracket.
Outside these brackets the worker is idle, including during `Main::OnIdle`
gameplay updates and `TES::UpdateMultiBoundVisibility`.

### Stage map

| Stages | Producer (signal) | Consumer (wait) | Worker work |
| --- | --- | --- | --- |
| up to `0x10` | `TESWaterSystem::MTSetup*` (`0x004EA830`, `0x004EAF30`, `0x004EB1EE`, `0x004EC784`); padding with immediate waits in `DrawWorld_UpdateWater` (`0x00872908`) | `MTRender*` water functions; padding waits | Water reflection and depth scenes |
| `0x11`-`0x14` | `ShadowSceneLight::MTSetupFrustumDepthMap` (`0x00B9E74A`); padding `0x0087196C`; shadowless branch `0x008719B4` (signal and wait) | `MTRenderFrustumDepthMap` (`0x00B9F7C2`) | Shadow-map casters |
| `0x15` | DrawScene `0x00874047` | DrawScene `0x00874105` | Half of the exterior scene, culled in parallel with the main thread's half |
| `0x16` | `DrawWorld_MTSetup1stPerson` `0x008750AC` | `MTRender1stPerson` `0x00875188`; standard route also `0x00870F5E` | First-person scene |
| `0x17` | `InterfaceManager::Accumulate` `0x00713FA7`; screenshot and menu paths | `DrawInterface_Screen`; `Main::Swap` padding | Interface 3D |

All shadow branches in the native prefix `0x00871290` issue exactly stages
`0x11`-`0x14` and then call the tail `0x00871A50`.

DrawScene's partition for stage `0x15` is recorded in
`docs/fnv_runtime_occlusion_plane_implementation_plan.md` section 17. The
worker list and the main list are disjoint. Both cull with the ShadowSceneNode
compound frustum, so occlusion planes reject statics in MT mode. Psycho moves
terrain to the common list, which keeps the single-threaded predicate (see
"Terrain culling"). Both
accumulate into one `BSShaderAccumulator`. The accumulator separates them by
the batch-renderer index in TLS `+0x2BC`: the worker uses the task value, and
DrawScene sets 0 (`0x0087405B`). Accumulator admission holds the
accumulator's `+0x200` critical section.

### World accumulator batch renderers

The stage-`0x15` task passes batch index 1 (`0x00873FFA`). Every other
producer passes 0: water, shadow maps (`0x00B9E6B3`), first person
(`0x00875061`) and interface (`0x00713F68`). The worker copies the index into
TLS `+0x2BC` (`0x00BA31FC`), and registration reads
`accumulator[+0x174 + 4 * index]` without a bounds check (`0x00B642F3`
through `0x00B64389`).

The accumulator is the world accumulator `Main+0x88`. Its only constructor
call is in the `Main` constructor at `0x0086C2BA`. Teardown at `0x0086CC73`
is the only other writer, and it stores null. All 20 calls to the
`BSShaderAccumulator` constructor `0x00B660D0` pass a count of 1. The
constructor creates batch renderer 1 (`+0x178`) only when the count
(`+0x18C`) is 2 (`0x00B6634A`). Nothing else constructs a batch renderer into
an accumulator: `0x00B9A5B0` has one other caller, `0x00B9AC39`, and it
stores into its own object.

With the flag forced alone, the first frame that takes the partition
therefore faults on the worker. The fault is at `0x00B642FA`,
`mov ebp,[ecx]` with `ecx = 0`. The owner's crash log shows exactly this:
"Rendering Task Thread 2" right after loading a save, with
`BSCullingProcess` and the cell's geometry on the stack.

The two-renderer path is native in the PC binary:

- `0x00B650F0` and `0x00B65155` branch on a count of 2.
- `RenderBatches` `0x00B63770` merges every renderer by pass and bucket.
- Clearing and sorting loops are bounded by `+0x18C`.
- Modulo-indexed dispatch is at `0x00B630A7`, `0x00B6352A` and
  `0x00B640B4`.

Psycho therefore patches `push 1` to `push 2` at `0x0086C2B3`, in the same
transaction as the flag patch. If either signature fails, neither patch is
applied.

### DrawScene list cleanup

The [x86 disassembly](../analysis/radare2/output/perf/mt_scene_lists_20261215.txt)
is from FalloutNV.exe 1.4.0.525, image base `0x00400000`, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
See also `fallout/misc/main.cpp` in the decompilation at lines 11506-11545
and 11718-11734.

DrawScene builds two stack lists before dispatch. The exterior loop partitions
by section index parity, so the two lists can differ in size. The worker
receives `[ebp-0x58]` through `0x00874037`. The main thread processes
`[ebp-0x44]` and the common list. After the stage 21 wait at `0x00874105`,
the caller clears the first two lists at `0x0087410D` and `0x00874115`.
These are the only replaced calls. Both pass the list in ECX with no stack
arguments or return value. The common list and all submission paths stay native.

```text
Native   wait -> per node [clear item -> lock -> push -> unlock] -> clear header
Psycho   wait -> reverse and clear nodes -> lock -> splice -> unlock -> clear header
```

The header holds head, tail and count at offsets 0, 4 and 8. Each node holds
next, previous and a borrowed scene pointer at the same offsets. Native
`0x004ED900 -> 0x004A49E0 -> 0x0045CEE0` clears the item and previous link
and prepends the node to `0x011C5F58`. Pool pop at `0x0043A010` uses the
same lock at `0x011C5F80` (thiscall enter `0x0040FBF0` with argument zero,
leave `0x0040FBA0`). Reversal preserves the native reuse order within each
list. Other threads see the whole batch at publication and cannot reuse a
partial prefix during cleanup. Traversal remains linear and outside the lock.
Each nonempty list needs one lock pair. Empty lists need none.

`scene_lists.rs` installs both calls in a separate pre-CRT transaction.
A mismatch leaves MT enabled with native cleanup. The signature includes
both rel32 calls, so an earlier callsite detour of either clear is never
bypassed. The detour checks the three bypassed bodies
before mutating a list and delegates to the original entry if a later
installation changed any of them. The offline native fixture exercises pop,
append, cleanup, reuse and fallback. The owner accepted the cleanup change
after playtesting. The in-game frame-time gain remains unquantified.

### DrawScene list appends

Every DrawScene append goes through `AddTail` `0x004ED8C0`. That includes the
exterior cell loop's per-leaf appends (one per reference in every loaded
cell), the LODRoot children and the interior roots. `AddTail` pops a node
through `0x0049FA80` -> `0x0043A010`, which takes and releases the pool lock
`0x011C5F80`, and links it with `0x00559A70`. All of this runs before the
stage-21 signal, so the worker waits for it.

```text
Native   per leaf: lock -> pop (grow if empty) -> unlock -> link
Psycho   per 32 leaves: lock -> detach up to 32 (grow if empty) -> unlock
         per leaf: take from the thread's stash -> link
```

`scene_appends.rs` hooks the 24 direct `AddTail` calls in DrawScene,
including the two inside the terrain-routing windows (`0x00873719`,
`0x008734BD`). Each site's original call target must be `0x004ED8C0`, and a
diverted site is skipped. The hook links nodes exactly as `AddTail` does:
the item comes from the caller's pointer, `next` is null, `prev` is the old
tail, then the old tail's `next` (or the head) is set, the tail is set and
the count increments. A thread's stash holds nodes that were detached from
the free head under the native lock, using the native grow under that lock
when the pool is empty. It is owned through a thread-id slot (four slots).
Stashed nodes are private to that thread. At most 32 per slot stay off the
free list between frames, and other users grow the pool as before. A thread
without a slot uses the original call. Before each refill the `AddTail`,
node-allocation, pop and link bodies are compared with the supported
image. Any change sends appends through the original chain. The lock
functions are always the engine's own, so another plugin's lock tweaks
still apply. No NVTF or lStewieAl's Tweaks source writes at these sites.

`terrain_route::is_live` ignores the two window call operands, which the
append hook owns. The append transaction is independent of the MT
transaction, and a failure keeps native appends.

Offline evidence (`scene_appends_tests.rs`, `terrain_route_tests.rs`):

- Lists built by native `AddTail` and by the hook for 0, 1, 31, 32, 33 and
  200 items have identical items, order, links, tail and count. Every node
  comes from the native pool, and after native release no node is lost.
  The native lock is entered once per refill of up to 32 nodes.
- A hook inside `AddTail` routes every append through the original chain.
- The shipped terrain windows route every case identically with the hook
  installed on their calls.
- Median append cost under Wine on the development machine: native
  20.2 ns, Psycho 4.8 ns. This is a microbenchmark of the shipped code, not
  a frame-time claim.

### Batch renderer pass queues

After the MT transaction succeeds, Psycho Engine Fixes attempts two
independent optimizations during the same pre-CRT window. Neither needs a
new worker, frame callback, cache or setting. Startup adds signature
checks, up to seven static call hook slots, a fixed code patch and two
log results. The offline comparison found no change to imports, delayed
imports, exports, TLS or its callbacks. Concurrent unrelated changes
prevent attributing the whole static data delta to this feature.
The
[queue disassembly](../analysis/radare2/output/perf/fnv_batch_queues_20261215.txt)
and [registration and drain paths](../analysis/radare2/output/perf/fnv_density_dispatch_20261215.txt)
use the same supported image as DrawScene above.

```text
Vanilla  register -> virtual hash -> virtual equality per entry -> native queue
Psycho   register -> verify provider -> unsigned remainder and key scan -> native queue

Vanilla  reset -> enter -> [enter -> prepend -> leave] per spare -> leave -> detach
Psycho   reset -> enter -> reverse onto old head -> publish once -> leave -> detach
```

**Pass map.** Constructor `0x00B9A5B0` sets a 37-bucket map at
`renderer + 0x0C` with vtable `0x0106CF68`. The map holds the bucket count at +4,
bucket array at +8 and entry count at +0x0C. Nodes hold next, key and
group index at 0, 4 and 8. The index selects a 0x68-byte group in the
array at renderer +8. Registration `0x00B99C90` reads the 16-bit category
or uses a nonzero 32-bit override. The x86 thiscall lookup receives the
map in ECX, key and output pointer on the stack and returns AL with RET 8.
It returns the first match and leaves the output untouched on a miss.

`pass_map.rs` selects original calls to `0x00853130` at `0x00B99D87`,
`0x00B99968`, `0x00B99EAD`, `0x00B9A0BA`, `0x00B9A0EE`, `0x00B9A13F`
and `0x00B9A3DC`. It skips diverted sites and installs the remaining
calls as a transaction. The hot path checks the live table, callbacks
and complete lookup, hash (`0x006C6A60`) and equality (`0x006B81D0`)
bodies with SSE2. A mismatch or zero bucket count delegates to the
original entry. Each caller uses its own current map synchronously.
No entry survives the call in Psycho. Lookup still scales with the
searched chain. Native code owns insertion, list order, draws and teardown.

**Spare nodes.** Group reset `0x00B99A50` visits five 0x14-byte lists.
It calls `0x00B63E90` at `0x00B99A68` before making active nodes available
for reuse. Other callers include `0x00B99C4C` during renderer cleanup.
This shared thiscall helper takes the list in ECX. For a nonempty spare
chain at +0x0C it already holds `0x011C5F80` across the loop. Recursive
entry through `0x0040FBF0` queries the thread ID and increments the
owner's depth. The inner decrement cancels that increment for every node.

`pass_pool.rs` verifies the full helper, lock and thread ID wrapper at
installation. A mismatch leaves the helper unchanged. It replaces only
`0x00B63EB0..0x00B63EE5` in place for the session. EDI holds the first
spare, EBX is zero and ESI is saved. The loop clears previous links,
keeps borrowed payloads, and prepends in native order to `0x011C5F58`.
It restores EAX to one for the outer decrement. The existing exit clears
the spare head and terminates the active tail at list +8. The lock still
covers the entire linear walk, including when the caller owns it already.
No lock, allocator or thread ID function is patched.

See [offline comparison and runtime checks](fnv_location_performance_static_audit.md#batch-queue-measurements).

### Engine spin lock: rejected in-place replacement

Every list-node pop (`0x0043A010`) and return (`0x0045CEE0`) takes the pool
lock `0x011C5F80` through `BSSpinLock` enter `0x0040FBF0` and leave
`0x0040FBA0` (213 and 129 direct call sites; no other entry, no absolute
reference). A free-lock enter calls `GetCurrentThreadId` and
`InterlockedCompareExchange` through two wrappers
([disassembly](../analysis/radare2/output/engine_spin_lock_20261220.txt)).
An exact inline replacement of both bodies halved the offline cost of a
native pool pop and release (38 to 20 ns) and kept every lock transition.

It froze the game on the first loading slide and must not be retried in this
form. NVSE plugins load after Psycho's pre-CRT installation and patch
instructions inside these native bodies:

- NVTF `bAddPauseToSpinLocks = 1` (`ThreadingTweaks.cpp`, `AddPauseToSpinLocks`)
  writes `call IntrinsicSleepHook` at `0x0040FC57` and `0x0040FC63`, the two
  native `Sleep` wrapper call sites. In the replacement, `0x0040FC57` was the
  `pop ebx; ret 4` ending the contended path. The first contended acquisition
  then called NVTF's hook with the saved EBX as the millisecond count and slept
  indefinitely while holding the lock. Every other thread yielded on the lock.
- lStewieAl's Tweaks rewrites the leave body at `0x0040FBA0` when its first
  dword is native, and lists `0x0040FBA7` and `0x0040FC6D` among the call
  sites that NVAC rewrites.

A body rewrite therefore depends on which plugins are loaded, which Psycho
does not detect. Redirecting the 342 call sites instead would bypass NVTF's
own spin-lock tuning without its consent. Psycho keeps the native lock bodies
and only removes lock round trips inside its own owned windows (`pass_pool`,
`scene_lists`). The same rule applies to any other widely patched engine
primitive: do not replace instructions that another plugin may patch at their
native addresses.

## Native signalling defects

The PC build does not keep the signal count exact. These paths are harmless
while the flag is clear, because every protocol function then returns at
once:

| Path | Evidence | Effect with MT on |
| --- | --- | --- |
| `Main::Swap` with no player scene node and no blocking menu | `0x00870290` calls `PlayerCharacter` vtable `+0x1D0` (`0x00950B60`, first- or third-person node); null jumps from `0x00870294` to `0x008703F1`, skipping `DrawWorld` and the padding loop | Only stage `0x17` is signalled; `WaitForThreads` `0x00870426` never returns |
| `DrawInterface_Screen` with `bUseImageSpaceMenuFX:InterfaceFX` (`0x011D8BA0`) or `bUsePipboyMode:Pipboy` (`0x011DB2CC`) clear | Only the branch for both set signals `0x17` when the interface was not accumulated (`0x007136CA`) | Stage `0x17` is never signalled in menus and the Pip-Boy |
| Stale interface flag | `InterfaceManager+0x148` is set by `Accumulate` (`0x00713F0C`) and cleared only by the interface render at the end of `Main::Swap` (`0x0070292F`); screenshots accumulate without that render | The next loading-menu bracket waits on `0x17` without signalling it (`0x0071353A`) |
| Save screenshot | `DrawWorld_ImageSpace` may accumulate and signal the interface (`0x0087607C`, `0x00713FA7`); the screenshot then signals `0x17` again (`0x008791B5`) | One surplus token |
| Interface rendered outside a bracket | Modal message pump `0x00704114`; `StartMenu::ChooseExitGame` `0x007D0C33` | One surplus token per render |

## Stage ledger

`psycho-engine-fixes/src/mods/perf/mt_rendering/stage_ledger.rs` hooks
`StartThreads`, `SetThreadStage`, `WaitOnThreadStage` and `WaitForThreads`.
It is installed in the same transaction as the flag patch, so the flag is
never forced without it. The ledger counts the tokens issued in the open
bracket:

- A main signal for stage `s` releases the tokens still missing through `s`.
  A duplicate signal, or one outside a bracket, releases none.
- A main wait for stage `s` first releases the tokens through `s`, because no
  producer can signal while its own thread blocks. Outside a bracket it
  returns at once, because the worker runs only inside brackets.
- `WaitForThreads` releases the remaining tokens, waits natively, and then
  consumes the completions that nobody waited for.

Every bracket therefore ends with both semaphores at zero. Native producers
signal stages in increasing order, so for them the ledger reproduces the
native token sequence. A slot is released to the worker only after its
producer signalled it, or after a later stage was requested. Worker waits
pass through unchanged.

`Main::Swap`, `RenderMenuBackground` and `LoadingMenu::ShowChanges` hold the
renderer lock (`0x004A0370`, `renderer+0x80`) across their brackets. Swap
holds it from `0x0086FF94` to `0x00870594`. One bracket is therefore open at
a time, as the shared semaphores already require.

## Obligations for render hooks

1. **Signal what you bypass.** A hook that bypasses native code containing
   `SetThreadStage` should issue the same signals itself. The ledger keeps
   the count exact either way, but without the signal the worker starts that
   stage only at the next wait. A hook that chains its predecessor already
   satisfies this.
2. **Do not mutate culling inputs inside a stage window.** Between a stage's
   signal and its wait, the worker reads that stage's camera, scene graph,
   transforms and bounds. When MT is off, the same culling ran synchronously
   inside `AddAccumTask`. A hook that writes those inputs inside the window
   must first wait for the stage. Waiting is deadlock-free only where the
   native code already waits on that stage, with no signal in between.
3. **Keep culling-path hooks reentrant.** Code reachable from `AccumulateScene`
   `0x00B6BEE0`, `AccumulateSceneList` `0x00B6BFC0`, `NiAVObject::Cull`
   `0x00A59E00`, the culler and accumulator virtuals, or any `OnVisible`
   override (`NiAVObject` vtable slot `0xD4`) runs on both threads at the same
   time.

## Audit

| Component | Finding | Resolution |
| --- | --- | --- |
| OMV native-shadow replacement (`omv/src/world/fnv_local_lights`) | `ReplacementThenTail` and `TailOnly` called the tail `0x00871A50` directly, skipping stages `0x11`-`0x14`. | Before the tail, the bypass issues the shadowless-branch sequence (signal, then wait, for `0x11`-`0x14`). Replacement is admitted only while the getter bytes and the signal and wait bodies match. The bodies are checked past their first instruction, `cmp byte [0x011F94B4], 0` (7 bytes), which the ledger's hooks own. |
| Atom first-person pose (`atom/src/camera`) | It wraps `MTRender1stPerson` at `0x0087093D`, `0x00870B21` and `0x00870F74`. It writes the first-person camera and the viewmodel world transforms before calling the predecessor. On the special and wireframe routes, the worker can still be culling stage `0x16` from those objects. | Before posing, Atom waits on stage `0x16`. `0x00875110` waits on the same stage at `0x00875188` with no branch or signal before it, and the standard route already waits at `0x00870F5E`. |
| Atom world-route pose | It wraps the whole route at `0x0087074B`/`0x0087075E`. At route entry no stage is outstanding; at exit, stages up to `0x16` have been waited. | None needed. |
| OMV world, water, image-space, depth, PBR, sky, grass and geometry hooks | They run on the main thread at draw, bind or route boundaries, and chain their predecessors. Around its predecessor, the water hook publishes only OMV state. The local-shadow slot hook calls its predecessor, which contains the slot's wait, before reading. | None needed. |
| Psycho culling-path hooks (fade linked-owner guard, accumulator admission, multibound code patches, lighting candidates) | Their shared statics are atomics, `OnceLock`s and hook containers fixed at startup; per-call state is on the stack. Accumulator admission runs inside the native lock. | None needed. |
| Psycho occlusion planes | Injection and maintenance run from the core `WorldFrame` event in `Main::PostSwapProcess` (`docs/core_engine_lifecycle.md`), after `Main::Swap` returns and outside the frame bracket. | None needed. The single-threaded parity bridge (section 17, C1) is removed, because its path is unreachable once MT is forced. |
| World accumulator | PC builds it with one batch renderer, and stage `0x15` registers into renderer 1. | Built with two renderers whenever MT is forced; see "World accumulator batch renderers". |
| Native signalling | Missing, duplicate and out-of-bracket stage signals (see "Native signalling defects"). | Stage ledger. |
| Terrain in DrawScene | MT culls land quadrants and `LandLOD` against the occlusion frustum, partly on the worker; MT off does neither. Holes reported only with MT on. | Terrain routed to the common list (see "Terrain culling"). |
| Allocator | Engine threads already allocate concurrently. Scrap-heap identities are per thread, and gheap serializes each pool. | None needed. |

### Reachability check

A whole-executable radare2 call graph was built with every annotated
function and every vtable slot as a seed. Its roots were:

- the worker callback `0x00BA3190`, `AccumulateScene` and
  `AccumulateSceneList`, and `NiAVObject::Cull`;
- the `BSCullingProcess` slots that culling invokes: `+0x44` `Process`
  `0x00C4EE90`, `+0x48` `0x00C4F070` and `+0x4C` `Append` `0x00C4F1D0`;
- slot `+0xD4` (`OnVisible`) of every `NiAVObject` descendant;
- slot `+0x98` (registration) of every `NiAccumulator` descendant.

Classes were recovered from MSVC RTTI and from Gamebryo `NiRTTI`
initializers (`call 0x00A7B610`). `BSFadeNode` (vtable `0x010A8F90`) and
`BSShaderAccumulator` (vtable `0x010ADFF8`) carry only `NiRTTI`. The engine
allocator entries were treated as leaves, because their out-of-memory
handler `0x00866A90` would otherwise pull in the whole game, and Psycho
replaces that path.

The direct-call closure from these roots reaches 290 functions. The only
Psycho hook or patch sites inside it are:

- the multibound loop patches in `BSCompoundFrustum`;
- the fade linked-owner guard callsite `0x00B4E772` in
  `BSFadeNode::OnVisible`;
- the scrap-heap thread lookup.

No OMV or Atom hook site is reachable. Virtual calls below the first level,
such as multibound shapes and shader properties, are not expanded. That is
why accumulator admission and the multibound frustum predicates, which are
known culling-path hooks, are absent from the closure. Those modules were
reviewed individually; the audit table records the result.

### Terrain culling

**Report.** Users reported terrain holes with MT rendering: missing ground
with rocks and other statics still drawn, most visible in Point Lookout. A
user later confirmed the holes disappear with `[performance].mt_rendering =
false`. No save, position or log accompanied either report.

**What MT changes for terrain.** Near terrain is the four `BSMultiBoundNode`
quadrants under cell slot 2 (`TESObjectCELL::GetLandNode` `0x0045C9A0` ->
`GetCellChildAt(2)` `0x00456FC0`). Far terrain is `LandLOD`, child 0 of
`LODRoot` (SSN child 2): `InitSceneGraph` attaches `LandLOD`, `DistantRefLOD`
and `WaterLOD` in that order (`0x0086DC72`, `0x0086DD50`, `0x0086DE2B`).

- With MT off, DrawScene culls the world root with the caller's culler, whose
  `+0xC0` stays null. Terrain is tested against the draw-time camera frustum
  and the multibound state set in `Main_OnIdle` (path A).
- With MT on, the exterior cell loop appends every slot leaf, land quadrants
  included, to the worker list (odd cell index) or the main list (even), and
  `LandLOD` to the worker list. Both lists are culled against SSN `+0x138`
  (`0x00874670` returns it unconditionally; task copy `0x00874026`, main
  culler `0x008740BA`). That compound frustum's root is the view frustum
  captured in `Main_OnIdle` (`0x00C47980` from `0x00B5F170`, reached from
  `0x0045B070`), and its records are every admitted authored and runtime
  occlusion plane. Every terrain node and leaf is tested against them
  (`0x00C491A0`). Odd-cell terrain is also culled on the worker, concurrently
  with the main thread.

The single-threaded predicate never applies occluders to terrain leaves and
never culls LOD terrain against occluders. Static research did not single out
one input that produces the holes: a non-conservative plane, the `Main_OnIdle`
view-frustum root, or a worker-side interaction would each show only in the
MT path. All three are confined to the lists that the fix moves terrain out
of.

Checked and excluded:

- The multibound loop patches (`multibound/loop_bookkeeping.rs`) run on
  every MT node. The shared-plane shortcut skips only a test of the identical
  first plane, active in the next record, against the same sphere, so it
  reproduces the native result. The native comparison harness passes. Mask
  snapshots are claimed with a compare-and-swap, so concurrent threads never
  share a slot.
- The shape program `0x00C493A0` has no caller in the executable.
- `BSMultiBoundNode::OnVisible` `0x00C46F60` tests the multibound shape
  against the culler's camera frustum (`+0x2C`) in both modes.
- Every direct read of batch renderer 0 (`+0x174`) in the accumulator either
  loops over the renderer count or adds renderer 1 when the count is 2. OMV
  does not read the renderer array.
- The camera is updated before `Main_OnIdle` builds the frustum
  (`SetCameraFOV`, then `0x00B5AC90` and `0x0045B070`).

**Fix.** `mt_rendering/terrain_route.rs` routes terrain into DrawScene's common
list (`[ebp-0x38]`). The main thread accumulates that list after clearing the
culler's `+0xC0` (`0x008740D6..0x008740F7`):

```text
Native  cell leaf -> i odd ? task : main          LandLOD -> task
Psycho  cell leaf -> j == 2 ? common : (i odd ? task : main)
                                                   LandLOD -> common
```

The cell window `0x008736F3..0x0087372A` keeps the native append and
continuation. The LOD site changes only the list displacement at
`0x008734BA`. Context signatures cover the LOD fetch (`0x00873494`), the whole
exterior loop up to the window (`0x00873546`), the continuation
(`0x0087372A`) and the common-list accumulation (`0x008740D6`). The routing
belongs to the MT transaction, so the flag is never forced without it.

Terrain is then culled on the main thread with the camera frustum, the
multibound state and no compound frustum, as with MT off. Statics, actors,
distant objects and water keep the parallel partition and occlusion-plane
culling. Interiors use a separate partition and are unchanged.

**Cost.** One compare per cell leaf. No call, lock or allocation. The worker
no longer culls odd-cell land quadrants and the LOD terrain tree. The main
thread culls them while the worker culls its statics.

**Test.** `terrain_leaves_take_the_single_threaded_list` maps the supported
executable, runs both actual windows from a synthetic DrawScene frame with the
native pointer list and node pool, and reads which list received the leaf. On
the unchanged bytes, land goes to the worker or main list by cell parity, and
`LandLOD` goes to the worker. With the patches, slot 2 and `LandLOD` go to the
common list and every other slot keeps the native parity.

Evidence: [disassembly](../analysis/radare2/output/mt_terrain_route_20261220.txt).
The earlier pool-growth evidence for the reporter's memory-pool claim is in
[the pass-pool disassembly](../analysis/radare2/output/mt_pass_pool_growth_20261219.txt).
The 12-byte node pool at `0x011C5F58` has no capacity limit and only grows.

## Unknowns and acceptance

- The reason the PC build ships with the default 0 is not recorded anywhere
  in the executable.
- Other plugins' hooks inside a stage window are outside this audit. Psycho
  adds no compatibility path for them. Plugins that render through native
  functions get the same exact signalling as native callers.
- The save screenshot bracket takes no renderer lock. Nothing proves that it
  cannot overlap a loading-menu bracket on the loading thread.
- The periodic hitches seen in the first MT playtest have no proven cause.
  Surplus tokens, which the ledger removes, make the worker cull while the
  main thread renders, but no evidence ties them to the hitches.
- The performance gain has not been measured. The worker takes one partition
  of exterior culling, all shadow-map culling, and the water, first-person and
  interface culling.

The owner approved the playtest for the default-off MT rendering override.
The following checks cover both settings for future regression testing.

- Cold start to gameplay with the default configuration. The log shows
  `[MT_RENDERING] Disabled by config; the INI bMTRendering value remains`, and
  the game takes its single-threaded render path when `bMTRendering=0`.
  With `[performance].mt_rendering = true`, restart and check for
  `[MT_RENDERING] Multithreaded scene culling enabled`.
- Load a save directly into a cell (exterior, and an interior with rooms) and
  play. Expected: no crash on "Rendering Task Thread 2", and no missing or
  duplicated objects in the parallel half of the scene.
- Point Lookout and other rocky exteriors with MT on: walk, turn quickly and
  stand next to large rocks and cliffs. Expected: no terrain holes, near or
  distant, and FPS no lower than the previous build.
- Exteriors, interiors, water, VATS, menus with a world background, the
  Pip-Boy, save screenshots and loading screens: no hang, no missing objects
  and no flicker.
- Quicksave in gameplay, then open the Pip-Boy, including in power armor
  with interface mods such as a holo Pip-Boy panel. Expected: no freeze, and
  the Pip-Boy and HUD render completely.
- Set `bUsePipboyMode=0` under `[Pipboy]` and open the Pip-Boy. Expected: no
  freeze.
- DrawScene list appends: the log shows `[MT_RENDERING] Batched node pool for
  24 scene-list appends`. Play exteriors and interiors, load saves and fast
  travel. Expected: no missing or duplicated objects, no hang or crash.
- OMV native shadows enabled and disabled per location, and Atom third person.
- FPS at fixed exterior spots, compared with `[performance].mt_rendering =
  false` or a build that lacks this patch.
