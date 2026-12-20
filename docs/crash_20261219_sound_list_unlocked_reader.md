# 2026-12-19 sound-list unlocked-reader crash containment

Status: unreleased candidate. Offline-qualified. Runtime acceptance is pending
the owner's playtest.

## Report and evidence

- Crash Logger: owner report of 2026-12-19 16:56, TTW Capital Wasteland,
  1:31 playtime, player follower Charon.
- Core log: `psycho-engine-fixes-latest.log` from the same session. It has
  no entries related to the fault.
- Reproduction: game-only, and intermittent by nature (a data race).
- Authorization: the owner asked for a Psycho-side workaround after reviewing
  the root cause, explicitly overriding the default rule against
  compatibility paths for another mod. The fix stays mod-agnostic: it detects
  and patches no plugin.
- Raw evidence:
  [`fnv_sound_list_retirement_20261219.txt`](../analysis/radare2/output/fnv_sound_list_retirement_20261219.txt).

## Executable identity

FalloutNV.exe 1.4.0.525, PE32 x86, image base `0x00400000`, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
radare2 analysis with relocations applied. The reader's plugin binary was
inspected read-only.

## Fault

`EXCEPTION_ACCESS_VIOLATION` on the main thread, under xNVSE's main-loop hook.
The faulting instruction is `cmp [ebx+0x134], ecx` in a script command's
playing-sounds iterator (`IsSoundPlaying`, called from a footstep script). The
iterator walks `BSAudioManager::SoundList`
(`0x011F6F44`: hash size `0x011F6F48`, buckets `0x011F6F4C`). It takes no
lock.

- Proven: `edi = 0x14433B28` was the list item being visited. Its value field
  held `ebx = 0xF516FB5C`, and the read at `ebx+0x134` faulted. A live
  `BSWin32GameSound` comes from `MemoryManager::Allocate(0x230)`
  (`0x00AEA5F2`), which returns an aligned address. `0x...B5C` is not
  aligned, so the item no longer belonged to `SoundList`.
- Proven: `bMultiThreadAudio=1` in the profile's `falloutcustom.ini`, so the
  sound update runs on the `LibAudioUpdate` thread.

## Root cause

`SoundList` is owned by the audio update. Both of its execution paths hold the
manager's processing critical section (`+0xF4`):

- `0x00ADDC00`, on the worker thread, uses `TryEnterCriticalSection`;
- `BSAudioManager::Update` (`0x00ADA1D0`) runs the same work inline when the
  audio is not multithreaded.

`0x00ADDDD0` finishes a sound in this order:

1. `RemoveAt` (`0x00A1E240`) unlinks the item, then calls `ClearValue`
   (`+0x10`) and `DeleteItem` (`+0x18`, `0x00A0D7C0`).
2. `DeleteItem` stores 0 in the value. It then calls
   `NiTPointerAllocator::Deallocate` (`0x0045CEE0`), which stores 0 in the key
   and the shared pool's free-list head (`0x011C5F58`, lock `0x011C5F80`) in
   the item's `next`.
3. `0x00ADE679` deletes the sound through the scalar deleting destructor
   (`0x00AF1CC0`). That destructor runs `~BSWin32GameSound` and then
   `MemoryManager::Free` (`0x00AA4060`).

A reader still on the removed item therefore follows the pool free list into
items that other maps have reallocated. It then dereferences their values as
sounds. A reader that loaded the value just before the clear reads a released
sound. The pool is shared by every `NiTPointerAllocator` map on every thread,
so reuse is immediate and the race window is wider than a single instruction.
The heap replacer is not involved: pool items are carved from the pool's own
blocks.

Engine-owned code never reads `SoundList` without the lock. The fault is a
third-party unsynchronized read. The correct upstream fix is for that reader
to hold the processing critical section while it walks the map.

## Scope and non-goals

- Contained: memory reuse under any main-thread reader that walks `SoundList`
  without the lock and finishes within one main-loop frame.
- Not changed: destruction timing, the destructor's thread and lock, list
  membership, play/stop semantics, cache behavior, and the native lock
  discipline.
- Not contained: a reader that keeps a sound pointer across frames, a reader on
  another thread, or a reader that calls virtual methods of a sound after its
  destructor ran. A destroyed sound is readable but not callable.
- No plugin is detected, hooked, or special-cased.

## Intervention

Owner: [`sound_list_retirement.rs`](../psycho-engine-fixes/src/mods/engine_fixes/sound_list_retirement.rs).
Config: `[engine_fixes].sound_list_retirement_guard`, default on. Changes take
effect on restart.

### Ownership coverage

- Vtable `0x010A3348` is installed only by the `BSAudioManager` constructor
  (`0x00AD9175`). The other three references are destructor resets
  (`0x00AD95AB`, `0x00AE8C8B`, `0x00AE8F9B`). Its `DeleteItem` slot
  (`0x010A3360`) therefore belongs to `SoundList` alone.
- Every item free on this map goes through that slot. `RemoveAt` and
  `RemoveAll` (`0x00AE91F0`) call through the vtable, and no code calls
  `0x00A0D7C0` directly.
- `BSWin32GameSound` is the only concrete sound class. Its deleting destructor
  appears in exactly one vtable slot (`0x010A3BF4`) and has no direct callers.
  `~BSWin32GameSound` (`0x00AEAFB0`) is called only from that destructor.
- `SetAt` (`0x00A0C6C0`) initializes a new item before it links `next` and
  then the bucket. The buckets are fixed at 37 and never reallocated.
  Concurrent inserts are therefore safe for readers.

### Mechanism

1. Startup records the config only, at the pre-CRT barrier. No engine state is
   touched before `Ready`.
2. At `EngineEvent::Ready`, the guard verifies the full `SoundList` vtable, the
   exact `DeleteItem` bytes, and the destructor bytes, including its heap
   immediate and free target. It then chains both slots in one transaction
   with `PointerSlotHookContainer`, which compare-exchanges each slot.
3. `DeleteItem` detour: stores 0 in the value immediately (the native first
   store), then queues the item. Its `next` keeps pointing to its successor.
4. Destructor detour: calls the native destructor with the free bit cleared,
   so destruction is not delayed, then queues the memory. Calls without the
   free bit pass through unchanged.
5. `EngineEvent::WorldFrame` (`Main::PostSwapProcess`, main thread) does one
   `SeqCst` epoch increment. Each queued entry records the epoch, read under
   the queue lock after the caller's unlink or destroy.
6. Every later retirement, on any thread, releases each entry whose epoch has
   since advanced. Items go through the captured native `DeleteItem`, which
   takes the pool lock; sounds go through the free routine that the verified
   destructor calls. The `WorldFrame` handler takes no engine lock.

**Why this is correct:** a main-thread reader cannot span `PostSwapProcess`,
so after the epoch has advanced past an entry, every reader that could have
seen it has finished. Any later reader cannot reach the entry, because the
unlink became visible before the epoch was read.

### Failure and cost

- The install fails closed on any contract mismatch: the slots stay native and
  the core logs `[SOUND_LIST] Guard unavailable`.
- If the queue cannot grow, that one allocation is released immediately
  through the native path. The core logs one warning and counts the event.
- A frame costs one atomic increment. A retirement takes an uncontended lock
  and a deque push, with 256 entries reserved at install. Entries wait about
  one frame plus the gap until the next retirement. During loading screens
  without world frames they wait until gameplay resumes. Each entry is a
  12-byte item or a 0x230-byte sound. Sound buffers and PCM are still
  released by the destructor at the native time.
- The dashboard lists the feature as *Sound list guard* (Audio) with live
  evidence, and the core diagnostic report shows the deferral counters.

### Startup footprint

The pre-`DeferredInit` delta is one boolean config field, one atomic store,
and const-initialized statics. There is no TLS, `LazyLock`, thread, or import.
Both slot writes and the queue reservation happen at `Ready`, after
`DeferredInit`. The rows in
[`nvse_startup_phase_safety.md`](nvse_startup_phase_safety.md) still apply.

## Validation

- Offline behavioral test
  `mods::engine_fixes::sound_list_retirement::tests::removed_sound_list_memory_waits_for_a_main_thread_frame`
  (ignored; needs the supported image). It runs the retail `SetAt`,
  `RemoveAt`, `DeleteItem`, pool, `BSGameSound::Init`, and deleting
  destructor in a private relocated image. The map is caller-owned but uses the
  real `SoundList` vtable. The pool is seeded with caller-owned items, and
  `MemoryManager::Free` jumps to a recorder.
  - **Native phase:** the reader's item gets the free-list `next` and is
    reused for the next insertion's value (the crash mechanism), and the sound
    is freed at once.
  - **Guarded phase:** the item keeps its successor and an empty value, is not
    reused, and the sound is destroyed but not freed. After one `WorldFrame`
    the next retirement returns both to the native pool and free routine.
  - **Without the install:** the guarded assertions fail.
- The core and helper suites pass.
- 32-bit release build of all five crates, `cargo fmt --check`, and
  `git diff --check` all pass.
- deslop-please 0.2.0 on `psycho-engine-fixes::mods::engine_fixes`: no new
  finding. The existing `wide-directory` note grows by one entry.

## Runtime acceptance (owner only)

1. Deploy the build with the default config. After loading a save, the core
   log shows `[SOUND_LIST] Guard active`, right after
   `[LIFECYCLE] Game engine ready`.
2. Play the reported workload: TTW with the footstep scripts, followers, and
   combat or power-armor footsteps, plus any long session. The expected result
   is no `PlayingSoundsIterator` access violation, and no audible change to
   footsteps, loops, music, radio, or dialogue.
3. After play, the dashboard's *Sound list guard* row and the diagnostic
   report show nonzero deferral counts, `immediate 0`, and a small peak (tens
   to a few hundred entries).
4. Load another save and quit to the main menu. Neither may crash or hang.
5. Startup footprint: complete a cold Proton start into gameplay.

## Unresolved

- Runtime acceptance and the startup playtest.
- Readers outside the contract above remain unprotected.
