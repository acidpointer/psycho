# Fallout New Vegas audio quality, loop playback and CPU cost

The [CPU changes](#cpu-changes) reduce copying during WAV loading and
voice updates. Both have offline measurements. Playback and mixing are
unchanged by design. The strongest lead for a click during a sustained
Minigun sound is a missing write at the transition from the intro to the loop.
For a sound that goes missing after a quick restart, check the difference
between the handle's assumed state and the manager's published state. These
have different signatures. Neither symptom has been reproduced here.

## Evidence and limits

- FalloutNV.exe 1.4.0.525, PE32 x86, preferred base `0x00400000`, SHA-256
  `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
  [Disassembly, direct references and asset measurements](../analysis/radare2/output/fnv_audio_20261215.txt)
  include the extraction script and identities of the two base data files.
- Read-only `.research/fnv_decomp` revision
  `091be58e3187654bc499bb8827dd26da43e92f06`. Key sources under `src/` are
  `fallout/ai/actor.cpp`, `fallout_shared/tesobjectweap.cpp`,
  `staging/blk_00820000_od.cpp`, `bsaudio/bssoundhandle.cpp`,
  `bsaudio/bsaudiomanager{,_ob1_variant}.cpp` and `staging/blk_00ae0000_od.cpp`.
  Addresses below identify code in this executable only.
- The record and WAV results describe the local `FalloutNV.esm` and
  `Fallout - Sound.bsa`. Winning records, replacement sounds, effective
  settings, loaded audio provider and device format remain unverified.
  No in-game audio capture, CPU profile or reproducible playback failure
  is available. Runtime acceptance is pending.

## Who plays what

1. `Actor::Update` at `0x00888B50` handles the sustained sound. The code at
   `0x008891FB` reads the attack loop at `+0x228` (WEAP `NAM7`). The actor
   keeps a handle in extra data `0x86` via `0x00418A00` and `0x0041A540`.
   The animation and actor state govern creation, playback and stopping.
   Creation binds a scene object and position. A later eligible update can
   play the valid handle. The player starts with 2D flags and other actors
   with 3D flags. A single sustained sound can span many individual events.
2. A separate call at `0x005239FE` goes to `ImpactMixer::PlayGunshot` at
   `0x0083AC30`. It checks the attack sound (`+0x21C` for the unmodified
   case), selects applicable layers and tests distance. It scans up to 20
   entries at `0x011DD9E8`. Each has two handles, a source, time and distance.
   It can reuse an invalid oldest entry, reuse a matching source, select
   another candidate for the player, or find none. Replacement silences
   and stops the selected layer before assigning its new handle. This is a
   fixed table for this path. `iMaxImpactSoundCount` does not set its bound.
3. `BSAudio::GetSoundHandleByFilename` at `0x00AD7480` forwards to
   `0x00AE5A50`. The manager reserves an ID, applies sound settings, and
   queues creation (message 37). `ProcessMessage` at `0x00ADF080` can look up
   a cached sound or submit an `AudioLoadTask`. The task at `0x00AE7050`
   calls the sound's open method. The manager prepares loaded sounds and
   drains pending voice messages. Play and stop use messages 1 and 4.
4. `BSWin32Audio` initializes DirectSound8, a primary buffer and 3D listener
   at `0x00AEA230`. The Win32 sound vtable at `0x010A3BF4` maps offsets
   `+0x24/28/2C` to open, prepare and copy, `+0x30/38` to play and stop,
   and `+0x44` to stream update. The manager owns active sounds and moving
   references. Playback state is published separately to handle users.
   The finished-sound retirement path and its lock are documented in
   [the sound-list crash containment](crash_20261219_sound_list_unlocked_reader.md).
   Dialogue, music and radio can take stream-specific paths. See the
   [radio transition contract](radio_music_transition_contract.md) and
   [radio scan evidence](radio_scan_hitch_evidence.md) for separate work.

## The two base sounds

Both loop records have `SNDD` flags `0x1280`. `0x005E39B0` maps their `0x200`
bit to `0x02000000` for envelope playback. The WAV loader reads the `smpl`
markers at `0x00AEBF2C`. The figures use the engine's subtraction of those
markers, the actual PCM format and normal playback speed.

| Base record | Loop sound | WAV data | Start and end in samples | Intro | Repeated body |
|---|---|---:|---:|---:|---:|
| Minigun `0000433F` | `0003BDF1` | 267,406 B | 32,163 to 97,058 | 1.005 s | 2.028 s |
| Gatling Laser `0000432E` | `0009B8DD` | 168,218 B | 9,148 to 48,443 | 0.286 s | 1.228 s |

The Minigun record has no `SNAM` or `XNAM`. A full 20-entry table cannot
explain loss of its base `NAM7` loop. The Gatling Laser also has `SNAM`
`0013010B`, a folder of four 48 kHz mono distant effects. Its discrete layer
can be replaced while the sustained layer continues. Whether the extra layer
is audible depends on the distance and current record.

**Cache implication.** `Actor::Update` sets sound type bit `0x10000` at
`0x008894E8`. It skips the cache lookup at `0x00ADF25B` and makes
`AddToCache` reject insertion at `0x00ADCF1E`. A newly created loop can
therefore incur file read, allocation, preparation and copy work. Reusing the
same valid handle does not itself reopen the WAV. Increasing the cache limits
cannot address these two actor loops.

## Glitch candidates and interventions

### 1. A gap at the Minigun intro boundary

Both WAVs are 32 kHz, 16-bit mono, or 64,000 bytes/s. `Prepare` at
`0x00AEC530` splits the sound into intro, body and tail and sets up a
32,000-byte circular buffer. The stream pointer is at sound `+0x228`.
Its state, source byte offset, intro size, body size, tail size and last
buffer position are at `+0x00/04/08/0C/10/14` respectively.

The Minigun intro is 64,326 bytes. Preparation fills one buffer and enters
state 1. After another full buffer of intro data, only 326 intro bytes
remain. In `0x00AEE580`, if a refill spans the boundary, the branch at
`0x00AEE778` shortens the write to the remaining intro bytes, resets the
source offset and enters state 2. It jumps at `0x00AEE802` to bookkeeping
at `0x00AEECED`. That advances to the play cursor or resets to zero on wrap.
No body write covers the excess in that interval. Previously buffered audio
can be heard when playback reaches those bytes. An exact boundary hit
leaves no gap. The body-to-body branch already handles spill separately.

The Gatling Laser has an 18,296-byte intro, shorter than the buffer.
Preparation enters state 2 immediately and sets the last position to the
end of the intro. It relies on an early update to fill the remainder. Check
the first cursor and first successful write if the onset breaks up. The
long-intro branch cannot explain both cases on these assets.

**Proposed change if confirmed.** At the state 1 to 2 transition, fill the
remaining writable span from the body and advance by bytes actually written.
Respect frame alignment, ring wrap, short bodies and failed locks. The
current write helper at `0x00AF1C00` returns false on lock failure and
these refill calls ignore its result. Preserve the existing stop, pause,
tail and timing behavior. Check the provider's
[play and write cursor rules](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ee418062%28v%3Dvs.85%29)
before changing a write interval.

### 2. Missing sound on a rapid restart

The actor enables assumed success at `0x00889562`. `BSSoundHandle::Stop`
sets its local state to stopped immediately. `BSWin32GameSound::Stop` at
`0x00AED4C0` requests state 4 for an active envelope. The next update
can start the tail. Both measured tails exceed half a second, so this
branch can enter state 5 while the buffer is playing.

On restart, `BSSoundHandle::Play` sets its local state to playing before
calling `0x00ADB3E0`. The manager can return success without queuing play
if its published snapshot still says playing (`0x00ADC910`). The actor
can then see the assumed state at `0x00AD8930` and skip another request.
The existence and duration of any missed restart depend on snapshot
timing, handle validity and the tail. No missing restart was observed here.

**Proposed change if confirmed.** Distinguish a pending stop or tail from
a still-active body when accepting a new play request for the same valid
loop. Keep duplicate suppression for ordinary playback. Verify command
ordering, callback ownership, cleanup and reuse across pause, unequip,
death and load before selecting a change. A dense scene alone is
insufficient evidence to enlarge the shot table or raise a voice limit.

## Fidelity

The base sound archive contains 4,233 WAVs. All parsed as 16-bit PCM.
2,184 are 48 kHz, 1,281 are 32 kHz, 417 are 44.1 kHz, 310 are 22.05 kHz
and 41 use lower rates. This survey excludes other archives and codecs.

- `Open` at `0x00AEB270` copies the PCM format into the secondary buffer
  descriptor. There is no universal 22.05 kHz conversion in this path.
  A multichannel 3D request is forced to 2D. The local error log contains
  this warning for other effects, with no matching warning for either loop.
  Check the actual replacement asset before troubleshooting spatial loss.
- The engine keeps rate fields at `+0x34` and `+0x15A` as 16-bit integers.
  `SetFrequency` at `0x00AF01E0` uses the latter. A 96 kHz input cannot
  be represented there. Duration arithmetic at `0x00AEB9EE` divides by
  bytes per sample and integer kHz, omitting channel count. Audit consumers
  before changing duration, especially for stereo, padding and looping.
- The local `alsoft.ini` requests 48 kHz, float32, spline resampling and full
  headphone HRTF. A file on disk does not prove the negotiated format or
  which backend is active. [Microsoft documents how DirectSound mixes
  source formats](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb318673%28v%3Dvs.85%29).
  Forcing a primary format cannot recover detail absent from the source.
- First verify the active output path and compare a level-matched recording
  against the source for pitch, missing detail, overload and spatial cues.
  If OpenAL Soft is active and the installed version supports the options,
  compare `spline` with `bsinc12` while holding HRTF fixed. Separately compare
  `full` with `ambi2` while holding resampling fixed. The latter changes
  spatial rendering and can trade precision for CPU time. See the
  [OpenAL Soft configuration reference](https://raw.githubusercontent.com/kcat/openal-soft/master/alsoftrc.sample).
  Keep each change only if the audible and measured tradeoff is acceptable.

## CPU changes

The core [audio module](../psycho-engine-fixes/src/mods/audio/mod.rs)
installs two independent patches in the pre-CRT startup barrier. Press
**F10** to open the [xNVSE dashboard](psycho_dashboard.md#configuration-safety)
and select **Configuration > Performance**.

| Dashboard control | Key in `[performance]` | Core log label |
|---|---|---|
| Faster WAV loading | `audio_wav_loading` | WAV transfer |
| Faster sound updates | `audio_voice_updates` | voice snapshot |

Both default to true, including in existing configurations that omit the
keys. **Save for next launch** writes the TOML. Fully exit and restart to
apply changes. Disabling either option skips its signature checks and
patch preparation. Radio fixes have their own setting.

Each enabled patch checks the surrounding code and the exact bytes it
replaces. A mismatch skips that patch. The patch owner handles write
failure and rollback. Successful
patches stay installed for the process lifetime. The core retains the
15-byte relocated call sequence in a `OnceLock`. Checking signatures,
preparing patches and logging results are startup costs. Neither path adds
a worker, per-sound allocation, shared scratch, lock, timer or callback.
[Retail instructions, references and signature bytes](../analysis/radare2/output/perf/fnv_audio_cpu_20261215.txt)
use the executable identified above.

### Copy the readable part of a WAV in one pass

The load task reaches `BSWin32GameSound::Open` through vtable slot `+0x24`.
The WAV path allocates and clears its own block at sound `+0x1C8`. After
`mmioGetInfo` the original loop executes the size and refill tests for
every byte. The patch replaces the increment at `0x00AEBE0B`. The first
byte of each span still goes through the native read at `0x00AEBE62`.

The x86 fragment keeps the caller's EBP, increments the index at
`EBP-0xF4` and copies at most the remaining chunk size (`EBP-0x34` minus
index) and readable bytes (end at `EBP-0x68` minus next at `EBP-0x6C`).
Both differences must be positive. Forward `rep movsb` uses disjoint
buffers and updates the index and next pointer together. ESI and EDI are
saved, EAX and ECX are dead, and the test at `0x00AEBE1A` replaces EDX
and flags. The original code handles every refill, error, close and
completion. In particular, [mmioAdvance](https://learn.microsoft.com/en-us/windows/win32/api/mmiscapi/nf-mmiscapi-mmioadvance)
can report success at EOF. The patch makes no new assumption about how
many bytes a refill supplies. It does not repair malformed files.

### Build each voice snapshot in its destination

Both the prepared-sound pass and message handlers call
`BSAudioManager::SetVoiceState` at `0x00ADA5D0`. For a non-null sound the
engine already has a live `0x254`-byte result at `EBP-0x704`. It constructs
another snapshot at `EBP-0x958`, assigns it through `0x00AE7920` and
destroys the temporary through `0x00AE8AF0`. The nested assignment at
`0x00AE88C0` copies two empty strings into the destination's inline buffers.

At `0x00ADA715` the patch points the native debug constructor's ECX at the
result's `+0x18` subobject and directs six stores to the result. Both
virtual getters and native x87 stores remain. The constructor binds both
string pointers to their own storage. A short jump from `0x00ADA764`
to `0x00ADA795` skips the temporary's assignment and cleanup. The frame
stays in unwind state 3. No stack address escapes. Null handling, optional
debug population, manager locking, publication frequency and retirement
remain native. This applies whether updates run inline or on the worker.

### Isolated measurements

The [offline tests](../psycho-engine-fixes/src/mods/audio/tests.rs) run
the original instructions and the installed patches in the same private
image. They compare output bytes, cursors and untouched memory at short,
empty, partial and complete transfers. They compare every byte of the voice
result, its self-pointers and unwind state using the native initializer
and getters. The image returns before device access or publication.

Median elapsed time with the middle 50% in parentheses, Ryzen 7 5700X,
32-bit release under Wine 11.23 staging. Each of 15 samples measures one
contiguous transfer or the mean of 100,000 voice preparations.

| Timed work | Original | Patched |
|---|---:|---:|
| Minigun PCM | 459.3 us (455.0-463.1) | 5.3 us (5.3-5.4) |
| Gatling Laser PCM | 285.5 us (284.8-289.0) | 3.3 us (3.3-3.3) |
| Distant effect PCM | 254.7 us (254.2-257.8) | 2.9 us (2.9-2.9) |
| Voice preparation, `0x00ADA643` to `0x00ADA795` | 142.0 ns (141.8-142.1) | 119.6 ns (119.2-119.8) |

These timings exclude archive access, actual refill sizes and counts,
buffer creation, mixing and scheduling. The transfer savings apply when
opening a sound, not to every repetition of a loaded loop. Whole-game CPU
and latency effects are unknown.

To repeat, set `PSYCHO_FNV_EXE` to the supported private image and
`PSYCHO_AUDIO_PCM` to a Wine-visible directory containing just the WAV
`data` payloads below. The offsets are absolute in the base sound archive
identified in the asset evidence. The test verifies lengths and fingerprints.

| File | WAV | Offset | Bytes |
|---|---|---:|---:|
| `minigun.pcm` | `wpn_minigun_spin_lpm.wav` | `0x240F5A93` | 267406 |
| `gatling.pcm` | `wpn_gatlinglaser_fire_lpm.wav` | `0x2875C0CE` | 168218 |
| `distant.pcm` | `wpn_lasergun_fire_3d_dist_04.wav` | `0x17E85203` | 150070 |

```bash
cargo test --release --target i686-pc-windows-gnu -p psycho-engine-fixes mods::audio -- --ignored --nocapture --test-threads=1
```

## Further CPU priorities

The local Default profile's `falloutcustom.ini` requests
`bMultiThreadAudio=1`, `bUseAudioDebugInformation=0`,
`iAudioCacheSize=16384` and `iMaxSizeForCachedSound=2048` (sizes in KiB).
The base INI differs. Verify effective values before suggesting edits.

| Measure first | Engine evidence | Improvement if the cost is material |
|---|---|---|
| Per-thread CPU, passes/s, active voices and wake intervals | `0x00AD7230` gates threading. The worker at `0x00AE74B0` requests `Sleep(1)` per iteration. Without threading, `0x00ADA1D0` processes inline. `0x00ADDC00` tries a critical section, drains messages and iterates sounds when acquired. | If idle polling dominates, wake on queued work with a timeout for the next required update. Preserve response latency, stream deadlines and shutdown. A larger fixed sleep risks audio gaps. |
| Voice publication and moving references | `0x00ADDDD0` walks active sounds, publishes prepared voices via `0x00ADA5D0` and updates moving sources via `0x00ADEA90`. `0x00ADA330` replaces published entries under a critical section. Debug descriptions add work when enabled. | If publication dominates, skip unchanged snapshots after proving visibility and retirement semantics. Keep movement, time, callbacks, pause and state changes current. |
| Load latency, cache hits, buffer copies, peak bytes | `0x00ADD1E0` traverses a list under a critical section. A hit can allocate a sound, create a DirectSound buffer, lock and copy data via `0x00AF0630`. | If repeated eligible effects dominate, measure lock hold time and copy volume before indexing lookups or reusing immutable data. Preserve directory randomization, flags, eviction and independent voice state. |
| Device mixing and spatialization | Engine timings alone exclude provider-side work. Full HRTF is a separate per-source cost when active. | Compare the same scene with one backend variable changed. Keep this independent of engine scheduling experiments. |

## User-run baseline and acceptance

Run three cold Proton starts through gameplay on the same profile. Start
with both options on, then save and reload the dashboard draft with each
option disabled separately before the next launch. Check the core log
after each restart. Each `[AUDIO]` entry should report `optimization active`
or `optimization disabled by config` according to the saved choice. An
`unavailable` entry means the patch could not be applied. For an in-game
comparison, use the same build with both options off as the control.

1. Keep the save, scene, camera, volume, device, frame cap and load order
   fixed. Capture lossless output and frame times. Record which assets win
   if the profile changes the two examples. Include a quiet control.
2. Capture each sustained sound for at least six seconds and let it finish.
   Check the first transition near 1.005 s or 0.286 s from sound onset at
   normal speed. A regularly repeating defect at the body period points to
   a different boundary. Compare short restarts during the tail with a
   restart after the tail finishes. Record whether the loop, distant effect
   or entire mix disappears.
3. Repeat in a busy scene. For CPU, compare equal-duration runs with at
   least three repeats per condition. Report audio-thread CPU ms/s, process
   CPU, frame-time p95/p99, glitches and onset delay. Capture the effective
   backend and output rate. Total CPU alone cannot attribute a cost.
4. If the symptom reproduces, a bounded trace should correlate sound ID,
   queued play/stop, published state, envelope state, cursor delta, requested
   and completed writes, load time and failures. Avoid file I/O and logging
   per voice in the update loop. No instrumentation is installed here.
5. Accept a candidate only after the same capture shows continuous audio,
   reliable restarts and intact release tails without new clipping or
   positional loss. Check pause, load, dialogue, music and radio. A CPU
   change also needs a repeatable improvement without worse frame times,
   latency or dropouts. Runtime testing and confirmation belong to the user.
