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
  The owner reports a recurring burst. No synchronized capture or
  deterministic trigger is available. The cause remains unresolved.

## Intermittent loud burst at the Citadel and during play

The owner identifies the brief, loud distortion as the same event heard
while loading the Citadel Laboratory. It recurs at irregular intervals.
Its pitch, duration, affected voices and position in the mix are unmeasured.
The [first explicit record found](../analysis/radare2/output/gheap_citadel_audio_20261214.txt)
is dated December 14, 2026. The [recovery investigation](gheap_large_modlist_compatibility.md#radio-ownership-during-recovery)
already describes a recurrence. Neither dates the onset. The saved
[Citadel route](../.reports/20261214-160755-crash/README.md) documents a
separate crash and supplies a workload, not an event timestamp.

### Regression window

The owner remembers v2.0.8 as unaffected and is unsure about v2.0.9.
The v2.0.8 tag and `12be4136` have the same Git tree. Use the latter on
the v2.0.9 ancestry to avoid counting duplicated history.

| Interval | Relevant changes and limits |
|---|---|
| August 25 to November 5, v2.0.8 to v2.0.9 | September 1 changed gheap reclamation and reuse (`ede22bb4`, `29e805ce`). The September and October radio changes added DirectShow timing and playlist handling. The IO scheduler diff changes a log message only. |
| After v2.0.9 through December 13 | Allocator work includes `4852184b`, `8373eb50` and `3f23abe7`. December 8 changed IO worker wakeups (`b5bb6e0a`). Radio search changed, while `perf/radio/music.rs` stayed identical. The [December 14 session](../.reports/20261214-160755-crash/psycho-engine-fixes-latest.log#L343) reports base `9965a56a`, mode 2 and two IO workers. A logged commit cannot identify local edits. |
| December 14 and later | The noise persisted after removing radio toggles from recovery. The WAV copy and voice snapshot optimizations first appear in `a31a9063` on December 16. They postdate the report. |

### Where a burst could enter the signal

The [retail instructions and file survey](../analysis/radare2/output/fnv_audio_burst_20261225.txt)
cover three distinct paths. No path has been observed failing at the time
of a burst.

* **Sound loading.** A cache miss on message 37 submits an AudioLoadTask
  at `0x00ADF394`. IOManager vtable `0x010C1604 + 0x48` leads to
  `0x00C3DE80 -> 0x00C3FB50` and the accepted wake at `0x00C3FC5F`.
  The [December scheduler change](parallel_io_engine_contract.md#user-visible-behavior-and-ownership)
  preserves the primary wake and permits a supplemental wake during an
  active primary task. It changes when sound loads can run. The task calls
  Open at `0x00AE7265`. Both WAV and Ogg loaders clear their GameHeap
  destination before filling it. The older 71-minute run recorded two
  pressure cleanups and no audio-update-thread retry. That counter misses
  IO workers, ordinary reuse and lock waits.
* **Vorbis error handling.** At `0x00AF2145` the engine requests signed
  little-endian 16-bit PCM. [ov_read](https://xiph.org/vorbis/doc/vorbisfile/ov_read.html)
  can return negative errors. The engine adds the result to both the
  byte count and the output pointer before testing only for zero. If
  `OV_HOLE` (-3) follows at least three decoded bytes and decoding resumes,
  the next write begins three bytes earlier, off the sample boundary.
  The caller at `0x00AEC421` ignores the total. Ordinary preparation copies
  the declared length at `0x00AECE31`. This is a native defect shared by
  both versions. No negative return was captured. The
  [libogg page check](https://xiph.org/ogg/doc/libogg/ogg_sync_pageout.html)
  found no sync losses or sequence gaps in 99,220 entries and loose files.
  It cannot establish the bytes supplied by the game or decoder results.
  All 13 surveyed TTW plains gusts were 22.05 kHz stereo PCM without
  `smpl`. Some loose WAVs exceed the 16-bit rate field. No such file is
  tied to the event.
* **Music.** The media worker logs `FalloutAudioMedia Synch` at
  `0x00831858` before checking the interfaces and attempting the seek at
  `0x008318B2`. The message establishes a requested correction only.
  A zero current position can also come from a failed or invalid query
  in [checked_media_position](../psycho-engine-fixes/src/mods/perf/radio/music.rs#L779).
  A correction alone cannot establish PCM corruption or successful seeking.

### Parallel IO comparison

The owner heard no burst during an initial run with parallel IO disabled.
The [startup records and saved CPU samples](../analysis/radare2/output/fnv_audio_burst_20261225.txt#L657)
show mode 2 and both audio optimizations active during the quiet run.
The next startup restored parallel IO. Both reported the same source
commit but different build times. The starts were less than five minutes
apart, a short observation window for an intermittent failure.

The [IO switch](../psycho-engine-fixes/src/mods/engine_fixes/io/mod.rs#L31)
controls a group of changes including the additional worker, wake policy,
BSFile cache fallback and synchronization around cell loading. The logs
show SpeedTree, vertex buffer and model postprocessing guards remained on.
The December 24 samples place both WAV and Vorbis reads under native worker
dispatch at `0x00C41255 -> 0x00C3FC80`. The worker calls task slot `+4`.
AudioLoadTask vtable `0x010A3718` selects `0x00AE7050`, which dispatches
the sound's current Open implementation at `0x00AE7265`. The samples have
an intervening frame outside the executable. A probe confined to the
retail WAV copy loop cannot establish coverage of the active Open path.

Two workers can access the same last-precache hash and tick at
`0x011F6E0C/10`. The task checks them separately before Open and updates
them separately after success for flag `0x8000`. They control one-second
duplicate suppression. Neither holds audio samples. The uncompressed
archive read at `0x00AFB7A0` takes the archive critical section at
`0x00AFB833` around shared cursor and buffer access. The available
stacks do not establish simultaneous decodes or a corrupt read.

The owner heard the burst during the December 25 session with parallel
IO enabled. The [saved trace](../.reports/20261225-004015Z-audio/core-after-exit.log#L419)
confirms 6,377 us of overlap between two precache tasks (IDs 0x101 and
0x102) on threads 632 and 1252. Those tasks ran before the first save
load. The only batch on disk covers that startup window, ending at
00:41:11 UTC. Its zero negative-read count says nothing about the later
burst. The [session ended](../.reports/20261225-004015Z-audio/atom-after-exit.log#L206)
at 01:07:31 UTC without another batch. An unload-only trace can lose
all gameplay observations on exit.

### Interpreting the temporary parallel IO diagnostics

The following procedure describes the temporary diagnostic build used
for this investigation. The current core omits the recorder and its
`[IO-AUDIO]` messages. The diagnostic build kept both workers active
and forwarded decoder errors unchanged.

1. Keep `parallel_enabled = true`, allocator mode 2 and the same audio
   settings. Check for `[IO-AUDIO] Task trace active, decoder site owned=true`
   after startup. Use the Citadel Laboratory reload, courtyard exit and
   ordinary play. Keep the listening level low.
2. Check for `Automatic reporting active`. Note the time of the burst.
   Allow a couple seconds of ordinary play afterward and keep
   `psycho-engine-fixes-latest.log` before restarting. No reload or
   recording is required.
3. Find the corresponding `[IO-AUDIO] batch_us` block. Its log timestamp
   is UTC. Batch and event times count forward in microseconds from
   trace activation. A negative time indicates a missing or invalid timestamp.
   Match `ov_read(requested)=result` to a Run by thread ID and interval.
   A zero result with a positive request means the read ended with bytes
   outstanding. A negative result can move the native cursor backwards.
   A zero request followed by zero is the ordinary full-buffer termination.

The temporary recorder retained 128 completed task intervals and
nonpositive read events combined.
`overlap=true` means two retained phase-one intervals intersected on
different threads. The intervals include dispatch overhead and time spent
waiting. They cannot prove that two decoders accessed shared data. The
later finisher can see a peer from an earlier batch. Match intervals
across batches even when the earlier row reports no overlap. Overwrites
count unsent records displaced since the previous batch. Missed events
from contention and negative read counts are cumulative. A busy snapshot
retains the history.
Missing records, cached voices, alternative readers and playback outside
these calls limit what can be ruled out.

The [native evidence](../analysis/radare2/output/fnv_audio_burst_20261225.txt)
shows precache and ordinary construction at `0x00ADDB20/0x00ADF302`.
The [phase-one hook](../psycho-engine-fixes/src/mods/engine_fixes/io/scheduler.rs#L524)
observes the task during its existing claim. At Ready the core checks the
Run slot and sound access instruction. Only the matching vtable permits
reading the task's sound at +0x30, its ID at +4 and flags at +8. Init
and Copy assign that ID, which can be zero. Run can delete the sound at
`0x00AE7241/0x00AE7341`. Finish follows through worker slot +0x50 and
task slot +8. Cancel at `0x00AE7390` can also delete the temporary sound.
No pointer is followed after dispatch. The direct reference scan found
no direct Run calls and cannot exclude other virtual dispatch paths.

When parallel installation succeeds, a separate pre-CRT transaction checks
the engine's direct call at `0x00AF2145` and thunk at `0x00EE8204`. The
probe passes the seven x86 cdecl arguments to that thunk and returns EAX
unchanged. It never reads PCM or decoder state. A failed probe leaves
parallel IO enabled. Ready checks whether the call still targets the
probe. A false ownership result limits decoder coverage. The new call
hook adds startup preparation and static storage. It adds no worker,
TLS, configuration or helper dependency. Recording starts at Ready.
Workers use a nonblocking append. Empty world frames check one atomic
flag. The main thread formats a single message for pending records at
most once per second, with earlier reporting on negative reads or world
unload. The logger thread handles file writes. The last batch can still be
lost if frames stop before it is sent.

### Fix plan for the intermittent burst

1. **Establish the failing operation.** Correlate the incident with the
   report above, including earlier loads of cached sounds where retained.
   The quiet run justifies isolating this path. Keep the December 8 wake
   fix and native queue intact.
2. **Distinguish overlap from bad data.** For the affected voice, check
   the actual Open result, decoder errors and PCM at load completion and
   playback handoff, using only verified live, immutable spans. Determine
   whether another audio task overlaps a failing read or state change.
   Two active workers alone are insufficient. If the bytes are already
   wrong during a single load, follow that reader. If correct PCM reaches
   playback, check refill timing, cursor movement and output instead.
3. **Contain a verified overlap.** If two audio tasks interfere, protect
   the smallest proven shared operation. The outer bound is the original
   phase-one call for AudioLoadTask only. Verify lock order, nested loads,
   worker progress during cancellation, queue drains and allocation
   recovery before introducing a wait. Never hold a guard across phase
   two. Preserve one native dispatch per claim, all callbacks, existing
   providers and worker wakeups. Unrelated tasks must bypass the guard.
   Measure any delay when both workers claim audio. If a negative decoder
   return caused the fault, handle the error at the read boundary and
   leave scheduling unchanged. Do not combine the two changes.
4. **Qualify the candidate.** Compare the affected build and candidate
   with parallel IO on, using the same Citadel Laboratory reload,
   courtyard exit and sustained play. Require the observed failure to
   disappear at its original boundary, clean sound, intact dialogue,
   radio and music, continued two-worker progress and no load stalls.
   Run applicable offline regressions, the engine-fixes suite, 32-bit
   release build, formatting and diff checks. Only the owner can confirm
   the audible result. If the burst persists without overlapping audio
   loads for the affected sound, reject the serialization candidate.

### Catching an unpredictable event

For a user-run Linux capture, select the output carrying the game as the
default sink. This records **all sound on that output**. Close unrelated
audio and keep listening levels low. The command uses a new private
directory and rotates four 15-second WAVs. Stop with Ctrl+C a few seconds
after the burst. Keep adjacent segments in modification-time order, note
the time and save the core and engine error logs before restarting.

```bash
(
  set -eu
  sink=$(pactl get-default-sink)
  test -n "$sink"
  capture=$(mktemp -d)
  printf 'Recording %s.monitor in %s\n' "$sink" "$capture"
  ffmpeg -hide_banner -loglevel warning -f pulse -i "$sink.monitor" \
    -c:a pcm_f32le -f segment -segment_time 15 -segment_wrap 4 \
    -reset_timestamps 1 "$capture/burst-%d.wav"
)
```

Keep the save, route and settings fixed. Record elapsed gameplay,
reloads and burst counts, including quiet runs. The existing comparison
is enough to prioritize parallel IO. The missing evidence is what
happened to the affected sound during the failure.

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
installs two independently configured groups in the pre-CRT startup barrier. Press
**F10** to open the [xNVSE dashboard](psycho_dashboard.md#configuration-safety)
and select **Configuration > Performance**.

| Dashboard control | Key in `[performance]` | Core log label |
|---|---|---|
| Faster WAV loading | `audio_wav_loading` | WAV transfer |
| Faster sound updates | `audio_voice_updates` | voice snapshot and sound volume |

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

### Sound volume

The [volume windows](../psycho-engine-fixes/src/mods/audio/volume.asm)
operate inside BSWin32GameSound::SetVolume, thiscall at 0x00AED660,
ECX sound, one float argument, AL result, RET 4. The sound update
at 0x00AEE56D dispatches through +3C with the volume from +24.
The [retail instructions](../analysis/radare2/output/perf/fnv_volume_and_loops_20270101.txt)
and the read-only decompilation at
`.research/fnv_decomp/src/staging/blk_00ae0000_od_ob1_variant.cpp`
agree on two signed clamps. The sound and its buffers remain borrowed
by the original caller, including on the audio worker. No sound or
buffer address survives the call.

At 0x00AED805 clamp the primary level at [EBP-8] to [-10000, -1]
with signed conditional moves. Keep the x87 scale multiplication,
control-word save, truncation and restoration in place. At 0x00AED85F
add the low 32 bits of the native 64-bit result to the clamped
level with the original wrapping ADD and clamp again into [EBP-C].
Bit 0x400 at sound +10 selects the original muted path at 0x00AED930.
Otherwise 0x00AED8C0 still owns the secondary then primary buffer
calls, error handling and return. The logarithm, attenuation predicates,
order and number of device calls are unchanged.

Both volume windows share a startup transaction. A conflict leaves
the independent voice snapshot available. The dashboard requires both
optimizations for full coverage. The offline sound_volume comparison
observes both levels and the mute branch before device submission for
the same flags, scale, attenuation and integer boundary inputs. For
15 release trials of 500,000 iterations at -602 and scale 0.33 the
median time from 0x00AED7B4 to submission went from 10.53 to 7.48 ns
(interquartile ranges 10.51-10.62 and 7.45-7.56). This excludes
logarithm and device costs. During the user playtest
check both audio log entries, fades, mute/unmute,
moving sources and overlapping sounds on the same device.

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
