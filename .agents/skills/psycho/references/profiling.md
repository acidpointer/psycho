# Optional CPU profiling

## Choose the operation

- A direct request to profile the running game allows one passive recording
  under the root AGENTS.md exception. The user launches and plays. When they
  say to start, run the command immediately. No view type, second location,
  comparison run, deployment or debug build is required.
- A CPU question, a supplied recording or a request to prepare tools only
  calls for offline work. Use the saved evidence. A new recording always
  requires a specific request. Never launch, control or restart the game.
- This workflow is optional. Never add perf to normal builds, setup or tests.

From the repository root, use Python 3.10 or newer. The following commands
are alternatives. The recorder includes analysis.

```bash
python3 .agents/skills/psycho/scripts/psycho_profile.py check
python3 .agents/skills/psycho/scripts/psycho_profile.py record
python3 .agents/skills/psycho/scripts/psycho_profile.py report PATH_TO_CAPTURE
```

`check` is a non-attaching availability check. Kernel permissions can
still prevent recording. If Linux, procfs or perf is unavailable or access
is denied, explain the limitation and offer to analyze saved stacks. Never
install packages, use sudo, change kernel settings, retry recording
automatically or substitute a wider capture. If the sandbox cannot see the
desktop session, request normal host access for the scoped record command
before starting. Keep the same unprivileged account.

`record` selects one owned FalloutNV.exe by process name and executable
mapping. Use `record --pid N` only to select among confirmed games. Ask the
user if the target is ambiguous. Announce recording and completion.
The recorder stops after 10 seconds with no countdown. It targets existing
threads at 499 Hz using user CPU time and frame pointers up to 32 frames.
It never requests registers or process memory. A short shutdown grace
period lets perf flush its output. Cancellation stops only the recorder
group. Do not automatically restart an interrupted or failed recording.

## Files and portability

Recordings go to private timestamped directories under the configured
reports directory (see [environment](environment.md)) or `.reports/`.
Keep raw evidence private. Module paths, thread names and addresses may
be sensitive. No upload, running server or online dependencies are needed.

- `perf.data` is the original CPU sample file. Linux perf is needed to
  decode it only if `stacks.txt` is absent. Decode only trusted recordings.
- `session.json` and `stacks.txt` are sufficient for offline reporting.
  Include `maps.txt` for module attribution, especially under Wine.
  Existing Psycho recordings in this format are supported. Use
  `report DIR --out DEST` to change the output directory.
- `profile.html` contains the complete interactive report. Give the user a
  direct link to it. Open it locally with JavaScript enabled.
- `profile.json` contains the same data for analysis. Each sample stores
  seconds from the first sample, thread ID, CPU period in ns, frame IDs
  and matching raw instruction/return addresses, innermost first.
  Frame IDs index `frames`. The `main` summary includes self and inclusive
  counts, ranked instructions, call paths and per-second counts for
  the innermost identified script operation on each stack. Missing bins have no samples. No new capture is needed to drill in.

## Read the evidence

1. Start with the main thread. Drag over a busy interval on the activity
   strip. Inspect gaps before comparing windows. Switch threads to check
   graphics submission, audio or AI. Thread shares use the whole recording.
2. Read wide blocks in the flame graph for frequent paths. The flame
   chart shows when work occurred. Matching callers share blocks across
   consecutive samples until a path changes, a sample is filtered out or
   a full sampling period is missing. Blocks represent observations and
   cannot measure call duration.
   - Scroll to zoom at the pointer. Drag to pan, hold Shift to drag faster,
     or click and drag on the colored strip to jump across the selection.
   - Shift + wheel pans sideways. Alt + wheel scrolls vertically. With
     the chart or strip focused, use Left and Right for small steps, Shift
     with an arrow for larger steps, or Home and End for the edges.
   - Click a block to pin details, double-click to fit it or press Escape
     to unpin. Fit restores the full view. Only Isolate path filters by
     the selected block. Back returns to the previous view. Use the
     activity strip or time inputs to change the selected interval.
3. Compare direct cost with inclusive cost. Count a sample only once for
   each function on the stack. Inclusive shares overlap. Search the Scripts
   tab for expensive event checks, expression evaluation and dispatch.
   The specific OnHitWith counter requires the action lookup and the
   observed flag, event and interpreter return PCs. Examine raw frames
   for other events. A stack alone does not identify the exact script,
   weapon, reference, mod responsibility or number of invocations.
4. Report the busiest paths in plain language, sample counts, denominator,
   interval, thread, important unresolved frames and the report link.
   Distinguish game work from CPU work inside graphics libraries. Older captures may include device-wide
   GPU busy readings. New recordings stay process-scoped. No FPS estimate follows from CPU shares.

Engine labels require the supported 1.4.0.525 image hash and load base.
For older captures without a saved digest, the recorded executable must
still match its local mapped file identity. The optional
`.research/fnv_decomp/build/units.json` adds names to the built-in ranges.
Names describe stock addresses even when code is replaced. Wine module
ownership can be inferred from executable pages adjoining PE headers.
Frame pointers may stop early or give invalid parents. Inspect the raw
samples before attributing a cost or changing code. See the repository's
[engine audit](../../../../docs/fnv_location_performance_static_audit.md#onhitwith-action-index).
