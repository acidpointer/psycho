# High-speed Mojave flight: ownerless Havok contact constraint

Status: immediate crash mechanism and native caller chain established; the
operation that invalidated ownership is unresolved. Research and fix plan only.
No production change, runtime reproduction, or fix qualification has been made.

## Report and preserved evidence

The owner reports flying at high speed around the Mojave. The supplied session
crashed on November 6 at 21:33:39 local time, after 8 minutes 36 seconds, on
`[FNV] AI Linear Task Thread 2`. CrashLogger places the player in WastelandNV
`000DA726`, wilderness cell `000E19DE`, at approximately
`(-36288.63, -29635.83, 7626.64)`. This identifies the recorded endpoint, not a
complete reproduction route. The starting save and speed setting are unknown.

Unmodified log copies are preserved in
`.reports/20261106-havok-constraint-removal/{CrashLogger.log,psycho-engine-fixes-latest.log}`.
The Psycho log's source revision matches the investigated checkout. The log
records allocator mode 2, completed engine startup, and active Havok sparse
entity, narrowphase, post-add, and unlock guards. It does not record the history
of this constraint. No matching minidump or local game installation was found
by the configured environment discovery.

The reference executable is `fnv_reverse/FalloutNV.exe`, PE32 x86, base
`0x00400000`, FNV 1.4.0.525, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
This matches the repository's supported reference identity. CrashLogger reports
the same game version/base; the installed executable and live instruction
bytes were not captured, so exact runtime equivalence remains unverified.

The first instruction inspection used radare2 MCP. Its subsequent whole-image
analysis did not return promptly and was cancelled. Targeted radare2 CLI
queries used `bin.relocs.apply=true`, `pdg`, and `aar` before `axt`. Raw files
under `analysis/radare2/output/crash_20261106_*_20261106.txt` preserve commands,
tool version, executable hash, and warnings. The invalid certificate-table
warning is unrelated to this runtime failure. The initial removal decompilation
absorbs a tail-called reference helper and reports a misleading function size;
the bounded exact disassembly is authoritative for the removal body.

## Proven immediate failure

The crash is at `0x00D27829`, inside the native removal routine beginning at
`0x00D27820`:

```text
mov ebp, [esp+0x0C]     ; constraint argument after two saved registers
mov ecx, [ebp+0x08]     ; constraint owner
mov al, [ecx+0x25]      ; fault: ECX is zero, attempted read at 0x25
```

Crash registers identify `EBP = ESI = 0x2ABC6D04` as an
`hkpConstraintInstance`, `EBX = 0x2ABC6CD4` as contact-constraint data, and
`EDI = 0x45531900` as an `hkpSimulationIsland`. The stack also identifies a
contact manager at `0x2ABC6CC0`. Its native embedded-data offset `+0x14` and
constraint offset `+0x44` exactly match those recorded addresses.

The raw stack return addresses agree with the native instructions:

| Native boundary | Contract and evidence |
|---|---|
| `0x00CFD320` | Contact-manager method, ECX = manager, two stack arguments, `ret 8`. Dispatches contact-removal listeners, removes contact data through `0x00CFD200`, and calls owner vtable `+0x10` when the remaining contact count is zero. |
| `0x00CFD3E4` -> `0x00D070E0` | Owner virtual call with manager `+0x44` as the constraint. Saved return is `0x00CFD3E6`. Island vtable `0x010CCF28 + 0x10` contains `0x00D070E0`. |
| `0x00D070E0` -> `0x00CB3DA0` | One stack argument, `ret 4`. Obtains the world from constraint `+0x14` then entity `+8`; passes world and constraint to the cdecl helper. Saved return is `0x00D070F1`. |
| `0x00CB3DA0` -> `0x00D27820` | Optionally dispatches world constraint-removal listeners through `0x00D00A00`, then unconditionally removes the constraint. Saved return is `0x00CB3DC2`. |

The native prologue deliberately uses EBP for the constraint, not a stack-frame
chain. The logger's subsequent "Corrupt stack or heap?" unwind entries are
therefore not proof of stack or heap corruption. The saved-register positions
and the three return addresses above are consistent with the actual prologues.
The deeper worker call chain was not recovered.

This proves an ownerless constraint reached a routine requiring active owner
bookkeeping. It does **not** prove double removal, a race, use-after-free, a
failed add, or a particular callback as the upstream cause. The current value
of constraint `+0x30` is not present in the crash report.

## Ownership and intervention constraints

Attachment at `0x00D27AC0` retains the constraint through `0x00C90510`, assigns
its owner from an entity's island field at `0x00D27B6D`, increments owner
`+0x1C`, and establishes internal constraint bookkeeping at `+0x30`.

Removal at `0x00D27820` requires both owner `+8` and internal `+0x30`. It updates
owner flags and solver totals, decrements owner `+0x1C`, clears constraint `+8`
at `0x00D2786B`, edits the participating entities' constraint arrays/runtime
storage, clears constraint `+0x30` at `0x00D278F3`, repairs moved entries, and
tail-calls reference release `0x00C905B0`. Clearing `+8` happens before the
rest of retirement finishes. A zero owner alone cannot establish that another
removal completed or that an outstanding reference may safely be discarded.

The contact-data helper already mutates the contact-ID table and storage before
the failing virtual call. It conditionally updates solver totals when the
constraint internal pointer is nonzero. Consequently, an unconditional early
return from the whole contact-removal method would suppress native cleanup;
an unconditional extra release could double-release the constraint.

There are real callback boundaries before the fault: contact listeners in
`0x00CFD320` and world constraint listeners in `0x00CB3DA0`. The latter dispatch
iterates world `+0x140/+0x144`, invokes listener slot `+8`, and includes the
native `TtconRemCb` profiling string. Their existence does not establish that
any listener detached this incident's constraint.

`aar; axt` finds three direct calls to `0x00D27820`: `0x00CB3DBD`,
`0x00CB3E0D`, and `0x00CB3E3D`. The latter two belong to `0x00CB3DD0`, which
also changes world critical-operation state and conditionally drains pending
work. The incident's wrapper `0x00CB3DA0` itself has three direct callers:
`0x00D070EC`, `0x00DD047E`, and `0x00DF2619`. Only the first is established on
this crash path; outer ownership/lifetime contracts for the other two remain
open. These scans do not prove exhaustive coverage of indirect calls.

The observed thread is known. Its synchronization with entity removal, island
changes, callbacks, and pending work is not. No new lock, ownership repair,
pointer replacement, or broad shared-function guard is justified yet.

## Findings that do not establish causation

- Existing Psycho guards cover different add/dispatch/unlock boundaries; they
  do not validate this contact-constraint removal. Their activation does not
  prove either responsibility for or protection against this crash.
- Pool-capacity and VAS-pressure warnings occur earlier in the session. The
  last VAS sample is about 36 seconds before the crash and reports 422 MiB free
  with a 283 MiB largest hole. The latest reported block/virtual-allocation
  failure counters are zero. Pool refusal can fall through to the block spill
  tier in `gheap::allocator::alloc_once`; it is not itself proof of final OOM.
  These observations neither prove nor exclude allocator involvement at fault.
- The named cliff and wheel collision objects are context, not evidence of
  defective meshes. No asset or mod is attributed as the cause.
- An autosave succeeded roughly 35 seconds earlier. Timing alone does not
  connect the save to the constraint's ownership loss.

## Fix plan and acceptance gate

1. **Establish the real failing workload.** Preserve the starting save, active
   settings, speed command/value, and flight route with the existing mod list.
   Reproduce the unchanged failure through that game workload. The supplied
   crash is preserved incident evidence; no local reproduction has been run.
   Prefer an existing dump/capture before adding any observation code.

2. **Locate the first invalid ownership transition.** Recover constraint `+8`,
   `+0x30`, reference state, both entities, manager contact state, and the owner
   supplied to the contact-removal method. If existing evidence cannot supply
   history, use bounded test-only observation at attachment/removal and the
   relevant callback boundaries. Record pointer identity with lifetime
   generation, thread, caller, and before/after state. The observation must not
   suppress work, change scheduling policy, or add routine hot-path logging.
   Distinguish ownerless entry, callback detachment, overlapping retirement,
   and stale object reuse from actual events, not pointer readability.

3. **Repair the proven owner.** If evidence shows a repeat request after fully
   completed retirement, evaluate narrowly gating the last-contact owner call
   at `0x00CFD3E4`, preserving preceding contact cleanup. That is a candidate
   boundary, not an approved splice: prove object lifetime, pending-operation
   semantics, reference balance, and both owner/internal state first. If a
   callback or concurrent retirement creates the invalid state, repair its
   ownership/reentrancy or synchronization boundary instead. Do not fabricate
   an owner from EDI, clear extra fields, or skip all collision work.

4. **Implement only after those facts close.** Ownership belongs to
   `psycho-engine-fixes/src/mods/engine_fixes/`; use a focused Havok module and
   the existing installation/signature infrastructure if a hook is warranted.
   Read the startup safety contract before changing initialization or static
   state. Validate exact native bytes, ABI, every displaced instruction, and
   continuation; chain existing providers and roll back partial activation.
   Valid contact paths must preserve native callbacks, counters, reference
   ownership, and pending work, without routine allocation or new blocking
   locks. Do not modify another mod or introduce a mod-specific path.

5. **Prove behavior using the same workload.** Repeat the captured flight and
   exercise the implicated attach/remove transition, including cell unloading
   and revisiting the area. Verify continued collision behavior and balanced
   contact/constraint retirement, not merely absence of this fault address.
   Preserve any actual production-path offline regression as supporting
   evidence; a synthetic constraint model or a source assertion is insufficient.
   Then run focused tests, the affected crate suite, the supported
   `i686-pc-windows-gnu` release gate, formatting, and `git diff --check`.
   Startup changes also require the applicable Proton load-to-gameplay gate.

Implementation is blocked on the missing lifecycle/reproduction evidence.
The reporter-only engine-fix exception has not been invoked or authorized for
this incident. No candidate is ready for release. Deployment remains user-only.

## Raw binary evidence

- [Exact removal instructions](../analysis/radare2/output/crash_20261106_constraint_remove_exact_20261106.txt)
- [Contact-manager removal and callbacks](../analysis/radare2/output/crash_20261106_contact_remove_full_20261106.txt)
- [Contact-data mutation](../analysis/radare2/output/crash_20261106_contact_data_remove_20261106.txt)
- [Island virtual removal method](../analysis/radare2/output/crash_20261106_contact_remove_virtual_20261106.txt)
- [Island vtable](../analysis/radare2/output/crash_20261106_island_vtable_20261106.txt)
- [World removal wrapper](../analysis/radare2/output/crash_20261106_remove_owner_20261106.txt)
- [Constraint-removal listener dispatch](../analysis/radare2/output/crash_20261106_remove_listener_dispatch_20261106.txt)
- [Constraint attachment](../analysis/radare2/output/crash_20261106_constraint_attachment_20261106.txt)
- [Removal direct callers](../analysis/radare2/output/crash_20261106_remove_callers_20261106.txt)
- [Sibling removal branches](../analysis/radare2/output/crash_20261106_remove_sibling_owners_20261106.txt)
- [World-wrapper direct callers](../analysis/radare2/output/crash_20261106_world_remove_callers_20261106.txt)

Related contracts: [existing sparse entity protection](havok_entity_batch_engine_contract.md),
[allocator lifetime/pressure ownership](gheap_large_modlist_compatibility.md), and
[startup safety](nvse_startup_phase_safety.md).
