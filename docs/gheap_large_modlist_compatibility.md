# Gheap large-modlist compatibility contract

## Status and support claim

The [gheap audit and fix plan](gheap_decomp_audit_and_fix_plan.md) records a
correction to the earlier destruction analysis below. Recovery no longer
calls `FalloutRadio::SetRadioEnabled`. The [recovery fix](#native-cleanup-and-retry-contract)
moves preventive cleanup past the AI waits. Synchronous failure still runs
in the allocating context. The IOManager hooks record diagnostics only.

This audit covers `psycho-engine-fixes` allocator mode `2` on Fallout: New
Vegas 1.4.0.525 under Proton/Wine, with emphasis on large texture packs and
large streamed-content setups. Its dynamic-actor retirement fix applies in
allocator modes `2`, `1`, and `0`. The audit combines source inspection,
existing runtime logs, static analysis of the supported executable, and
Microsoft D3D9/Win32 contracts.

The result is bounded support, not a claim that every possible modlist can
work. A 32-bit process has finite virtual address space (VAS), D3D9 managed
textures retain system-memory backing, arbitrary plugins can collide at the
same hook sites, and malformed or mutually incompatible content remains
outside allocator control. No allocator can make an unbounded working set fit
or make every engine caller handle final allocation failure.

Within those limits, mode `2` owns the complete game/CRT allocation surface
transactionally, preserves large low/mid VAS holes where its tier placement
allows, grows small classes exactly instead of collapsing into the global
medium tier, leaves freed pool/block bytes readable until reuse, and diagnoses
both total free VAS and contiguous-hole pressure. This audit corrected one
confirmed Proton/Wine VAS-accounting defect. An adversarial runtime stress run
is still required before calling a particular extreme modlist validated.

Mode `1` remains the broad-compatibility choice: it replaces the temporary
scrap heap but leaves the game's main object heap intact. Mode `0` is the
allocator-free diagnostic control.

## Executable and API identity

Static conclusions below apply to the repository's current
`fnv_reverse/FalloutNV.exe`:

- file size: 16,084,808 bytes;
- SHA-256: `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`;
- PE32 i386, image base `0x00400000`;
- file characteristics `0x0122`, including large-address-aware;
- game version reported in supplied CrashLogger evidence: 1.4.0.525.

Microsoft's `MEMORYSTATUSEX` contract says `ullAvailVirtual` is unreserved and
uncommitted space in the calling process. The supported Proton/Wine runtime can
nevertheless report a value that disagrees with the regions enumerated by
`VirtualQuery`; this is demonstrated in the runtime evidence below. The policy
therefore uses the `VirtualQuery` region walk, which also exposes the largest
and second-largest holes.

Authoritative API references:

- [MEMORYSTATUSEX](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/ns-sysinfoapi-memorystatusex)
- [32-bit virtual address space](https://learn.microsoft.com/en-us/windows/win32/memory/virtual-address-space)
- [VirtualAlloc](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc)
- [D3DXCreateTextureFromFileInMemory](https://learn.microsoft.com/en-us/windows/win32/direct3d9/d3dxcreatetexturefromfileinmemory)
- [D3DPOOL](https://learn.microsoft.com/en-us/windows/win32/direct3d9/d3dpool)
- [EvictManagedResources](https://learn.microsoft.com/en-us/windows/win32/api/d3d9/nf-d3d9-idirect3ddevice9-evictmanagedresources)

## Allocator ownership and startup order

Syringe activates mode `2` at the pre-CRT barrier. The heap-replacer preflight
validates the raw patch manifest and prepares every required trampoline before
reserving allocator VAS. Runtime initialization then creates lazy pool
descriptors, enables the lazy block tier, and caches pre-hook heap ownership.
One modification transaction enables matching free/size/reallocate consumers
before allocation producers, replaces the scrap TLS provider, and disables the
obsolete SBM provider boundaries. A required conflict rolls the transaction
back rather than leaving mixed allocation domains. The first GameHeap realloc
entry is the sole optional entry because its vanilla body still delegates
through mandatory owned operations.

The second realloc entry has five stack arguments and keeps the
failure-preserving allocator detour. The scrap constructors return the
identity pointer expected by the native ABI. These corrections leave the
activation order intact. The CRT calloc detour attempts a minimum owned
allocation for a zero product, matching the native decision to attempt
allocation. Pool class lookup checks the supported size range before rounding.

Source ownership:

| Area | Files | Contract |
|---|---|---|
| Activation | `heap_replacer/install.rs`, `manifest.rs` | Preflight, initialize, then transactionally publish all allocation domains. |
| Small objects | `gheap/tiers/pool.rs`, `geometry.rs` | 34 exact size classes through 3584 bytes with 552 lazy 1 MiB base slabs and 181 dormant 1 MiB overflow slabs. The initializing thread installs the reservation before publishing address slots and releasing `INIT`. Reservation bounds stay immutable after publication. Commit and FIFO metadata are serialized by the existing per-pool lock. |
| Medium objects | `gheap/tiers/block.rs`, `address_index.rs` | Four shards. Exhausted pool classes use dedicated 1 MiB or 64 KiB exact-spill extents, 3,585-byte through 1 MiB requests use bounded segregated variable extents, and larger requests use 64 KiB-rounded request-sized extents. Fixed availability indexes and a shared 64 KiB-page ownership index cover 1024 lazy extent slots. |
| Huge objects | `gheap/tiers/va_alloc.rs` | Page-rounded reserve+commit above 16 MiB; exact side-table ownership; release on free. Final failure enters coordinated native recovery. |
| Dispatch and recovery | `gheap/allocator.rs`, `memory_lifecycle.rs`, `engine/globals.rs` | Size-only dispatch passes a single-attempt allocator to native recovery. The destruction guard owns IO exclusion and restores scene state after cleanup and empty-extent retirement. AI/Havok exclusion remains open. |
| Ownership queries | `heap_replacer/allocation_state.rs`, `allocation_state/native_large_state.rs` | Cold lifetime guards select the active allocator and classify ownership through its existing metadata. Native Default/File snapshots retain the owning lock through validated reads and mutations. |
| ScrapHeap diagnostics | `heap_replacer/mem_stats.rs`, `mem_report.rs` | Region acquisition and drop update the same relaxed capacity counter read by runtime snapshots and the dashboard. The console report gathers those snapshots on demand. |
| Pressure | `gheap/vas.rs`, `watchdog.rs`, `pressure.rs`, `memory_lifecycle.rs` | `VirtualQuery` total/holes, commit growth, tier occupancy, and failure counters. Proven VAS pressure is forwarded to one barrier-protected native reclamation transaction; the watchdog never mutates engine or allocator state. |
| Lifetime safety | pool/block metadata, `memory_lifecycle.rs`, and targeted engine guards | Ordinary free leaves pool/block payload bytes readable. Empty medium extents are released inside the destruction transaction under IO exclusion and native scene setup. |

The Info command appends engine diagnostics to the allocator report on demand.
Startup supplies a diagnostic callback when launching the existing watchdog
after hook activation. Each five-second poll checks the main heartbeat.
Only a stale heartbeat triggers the [IO stall report](parallel_io_engine_contract.md#diagnostics).
The report never requests allocator recovery or changes worker ownership.

Controller-sequence IDTag retirement is a separate engine-object contract, not
an allocator policy. The August 17 report had ample VAS and an exact
640-byte gheap slot, but one record contained an unresolved legacy string
offset where native teardown required a fixed-string pointer. The focused
final-owner containment and its allocator-mode acceptance matrix are documented
in `docs/crash_20260817_controller_sequence_idtag_retirement.md`.

Mimalloc is CRT/pre-hook ownership fallback only; it is not a normal game-object
tier. The vanilla Default and File SBM constructors are suppressed in mode `2`.
The July 20 runtime log confirms both heap pointers were `NULL`, so their tail
adoption/reclamation paths had no backing to recover in that run.

## Large-texture allocation path

Radare2 analysis establishes the following path in
`NiDX9SourceTextureData` at `0x00E68A80`:

1. The source file reports its byte length at `0x00E68B8D`.
2. `0x00E68BA9` calls general allocation wrapper `0x00AA1070` for the complete
   encoded file buffer.
3. The wrapper dispatches through `BSNiAllocator`. Its allocation method at
   `0x00AA2240` reaches `0x00AA4030`, which calls GameHeap allocation
   `0x00AA3E40`. Mode `2` hooks that entry, so large source buffers belong to
   gheap and requests above 16 MB use `va_alloc`.
4. The file is read into that buffer and
   `D3DXGetImageInfoFromFileInMemory` is called at `0x00E68BCD`.
5. When the engine strips top mip levels, `0x00E68D64` allocates a second,
   smaller DDS buffer through `0x00AA3E40`, copies the header/data at
   `0x00E68D72` and `0x00E68DA8`, frees the original through `0x00AA4060`, and
   passes the rewritten buffer onward.
6. Texture creation calls are `0x00E68DCD` (2D), `0x00E68DF3` (cube), and
   `0x00E68E18` (volume). `0x00E68E2B` frees the encoded source buffer through
   `0x00AA10F0`, whose `BSNiAllocator` free method reaches hooked GameHeap free.

The simple D3DX texture API is explicitly equivalent to the extended API with
`D3DPOOL_MANAGED`. Managed resources retain a system-memory copy and are copied
to driver-accessible memory as needed. Evicting managed resources removes only
the driver/default copy; the system-memory backing remains. Therefore:

- gheap owns the encoded source buffer and any transient mip-rewrite buffer;
- D3D9 owns the decoded/created managed resource and its system-memory backing;
- the driver may own a second device-accessible copy;
- source and managed-resource overlap is normal engine/D3DX behavior, not
  evidence that gheap permanently duplicates textures;
- physical RAM or VRAM abundance cannot repair a missing contiguous process
  VAS hole.

Two allocation callsites in this function do not establish a final-OOM safety
contract. The initial source allocation is consumed by the file read without a
local `NULL` branch, and the mip-rewrite allocation is followed immediately by
`memcpy` and header writes. Gheap now retries a failed allocation through the
engine's native cleanup stages and coordinated empty-extent release, but if
those mechanisms cannot produce a suitable hole it still returns `NULL`.
Patching these sites to fabricate success would corrupt ownership; changing
them requires a separately proven failure branch and runtime behavior for a
missing texture. This remains a hard boundary, not a solved guarantee.

Existing raw evidence remains in:

- `analysis/ghidra/output/perf/texture_d3dx_path_audit.txt`;
- `analysis/ghidra/output/memory/gheap_default_heap_indirect_dispatch_audit.txt`;
- `analysis/ghidra/output/memory/gheap_heap_domain_and_tail_reachability_audit.txt`;
- `analysis/ghidra/output/memory/gheap_patch_manifest_audit.txt`.

### Texture-size lower bounds

The following values are payload lower bounds for a square 2D texture with a
complete mip chain. They exclude DDS headers, allocator rounding, D3DX decode
scratch, resource objects, alignment/pitch, and any driver copy.

| Dimension/format | Base level | Full mip chain |
|---|---:|---:|
| 4096 BC1/DXT1 | 8 MiB | about 10.7 MiB |
| 4096 BC2/BC3/BC5 | 16 MiB | about 21.3 MiB |
| 4096 RGBA8 | 64 MiB | about 85.3 MiB |
| 8192 BC1/DXT1 | 32 MiB | about 42.7 MiB |
| 8192 BC2/BC3/BC5 | 64 MiB | about 85.3 MiB |
| 8192 RGBA8 | 256 MiB | about 341.3 MiB |

A cube texture has six faces before overhead. Several uncompressed 8K managed
textures can therefore exhaust a 32-bit process regardless of heap quality.
Compressed DDS assets with valid mip chains are materially less demanding, but
their aggregate live set is still finite.

## Runtime evidence

### Fixed-pool capacity collapse, July 13

`.reports/psycho-engine-fixes-latest--unplayable-but-loads.log` predates exact
overflow descriptors. Its 69 base pools reached the complete 552 MB capacity.
Pool fallback then grew by 331,956 events and medium blocks grew to 44 slots.
At the last cited sample, total free VAS was still about 1069 MB and the largest
hole about 784 MB. This was not a texture allocation failure or total VAS OOM;
it was a small-class capacity/performance collapse into the globally locked
medium tier. The current exact overflow design addresses that failure mode.

### Current overflow design and content surge, July 20

`.reports/psycho-engine-fixes-2026-07-20-191754.log` shows:

- more than 5.35 million live pool cells;
- 218 MB committed pool cells, 344 MB user VAS reserved, and 40/4 MB overflow
  user/metadata reservations before the final surge;
- no pool-exhaustion, block-failure, or direct-VA-failure report;
- six medium blocks and 170 MB of live direct VA before a streamed-content
  burst, followed by rapid growth to 29 medium-block reservations;
- immediately before that burst, about 870 MB total free VAS and a 637 MB
  largest hole.

The paired CrashLogger file reports exception `C0000417` at `0x00EC7C62`, only
about 1.05 GiB process virtual usage, 2.14 GiB of 14.94 GiB local graphics
memory, 1,445 loaded textures (3 up to 8192), and 15,195 process-list entries.
That crash is not evidence of VAS/VRAM exhaustion. Its worker/SpeedTree content
path is being addressed by the separate, currently dirty IO/SpeedTree work and
must not be attributed to gheap without new evidence.

This run does prove that exact overflow avoided the old fixed-pool saturation
during the observed interval. It does not prove a long-session plateau or all
texture packs.

### Confirmed VAS-accounting defect

At `16:17:02`, the July 20 `VirtualQuery` watchdog measured 1157 MB total free
VAS, 2139 MB reserved, and 799 MB committed (approximately the complete 4 GiB
map after rounding). Three seconds later the old baseline used
`GlobalMemoryStatusEx::ullAvailVirtual` and logged 3441 MB free. The difference
was about 2.28 GiB. A threshold based on the latter could admit overflow
reservations while the actual process was already near failure.

The correction is:

- `allocator::current_free_vas` returns the `VirtualQuery` summary total;
- baseline and pool-overflow admission share that source;
- the watchdog takes one region sample and reuses it for total-free and
  largest-hole state, rather than mixing counters;
- a failed region walk skips VAS calibration/admission enforcement instead of
  converting an unknown value into a false OOM;
- overflow admission preserves the existing 400 MB total-free threshold plus
  the requested user/metadata reservation;
- huge-allocation telemetry now records live, peak-live, and maximum
  single-allocation bytes; block telemetry distinguishes live from committed
  bytes.

The 400 MB threshold is a reserve policy, not proof that a request will fit.
Large allocations need one hole at least as large as the request. Conversely,
falling below the threshold does not prove immediate OOM. Both total and
largest-hole signals must be inspected.

### Dynamic actor container retirement corruption, July 24

The preserved evidence for this crash is:

- `.reports/CrashLogger-2026-07-24-012706-actor-container.log`, SHA-256
  `96bbbe1f0fc7a28a2828fc84585403346dd9b7d284aa408fabf1a8f73f50a261`;
- `.reports/psycho-engine-fixes-2026-07-24-actor-container.log`, SHA-256
  `cdf5a55d91534ad26bb8eb8913278e791f1957cbe5d5a241c2b6ec9c5290d9a2`;
- `.reports/nvse-2026-07-24-actor-container.log`, SHA-256
  `f2b44ff0d1320ec8796c33510b5d478f946c094a5c1b6ea7ae09778d9a3b1022`.

The CrashLogger call chain is
`0x0063F7B7 -> 0x004816EF -> 0x004816BE -> 0x005F7875 ->
0x00601556 -> 0x0060137F -> 0x0042B8A7`. The object at `0xCF825D00` is
a 640-byte, exact-start gheap allocation for runtime TESNPC `FF002E2B`.
Its `TESContainer` is at `+0x64` and its embedded `tList<FormCount>` head
is at `+0x68`. That head contains `0x01017720`, an image vtable rather than
a `FormCount*`. The allocator log from the same failure reports an attempted
free of `0xD0AC000D`, five bytes into exact 8-byte cell `0xD0AC0008`.
Subpool 1 is the 8-byte class, which exactly matches a 32-bit `tList` node's
`{ data, next }` layout.

This was not an OOM boundary. The last complete watchdog sample reported about
930 MB total free VAS, a 168 MB largest hole, no allocation failure, and about
2.35 million live 8-byte cells. NVSE recorded `DoPreLoadGameHook:
autosave.fos` without the corresponding completed-load hook. The autosave had
completed earlier, so the failure occurred while loading a save over a live
game, not while writing the file.

Radare2 analysis of the executable identified above proves the following
native contract:

- `0x0063F7B0` is the generic embedded-head list removal helper. When a
  successor exists it copies the successor's data and next words into the
  embedded head, clears the successor's next word, and frees that 8-byte node.
  It has hundreds of callers and is not a safe global hook point. Existing raw
  disassembly and decompilation are also recorded in
  `analysis/ghidra/output/crash/radio_station_reconciliation_contract.txt`
  and
  `analysis/ghidra/output/crash/crash_20260712_mod_independent_chain_contract_audit.txt`.
- `0x00481700` clears a `TESContainer`: it destroys each 12-byte `FormCount`
  through `0x00481760`, then removes the list head through `0x0063F7B0`.
  Its ownership callers are the container destructor at `0x004816E0` and
  copy assignment at `0x00481C80`.
- A `FormCount` is `{ count +0x00, form +0x04, extra +0x08 }`; clone code at
  `0x00481A90` allocates 12 bytes. The optional extra allocation at
  `0x00481540` is also 12 bytes. This binary fact overrides the stale xNVSE
  header declaration that makes its final field a `double`.
- Shared `TESActorBase::~TESActorBase` at `0x005F77B0` destroys the
  `TESContainer` at `+0x64`. Both the TESCreature destructor
  (`0x005F7900`) and TESNPC destructor (`0x006013C0`) reach this boundary.
- Changed-form dispatch at `0x00428150` handles ExtraLeveledCreature records
  as type `0x2E`. It clones a replacement dynamic base at `0x0047D130`,
  deep-copies the container through `0x00481C80`, and retires the previous
  `FFxxxxxx` base through its virtual destructor at `0x0042B8A5`. The
  ExtraLeveledCreature destructor does not own its referenced form pointers.

The vanilla allocator contract needed by modes `0` and `1` is preserved in
`analysis/ghidra/output/memory/sbm_freelist_byte_layout.txt`. The current
executable indexes the SBM pool table at `0x011F63B8` by pointer high byte.
Each pool records its arena base at `+0x04`, free-list head at `+0x08`, cell
size at `+0x40`, per-page live-count array at `+0x48`, and arena size at
`+0x50`. Cells begin at exact size-class intervals within each 4 KiB page.
Free at `0x00AA6C70` reaches `0x00AA6E00`, which overwrites the freed cell's
first two words with previous/next free-list links and updates the old head's
backlink. Allocation and free acquire the reentrant pool lock at `+0x20`
through `0x0040FBF0`; the function takes the lock in `ECX`, one diagnostic
label on the stack, and returns with `ret 4`. Page purge at `0x00AA6EB0`
unlinks all cells, calls the decommit helper at `0x00AA6650`, and then writes
`0xFFFF` to the page count. A zero page count therefore proves every cell on a
committed page is free, while `0xFFFF` proves that the page cannot be read. On
a mixed page, matching the pool head or a predecessor's backlink proves an
individual cell is free. The classifier holds the same native lock across the
metadata snapshot and all requested field reads, so purge cannot create a
classification/read race. SBM has no per-cell bitmap, so an exact cell not
found through those links remains structurally plausible rather than proven
live. Non-SBM allocations are classified through cached process-heap ownership
and `HeapValidate`/`HeapSize`.

The direct, proven root cause is therefore a malformed dynamic actor
`TESContainer` reaching its normal retirement destructor. A stale/reused list
node propagated by embedded-head promotion explains both captured pointer
states and is a strong inference. The original writer is not proven: it may be
an engine stale reference, a reuse race, an overwrite, or an external plugin.
No evidence justifies calling this a global allocator defect. The reported EIP
is in the middle of pristine `0x0063F7B0` instructions; without runtime bytes,
the exact reason CrashLogger selected `0x0063F7B7` also remains unresolved.

The engine-fix installer now installs a targeted hook at `0x005F77B0` after
allocator selection, independently of `memory.allocator`. The native
destructor owns a live `this` pointer before any actor subobject is destroyed,
so the shared rejection path reads only the embedded form ID directly. It
performs no WinAPI readability probe, allocator lock, allocation, logging, or
list traversal for ordinary non-runtime forms. This invariant is important
under Wine: the first vanilla/scrap-heap compatibility implementation routed
that embedded read through `IsBadReadPtr`, whose Wine implementation installs
an SEH probe and touches the requested range. That unconditional probe is the
only compatibility work that ran before allocator-mode dispatch and matches
the observed drop from more than 100 FPS to about 20 FPS even in mode `2`.
The code-level regression mechanism and user-reported change boundary agree;
restoration of the original frame rate still requires playtesting the
corrected build.

`IsBadReadPtr` is not marked with a compiler deprecation attribute in the
supported MinGW headers. Microsoft's precise documentation term is
"obsolete," followed by "should not be used." `VirtualQuery` is not a
drop-in validity check: it reports page state and protection, not whether an
address is a live allocation start or whether another thread can retire the
object after the query. Neither API appears anywhere in this guard or its
allocator classifier. The replacement is an ownership chain: native
destructor ownership for embedded actor fields; exact allocator metadata for
gheap and Windows-heap allocations; one locked geometry/count/free-list
snapshot for vanilla pools; and engine registry identity for referenced forms.
This is both cheaper on the ordinary path and stronger than a page-readability
guess.

The nested form proof uses the supported executable's loaded-form resolver at
`0x004839C0`. It is a cdecl function taking one 32-bit form ID and returning
the live pointer from the registry rooted at `0x011C54C0`. The guard first
proves at least 16 bytes of allocator-owned form storage, reads `refID` at
`+0x0C` under that allocator/lifetime proof, and accepts the pointer only when
`LookupFormByID(refID)` returns the same address. Form creation dispatch at
`0x00465110` allocates its produced TESForm objects through FormHeap. A plugin
form is therefore compatible when it follows the engine contract: allocate it
through FormHeap, give it a valid ID, and publish it in the live-form registry.
An arbitrary foreign-heap object that merely resembles TESForm is rejected;
page readability alone would not make such an object valid.

For an `FFxxxxxx` actor, the two embedded container-head words use the same
native-lifetime ownership proof. In mode `2`, the actor must additionally be an
exact live gheap allocation before the guard reads that head. In modes `0` and
`1`, the native destructor call supplies actor lifetime ownership and the guard
classifies every separately allocated container member through the vanilla
allocator contract before invoking vanilla:

- an empty head requires both words to be zero;
- every `FormCount`, optional extra, and successor node must be an exact live
  gheap/Windows-heap allocation or an exact structurally plausible vanilla SBM
  cell with at least 12, 12, and 8 usable bytes respectively;
- gheap pool interior, free, unissued, and uncommitted states are distinct from
  unowned memory; emergency block and direct-VA fallback allocations are also
  recognized;
- vanilla SBM interiors, cells on completely free pages, and cells identified
  by the free-list head or a verified predecessor backlink are rejected; exact
  remaining cells on mixed pages stay provisional because SBM has no per-cell
  bitmap;
- every `FormCount` must contain an aligned, allocator-owned TESForm of at
  least 16 bytes whose embedded form ID resolves back to that exact pointer in
  the engine's live-form registry;
- successor nodes require non-null data, and a bounded allocation-free Brent
  walk rejects cycles and lists beyond 65,536 entries.

Valid lists pass to vanilla unchanged. If any check fails, the guard logs
bounded allocation-state evidence, zeros both embedded head words, and then
calls the original destructor. It does not dereference or free the uncertain
members, round an interior pointer down, attempt partial repair, or reject the
save. This intentionally leaks only the detached corrupt list while its actor
owner is already retiring. A stable free vanilla cell on a mixed page is
rejected through its free-list head/backlink before its fields are trusted.
Complete structure validation remains the fail-closed second layer for a
provisional cell. Hook preparation and activation use one modification
transaction owned by this engine fix. A hook conflict disables only the guard
and is logged; it cannot partially publish the guard or alter the selected
allocator.

Source ownership is
`engine_fixes/actor_container_guard.rs` for the engine contract, validation,
and transactional publication; `heap_replacer/allocation_state.rs` for
mode-independent dispatch and vanilla classification; and
`gheap/allocator.rs` plus its tier modules for exact gheap classification.
`[engine_fixes].actor_container_retirement_guard` owns activation and defaults
to `true`. Disabling it skips only this hook for conflict isolation.
`memory.allocator` still selects only the classification backend, so an enabled
guard installs in modes `2`, `1`, and `0`. The xNVSE helper edits this
restart-only setting and reports the core's installed-state bit; it never
installs the hook or initializes the core.

### Dynamic actor container live-load corruption, August 15

The preserved evidence for the second crash in this family is:

- `.reports/CrashLogger-2026-08-15-023303-actor-container-load-crash.log`,
  SHA-256
  `0964c2fe47a61ecf12b3badb48b249e764cae28ef9a6661dd07e13d58367ab0b`;
- `.reports/psycho-engine-fixes-2026-08-15-023303-actor-container-load-crash.log`,
  SHA-256
  `f916dae2b1397d15e1c04f2e7123021746afdccf9a9e7d218fbcf5bde432c2fc`;
- `.reports/nvse-2026-08-15-023303-actor-container-load-crash.log`,
  SHA-256
  `b5ef6d9e5d9db834d47acf0382c506c3cff097efcacc62c818ac450be87faab7`;
- `.reports/omv-2026-08-15-023303-actor-container-load-crash.log`,
  SHA-256
  `b0f8f9ce0a0780c259102401d5625791970a26a33731e9bd7b2c1cec1e5e5ce5`.

The executable is the same supported FalloutNV 1.4.0.525 image documented
above, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
Radare2 analysis of that exact image proves the following access chain and
ABI:

- `0x005629A0` is the Character load owner. Its two direct calls at
  `0x00562B8C` and `0x00562B98` place a live `Character*` in `ECX`, push byte
  modes zero and one respectively, and call `0x00574920` with thiscall ABI.
- `0x00574920` obtains `ExtraContainerChanges::Data*` through `0x004BF220`.
  At `0x005749D1` it calls `0x004D1440`; the observed return address is
  `0x005749D6`.
- `ExtraContainerChanges::Data.owner` is at `+0x04`. `0x004BFFB0` follows
  that owner to its base `TESActorBase` and `0x00717E50` returns the embedded
  `TESContainer` list head.
- `0x004D1440` iterates `tList<TESContainer::FormCount>`. A node is
  `{ data +0x00, next +0x04 }`; `FormCount` is
  `{ count +0x00, form +0x04, extra +0x08 }`. `0x006815C0` returns the
  current node, while `0x00726070` returns its successor.
- At `0x004D1509` vanilla executes `cmp dword [edx+4], 0`, treating `EDX` as
  `FormCount*` before checking whether that allocation exists. Form type
  `0x34` is `TESLevItem`, which this function expands into live inventory.

The CrashLogger frame and stack establish the exact failing values. The
Character is reference `1A03E26B` (`TwigBagREF`) with runtime TESNPC base
`FF00185C`. The `ExtraContainerChanges::Data*` local is `0xF9B4DED8`. The
embedded-head entry completed, the loop index reached one, and the second
list-node local became `0x90000000`. That readable node supplied
`FormCount* 0x452BEF94`; dereferencing its `form` field caused the access
violation at `0x004D1509`. `BGSLoadFormBuffer`, `BGSLoadGameBuffer`, and the
`BSFile` path identify `quicksave.fos` as the active input.

This is not an OOM or rendering boundary. The last allocator sample reported
870 MB total free VAS and a 383 MB largest hole without an allocation failure.
OMV reached 174,000 Presents with zero world-pipeline failures immediately
before the load. The Psycho frames at `0x100BE6FF` and `0x100A69AA` are return
addresses immediately after calls to the original changed-form and top-level
load owners; neither wrapper had begun post-call work. Repeated xNVSE cosave
warnings also occurred on earlier completed loads and do not match this native
call chain.

The direct root cause is proven: a malformed live dynamic-actor container
reached vanilla's unchecked leveled-inventory expansion. The original writer
is not proven. The serialized save may already contain bad state, the
ExtraLeveledCreature clone/copy route may propagate a stale node, a later
engine overwrite may corrupt it, or an external plugin may write it. The
content plugin owning `TwigBagREF` is identity evidence, not attribution.
Likewise, the numeric value `0x90000000` is not evidence about the component
that wrote the node.

The July retirement guard cannot cover this boundary: its actor is dying, so
detaching an uncertain list is behavior-neutral. Here the actor remains live
and owns meaningful inventory. Repair, individual-item skipping, or head
detachment would silently change game state and is therefore prohibited.

The load-time correction is owned by `engine_fixes/save_integrity.rs` because
only its active changed-form owner can reject partial mutation. It adds two
ownership-aware direct-call hooks at `0x00562B8C` and `0x00562B98`. Exact
prefix, inter-call, and suffix fingerprints prove the Character pointer,
mode-byte arguments, and surrounding branch roles. Each hook captures and
chains the existing direct target rather than claiming shared function
`0x00574920`. Both callsites activate in the same rollback transaction as the
changed-record readers and load owner. The owner remains last, so no load can
enter with only part of the policy active.

On the active load-owner thread, the hook reads `Character.baseForm` at
`+0x20` under the native callsite's `this` lifetime. The shared validator in
`engine_fixes/actor_container_guard.rs` then uses one allocator-owned snapshot
to read the base form's `typeID` at `+0x04`, `refID` at `+0x0C`, and embedded
container head at `+0x68`. Non-runtime forms return immediately. A runtime
form must be TESNPC type `0x2A` or TESCreature type `0x2B`, resolve back to the
same pointer through `LookupFormByID` at `0x004839C0`, and pass the complete
container contract established by the retirement guard.

If validation succeeds, the captured predecessor runs exactly once with the
original Character and mode. If it fails, Psycho does not call
`0x00574920`, marks the active changed record with the engine's rejection bit,
latches the whole-load error, and lets the enclosing Character loader unwind.
The general load owner then preserves error bit `0x80` at `+0x244` and returns
zero. No live list word is changed, and no member rejected by the allocation
classifier is read, freed, or leaked by this path. A bounded diagnostic records
Character, changed record, phase, mode, allocator state, actor identity, head
words, and the first failed validation role.

Character loads outside the active owner thread bypass validation and call
their captured predecessor unchanged. This is both an ownership rule and a
compatibility boundary: no global `0x00574920` hook is installed, and no
unrelated load is made to borrow a changed-record pointer. The Windows heap
cache is initialized idempotently by either guard, so disabling the retirement
setting cannot leave save-integrity validation without its allocation
classifier. Configuration layout and defaults are unchanged. The load guard
is controlled by the existing `engine_fixes.save_integrity_fix`; the existing
`actor_container_retirement_guard` continues to control only destructor-time
detachment.

The valid-path cost exists only during a tracked save load. Each Character
performs one base pointer read and one allocator snapshot; non-dynamic bases
stop there. A dynamic base performs the bounded, allocation-free list walk and
registry checks already documented above. No per-frame work, file I/O, OS
readability probe, new thread, blocking render lock, or diagnostic allocation
is added. The exceptional log and terminal rejection are cold-path work.

Regression coverage includes the captured shape with a valid first
`FormCount`, readable successor node `0x90000000`, and invalid nested
`FormCount* 0x452BEF94`; the validator rejects that nested allocation before a
form read. Tests also prove valid multi-item lists, non-runtime bypass,
dynamic type and registry identity, callsite source order, and that a failed
preflight never calls the predecessor while an accepted preflight calls it
once. Required validation is the complete explicit-target crate suite, release
build, formatting, and diff checks.

Validation recorded on 2026-08-15:

- focused actor-container tests: 13 passed, 0 failed;
- focused actor-inventory save-integrity tests: 2 passed, 0 failed;
- `cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes --lib`:
  175 passed, 0 failed;
- `cargo build --release --target i686-pc-windows-gnu -p
  psycho-engine-fixes`: passed;
- crate-local Clippy with warnings denied passed after allowing the seven
  pre-existing diagnostics outside this change; the unrestricted run remains
  blocked by those diagnostics and three additional `libpsycho` diagnostics;
- the release DLL SHA-256 is
  `f15bee5d6473ecdbd442ec9c42f251119a455c5056f1dc9483549250c00ca70f`;
- the complete imported DLL/symbol sequence is unchanged from the pre-change
  deployment: 368 entries before and after;
- `.tls` remains eight bytes and its four callback symbols remain
  `std::sys::thread_local::guard::windows::tls_callback`,
  `__dyn_tls_pthread`, `__dyn_tls_dtor`, and `__dyn_tls_init`;
- both compiled thiscall wrappers consume their one-byte stack argument with
  `ret 4`.

This patch adds two callsite-hook statics and two pre-owner instruction writes
to the established pre-Deferred core activation. It adds no PE import, TLS
callback, configuration field, worker, file scan, or dependency. Static tests
and PE comparison do not establish loader compatibility: BaseObjectSwapper
must remain installed for repeated cold launch-to-gameplay and quickload
acceptance. The corrupt save must either load safely if a future producer fix
prevents the state or fail through the controlled load-error path without
`0x004D1509`. To identify the original writer, the next rejection must preserve
the failing `.fos`, adjacent `.nvse`, and preceding good save before another
save rotates them.

## Compatibility boundaries

### What is supported by design

- Large plugin/content counts whose live allocations remain within the 4 GiB
  process map and available commit.
- Large compressed texture packs whose encoded buffers, managed backing, and
  active driver resources fit concurrently.
- Small-object populations beyond the original 552 MB fixed base capacity,
  first through per-class overflow descriptors and then dedicated exact-spill
  extents, subject to VAS, commit, and the shared extent-slot bound.
- Medium streamed allocations up to 16 MiB through 1 MiB small extents or
  request-sized large extents, subject to actual VAS and commit.
- Huge allocations above 16 MiB through exact direct reservations and the
  coordinated native cleanup/retry policy.
- Pre-hook pointers from recognized ownership domains, which free/size/realloc
  route back to their original heap.

### What cannot be guaranteed

- An unbounded or literally arbitrary modlist. The executable is 32-bit and
  large-address-aware, not unlimited.
- Success when total free VAS is high but every contiguous hole is smaller than
  the texture/decompression/D3D request.
- Success after final OS allocation failure at engine sites that dereference
  `NULL` without a proven failure branch.
- Coexistence with another component that must own the same mandatory allocator
  entrypoint or raw instruction role. Startup rejects incompatible surfaces;
  it cannot merge arbitrary allocator semantics.
- Safety for every unknown stale pointer retained by arbitrary engine/plugin
  code. Pool/block free preserves bytes and FIFO increases pool reuse distance,
  but an address can still be reused without a proven engine epoch. Targeted
  guards cover proven families only.
- Valid behavior from corrupt DDS/NIF/BSA data, unsupported GPU formats or
  dimensions, driver bugs, script runaway allocation, or mutually incompatible
  content plugins.
- Texture capacity inferred from VRAM alone. Managed D3D9 textures also consume
  process-visible system backing.

## Three-way acceptance gate

### OOM and VAS recovery

Admission uses actual process holes. Pool reservation now matches its 1 MiB
commit unit, medium placement separates small survivors from large transients,
and final failure enters the engine's native cleanup stages without re-entering
vanilla SBM. Proven process pressure can run one coordinated PDD/async/model
transaction and release empty medium extents. This cannot guarantee success
when no resulting hole fits an external D3D or native request. In all three
allocator modes, the actor-container guard does not alter allocation,
reclamation, routing, or retry policy. On the exceptional corrupt-retirement
path only, it trades a bounded leak of uncertain list members for process
safety.

Exact spill checks all shards for existing class capacity and then an empty
variable extent before asking the OS for a new reservation. New growth uses
the pool overflow headroom check for a 1 MiB reservation plus the requested
link metadata. When that reservation is refused or fails, a class may grow
into one 64 KiB commit unit. If all 1024 shared extent slots held these smaller
spills, their user VA would total 64 MiB. They compete with the existing
medium and large extents for the same slots. A cold growth lock serializes
spill reservations so the next sample observes prior mappings, including
any whose release fails. Pool overflow and exact-spill growth both use a
previously observed large hole as the address for a single live query. The
probe leaves room for high-address pool growth and low-address block growth
to shrink the hole. If the live range cannot prove the required headroom on
its own, admission checks total free VAS with a full scan. Spill admission
stays outside the shard locks.

### UAF protection

Pool/block metadata remains outside user bytes, and block free does not
overwrite payload. FIFO returned-cell queues increase exact-class reuse
distance, but reuse still exists and requires the established targeted engine
guards. Pool slabs remain mapped. Empty medium extents are released in the
native destruction transaction with the IO dequeue barrier, worker drains,
and scene setup active. The required AI/Havok exclusion remains open. The atomic
address-page directory publishes an extent only after initialization and
locked consumers revalidate every possibly owned pointer. Dynamic actor
retirement validates exact allocation starts against gheap or Windows-heap
ownership, or exact structurally plausible vanilla SBM cells, and detaches a
malformed container before vanilla's promotion/free helper can consume it.

The model-task destructor guard reads the freed-cell metadata and the
vtable under one pool lock. Returning the stale decision uses only the
captured value. A live destructor runs after that lock is released. This
excludes reuse during classification. The identity of an object whose
address was reused before entry still depends on the native dispatcher.

### Performance

There is no routine per-allocation scan, metadata allocation, or log. A free or size
query for a page outside the medium tier returns after one atomic directory
load. Owned pages take only their encoded shard lock and revalidate the live
extent. Medium allocation begins in one shard and uses fixed two-level bitmaps
instead of scanning historical blocks or allocating collection nodes under a
global mutex.
The watchdog retains a light five-second process-accounting poll for commit growth
and failed-reservation retry state. Full `VirtualQuery` enumeration, allocator
snapshots, class sorting, and detailed log writes run once per 60 seconds.
Full VAS scans also run during baseline calibration, on an explicit dashboard
request, and when pool overflow or exact-spill growth cannot verify headroom
with a single live query. In the standalone allocator, growing two pool
overflow slabs required 661 VAS queries before the change and two afterward.
The same test exercises refusal at the existing threshold with a contiguous
hole still available. Normal dashboard chart sampling reads the published
VAS and process caches without starting either operation.

Steady-state pool and block allocation, free, and size queries make no Win32
calls. Win32 work occurs when a tier grows. `tiers/mapping.rs` owns every pool
and block `VirtualAlloc` call. Each new range uses one
`MEM_RESERVE | MEM_COMMIT` call when it must be committed:

- A pool subpool is at most 1 MiB. Its first `grow` commits all user and link
  pages in the same allocation, so commit timing is unchanged.
- A large extent and a 64 KiB exact spill were committed in full by the
  request that created them. Their commit timing is also unchanged.
- A 1 MiB small extent now takes its commit charge when it is created instead
  of in up to sixteen 64 KiB steps. This moves at most 960 KiB of commit charge
  forward per extent. Reservation size, placement, and VAS are unchanged, and
  untouched pages remain demand-zero. Commit growth is reported but does not
  drive allocator admission or pressure relief, which use VAS samples.
- If a combined call fails for any reason other than an occupied exact
  address, the previous reserve-only order and lazy commit run unchanged.
  Under Wine, an occupied pool candidate reports `ERROR_INVALID_ADDRESS`,
  the Win32 mapping of `STATUS_CONFLICTING_ADDRESSES`. If an occupied address
  reports another error, the only cost is one redundant reserve-only call.

In the standalone allocator, this cut the Win32 calls per growth event:

| Growth event | Calls before | Calls after |
|---|---|---|
| Fill one 1 MiB variable extent | 16 | 1 |
| Fill one exact spill extent | 17 | 1 |
| Create a large extent | 2 | 1 |
| First pool subpool (successful calls) | 4 | 2 |

The same tests exercise the injected commit-limit fallback.
Failed exact-address pool candidates still cost one call each, and their
count depends on the process map. The December 10 session ended with 405
block extents and 309 MiB of pool subpools. These figures are a deterministic
work budget, not a frame-time measurement.
Pressure-state output also forwards one request to the main-thread lifecycle;
allocator admission still samples actual VAS when it needs a decision.
Peak/max telemetry adds relaxed atomics only to allocations larger than 16
MiB. Pool exhaustion stays in a matching fixed-size spill extent; if both exact
tiers encounter a resource failure, native cleanup/retry runs instead of
mixing that lifetime into a variable extent. Four shards prevent unrelated
worker traffic from serializing globally.

Direct VirtualAlloc ownership queries use the live-byte count to bypass the
side-table mutex when no mappings are live. Exact-base free and size queries
also reject addresses that are not page aligned. Interior ownership still
uses the locked range scan. The table updates accounting under its existing
lock, and a failed release keeps its entry and bytes in the table. Pool and
block ownership precedence stays the same.

In the standalone 32-bit release benchmark with real 21 MiB direct mappings,
four threads issued a mix of exact size, interior ownership and foreign-free
queries. Median elapsed work per query over five rounds fell from 38.2 to
1.0 ns with an empty table, 33.9 to 29.2 ns with one live mapping and 46.4 to
34.7 ns with 16 live mappings. These are aggregate throughput measurements.

Allocator operations execute without hitch-profiler timers, flag checks, or
timing-counter updates. The ordinary sharded allocation, commitment,
reservation, and ownership paths execute directly. Watchdog block snapshots
remain nonblocking and independent of the removed timing windows.

These changes improve contention, placement, and native OOM recovery while
preserving ordinary freed-byte readability. Cleanup and mapping release remain
cold and barrier-protected; runtime evidence must still establish their hitch
cost on the supplied workload.

### Hitch-profiler retirement

The 2026-10-22 removal retires `diagnostics.hitch_profiling` from the production
feature set. It was attribution instrumentation, not an allocator, cleanup,
synchronization, or engine-repair requirement.

The removed `gheap/hitch.rs` measured Phase 10 spacing and 22 named spans,
producing only the debug-level `[HITCH]` summary. Its windows did not control
reclamation, admission, OOM retry, AI/Havok guards, or rendering. The helper
uses independent cumulative snapshots. Phase 10 wall time was not GPU time or
an actual presentation timestamp; loading intervals also entered its baseline.

The instrumentation had demonstrated investigative value: the retained
`cw-stutter-*-20260605.log` sessions in `.reports/` narrowed the large nested
maintenance interval through audio to the radio scanner. That historical use
does not establish a current gameplay dependency. Later radio work explicitly
records that further profiling was declined and is not an implementation
prerequisite; see [radio evidence](radio_scan_hitch_evidence.md).

Previously disabling the flag avoided QPC reads and timing atomics but left
eleven timing-only detours installed in mode 2. Their preparation, activation,
wrappers, and dedicated storage are now removed from the heap installer:

| Timing-only wrapper | Original entry |
|---|---:|
| `phase10_pre` | `0x0086F640` |
| `phase10_audio_update` | `0x00832AD0` |
| `phase10_audio_worker` | `0x00833D00` |
| `radio_signal_scan` | `0x004FF1A0` |
| `radio_station_update` | `0x00834260` |
| `phase10_pre_tail` | `0x0082FB70` |
| `phase10_world_update` | `0x0082D7C0` |
| `phase10_mid` | `0x0086F890` |
| `phase10_queue_drain` | `0x00552570` |
| `phase10_post` | `0x0086F670` |
| `havok_stop_start` | `0x008324E0` |

These addresses identify retired hook owners, not new binary qualification.
Each removed wrapper only retrieved and timed its predecessor. The historical
`havok_stop_start` label identified the radio toggle. The separate recovery
calls and their function type have since been removed.
No measured frame-time or FPS saving is claimed.

The implemented removal:

- Removes `gheap/hitch.rs`, the eleven timing-only hook preparations and
  activations, and their dedicated wrappers, statics, and function types.
- Removes timing wrappers from the real Phase 7/10, AI, Havok-lock, watchdog,
  and scrap-GC operations while retaining those operations and their order.
  Keeps the registered-radio load repair; it is not the radio timing wrapper.
- Removes the three opt-in radio query/traversal/station-mode profiling hooks,
  reporting TLS, branch probes, and slow-scan aggregation. Preserves the scan
  context and pending-policy TLS used by the synchronous radio optimization.
- Removes profiler-only pool/block timing snapshots and ragdoll/post-load
  timing updates. Keeps allocator accounting, cumulative failure/dashboard
  counters, load provenance, hang heartbeats, and the memory watchdog.
- Removes the helper's slow-frame profiling control and shipped setting.
  Preserves obsolete-key acceptance and the startup config's existing field
  layout with an inert compatibility value rather than a schema/layout
  migration. General QPC/stopwatch and log-throttling helpers remain: save
  integrity, LOD, IO, and failure diagnostics have independent consumers.

The owner explicitly authorized offline-only removal for this task, overriding
the root native-runtime gate for this scoped change. Qualification uses the
existing allocator regressions, affected core/helper suites, supported 32-bit
release build, formatting, and diff review. The change removes pre-CRT hook
preparation, static timing owners, and radio reporting TLS; it adds no startup
owner or migration and preserves config value-graph storage. Game startup,
radio playback, synchronization, and frame pacing remain unverified in game.
This authorization does not extend to unrelated engine changes.

The actor guard adds one form-ID read to actor destruction. Only retiring
`FFxxxxxx` actors walk their containers. One allocator inspection reads all
needed fields from each FormCount or list node; it does not reclassify the
allocation once per field. Mode `2` takes the existing gheap metadata locks for
exact ownership. Modes `0` and `1` take the relevant native SBM pool lock only
on this cold dynamic-retirement path, read geometry, page state, local
free-list links, and requested fields in one snapshot, then use cached
process-heap validation only for non-SBM candidates. It adds no per-frame,
per-allocation, or ordinary free-path work. The walk is allocation-free and
bounded. Corruption logging is power-of-two limited.

## July 29, 2026 ScrapHeap VAS failure and reusable reserve

This incident establishes a ScrapHeap backing defect under transient 32-bit
VAS pressure and the bounded correction. It does not establish the exact
instruction that raised the final access violation.

### Evidence and classification

Inputs:

- `.reports/psycho-engine-fixes-latest--oom.log`, SHA-256
  `3fb0aa7b5d6b88f5bf31c39f0ffe107f586cf6f4b703f2e459d42e2dea9560a0`;
- `.reports/CrashLogger--OOM.log`, SHA-256
  `99726791d7471bdc7e9727c97dda6a0d65a792634283f30768c84ae3db9fd3bd`;
- supported `FalloutNV.exe`, 16,084,808 bytes, SHA-256
  `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`;
- `analysis/ghidra/output/memory/audio_playback_lifetime_audit.txt`;
- `analysis/ghidra/output/memory/scrap_heap_identity_thread_contract.txt`;
- `analysis/ghidra/output/crash/crash_00559506_oom_null_audit.txt`.

Proven runtime facts:

- the process repeatedly fell from roughly 840-930 MB free VAS to 76 MB,
  47 MB, and 34 MB, with largest holes of 25 MB, 15 MB, and 1 MB;
- each sampled collapse recovered on the next minute, so the existing
  60-second full `VirtualQuery` interval cannot exclude a shorter collapse;
- the last complete sample, 57 seconds before the crash, had 911 MB free and
  a 175 MB largest hole;
- at `2026-07-29T01:02:31.032Z`, one 128 KB ScrapHeap region exhausted both
  mimalloc's attempt and Psycho's direct `VirtualAlloc` attempt, then used one
  precommitted emergency region;
- at least four more 128 KB mimalloc attempts failed in the following two
  milliseconds while their direct `VirtualAlloc` fallbacks succeeded;
- the report contains no ScrapHeap final-OOM line, gheap pool/block fallback,
  or gheap direct-VA failure. Every allocator failure visible in the log
  recovered;
- CrashLogger recorded `C0000005` on `[FNV] LibAudioUpdate` and Win32 error 8,
  then failed in its own exception handler before writing EIP, registers, or a
  stack.

The `Cannot create a copy of DbgHelp.dll, error: Access denied` line is not a
new deployment failure. Earlier complete CrashLogger reports in the same
writable `Crash Logs` directory contain the same warning and continue through
their calltrace and registry sections. No repository or game-install
permission change is justified by this incident; the material difference is
that the OOM report stopped immediately afterward with `Fatal error in
exception handler`.

The configuration reserved a 16 MB mimalloc arena but set
`mi_option_arena_max_object_size` to 64 KB. Mimalloc v3 routes a 128 KB request
around that arena to its direct OS allocator. `Region::new` then tried a second
fresh OS mapping. The normal ScrapHeap path therefore depended on obtaining
new VAS precisely during VAS collapse. The eight 128 KB emergency mappings
were removed from their reserve when leased and released on purge rather than
returned, so every recovered use permanently reduced future protection.

Win32 last-error is thread-local and a failed `VirtualAlloc` can set error 8.
The CrashLogger value is consistent with the recovered failure, but it is not
proof that the game later received `NULL`. The audio worker's direct static
allocation references use GameHeap; no direct ScrapHeap allocation is proven
in its top-level update functions. An indirect virtual callee remains possible.
Without the missing EIP and stack, the final AV could be an unchecked later
allocation, a stale object, or an unrelated consumer reached during the same
pressure event. No audio hook is justified by the thread name alone.

### Corrected ownership and allocation order

ScrapHeap now owns a protected reusable reserve independent of mimalloc:

- target capacity is sixteen 128 KB regions, or 2 MB committed at startup;
- startup falls back to eight regions, or 1 MB;
- allocator activation fails transactionally if the 1 MB minimum cannot be
  established;
- idle slots remain committed and reserved but are `PAGE_NOACCESS`;
- acquiring a slot changes only that 128 KB range to `PAGE_READWRITE`;
- releasing it restores `PAGE_NOACCESS` and returns it at the tail of a FIFO;
- a failed protection transition permanently retires that slot;
- an `Arc`-owned slot lease prevents the backing reservation from being
  released while any `Region` refers to it.

Allocation order is existing region, standard reserve slot, exact dynamic
`VirtualAlloc`, then one reserve recheck for a concurrent return. Requests
larger than a standard region go directly to exact dynamic backing and cannot
consume the safety reserve. Only a complete acquisition failure enters the
cold OOM path. That path drains at most 32 already queued heap identities,
purges only identities whose live count is still zero, and retries three
times. It never purges a live heap, re-enters vanilla recovery, or calls
mimalloc collection.

Normal regions no longer call mimalloc. Mode `1` therefore does not initialize
or reserve a dormant mimalloc arena. Mode `2` retains mimalloc for CRT
ownership only and establishes the mandatory gheap and ScrapHeap reservations
before mimalloc takes its optional CRT arena. The 64 KB mimalloc arena ceiling
is unchanged.

Mimalloc v3.7.2 initializes its own metadata when Windows loads the MinGW-built
core DLL and uses native TLS callbacks for thread cleanup. Under the default
upstream options, this initialization reserves no CRT arena. The explicit
mode `2` arena reservation still follows the mandatory gheap and ScrapHeap
reserves. Syringe's pre-CRT barrier still controls whether the engine allocator
hooks can activate.

### Lifetime, locking, and accounting invariants

The existing five-second collector and last-free enqueue timing remain
unchanged. A slot cannot return until `checked_purge` has rechecked a zero live
count while holding that heap's state lock, unpublished `hot_region`, cleared
the region pool, and advanced the generation. This preserves the prior
post-purge invalidation boundary. `PAGE_NOACCESS` gives an idle reserved slot
the same invalid-access behavior as the previous released mapping. FIFO reuse
extends the interval before the same address is selected again.

Lock order is heap-map lookup, one heap's state lock, then the reserve lock.
Reserve acquisition and release never hold the reserve lock while walking or
purging another heap. Existing-region allocation adds no reserve access,
VirtualProtect call, scan, allocation, or log. New-region lifecycle replaces
routine mimalloc/VirtualAlloc/VirtualFree churn with one cold reserve lock and
two protection transitions.

Live ScrapHeap accounting still counts only region capacity currently
published to heaps. Separate counters expose reserve total/usable/in-use/high
water, reserve misses, retired slots, protection failures, dynamic live/total
regions, dynamic failures recovered by the reserve recheck, bounded reclaim,
and final failures. A dynamic mapping failure captures Win32 error, thread ID,
ScrapHeap identity, requested size/alignment/capacity, tick, and a synchronous
`VirtualQuery` summary. VAS summaries also separate committed private, mapped,
image, and unknown bytes. Failure logs remain power-of-two gated; normal
allocation does not log.

### Three-way acceptance

OOM safety improves because up to 1-2 MB of normal ScrapHeap growth no longer
requires a new mapping during a VAS collapse. Oversized and reserve-overflow
requests retain their previous dynamic coverage and honest final `NULL`.

UAF behavior does not make idle ScrapHeap bytes readable. A released slot is
protected before it becomes available, protection failure removes it from
service, live-count and generation gates remain, and FIFO avoids immediate
same-slot reuse. Gheap pool/block zombie readability is outside this change
and remains unchanged.

Performance cost is 1-2 MB of early committed VAS, one reserve lock only when a
new standard region is required or purged, and cold `VirtualProtect`
transitions. Existing-region bump allocation and free are unchanged. The
eliminated per-region OS allocation and release calls should reduce mapping
churn, but runtime hitch evidence remains required.

Validation completed on `i686-pc-windows-gnu`:

- 11 focused ScrapHeap tests passed, covering reserve return, idle
  `PAGE_NOACCESS`, bounded exhaustion, high-water accounting,
  protection-failure retirement, live-count purge exclusion, oversized
  dynamic backing, concurrent shared-identity allocation/free, bounded queued
  reclaim, forced reserve-plus-dynamic failure evidence, and preservation of
  reserve capacity for oversized requests;
- all 111 `psycho-engine-fixes` tests and its doctest target passed, including
  rejection of a non-advancing `VirtualQuery` walk before partial VAS totals
  can be published;
- all 12 `libpsycho` unit tests passed, including memory-type classification;
- the full supported release build passed for `syringe`,
  `psycho-engine-fixes`, `psycho-engine-fixes-helper`, and `omv` before
  concurrent OMV depth-provider edits appeared in the worktree;
- after the documentation and VAS forward-progress regression were added, the
  release build passed again for `syringe`, `psycho-engine-fixes`, and
  `psycho-engine-fixes-helper`; the combined command is currently blocked only
  by unrelated, concurrently changing OMV depth-provider compilation errors;
- private-item rustdoc generation completed for `psycho-engine-fixes` and
  `libpsycho`; remaining warnings come from unrelated existing documentation;
- targeted `rustfmt --check` for every allocator-touched Rust source and
  `git diff --check` passed; the repository-wide formatting check currently
  reports only the concurrent unformatted OMV depth-provider files.

The crate-wide `libpsycho` doctest command still has one unrelated existing
failure: logger documentation uses unsuffixed `0xDEADBEEF`, which overflows
`i32` on the supported 32-bit target. That source was not changed as part of
this allocator correction. Extreme-modlist runtime validation and a complete
CrashLogger stack remain pending.

## August 22, 2026 retained-medium-block OOM candidate

This incident proves 32-bit process VAS exhaustion and a gheap recovery
coverage gap. It does not identify the final native allocation owner or faulting
instruction. The preserved CrashLogger report is
`.reports/CrashLogger.2026-08-22-20-01-46.log`; the live Psycho log was
inspected before a later game launch replaced the `latest` file.

### Runtime evidence

The mode-2 session started with 1,004 MB free VAS. A startup/load burst grew
the medium tier from five to 27 independent blocks, and it later reached 32
blocks. Immediately before the crash:

- the medium tier held 154 MB live in 512 MB committed across 32 slots;
- direct VA had no live allocation, and pool, block, and direct-VA counters
  were stable or decreasing;
- total free VAS fell from 196 MB to 43 MB in one minute;
- the largest free hole fell from 15 MB to 1 MB;
- process commit rose by 325 MB and private commit rose by 328 MB while mapped
  and image commit were effectively stable; and
- CrashLogger ended with access violation `C0000005`, Win32 error 8, and no
  usable instruction or stack because its exception handler also failed.

The final surge therefore occurred outside the logged gheap tiers. The thread
label `LibAudioUpdate` does not prove audio ownership, and save activity near
the end does not prove a save allocation caused the surge. The current
ScrapHeap reusable reserve reported no final failure, so this is not a repeat
of the July 29 ScrapHeap backing defect.

Normal medium frees coalesce cells but retain every 16 MB reservation and its
committed prefix. Before this correction, the only empty-block release was
reachable after Psycho's own direct-VA allocation failed. A D3D, audio, or
other Win32 consumer could therefore exhaust process VAS without entering that
recovery path even when gheap owned completely empty medium blocks.

### Bounded correction

This August 22 candidate released an empty block directly from Phase 10. The
August 29 evidence below proved that empty-block retirement alone did not
address the dominant partially-live pinning pattern. It is superseded by the
barrier-protected lifecycle and extent placement contract in the next section.

The watchdog remains diagnostic-only with respect to mutation. On its existing
detailed cadence, an actual `VirtualQuery` sample publishes an allocation-free
request only when total free VAS is at or below 200 MB or the largest hole is
at or below 96 MB. Commit growth alone cannot publish a request.

The existing Phase 10 pressure span consumes the latest request on the main
thread. It tries the block mutex without waiting; contention leaves the request
pending for the next frame. One successful consumption may release every
fully empty, independently VirtualAlloc-backed medium block. It never releases
a block with a live allocation or an adopted Default-heap tail, and it never
calls PDD, Havok, cell unloading, IO cleanup, or a vanilla OOM stage. A
`VirtualFree` failure preserves the block and ownership map. The next detailed
high-pressure sample may publish another request, which bounds retirement to
at most one attempt per detailed sample instead of coupling it to `free`.

Cold snapshots now distinguish empty/reclaimable VirtualAlloc slots from
committed slack stranded inside partially live blocks. If reporter evidence
shows few or no empty blocks during pressure, this candidate cannot recover
the retained VAS. Allocation placement or an exact-size transient lane then
requires a separately captured size/lifetime trace; no threshold or placement
change is authorized by the aggregate incident counters alone.

### Three-way tradeoff and acceptance

- **OOM recovery:** external Win32 consumers can now benefit from empty gheap
  reservations before their own allocation fails. The correction cannot move
  live cells or recover slack inside a partially live block.
- **UAF protection:** normal and watch-pressure frees remain readable and
  unchanged. During proven high VAS pressure, stale pointers into a completely
  empty retired block become unreadable. This is the same last-resort tradeoff
  already made after a direct-VA failure, but it can occur before Psycho sees
  an allocator failure.
- **Performance:** allocation and free placement are unchanged. Detailed
  sampling extends an existing non-blocking snapshot; Phase 10 uses `try_lock`
  and does no work without a pending request. Retirement is bounded by the
  watchdog cadence, preventing the prior rapid retire/recommit cycle.

The candidate is offline-qualified only after the production block path proves
that empty VirtualAlloc slots return to `MEM_FREE` while live and Default-tail
blocks remain valid, the affected tests and supported release build pass, and
the startup footprint checks pass. Runtime acceptance still requires the same
modlist, save, route, settings, and Proton/Wine workload to pass its previous
failure point with a recorded pressure request/recovery outcome and without an
OOM, UAF, or allocator-hitch regression.

## August 29, 2026 transition-retention and native-retry correction

This is the current allocator and engine-memory lifecycle contract. The
preserved combined report is `.reports/mixed-logs-crash.txt`; native proof is
in `analysis/ghidra/output/memory/gheap_oom_deferred_retry_contract.txt`, with
the IO ownership constraints in `docs/parallel_io_engine_contract.md`.

### Runtime root cause

The report proves allocator retention rather than a growing live medium
working set. At `05:18:57`, 30 fixed 16 MiB blocks held 323 MiB live and 474
MiB committed, leaving 150 MiB stranded in partially live blocks. Before the
final failure, the tier had grown to 47 blocks while live bytes had fallen to
233 MiB; commit had risen to 752 MiB and stranded committed bytes to 502 MiB.
Almost every block was partially live, so empty-block pressure retirement
normally had nothing to release. Small survivors and transition-sized buffers
shared the same fixed extent and made the transient reservation lifetime equal
to the survivor lifetime.

The small tier independently retained reservation tails. The final stable
sample reported 543 MiB committed inside 672 MiB of pool user reservations.
The former 8 MiB reservation paired with 1 MiB progressive commit, so each
active class/subpool could retain up to 7 MiB of unusable uncommitted tail.

These two Psycho-owned mechanisms consumed about 630 MiB of address space
beyond then-live allocator payload at the last sample: 502 MiB of committed
medium slack and 129 MiB of pool reservation-over-commit. The final minute also
contained a separate process-wide burst: free VAS fell from 641 MiB to 225 MiB
while the logged pool was stable and the medium tier added only one 16 MiB
block. At the failed 22,369,768-byte direct allocation, 202 MiB remained free
but the largest hole was only 21 MiB. The report therefore proves both
Psycho-owned long-session fragmentation and a final external/native allocation
burst. It does not identify the owner of that final burst; D3D, a plugin, or a
specific content package remains unresolved.

### Allocator correction

Pool reservation and commit are now both 1 MiB. Each class advances to another
slab only after the current slab is full, bounding uncommitted user tail to
less than one slab per active class instead of less than 8 MiB. Address
classification expands from 8 MiB `u8` slots to 1 MiB `u16` slots because the
same configured capacity now has 733 lazy descriptors. Pool frees remain
out-of-band and pool slabs remain mapped, preserving the established readable
zombie contract.

Medium requests are separated by lifetime/size geometry:

- requests through 1 MiB share independently reserved 1 MiB extents;
- larger requests receive request-sized, 64 KiB-rounded extents and never
  share with small survivors;
- four shards replace the process-wide allocator mutex;
- each shard owns fixed two-level availability bitmaps for small and large
  extents;
- one process-wide 64 KiB-page table gives constant-time shard/extent dispatch
  for free, size, and pointer validation; and
- ordinary variable free coalesces preallocated metadata without overwriting
  payload or releasing address space.

This placement makes a transition-sized allocation independently reclaimable
after its own lifetime ends. Fully empty VirtualAlloc extents are released
only from the coordinated engine-memory lifecycle. Adopted Default-heap tail
space is never independently released.

### Native cleanup and retry contract

The supported executable's `GameHeap::Allocate` at `0x00AA3E40` owns a
synchronous allocate/cleanup/retry loop through the stage executor at
`0x00866A90`. Replacing that entry with pure tier dispatch had removed the
engine recovery policy. Gheap retries the original request after each native
stage 0 through 6, preserves stage 5 repeats and retries after emergency
extent retirement. A process-wide owner prevents recursive destruction.
The shared stage hook uses its captured predecessor. The ordinary allocation
and free paths have no new checks.

#### IO and physics ownership

The [worker and pause instructions](../analysis/radare2/output/gheap_pause_order_20261226.txt)
and [constructor and fixture evidence](../analysis/radare2/output/gheap_pause_fixture_20261230.txt)
apply to the supported 1.4.0.525 i386 executable identified above. A worker
can hold its iteration token at +0x1C while waiting in GetNext for the
manager lock at +0x20. Returning a probed token while retaining that lock
allowed an outer native pause to wait forever on that worker.

1. [Admission](../psycho-engine-fixes/src/mods/heap_replacer/gheap/engine/io_barrier.rs)
   rejects shutdown, self ownership, missing workers, mismatched clone
   callbacks, an existing pause and incomplete resume. It reserves each
   worker token and the ModelLoader +0x28 clone token, when present, with
   zero-time kernel waits. It then tries the TES Havok update section
   at `0x011C3D84` and the native dequeue try-lock at `0x0078D200`
   (ECX lock, AL success, plain RET). Refusal unwinds owned resources.
   Preventive work makes one attempt. Emergency admission retries busy
   resources for up to 500 ms, with no partial reservation held on sleep.
2. A successful depth transition from zero to one commits the reservation.
   Each acquired token transfers once to native resume. The manager's
   paused count includes IO workers only. The clone uses its paired callback.
   The 12-byte state from `BeginMemoryFree` at `0x00878160` stays live
   through `EndMemoryFree` at `0x00878200`. Their nested pause goes from
   one to two and back to one without waiting on an owned token.
3. The native stage or `FreeReleasedObjects` and empty-extent retirement
   finish before restoration. The guard releases the dequeue lock and
   Havok section before the outer resume returns worker and clone tokens.
   Unrelated pauses keep their native path.

Stage 8 publishes pass 6. A recognized IO worker outside the dequeue and
physics locks yields its iteration token, sleeps for the retry interval and
reacquires that same token before resuming. A submission wake on +0x10
cannot authorize task execution during cleanup. Other callers sleep without
a token transfer. The worker claims its attempt atomically before yielding.
The native stage-0 reset at `0x00866AD6` therefore survives a suspended
worker's return. The shared 15,000-attempt policy gives no elapsed-time
guarantee. A worker cannot resume a live task on a timeout.

#### Main-thread admission and acknowledgement

The [retail frame and memory-check disassembly](../analysis/radare2/output/gheap_memory_check_20261230.txt)
covers the following mode-2 CALL sites. They install with the gheap
transaction at the pre-CRT barrier. There is no new thread, TLS owner,
configuration field or helper callback.

- Phase 10 retains baseline calibration. The frame ends parallel update
  when active at `0x0086ED66`. Swap waits for rendering at `0x00870426`
  and releases the renderer at `0x00870594`. Both AI wait paths and
  skipped AI converge at `0x0086EE5F`. After non-render-safe AI work,
  the `0x0086EE6A` bridge calls the captured post-threads routine once
  (Main in ECX, no arguments, plain RET). Queued work and menu processing
  return before preventive cleanup. The following call overwrites EAX.
- The watchdog owns a single pending pressure generation. A complete
  healthy sample cancels it. An unavailable extent snapshot preserves it
  unless virtual address space alone warrants a new request. The main
  thread defers on active linear AI, tracked save/load, the loading/menu
  flag, a missing player or the existing heartbeat sound filter. Only the
  generation actually serviced is acknowledged. The sound is independent
  of cell ownership. Preventive work never requests stage 5 cell eviction.
- The frame at `0x0086EAC9` and loading callback at `0x00446EAC` both
  reach CheckMemoryLevel. It tries its own section at +0x14, reads
  MemoryManager +0x134, iterates inclusively, ignores the stage return
  and resets the signal. The [paired bridges](../psycho-engine-fixes/src/mods/heap_replacer/gheap/engine/memory_check.rs)
  at `0x008780A4` and `0x008780F3` require the retail read and reset
  targets (ECX manager, EAX result, plain RET). Nested, non-main and
  active linear AI checks leave the signal pending. The first refusal
  suppresses further waits and the reset for that pass. A later check
  can repeat earlier stages. A racing worker publication survives reset.
  Direct allocation callers consume the next stage. The allocator at
  `0x00AA3FE6` also reads the byte permitting system allocation. On
  refusal the hook sets that byte and publishes work for a later check.

The isolated i686 test `retail_pause_dequeue_progress` uses a relocated
private image and kernel semaphores. It covers native dequeue, nested
pause, two workers and clone, contention rollback, refusal through both
memory check arguments, a concurrent publication, and stage-0 reset
during a worker yield. The watchdog measures admitted pressure work from
before admission through resume. Its recovery marker distinguishes
admission, setup, cleanup, retry, retirement, restore and resume.

Deferral trades temporary VAS headroom for reader exclusion. Empty
extent eligibility, zombie readability and reuse order are unchanged.
A busy admission can defer repeatedly. Synchronous allocation failure
cannot wait for a later frame, and the Havok section alone does not prove
every AI, plugin or suspended-task reference safe. The offline fixture
does not exercise full scene teardown, transition callbacks or actual
queued asset delivery. The December 25 wait site remains unattributed.
The owner confirmed playtest acceptance of the recovery fix on 2026-12-30.
The [pressure and transition workload](gheap_decomp_audit_and_fix_plan.md#release-qualification)
remains the regression scenario for future changes.

### Radio ownership during recovery

The [supported executable disassembly](../analysis/radare2/output/gheap_citadel_audio_20261214.txt)
shows native callers at `0x005B6CD0` and `0x008782B0` passing a 12-byte
stack record and three true flags to `BeginMemoryFree`. Both forward byte
`+5` to `FreeReleasedObjects` and pair setup with `EndMemoryFree`. Neither
caller wraps this work in a radio transition. The former Psycho calls to
`0x008324E0` could stop and release both handles, clear the current station
and then enable radio regardless of its previous state. A sustained signal
of six at MemoryManager `+0x134` can dispatch seven separate guarded stages
from `0x008780E5`. Each admitted stage used to repeat those calls.

Modes 2 and 3 share this recovery boundary. Removing the two calls preserves
the native stage results, IO exclusion, retirement policy and object reuse
rules. The registered-station load resolver and normal playback keep their
own lifetimes. The radio function supplies no physics exclusion. The
conditional TES critical section at `0x00453860` has no verified lock order
across an entire recovery transaction.

In mode 2 the existing watchdog reports the latest completed recovery per
native stage, main allocation retry sequence, audio worker retry sequence
and admitted pressure cleanup on each five-second poll. `started_ms_ago`
is relative to reporting. `elapsed_ms` uses the Windows tick clock and
saturates at `65535+`. The two radio values sample the enable byte
`0x011DD434` at the interval endpoints. A failed read gives `unknown`.
Pressure timing includes admission and restore. Radio sampling starts after
setup to avoid probing on deferred frames.
The audio worker match uses the recorded thread ID at `0x011F6EF0 + 0x138`
from `0x00AD9F91`. Thread IDs can be reused. These observations do not
establish sound playback or identify the cause of an audible event.
Only exceptional paths publish samples. Normal allocations do no timing or
audio reads. Reporting takes no engine locks and calls no audio functions.

The owner heard the Citadel noise again during load. Removing the radio
transitions was insufficient. The cause remains open.

The [mode 2 session](../.reports/20261214-gheap-spill/session.txt) spans
about 71 minutes. All 984 pool refusals were counted by the first minute.
The sampled refusals were 400 or 448 B requests in the 448 B class.
Exact spill slack stayed at 700 KiB across 71 samples. The two pressure
cleanups took 25 and 9 ms after setup, both with radio off at both ends.
No audio worker retry was recorded. This pattern cannot account for a
regular half-minute event on its own. Ordinary pool reservations grew from
286 to 323 MiB. Minute summaries miss individual growth and lock waits,
and neither log timestamps the audible event.

The engine error log contains 27 forced 2D playback warnings, including
21 for plains wind gusts, and 22 failed lookups with an empty sound name.
These entries have no timestamps or cell identifiers. In the
[retail audio code](../analysis/radare2/output/gheap_audio_load_20261214.txt)
the failed lookup returns false at `0x0082D317`. The multichannel WAV path
changes playback flags and logs at `0x00AEB83A` before the
[GameHeap buffer allocation and clear](../analysis/radare2/output/gheap_citadel_audio_20261214.txt#L293).
Loading a sound can therefore generate heap work. The audio worker tries
the manager lock at `0x00ADDC26` and skips the protected update on a miss.
Neither the warnings nor the lock path establishes which sound played,
whether the worker fell behind or whether allocation delayed it.

### Three-way acceptance and unresolved runtime gate

- **OOM/VAS:** 1 MiB pool slabs eliminate 7 MiB first-use tails; size-banded
  extents prevent small survivors from pinning transition-sized allocations;
  the native allocate/cleanup/retry policy is restored; and pressure cleanup
  can release empty extents before an external consumer exhausts the process.
- **UAF:** ordinary pool and medium frees still leave payload readable. Empty
  medium mappings become unreadable inside the IO and scene transaction.
  Preventive work follows the AI waits. The TES Havok section covers
  destruction, but synchronous recovery still lacks a general AI join.
  Pool slabs and Default-tail extents retain their existing lifetime rules.
- **Performance:** small-pool hot allocation still begins at one class hint;
  medium allocation takes one shard lock and bounded bitmap/list work, and
  pointer dispatch is constant-time. The costs are more lazy 1 MiB OS
  reservations, about 64 KiB more initialized block-directory storage plus
  7.5 KiB more heap-owned pool-directory storage, and cold native cleanup only
  on proven pressure or allocation failure.

Two executable regressions cover the allocator mechanisms. Against the old
production code, one 3,584-byte allocation committed 1 MiB but reserved 8 MiB;
the corrected path reserves exactly 1 MiB. A transition workload containing
12 small survivors and 12 nearly-16-MiB transient allocations previously left
all 12 large reservations pinned; the corrected path retires all 12 large
extents while retaining the survivors in bounded 1 MiB extents.

The final native/D3D burst owner, the exact lifetime of every small survivor,
and gameplay hitch/plateau behavior remain unresolved by static evidence. The
change alters pre-DeferredInit storage and allocator descriptor ownership, so
the representative Proton load-to-gameplay startup gate also remains required.
The supported release artifact retains the baseline imported capability set,
TLS section size, and TLS callback names; no configuration layout or startup
callback was added. This static comparison does not replace the startup gate.
Until the supplied transition-heavy route confirms stable gameplay, at least
one pressure or OOM recovery when exercised, and a non-degrading VAS plateau,
this is an offline-qualified production candidate rather than runtime-accepted
support.

## August 31, 2026 save-load placement regression

The reporter's immediate load test of the preceding candidate did not reach
gameplay. The live `psycho-engine-fixes-latest.log` records 220 small and 17
large medium extents between `22:19:59.097` and `22:22:42.249`. Long contiguous
runs place successive extents about 0.50-0.55 seconds apart. Every logged
extent landed in low/mid VAS through the normal `VirtualAlloc` fallback; none
used the attempted high candidate. The main-loop watchdog then reported a
46,117 ms stale heartbeat while the save remained in load state 5 at
`changed-form-owner-enter`.

This failure precedes the new reclamation policy. At the watchdog samples,
total free VAS remained 942 MiB and then 845 MiB, the largest hole remained
637 MiB, no allocator reserve failed, `heap_trigger` was zero, all PDD queues
were empty, and no `[MEMORY] Native reclamation` transaction ran. The load was
therefore not blocked by pressure cleanup, PDD, an IO barrier, or an exhausted
VAS hole.

The allocator path establishes the cause. Each of four medium shards started a
manual `VirtualQuery` walk at `0xFE000000`. Pool slabs are independent 1 MiB
reservations growing down from the same range, so a new extent revisited those
mappings and then attempted an exact address that could race further pool
growth. When that placement did not succeed, the shard retained its original
scan start and repeated the work for its next extent. Splitting former 16 MiB
blocks into 1 MiB extents correctly removed survivor pinning, but multiplied
this preexisting unbounded placement work from tens of block creations to
hundreds of extent creations. The resulting delay accounts for the observed
load stall; the VAS and lifecycle counters exclude the alternative new paths.

The correction retains the size-banded allocator and native lifecycle:

- frequent 1 MiB extents go directly to normal OS placement, which the failed
  run already demonstrated clusters adjacent low/mid reservations;
- rarer request-sized large extents use one `VirtualAlloc` reservation with
  `MEM_TOP_DOWN`, which Microsoft defines as selecting the highest possible
  address, and fall back once to normal placement if necessary;
- the pool's cold high-address search consults the medium tier's published
  64 KiB ownership directory, avoiding repeated failed exact reservations for
  top-down large extents; and
- no pool/block free, readable-zombie, pressure threshold, native cleanup,
  barrier, or tier-dispatch behavior changes.

The deterministic work bound is now one reservation call for a new small
extent and at most two for a new large extent. It contains no `VirtualQuery`
loop and no per-shard high-scan restart. The three-way impact is:

- **OOM/VAS:** small reservations retain the observed adjacent OS clustering;
  large transition buffers still prefer high VAS, remain independently
  releasable, and cannot be pinned by small survivors.
- **UAF:** payload readability and barrier-protected empty-extent retirement
  are unchanged.
- **Performance:** hot allocation/free and shard locking are unchanged. Cold
  extent growth is constant-work with respect to process mapping count; the
  pool avoids syscalls for published medium-range collisions. Microsoft notes
  that top-down placement can be slower with many allocations, which is why it
  is excluded from the high-count 1 MiB path.

The reporter subsequently confirmed good results with the corrected candidate
on the affected save-load workload. This closes the immediate blocked and slow
load regression for that artifact and setup. No post-fix log or timing was
supplied, so exact load duration and the long-session VAS plateau remain
unquantified.

Because medium allocation is already active before `DeferredInit`, this is
also startup-sensitive. Relative to the deployed failing candidate, the
reviewed release DLL has the same import sequence and eight-byte TLS section;
the correction adds no configuration, static owner, callback, or worker. The
successful reporter run reached the affected gameplay load, providing the
required startup observation for this correction without proving unrelated
future footprint changes safe.

## September 1, 2026 bounded-metadata and reuse-distance candidate

The accepted August 31 placement correction removed the save-load stall. Its
post-fix allocator log also exposes the next bounded costs rather than another
VAS collapse. Near the end of the supplied session, the pool held about
325-326 MiB, the block tier had 281 slots with 118 empty, and approximately
147 MiB live occupied 345 MiB committed. About 167 MiB was immediately
reclaimable and only about 30 MiB was stranded inside partially live extents.
The process still had about 625 MiB free VAS with a 454 MiB largest hole. This
is materially different from the August 29 failure, where partially live
blocks stranded 502 MiB and the largest hole fell below the failed request.

One remaining cross-tier defect is direct: pool class 21, the exact 448-byte
class, used all thirteen configured slabs and then recorded 983 refusals. The
accepted allocator routed each refusal into the general variable block tier.
That preserved allocation success but mixed a sustained small-object lifetime
back into the tier whose reclaimability depends on whole 1 MiB extents. The
source also performed routine `BTreeMap`, `BTreeSet`, `HashMap`, and nested
`Vec` mutation for variable-block placement, and request-sized large extents
paid that general metadata cost despite holding only one live allocation.

The correction is allocator policy, not a diagnostic build:

- after the configured pool slabs refuse a class, that class receives a
  dedicated 1 MiB exact-spill extent with an out-of-band FIFO and no unrelated
  allocation sizes;
- a completely empty variable extent is converted to the needed exact class
  before any new reservation is made, preserving the existing VAS map when
  possible;
- exact resource failure enters the established native cleanup/retry path
  instead of falling back into a variable extent;
- variable extents use 32 subdivisions per power-of-two range, fixed bitmaps,
  intrusive free links, and an exact-start table allocated once when the
  extent is created; request rounding remains below 3.125 percent;
- shard-level small and large availability uses fixed bitmaps and intrusive
  slot links, so allocation does not create or destroy collection nodes;
- request-sized large extents keep only their live/usable-size state and do
  not allocate variable-cell metadata;
- pool and exact-spill returned cells are reused in release order. This keeps
  immediate capacity availability and readable freed bytes while maximizing
  reuse distance within the active class; it is not an epoch quarantine; and
- once the block address directory publishes ownership, a retirement race
  remains fail-closed for free, size, and live-state consumers. A missing or
  replaced slot cannot fall through into the vanilla or CRT allocator domain.

### Rejected pool returns

The two duplicate returns in
`.reports/psycho-engine-fixes-latest--stale-lods.log` (lines 558 and 681)
hit the 80-byte class. The slab lock still protects the issued-cell check
and FIFO mutation. Rejection now drops it before formatting any error.
Only the first eight duplicate rejections attempt to record up to sixteen
raw stack addresses. The stack can be empty. It describes the second caller
only and cannot identify the first release or prove a reuse race.

This adds no per-cell storage, spill demand, quarantine or successful-free
stack walk. Freed payloads remain untouched. Reservation, recovery barriers,
Havok locking and reuse order stay unchanged. The offline duplicate test
checks both the tail and a linked free cell before issuing them again.
The responsible engine owner and in-game acceptance remain open.

### Three-way effect

- **OOM/VAS:** exact spill prevents observed 448-byte overflow from seeding
  general variable extents and reuses an empty extent first. It still consumes
  one 1 MiB reservation when no reusable extent exists, remains subject to the
  shared slot bound, and is retired only by the existing barrier-protected
  lifecycle. No pressure threshold, PDD stage, worker barrier, or mapping
  release rule changes.
- **UAF:** FIFO increases the number of same-class releases before an address
  is reused, while all free paths continue to leave payload bytes untouched.
  It does not prove arbitrary stale-pointer safety; targeted engine guards
  remain required. The ownership-race correction only changes invalid-input
  dispatch from foreign fallthrough to the allocator's existing fail-closed
  result.
- **Performance:** initialized pool allocation/free remains constant work under
  the existing per-pool lock. Exact spill uses one class head, variable and
  shard availability use bounded bitmap operations, and large extents avoid
  general cell maps. Variable metadata is preallocated for at most 292 cells
  and 512 exact-start slots; creation failure returns allocation failure rather
  than publishing a partially initialized extent. The cost is bounded
  per-extent side metadata and at most 3.125 percent variable-tier internal
  size rounding.

Offline regressions execute the production pool and block paths. They preserve
the original failures for reverse-order pool reuse and post-retirement owner
fallthrough, then require FIFO order and fail-closed ownership. Further
coverage fills and reopens an exact extent, proves exact spill can convert an
empty variable extent without mixing sizes, preserves freed payload, exercises
all variable size bands through repeated split/coalesce churn without metadata
growth, and proves large extents omit variable metadata.

This changes pre-Deferred allocator storage. The representative Proton/Wine
run started with this artifact, reached sustained gameplay, completed repeated
saves, and continued for approximately 50 minutes. The observed 448-byte
burst entered exact spill during initial loading, a later 192-byte burst also
entered its own exact class, and barrier-protected VAS reclamation completed
without an extent-release failure. The owner accepted the runtime result and
approved the commit after that session. No configuration, engine cleanup call,
module classification, or third-party compatibility branch is added.

## November 10, 2026 allocator-switch and sustained-VAS investigation

### Scope, authorization, and evidence

The owner reports an ordinary quicksave made in allocator mode `2` crashing
when loaded in mode `1`, with an invalid dynamic actor-container diagnostic,
and sustained VA growth toward critical levels. The incident logs were lost.
Neither save corruption nor a common cause for the two symptoms is established.

The owner explicitly authorized implementation without a runtime reproduction:
"This is exception - you cannot reproduce it in runtime". This incident-specific
authorization permits the allocator ownership and retention candidate below;
it is broader than the consumer-only exception in
[psycho_engine_fix_exception.md](psycho_engine_fix_exception.md). It does not
establish the lost crash's cause or runtime acceptance. The owner also requires
actual fixes in every candidate, with no diagnostic-only builds. Deployment,
packaging, and commits are not authorized.

Available evidence:

- The [November 5 mode-1 session](../.reports/20261105-johnny-mainloop-crash/psycho-engine-fixes-latest.log)
  records `ActorAllocation(Unowned)` load rejections and retirement-time
  FormCount ownership failures. Its downstream unresolved-radio-reference
  crash is documented in [save integrity](save_integrity.md#2026-11-05-quicksave-load-crash-unresolved-radio-formids-escape-rejection).
  These are historical observations, not a reproduction of the lost incident.
- The [November 6 mode-2 session](../.reports/20261106-havok-constraint-removal/psycho-engine-fixes-latest.log)
  contains fresh allocator snapshots showing substantial empty-medium
  retention. Its Havok exception is not attributed to VA pressure.
- The [archived latest session](../.reports/20261110-allocator-research/psycho-engine-fixes-latest.log)
  uses mode `2` and has no accompanying exception stack. It cannot establish
  the mode-1 failure or a sustained-session trend.
- Verified native evidence covers [dispatch and flags](../analysis/radare2/output/allocator_native_large_heap_contract_20261110.txt),
  [physical block chains](../analysis/radare2/output/allocator_native_large_heap_chain_20261110.txt),
  and [heap initialization and lifecycle](../analysis/radare2/output/allocator_native_large_heap_lifecycle_20261110.txt).
  The raw evidence identifies the supported executable.

### Native ownership correction

Previously, `allocation_state.rs` routed modes `0` and `1` through vanilla
SBM ownership and then Windows HeapValidate/HeapSize. The verified GameHeap
allocator at `0x00AA3E40` can use native Default/File allocations after an SBM
miss; Default is also a fallback. Small object size does not prove SBM ownership.
The November 5 rejected addresses lie within the logged Default reservation,
but their block headers were not captured. Their individual liveness remains
unknown. The coverage omission is proven independently of those allocations.

The new `native_large_state.rs` reader participates in classification, bounded
field reads, and mutation. It runs only in modes `0` and `1`, after SBM and
before Windows heaps. Mode `2` retains its existing ownership boundary.
In native modes, the Windows-heap step uses the cached process heap snapshot
and, on a miss, the heaps created after it. That snapshot is taken during core
startup, before the game's CRT heap exists; see the
[December 11 correction](#december-11-2026-native-allocator-mode-ownership-correction).
Queries still require caller-owned object lifetime across reads and
mutations.
The relevant native contract is:

| Property | Verified contract |
|---|---|
| Owner | GameHeap `0x011F6238`, Default slot `+0x110`, File slot `+0x68`; initialized at `0x00866EDB` / `0x00866FC6` with constructor `0x00AA78A0` |
| ABI | Native allocator `0x00AA8F50` and free `0x00AA98F0`: thiscall, one stack argument; constructor: thiscall, four stack arguments |
| Lock | Owner critical section `+0x20D8`, shared by native allocation/free and reader snapshots |
| Geometry | Capacity `+0x14`, bump `+0x24`, base `+0x30`, physical block count `+0x34`, first/last `+0x38/+0x3C` |
| Block | Previous physical header at `+0`, size/flags at `+4`, payload at `+8`; size mask `0x0FFFFFFF`, free `0x40000000`, decommitted `0x20000000` |
| Chain | Next header is `header + 8 + payload size`; native append `0x00AA9CA0`, coalescing `0x00AA9970`, tail retirement `0x00AA9A70`, serialization traversal `0x00AAA430` |
| Page purge | Free-block virtual `0x00AA7D60` decommits whole payload pages while preserving headers; retail heap-wide walker `0x00AA9FB0` calls the empty `0x00AAA0D0` helper |

The reader walks from the authoritative first block, checks previous links,
size/alignment, count/last consistency, and checked arithmetic within the used
reservation. It admits only an exact live payload start. Free, interior,
unissued, inaccessible, and inconsistent blocks are rejected. VirtualQuery
protects metadata reads across purged pages; page readability and reservation
membership never establish allocation ownership. Region caching is confined
to one ascending walk under the owner lock.

Heap owners have native game lifetime. The reader holds one heap lock through
bounded reads or the mutation callback and releases it before checking another
owner. It neither nests Default/File locks nor holds allocator locks during
native cleanup. `controller_sequence.rs` remains subject to its existing
native lifetime requirement; its array inspection/mutation now keeps the
native heap lock just as the SBM path does. There is no new allocation hook,
side registry, save-format conversion, or per-allocation scan. Cold guard cost
is linear in preceding native blocks and needs representative load-time
measurement; the candidate does not claim that cost is negligible.

Save-load diagnostics now say that ownership or structure could not be
validated, rather than declaring every preflight failure a corrupt dynamic
actor. They report `allocator_mode` separately from the native
`inventory_mode` argument. Existing load rejection and radio containment remain
in force. No inventory entries are discarded to make a load succeed.

### Measured VA retention and candidate policy

Selected fresh November 6 samples, MiB (UTC):

| Time | Free VA | Largest hole | Pool reservation | Medium live / committed | Empty medium reservation | Nonempty medium slack |
|---|---:|---:|---:|---:|---:|---:|
| 19:26:03 | 969 | 637 | 218 | 60 / 103 | 38 | 4 |
| 19:30:03 | 406 | 309 | 297 | 163 / 523 | 314 | 46 |
| 19:31:03 | 472 | 283 | 365 | 186 / 538 | 326 | 27 |
| 19:33:03 | 422 | 283 | 416 | 176 / 538 | 304 | 58 |

These observations prove material empty-medium retention, not a leak or
monotonic VA growth. The former watchdog requested cleanup only at 200 MiB
free or a largest hole at most 96 MiB. None of these samples qualified.

The candidate makes two behavioral changes:

1. Medium allocation first tries compatible existing capacity in every shard
   before any shard may reserve a new extent. Exact pool spill similarly
   checks all existing class FIFOs, then reusable empty variable extents,
   before growth. Local reuse still takes one shard lock. Cold misses take
   additional bounded shard locks, one at a time. Conversion keeps the existing
   exact-class metadata and payload-preservation rules. Concurrent allocation
   can change availability between probes; this is not a globally atomic fit.
2. Each complete detailed VAS sample compares empty releasable reservation to
   `max(total_free - 400 MiB, 0)`. Excess requests coordinated reclamation.
   Any retained empty reservation also qualifies when the largest hole is at
   most the existing 128 MiB warning floor. The emergency path remains active
   even when the block snapshot is unavailable. These are candidate policy
   limits reusing existing warning floors, not workload-tuned optima. Reclaiming
   empty extents increases free headroom and reduces retention, providing a
   natural reset; sustained demand can grow capacity again.

The watchdog still samples and publishes on its one-minute detailed cadence.
It performs no cleanup. Phase 10 defers requests when the existing player
heartbeat-handle filter or IO barrier refuses the transaction. The heartbeat
field supplies no streaming state. A verified pending-cell condition and
AI/Havok exclusion are open in the destruction plan.
Only fully empty allocator-owned VirtualAlloc extents are released there;
Default-tail extents and pool slabs retain their existing rules. Empty release
returns the whole reservation to `MEM_FREE`; decommit alone cannot recover VA.
This is an eventual pressure policy, not a hard instantaneous memory cap.
Fast bursts still use existing synchronous OOM recovery. Request rate remains
bounded to one per minute; shortening that interval needs actual map-walk and
cleanup-cost measurements.

The accompanying reporting correction puts live pool cells and overflow user /
metadata MiB into their proper fields. Previously those arguments were rotated;
the last sample actually had 6,520,061 live cells, 37 MiB overflow user reservation,
and 3 MiB overflow metadata. The summary now marks missed block snapshots as
unavailable and avoids duplicated commit units. No new telemetry-only build or
hot-path reporting is introduced.

### Qualification and remaining work

The production shard-dispatch regression failed before the change by reserving
a second extent despite compatible capacity in another shard. It passes with
reuse for variable and exact allocations and with cross-shard conversion of an
empty variable extent. Existing allocator retirement regressions check actual
VirtualQuery state after release.

An optional executable-backed regression relocates the verified executable,
resolves its real kernel imports, initializes its native CRT heap/thread state,
and executes unchanged native heap constructor, allocation, free, coalescing,
free-block decommit, and destruction routines. It checks exact/interior/free/
unissued classification and traversal past a decommitted payload page, and
confirms the old Windows-heap fallback rejects the native allocation. It runs
no game entrypoint and does not claim to reproduce a save load. The actual
pressure mailbox is also exercised with the recorded VAS/retention samples,
including missing snapshots and emergency pressure. The affected crate suite
and native regression pass, as do the supported 32-bit release build,
formatting, and diff checks. These are not game-runtime acceptance.

Three-way tradeoff: reuse and earlier empty retirement reduce demonstrated
avoidable reservation/retention (OOM/VAS); existing payload readability and
native destruction barriers are preserved (UAF); local reuse remains unchanged
but cold shard probes, native ownership walks, and earlier cleanup may add
contention or load/transition time (performance). No FPS or long-session plateau
claim follows from the offline tests.

The durable follow-up plan remains evidence-driven:

- **Save acceptance:** when the owner elects to playtest, compare `2 -> 1`,
  `1 -> 2`, and same-mode quickloads across fresh processes, including main-menu
  and in-game loads, dynamic inventories, retirement, and another save/reload.
  The lost crash's attribution and gameplay containment remain unresolved.
- **VA acceptance:** compare settled checkpoints on a fixed travel/load route.
  Measure total VA, largest hole, live bytes, empty reservation, actual releases,
  failures, and cleanup/load latency. The candidate's budget must not be
  described as tuned or sufficient before this comparison.
- **Residual growth:** attribute remaining pool occupancy, scrap regions, CRT
  arenas, and other mappings separately. An empty pool live-count does not
  prove stale readers have ended; do not release zombie-readable slabs without
  independent lifecycle authority. Growing live content cannot have a promised
  fixed VA plateau. No evidence currently authorizes a pool-retirement or
  unrelated resource-lifetime patch.

No game run, deployment, packaging, or commit was performed. Runtime acceptance
is explicitly unverified under the owner's reproduction exception.

## December 11, 2026 native allocator-mode ownership correction

### Report and evidence boundary

The owner relays user reports that the game crashes in allocator modes `0`
and `1`. No log, crash report, save, or modlist accompanies them, so the cause
of those specific crashes is not established. The change below fixes two
statically and offline-proven defects in the only mode-0/1-specific engine
path found. One of them is linked by an archived runtime log to a load failure
followed by a crash.

The [November 5 mode-1 session](../.reports/20261105-johnny-mainloop-crash/psycho-engine-fixes-latest.log)
shows the chain. `ActorAllocation(Unowned)` and `FormCount ... Unowned`
classifications made the actor-container guard detach containers and reject
the save, and the load owner was forced to fail. The process then crashed in
the documented [unresolved radio reference path](save_integrity.md#2026-11-05-quicksave-load-crash-unresolved-radio-formids-escape-rejection).
Both captured actor-container crashes that justify rejecting unowned storage
(July 24 and August 15) were mode-2 sessions.

The static review found no other mode-0/1-specific defect. It covered
allocator preflight and installation, the direct native allocation callers
(zero-allocation providers and the BSFile cache, which pass the native
GameHeap `this` and context), the vanilla SBM lock snapshot (matching the
native recursive spinlock at `0x0040FBF0`), and the Default/File reader.

### Proven defects

1. **Stale Windows-heap snapshot.** In the supported executable,
   `__tmainCRTStartup` calls `GetStartupInfoA` at `0x00ECC372`. That call is
   Syringe's pre-CRT barrier, where Psycho's core starts. It then calls
   `_heap_init` at `0x00ECC3CB` (`0x00EDDB6A`), whose `HeapCreate` at
   `0x00EDDB7F` publishes `_crtheap` at `0x012705BC`. CRT `malloc`
   (`0x00ECD1C7`) allocates from that heap, and so does the native GameHeap
   fallback `0x00AA4290`. The actor-container, save-integrity, and
   controller-sequence installers fill the `OnceLock` process heap snapshot
   during core startup, so it never contains the game's CRT heap or later
   plugin heaps. In modes `0` and `1`, every such live allocation classified as
   `Unowned`.
2. **Static Heap not classified.** The native dispatcher at
   `0x00AA3E40` chooses `[GameHeap + context * 4 + 0x0C]`. Slots `+0x0C`,
   `+0x18`, and `+0x30` (contexts `0`, `3`, `9`) hold Static Heap, constructed
   at `0x00866F08` by `0x00AA7400`. Its 0x183800-byte backing is one block
   obtained through `0x00AA4290`, so objects inside it are interior pointers
   that HeapValidate cannot admit. Whether gameplay objects use those contexts
   was not established.
   The native-mode classifier had no Static Heap tier, so its live blocks were
   `Unowned`. The actor-container guard detached on `Unowned` at retirement
   and rejected the whole save load on it.

### Correction

The guards keep their full rejection policy in every allocator mode. Native
modes now classify every native GameHeap provider, matching mode 2's coverage:

| Provider | Native evidence | Classification |
|---|---|---|
| SBM pools | table `0x011F63B8`, pool lock `+0x20` | existing cell geometry and free-list snapshot |
| Default / File | slots `+0x110` / `+0x68`, constructor `0x00AA78A0` | existing physical block-chain walk |
| Static Heap | slots `+0x0C`/`+0x18`/`+0x30`, constructor `0x00AA7400`, vtable `0x010A2884` | new header-chain walk |
| CRT fallback | `0x00AA4290` -> `malloc` `0x00ECD1C7` -> `_crtheap` | Windows heaps, including heaps created after the snapshot |

The constructor call sites prove there is exactly one Default (`0x00866EA7`),
File (`0x00866F90`), and Static (`0x00866F08`) heap.

- **Static Heap.** It is append-only. Allocation `0x00AA7530` stores a size
  header at the cursor (`+0x10`) and then advances the cursor, both under the
  lock at `+0x20`. Free `0x00AA75E0` is empty, size `0x00AA7780` reads
  `[ptr-4]`, and the destructor runs at teardown. Blocks below a cursor
  snapshot are therefore published, live, and immutable. The walk from base
  (`+0x0C`) within capacity (`+0x04`) needs no lock and admits only exact
  payload starts. Interior, unissued, and inconsistent chains are rejected.
- **Windows heaps.** `heap_validate::native_mode_heap_validated_size` checks the
  startup snapshot first. On a miss it re-enumerates process heaps and
  validates only handles absent from the snapshot. Mode 2's foreign-pointer
  free, size, and realloc paths keep the unchanged snapshot.
- **Exhaustiveness.** `allocation_state::ownership_is_exhaustive()` is true in
  mode 2. In modes `0` and `1` it is true while the native dispatcher
  `0x00AA3E40` and CRT `malloc` `0x00ECD1C7` keep their verified prologues.
  Then `Unowned` proves the storage is not a live GameHeap object, exactly as
  in mode 2.
- **Redirected provider.** If either entry was redirected,
  allocations may come from an unknown provider. Only then, and only for an
  `Unowned` pointer, the actor-container guard reads the required fields
  through `RegionReader`. The whole span must be committed, accessible, and
  free of guard pages before a fault-contained copy. Structural, registry
  identity, and aliasing checks still apply, and unreadable storage is still
  rejected. This proves readability, not allocation identity, so it never
  replaces exact classification.

Containers are never abstained from in any mode. The cost is a cold Static
Heap walk only for pointers inside its 0x183800-byte region, one heap-handle
enumeration on a snapshot miss, and two short prologue comparisons on an
`Unowned` result. Allocation hot paths are unchanged in every mode.

### Qualification

All executable-backed tests relocate the verified supported executable and
run unchanged native routines; no game entrypoint runs.

- `native_mode_windows_step_recognizes_game_crt_heap_created_after_core_startup`
  snapshots process heaps, then runs native `_heap_init` and CRT `malloc`.
  Before the correction the native-mode step returned `usize::MAX` (so the
  pointer was `Unowned`) for the live 640-byte allocation. It now returns
  `640`.
- `native_static_heap_blocks_classify_exactly` runs the native Static Heap
  constructor, allocator, and size routine. The previous last classifier
  step still returns `usize::MAX` for those blocks. The new walk reports each
  block live with the native size, and it rejects interior, header, unissued,
  and corrupt-chain addresses.
- `native_provider_entries_match_the_supported_executable` ties the
  exhaustiveness prologues to the executable.
- `foreign_words_require_readable_non_guard_storage` exercises the fallback
  reader on real pages: accepted, out-of-span, uncommitted, no-access, and
  guard pages. The guard bit is preserved.
- The affected crate suite, the supported 32-bit release build, formatting,
  and diff checks pass.

Runtime acceptance is pending. In each of modes `0`, `1`, and `2`, start a
fresh process, load a save that contains dynamic NPCs or creatures, play
through a cell transition, then quickload. The expected result is no
`[SAVE] Malformed save data rejected` and no `[ACTOR_CONTAINER] Detached`
line for an `Unowned` actor, FormCount, or node. If a mode-0/1 crash persists,
its `CrashLogger.log` and `psycho-engine-fixes-latest.log` are required,
because this correction does not prove the cause of the relayed reports.

## Mode 1 native heap checks during save loading

The owner reported an indefinite loading screen in mode 1 with successful
loads in modes 2 and 3. The December 14 mode-1 session recorded quicksave
preload and no load completion. The last ScrapHeap sample showed 128 KiB in
use with no allocation failure reported. There is no blocked-thread capture
for this run. The measurements below establish a scaling problem on the
load path. They cannot distinguish slow progress from an independent wait
in that session.

Character inventory load at `0x00562B8C` and `0x00562B98` checks the base
allocation before even a static actor can return. Dynamic inventories can
request many more snapshots. The November Default/File classifier walked
from the heap head for each request while holding the same critical section
as allocation and free. Repeating a walk over a growing prefix can require
quadratic work. The sequence retirement guard uses the same classifier.

The [verified native calls](../analysis/radare2/output/native_heap_load_20261214.txt)
and [physical chain operations](../analysis/radare2/output/allocator_native_large_heap_chain_20261110.txt)
apply to the supported executable identified above. The Default and File
owners have game lifetime. Their vtable at `0x010A28FC` dispatches deallocation
through `0x00AA7B40` to `BaseFree` at `0x00AA98F0`. Under the owner lock at
`+0x20D8`, the call at `0x00AA9942` passes the heap in ECX and the physical
header as one stack argument to `0x00AA9D30` (thiscall, ret 4). That function
sets the free flag. Defragmentation follows at `0x00AA994E`. Allocation at
`0x00AA8F50` can append or split free blocks. Coalescing and tail trimming
remove free headers only. A live header therefore remains at its address
until the observed free, even when its predecessor changes.

Standalone scrap startup installs an optional observer at that direct call
after the scrap transaction commits. It invalidates a matching header before
calling the original exactly once. The locked reader records at most one
live header per 64 KiB bucket per walk. It can resume from the same or
preceding bucket within this owner. It checks the previous physical edge,
walks the current links and validates the target, its successor or tail,
flags, size and accessible span before exposing storage. A resumed walk
checks the available block count as a bound. Only a walk from the head
knows the absolute ordinal. No payload or allocation result is retained.
Misses and unsupported signatures keep the full walk. Observed loss of
the free call or verified deallocation route disables reuse. Modes 0, 2
and 3 do not install this observer.

The direct-mapped table adds 64 KiB of zero-initialized image storage.
There is no new allocation, wait or logger in the free path. A native free
pays a call through the observer, an atomic read and a conditional clear.
Collisions can evict shortcuts. Worst-case walks remain linear. Allocation
policy, page retirement, reuse timing, IO and recovery are unchanged.

The [native regression](../psycho-engine-fixes/src/mods/heap_replacer/allocation_state/native_large_state/tests.rs)
uses the actual native allocator and classifier. Its stress size comes from
the [December 14 mode-2 size histogram](../.reports/20261214-160755-crash/psycho-engine-fixes-latest.log#L429).
The test places that class on a single Default heap to measure scaling.
It does not establish the provider mix in mode 1. For 64 adjacent requests
after warmup, the loop visited 61,692,512 headers before the change and
36,192 afterwards. The test also covers tail reuse, splitting, merging and
restoring the original free call.

Runtime acceptance is pending. From a fresh launch with mode 1, load the
affected quicksave through to controllable gameplay, check inventory and
then reload. Keep the same mod list and save. No diagnostic build is needed.

## December 14, 2026 reuse before pool growth and oversized placement

Two allocator cases reproduce offline using the mode-2 production tiers.
Neither establishes the cause of the reported long-session crash. The
[offline study](../.reports/20261214-gheap-retention-study/README.md) includes
the separate tradeoff when only oversized capacity is available.

- **Pool.** Both free and allocation update the search hint. After draining an
  earlier slab and refilling the last cell of a later slab, the circular walk
  could initialize another slab before wrapping to the empty one. Repeating
  this with 4,680 live 448-byte cells at peak grew user reservations from
  2 to 13 MiB. The search now tries initialized slabs of the same class first,
  then rechecks deferred descriptors through normal lazy initialization.
  The same workload stays at 2 MiB. Slabs already initialized remain mapped.
- **Large blocks.** Above 1 MiB through 16 MiB, a single allocation occupies
  an entire extent. A 2 MiB request could occupy a local 16 MiB extent even
  with an empty 2 MiB extent in another shard. The dispatcher now prefers a
  matching 64 KiB reservation bin across shards. It remembers only which
  shards had larger fits and rechecks them under their own locks before
  growth. The regression releases the full 16 MiB with the 2 MiB object
  still live. If no matching bin exists, accepting a larger fit can still
  pin space, but avoids requiring a new reservation during pressure.

**Safety and cost.** A hinted slab hit and a local matching block still
take one lock. A miss can inspect the rest of the class or revisit shards
with oversized fits, one lock at a time. Concurrent frees and allocations
can change the available choices between probes. No live objects move.
The per-slab FIFO, readable freed payloads, retirement barriers and OOM
stages are unchanged. Selecting a different slab or extent changes which
freed address is reused next. Watch for stale-pointer failures and stalls.

**Reading the watchdog.** The existing detailed sample counts initialized
empty slabs and reports live pool capacity at class size. Unused reservation
includes partial slab space and tails. The largest unused classes are ranked
separately from live cell count. Occupied block reservation slack separates
variable space, exact spill space, large bin rounding above usable size and
extra reservation pinned by oversized reuse. The first two can contain
reusable capacity. These figures overlap the existing committed slack and
must not be added to it. Empty releasable blocks remain a separate measure.
The sample uses existing counters and shard snapshots without per-allocation
instrumentation. A missed block snapshot supplies no new block breakdown.

**Runtime acceptance pending.** In mode 2, cold start into gameplay and
repeat the original save, route, cell transitions and loads for the original
duration. Compare settled checkpoints at similar live demand. Check for
stable pool reservation, reduced oversized retention, sufficient contiguous
VAS, and no new stalls or crashes. Preserve both logs before restarting.

## December 14, 2026 pool reuse timing and resize sources

The [Liberty Prime replay](../.reports/20261214-160755-crash/README.md)
ended in an access violation without a faulting instruction or stack. The
last sample had 587 MiB free and a 487 MiB largest hole. The
[offline comparison](../.reports/20261214-160755-crash/pointer-reuse.txt)
shows that the placement change above made some returned addresses available
sooner. Both versions immediately reused the newest return in that case.
Neither observation identifies the crashing object or establishes an OOM,
a stale pointer or an invalid resize in the game.

**Reuse and pressure.** Mode 2 marks the last successful free in each
primary pool class. On the next allocation the slab FIFO still prefers
older returns. If the only return is the newest one, the allocator can use
an already committed virgin cell instead. If that return was the last
available cell in its slab, the allocator looks for another slab with
capacity. With no alternative it immediately reuses the return, even when
there is room to reserve another slab. The delay imposes no extra growth,
timer or minimum free-space requirement. Exact spills and large blocks keep
their own reuse policies. OOM stages, the IO barrier and Havok locking are
unchanged.

The allocation clears the free marker. This is a best-effort preference
for one allocation in the same class. Concurrent operations can supersede
the hint. No global release order or safe engine lifetime follows from it.
Freed bytes stay readable until reuse. A stale address that has already
been reissued is indistinguishable from its new owner's pointer.

**Cost.** Each class uses three 32-bit availability words in the heap
descriptor. A slab updates its bit under its existing lock at first use
and on transitions to or from full. The map suggests a starting slab
when a hint is full or the latest return has no local alternative. The search
validates availability under one slab lock at a time. A virgin cell can
touch a previously unused page and changing slabs can cost locality.

**Resize.** Ordinary size queries can report pool class capacity even for
an interior or stale address. Game and CRT realloc and CRT recalloc now
check the exact start, commitment, issuance and free link under the slab
lock before accepting a nonzero resize. Rejection returns null without
copying, freeing or forwarding the address. The lock is released before
allocation or copying. The caller still owns the source exclusively.
Successful growth can move the allocation. Slab selection never moves
live objects.

**Offline checks.** The pool tests cover immediate reuse under pressure,
FIFO order, preserved payload bytes, and two-slab reuse without mapping in
the 80, 96 and 448 byte classes. The game heap tests exercise invalid
resize sources, valid growth and zeroing, shrink and failed growth.
**Runtime acceptance pending.** Play the Liberty Prime exit from the
Citadel through the courtyard into the Capital Wasteland in mode 2 and
continue the long session. Watch for crashes, stalls and renewed VAS loss.

## Mode 2 block routing

The [architecture comparison](gheap_decomp_audit_and_fix_plan.md#11-mode-2-architecture-plan)
separates the shared primary pools from variable blocks, single-object
large extents and exact spills. This change affects only the block tier.

```text
Before
  aligned worker IDs + same size -> same first mutex -> circular search
  local miss after search -> independent growth in preferred shard

Candidate
  worker and size mix -> first shard -> complete reuse search on miss
  exact spill -> prefer advertised class capacity -> validate under lock
  variable miss -> growth mutex -> repeat reuse search -> grow if needed
  free -> address directory -> validate owner -> return to its own index
```

**Placement and synchronization.** The [selector](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block.rs#L1766)
folds higher Windows thread ID bits into the low bits and uses the high
bits of a multiplicative size hash. A shard remains a search preference.
Workers can free one another's allocations. Large requests still prefer
an exact rounded fit across shards before taking a larger extent.

With only one 12-byte spill extent, changing the hash alone raised the
observed four-worker mean from one to 2.5 shard acquisitions per allocation.
The [spill dispatcher](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block.rs#L1615)
now reads one zero-initialized atomic byte per class. A shard updates its
bit under its own lock on transitions between an empty and a nonempty
list of available exact extents. Only the list under lock authorizes a
reuse. Relaxed reads can change probe order, never skip the remaining
shards on a miss. Exact frees skip the unrelated general availability bins.
They retain issuance checks, payload readability and FIFO order per extent.
Cross-shard ordering and address reuse distance can change.

**Cost and pressure.** On contention the [lock path](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block.rs#L1508)
tries up to four short spin retries before normal mutex waiting. This costs
CPU when the lock holder stalls. No thread cache, extra worker or production
timing counter is installed. After different workers independently missed
the same capacity, an early routing experiment sometimes reserved 49 MiB
for exactly 48 MiB of aligned cells. The [variable growth lock](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block.rs#L1585)
serializes the second check and growth only. Its owner enters without a
shard lock, takes one shard at a time and exits before fallback or recovery.
Simultaneous misses can wait for mapping. Existing hits avoid that lock.
Exact spill keeps its separate headroom admission and growth serialization.
Cleanup, IO, Havok, retirement eligibility and allocation limits are unchanged.

**Offline comparison.** The [release benchmark](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block_benchmark.rs)
calls the production tiers directly. Each of six pairs used fresh 32-bit
Wine processes in alternating order. The control retained the earlier
reuse and exact-fit fixes with the original dispatch. Each worker filled
3,072 cells per batch and freed the previous worker's batch. The first
fill and 32 warm batches were timed separately. A second pass recorded
shard acquisitions and owners. Acquisition timings include clock overhead.
The primary pool stays initialized between cases. The block tier retires
empty storage between cases. Native Default-heap tails were disabled.

Median of the six four-worker runs, in microseconds, from the
[paired measurements](../.reports/20261214-gheap-routing/paired-results.txt)

| Path | Warm alloc p99 before / after | Warm alloc p99.9 before / after | Free p99 before / after |
| --- | --- | --- | --- |
| 4 KiB variable | 16.55 / 0.60 | 41.25 / 10.20 | 5.60 / 0.50 |
| 448 B exact spill | 0.70 / 0.40 | 7.35 / 0.60 | 2.40 / 0.40 |
| 12 B exact spill | 0.60 / 0.60 | 4.05 / 4.35 | 0.60 / 0.60 |
| 12 B primary pool | 0.70 / 0.80 | 0.90 / 1.30 | 0.70 / 1.00 |

The 4 KiB p99 ranged from 16.4 to 16.8 us before and 0.5 to 2.5 us after.
All four shards served that case in every candidate probe pass. Previously
only shard zero served it. Both versions used 48, six and one 1 MiB extents
respectively for the three block cases, with the same aligned space in
the largest hole. One-worker median warm allocation p99 stayed at 0.3 us
for variable blocks and 0.2 us for the other cases.

The lone 12 B spill extent still serializes its users. Its p99.9 results
overlap the control range. The primary pool bypasses block routing and
its four-worker slowdown is unexplained. Keep it visible in subsequent
comparisons. These measurements cannot establish a whole-allocator or
frame-time improvement. Runtime acceptance remains pending for cold
startup into gameplay, Citadel transitions, save reload and sustained
mode 2 use on the owner's mod list.

## Mode 2 exact spill growth

When the primary pool cannot serve a size class, the block tier can add
an exact spill extent. The previous first allocation in a 1 MiB extent
of 12 B cells initialized 87,381 four-byte links under the owning shard
lock. [ExactState](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block.rs#L154)
now reserves the same metadata fallibly before publication and touches
one new link per newly issued cell.

```text
Before   reserve N links -> mark N unissued -> overwrite link 0
After    reserve N links -> append link 0 -> append on first use of each cell
Reuse    pop FIFO head -> overwrite its existing link
```

The vector length bounds size and free lookups. The extent's physical
cell limit bounds issuance even if the vector has spare capacity. The
[class allocation path](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block.rs#L1183)
checks class and item size, returns the cell to the FIFO on commit failure
and removes a full extent from circulation only after commit succeeds.
The [regression](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block_tests.rs#L737)
exercises both 1 MiB and 64 KiB mappings through retirement. No change to
the reservation budget, headroom gate, recovery locks, payload readability
or reuse order. Deferred first touches can move cost to later allocations.

The [growth benchmark](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/block_benchmark.rs#L190)
uses 128 fresh 1 MiB extents per class, including mapping and reservation
in first issue. Remainder times cover all other virgin cells together.
Each extent is freed and retired outside the timers. The table gives
medians across [six alternating release pairs](../.reports/20261214-gheap-spill/paired-results.txt)
in separate 32-bit Wine processes, in microseconds. Both use P1 routing.

| Class | First p50 before / after | First p99 before / after | Remainder p50 before / after | Remainder p99 before / after |
| --- | --- | --- | --- | --- |
| 12 B | 87.15 / 12.15 | 140.15 / 27.80 | 1575.75 / 1496.85 | 1807.25 / 1777.65 |
| 448 B | 5.85 / 5.60 | 8.75 / 10.15 | 42.00 / 38.10 | 50.45 / 51.40 |

For 12 B, the first-issue p50 ranges were 85.4-88.9 and 11.2-14.3 us.
The 448 B first-issue p99 ranges overlap at 6.4-16.8 and 6.5-13.8 us.
In the four-worker routing benchmark warm 12 B spill allocation p99
rose from 0.60 to 0.65 us and p99.9 from 4.2 to 5.2 us. Both ranges
overlap. Warm 448 B p99 fell from 0.50 to 0.40 us and p99.9 from
0.85 to 0.65 us. A single occupied extent still serializes workers.
The repeatable improvement is in cold 12 B growth. Its frequency in
gameplay and effects on frame times and sound remain unknown.

## Mode 2 primary pool search

The [TTW session](../.reports/20261214-gheap-spill/p2-gameplay.txt) recorded
42,231 new primary pool refusals in the sample containing a reload. The
first logged 12 B refusal was 63 ms after the loading marker. The reported
slow scenes also included intervals away from that burst. OMV's sparse
presentation counter cannot attribute frame cost to a particular thread,
allocator or GPU pass. The owner did not hear the previous sound in this
session. Its cause and long-run status remain open.

The [pool dispatcher](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/pool.rs#L1393)
uses the same capacity bits and one lock at a time. The bit for a slab
changes under its lock. A stale positive still requires an initialized
slab and a successful allocation under that lock. A miss still searches
all initialized slabs before growth, then retries deferred descriptors.
The class generation still prevents an old failed search from publishing
exhaustion over a return. The same checks gate overflow and VAS admission.

```text
Before   hint -> lock successive initialized slabs -> issue -> store hint
After    repeat hit -> lock hinted slab -> issue
         full hint -> next available bit in circular order -> locked check
         miss -> complete search -> growth or exact spill
```

The [class record](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/pool.rs#L936)
groups the generation and hint written by free with the slab range and
bitmap. Repeated hits avoid overwriting a simultaneous return's hint.
Each slab's live count uses atomic loads and stores for concurrent readers.
Its writers already hold the same exclusive lock, so updates need no second
atomic read-modify-write. Free uses the cell index and link state validated
under that lock. The FIFO, latest-return preference, readable payloads,
capacity, retirement rules, Havok lock and IO barrier remain unchanged.
Concurrent operations may still change which address is reused next.

The [sparse return test](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/pool_tests.rs#L29)
fills 66 real 80 B slabs to cross both 32-bit word boundaries. On the
original dispatcher, reaching three returned cells after the first issue
took 65 extra locks on full slabs. The new dispatcher takes none on full
slabs in that case. The tests also cover wraparound, simultaneous demand
for the last cell and a cross-thread return racing a fresh search.

**Offline comparison.** The [baseline failure](../.reports/20261214-gheap-primary/baseline.txt)
and [six alternating release pairs](../.reports/20261214-gheap-primary/paired-results.txt)
use the production allocator in standalone 32-bit Wine processes with
native Default-heap tails disabled. P2 is the control. The control timings
predate the test-only full-probe counter. The candidate includes that
counter on failed full-slab probes only. Neither build times the game.

The [slab benchmark](../psycho-engine-fixes/src/mods/heap_replacer/gheap/tiers/pool_tests.rs#L104)
first fills the given number of slabs, including mapping. Each subsequent
cycle frees one cell from each end of that range and allocates twice.
The sparse columns report medians across runs of the indicated percentile
of 512 batch averages, 256 cycles per batch. The 80 B case exercises the
third bitmap word. The spacing of the returns is a controlled stress case.

| Class and slabs | Fill before / after (us) | Sparse p50 before / after (ns) | Sparse p99 before / after (ns) |
| --- | --- | --- | --- |
| 12 B, 13 | 12443.5 / 9117 | 124 / 44 | 139.5 / 56 |
| 448 B, 13 | 459 / 371.5 | 124 / 44 | 138.5 / 57 |
| 80 B, 66 | 9723.5 / 7138 | 494.5 / 44 | 520 / 56.5 |

The [mixed benchmark](../psycho-engine-fixes/src/mods/heap_replacer/backend_benchmark.rs#L203)
uses 400,000 live slots and four million replacements per worker with
cross-thread returns. Its request mix uses logged live counts as weights.
Actual request frequencies and lifetimes in the slow scenes are unknown.
Elapsed time divided by total replacements fell from 105.4 to 77.2 ns
with four workers (ranges 105.1-106.2 and 76.7-79.2). Single-worker medians
were 154.55 and 150.10 ns with overlapping ranges. Four-worker address
space growth after churn stayed within 188.4-189.4 MiB on both versions.
The largest remaining hole was 1936.1 MiB in both.

For the separate four-worker 12 B pool routing case, median warm allocation
p99 fell from 0.7 to 0.5 us and free p99 from 0.8 to 0.6 us. Individual
runs still varied. The highest candidate p99.9 for allocation and free
reached 1.2 and 1.4 us against control maxima of 1.0 and 1.2 us.
Runtime acceptance remains pending for cold startup, reload, heavy exterior
scenes and sustained mode 2 gameplay. Check frame times, memory and sound.

## Validation matrix for an extreme setup

Static proof cannot certify runtime resource capacity. Validate a candidate
modlist with the same save, route, graphics settings, Proton/Wine build, and
plugin order in allocator modes `2`, `1`, and `0`. Use fresh processes between
modes.

Minimum stress in each allocator mode:

1. Load the heaviest exterior save ten times from a fresh main menu.
2. Traverse dense exterior cells for at least 60 minutes, including repeated
   fast travel between distinct worldspaces and returns to the original cells.
3. Exercise interiors, combat, ragdolls, save creation, and immediate reload so
   IO, AI, Havok, PDD, and texture-cache lifetimes all cycle.
4. Use a texture workload containing many 4K and several 8K BC-compressed
   assets. Add an uncompressed/high-footprint profile only as an explicit limit
   test, not as an expected universally supportable pack.
5. Repeat the route with maximum content/LOD density and both parallel IO
   workers. Preserve Psycho and CrashLogger logs from every mode.

Acceptance requires all of the following:

- selected allocator startup succeeds and the log reports
  `[ACTOR_CONTAINER] Dynamic actor retirement guard active` with the expected
  `gheap + scrap_heap`, `scrap_heap`, or `vanilla` backend;
- no `[VA] alloc failed`, block reserve/commit failure, or monotonically
  cascading block-overflow counter;
- ScrapHeap reports at least eight usable reserve regions, returns unused
  regions after the collector runs, and records no retired slot, protection
  failure, or final allocation failure;
- any reserve miss or dynamic ScrapHeap failure identifies its thread, heap
  identity, request, Win32 error, and failure-time VAS classes;
- exact overflow absorbs class growth without the prior six-figure sustained
  pool-fallback pattern;
- pool committed/reserved bytes, medium live/committed bytes, block slots, and
  direct-VA live/peak bytes reach repeatable plateaus after returning to the
  same cells;
- total free VAS and the largest hole recover after transient texture/load
  peaks and do not trend downward each cycle;
- no `NULL`-consumer, stale-reuse, double-free, SpeedTree, Havok, IO, or texture
  cache crash signature;
- repeated load-over-live cycles complete without the `0x0063F7B7` actor
  container signature; a guard warning is acceptable only when the load
  completes and its counter does not cascade;
- with the guard enabled, steady-state FPS returns to the pre-compatibility
  baseline within normal run-to-run variance in modes `2`, `1`, and `0`;
- mode `2` is not materially slower or hitchier than mode `1` after warm-up;
- texture appearance is checked in game. Compilation and allocation logs do
  not prove image correctness or that D3DX accepted every asset.

If mode `2` alone fails while mode `1` and mode `0` complete the identical run,
the setup is not validated for full gheap. Classify the failure from its last
actual total/largest-hole sample, tier failure counters, request size, crash
site, and pointer ownership. Do not label every location-specific failure OOM,
and do not label every high-memory failure UAF.

## Build and test evidence

Validation completed on `i686-pc-windows-gnu`:

- focused dynamic-actor guard and configuration run: 11 passed, covering
  direct unaligned reads of destructor-owned actor fields, empty and valid
  multi-item lists, both captured corruption signatures, free/undersized/nested
  allocation failures, cycles and bounded walks, exact FF form filtering,
  live-form registry identity, two-word detachment, acceptance of a
  structurally valid vanilla list, and structural rejection of a
  free-list-shaped vanilla cell;
- exact pool-state regression: passed, proving that live, interior `+5`, and
  free cells remain distinct;
- vanilla SBM classifier regressions: 6 passed, proving exact-cell acceptance,
  observed `+5` interior rejection, completely free-page and `0xFFFF`
  uncommitted-page rejection, and free-list head/predecessor detection on
  mixed pages;
- configuration regression: passed, proving the guard defaults on and honors
  an explicit `false`;
- release disassembly of `hook_actor_base_dtor` reads `this + 0x0C`, compares
  the `FF` prefix, and exits to the original destructor before any function
  call for ordinary forms; the dynamic head reads are direct `this + 0x68` and
  `this + 0x6C` loads;
- complete `psycho-engine-fixes` library tests: 59 passed; doctests: passed;
- complete `psycho-engine-fixes-helper` library tests: 12 passed, including
  restart-only setting serialization;
- release build: passed for `psycho-engine-fixes` and
  `psycho-engine-fixes-helper`;
- `git diff --check`: passed.

Until the runtime matrix completes, the honest status is "statically hardened
and build-tested, extreme-modlist playtest pending," not "supports any setup."
