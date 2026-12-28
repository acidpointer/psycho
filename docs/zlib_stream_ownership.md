# FNV zlib replacement: ownership, correctness, and performance contract

## Purpose and current status

Psycho uses the pure Rust Sirocco decoder for both audited Fallout: New Vegas
inflate consumers. TES records and complete small BSA members decode directly
into the engine destination. Continuing BSA members use a private decoder and
bounded history per archive.

The implementation is owned by `psycho-engine-fixes/src/mods/zlib/` and is
enabled by `[performance].zlib = true`. Core startup installs it before engine
streams are created. The helper DLL does not load, initialize, or own it.

The contract requires byte-identical output.
Psycho does not transform textures, meshes, face geometry, plugin records, or
save data. Zlib framing and Adler-32 validation remain enabled on every path.

This implementation supports the FNV runtime only. GECK is deliberately
excluded because the repository has no identified editor executable and no
static proof for the old editor addresses. The old `is_editor` branch was also
unreachable from core startup, which always passed `false`.

## Executable identity and evidence

The engine contract applies to `fnv_reverse/FalloutNV.exe`:

- PE32 x86, image base `0x00400000`, file size `16084808` bytes;
- PE timestamp `0x4E0D50ED`, checksum `0x00F64BD0`;
- SHA-256
  `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`;
- CodeView GUID `9196089162EE4D29BF48E8D767B32DB91`.

Authoritative retained analysis is in:

- `analysis/ghidra/output/perf/zlib_full_contract_audit.txt`;
- `analysis/ghidra/output/perf/zlib_stream_lifetime_and_deflate_followup.txt`;
- `analysis/ghidra/output/perf/zlib_external_entrypoint_audit.txt`;
- `analysis/ghidra/output/perf/startup_loading_speed_audit.txt`.

A focused radare2 review of the current executable additionally confirmed the
stock initializer at `0x00B43E70`. It validates the first version byte and the
56-byte stream size, installs stock allocator callbacks only when they are
null, and then follows two ownership paths:

- if `z_stream.state` is null, `0x00B43EEE` allocates `0x1BA8` bytes and
  `0x00B43F26` writes `reserved = 1`;
- if `state` is already non-null, `0x00B43F2F` writes `reserved = 0` and uses
  the caller-provided storage without taking ownership.

The archive constructor takes the second path. Psycho replaces the public
pointer with its own pending marker and never frees or reuses the borrowed
storage for a Rust object.

The comparison source is read-only under
`.research/FastDecompress-main/FalloutNewVegas/`. Relevant files are
`src/DecompressHooks.cpp`, `src/main.cpp`, and `CMakeLists.txt`.

The [Sirocco decoder contract](https://docs.rs/sirocco/0.4.3/sirocco/inflate/struct.Decoder.html)
defines input consumption, output history, reset and checksum completion.
The engine call patterns are also visible in the read-only decompilation at
`.research/fnv_decomp/src/bssystem/archive.cpp` and
`.research/fnv_decomp/src/fallout_shared/tesfile.cpp`.

## Proven engine contract

The executable has exactly two direct consumers of the stock inflate entries:

| Owner | `inflateInit_` | `inflate` | `inflateEnd` | Operation |
|---|---:|---:|---:|---|
| `TESFile::DecompressCurrentForm`, `0x004740A0` | `0x004742AC` | `0x0047434F` | `0x004742CA`, `0x00474388`, `0x004743D5`, `0x00474419` | One complete zlib member and destination. |
| `CompressedArchiveFile`, constructor/read/destructor at `0x00AFC430`, `0x00AFC0E0`, `0x00AFBFE0` | `0x00AFC537` | `0x00AFC1F4` | `0x00AFC00E`, `0x00AFC21B`, `0x00AFC552` | One persistent stream consumed through repeated bounded reads. |

The stock entrypoints are `inflateInit_` at `0x00B43FE0`, `inflate` at
`0x00B44000`, and `inflateEnd` at `0x00B45DB0`. No deflate/save callsite is
redirected.

`z_stream` is the 32-bit, 56-byte zlib ABI. `CompressedArchiveFile` owns a
pointer at object offset `+0x160` to a `0x1BE0`-byte outer allocation. The
constructor zeros `zalloc`, `zfree`, and `opaque`, then preloads public
`z_stream.state` at offset `+0x1C` with outer-allocation address `+0x38`.
Vanilla therefore borrows the remaining `0x1BA8` bytes as inflate state.

The archive object also owns:

| Object offset | Meaning |
|---:|---|
| `+0x164` | bounded decompression output buffer |
| `+0x168` | uncompressed member size |
| `+0x16C` | output-buffer capacity |
| `+0x170` | read cursor within buffered output |
| `+0x174` | valid buffered-output length |

At `0x00AFC58C`, the constructor selects
`min(uncompressed_size, DAT_011F8164)`. The global defaults to `0x20000`, so
one member can reserve at most 128 KiB of staging output. The read routine
assigns that capacity to `avail_out`, calls inflate with `Z_SYNC_FLUSH`, exposes
the produced bytes, refills compressed input when `avail_in` reaches zero, and
continues the same stream until `Z_STREAM_END`. Fatal status calls
`inflateEnd`; the destructor owns normal termination.

These facts prove that BSA continuation state belongs to the archive's
`z_stream`, not to the OS thread executing an individual call. One stream is
serialized by its owner, while distinct archive objects can be active
independently. Psycho's optional two-worker IO topology also means a stream may
be handed from one worker to another between calls; see
`docs/parallel_io_engine_contract.md`.

## Root cause of the reported corruption

The previous Psycho implementation stored both the BSA `flate2::Decompress`
object and its first-call flag in thread-local storage. `inflateInit_` reset the
thread-local decoder, repeated `inflate` calls continued it, and `inflateEnd`
only cleared a sentinel in the public stream. The engine stream did not own the
compressed bit position, Huffman tables, sliding window, checksum, or pending
output represented by that decoder.

Two valid engine schedules therefore broke the replacement:

1. Stream A made partial progress, stream B initialized or inflated on the same
   thread, and stream A resumed against B's decoder state.
2. One stream made partial progress on one IO worker and resumed on another
   worker whose TLS decoder was fresh or belonged to a different stream.

The resulting data errors and truncated or invalid archive payloads are
consistent with broken NPC faces and other asset anomalies. The supplied user
report does not name the damaged BSA member, so the exact face-asset attribution
is a reasoned inference rather than a runtime observation.

The old removal of the 128 KiB output cap was not the continuation-state root
cause. It did, however, allow one archive member to request an unbounded
contiguous allocation in a 32-bit process, so the corrected implementation does
not retain that separate risk.

## FastDecompress comparison

FastDecompress gets the essential ownership boundary right. Its TLS
libdeflate object is used only for an attempt that begins and ends inside one
call. Its fallback uses Chromium zlib, whose state is stored in the exact
`z_stream`, continued by `inflate`, and released by `inflateEnd`. It therefore
does not place persistent state in TLS.

There are important differences:

- FastDecompress eagerly initializes Chromium zlib before its first
  libdeflate attempt. Psycho defers archive allocation, so a complete-path
  hit avoids the fallback allocation and initialization entirely.
- FastDecompress uses `libdeflate_zlib_decompress`, then advances by all
  available input. Psycho publishes Sirocco's exact consumed and produced
  counts, leaving trailing bytes available.
- FastDecompress's TLS libdeflate allocation is unchecked. Psycho reports a
  null decoder or streaming allocation as `Z_MEM_ERROR`; no Rust allocation
  failure is allowed to unwind or abort through the engine ABI.
- FastDecompress patches calls sequentially. Psycho preflights all eleven calls
  against their exact stock targets and rolls back every written instruction if
  any write fails.
- Comments in FastDecompress `main.cpp` say the archive cap is increased to
  4 MiB, but the code NOPs all eight bytes at `0x00AFC58C`. Execution then
  always falls through to the full uncompressed member size, removing the cap
  completely. Psycho preserves the native 128 KiB bound.

FastDecompress's reported 93 percent complete-path rate is an observation of
its own cap-removing implementation and test workload. It is not evidence that
the same hit rate applies while FNV's native cap is preserved.

## Decoder ownership and lifetime

### Complete buffers

The adapter in `impl.rs` preserves the 56-byte game ABI, including the state
and reserved offsets. Init validates the version and size before mutation,
sets the appropriate private tag and marks the stream pending. The engine's
allocator callbacks are never called. No decoder is allocated at hook install
or stream init.

The complete path in `decoder.rs` keeps one fallibly allocated Sirocco decoder
per thread. Recursive entry or TLS teardown uses a separate temporary decoder.
Reset before each operation discards any partial state left by a short
destination. The adapter initializes the writable destination before borrowing
it as a Rust byte slice. Only a completed, checksum-verified member publishes
cursor deltas. The four trailer bytes ending at the exact consumed offset
supply the public Adler-32 without another output scan.

TES requires completion in a single call. A short output returns
`Z_BUF_ERROR` and bad or truncated data returns `Z_DATA_ERROR`. A pristine
BSA stream tries this path only when its first output capacity is strictly
below 128 KiB. If compressed input is partial, the stream starts again from
byte zero with private state and unchanged public cursors. At the cap, the
member may be larger than the staging buffer, so streaming starts immediately.

### Continuing archives

Sirocco expects its next destination to begin with the previous output.
FNV overwrites its staging buffer and can switch IO workers between reads.
One checked heap allocation therefore holds the decoder and a 64 KiB
workspace per continuing archive. The public state pointer owns that
allocation. The native staging buffer and borrowed inline storage remain
engine-owned. No pointer into engine input or output survives a decoder call.

Each step limits new output to the smaller of the remaining caller capacity
and the free workspace. Only newly produced bytes are copied to the caller.
When the workspace fills, `make_room` retains the last 32 KiB of DEFLATE
history. The adapter continues across internal windows until the caller's
buffer fills, the input runs out, or the member ends. A trailer split across
refills can complete with zero new output. Sirocco checks the trailer and
stops at the member boundary. Its internal checksum is private, so the adapter
also updates `z_stream.adler` incrementally with `adler32furious`.

These hooks cover the engine's TES no-flush and BSA sync-flush calls.
They do not implement a general zlib API. Block and tree stopping modes are
unsupported and `data_type` remains unknown. Neither audited caller uses
those modes or reads decoder bit positions. A stall with both buffers usable
is a fatal data error because the native reader retries nonfatal results.

`inflateEnd` clears the state pointer and tag before dropping an owned
allocation. Pending, completed direct and failed allocation states require
no drop. A repeated end returns `Z_STREAM_ERROR`.

## Installation and compatibility boundary

Installation snapshots all eleven five-byte near-CALL instructions and verifies
that every opcode is `E8` with the audited stock target. Only after complete
preflight does it write replacement calls. Each write uses the shared protected
memory wrapper and flushes the instruction cache. A failure restores the
current and every prior snapshot in reverse order; restoration failures are
reported in the startup error.

This is deliberately version- and conflict-sensitive. Another executable or a
mod which already owns any callsite is rejected before mixed stock/replacement
state can be published. The archive allocation immediate, cap instructions,
global cap value, save deflate paths, and unrelated zlib callers are unchanged.

Preflight covers only mods that patch before core startup. A plugin that
rewrites a callsite later is not reverted. lStewieAl's Tweaks does this with
`[Inlines] bMisc = 1` in `nvse_stewie_tweaks.ini`. Its NVSE load redirects the
TES `inflateInit_` (`0x004742AC`) and `inflate` (`0x0047434F`) calls to its own
libdeflate one-shot code. Evidence is in
`.research/Stewie Tweaks 10.05 Source/code/Features/inlines.cpp` and
`Internal/memory.cpp`. The four TES `inflateEnd` calls and every BSA call stay
with Psycho.

The resulting mixed TES path is safe. Stewie's init nulls `state` and leaves
`reserved` unset. Psycho's TES `inflateEnd` therefore returns `Z_STREAM_ERROR`
without touching the stream, which is what stock `inflateEnd` returns for a
null state. The dashboard probe requires both TES and BSA `inflate` to reach
Psycho, so it reports the feature as not running. The user-facing advice is to
set `bMisc = 0` (README and Nexus page). That switch also disables Stewie's
other misc inlines.

## Performance and memory review

Complete calls reuse the existing thread-local cache slot. Continuing
archives perform one allocation and no per-step heap allocation. The costs
include destination initialization for direct decoding, bounded copies for
streaming, and maintaining the public running checksum. No decoder is shared
between live archives. There is no new startup phase, worker, configuration,
loader callback or hook. The Rust dependencies and linked code change, so
the startup playtest still applies.

The 128 KiB cap limits the engine staging allocation independently of the
private workspace. A performance comparison must use the supported 32-bit
target and real TES and BSA inputs. Published 64-bit results do not predict
the cost of these copies, checksum updates or x86 code paths.

## Invariants and failure behavior

- Persistent decoder state is owned by one BSA `z_stream`, never by TLS.
- Calls for one stream are serialized. Different streams share no mutable
  continuation state and can run concurrently.
- Complete TLS state never represents a continuation between hook calls.
- Zlib headers and Adler-32 trailers are always processed. Raw-deflate bypass
  is unsupported.
- If a speculative BSA attempt lacks memory, the private decoder can still
  succeed. A required allocation failure returns `Z_MEM_ERROR`. Invalid
  ownership or ABI use returns `Z_STREAM_ERROR`. Corrupt data returns
  `Z_DATA_ERROR`.
- Native compressed-input refill and bounded-output behavior remain unchanged.
- Hook installation is all-or-nothing for the audited callsite set.
- GECK and other FalloutNV.exe builds are unsupported until independently
  identified and proven.

## Validation and runtime acceptance

The in-crate regression suite covers:

- 32-bit ABI size, alignment, and critical offsets;
- zlib version and stream-size rejection before mutation;
- a fixed externally encoded member with exact cursor counts;
- a complete BSA member with no streaming allocation;
- a capped member that starts with private state;
- incremental compressed-input refills and bounded output;
- cross-window matches while reusing the engine buffer, split trailers,
  partial checksums, trailing input and corruption after multiple windows;
- TES short buffers, truncation and subsequent decoder reuse;
- injected streaming allocation failure;
- no-progress normalization;
- two BSA streams interleaved on one thread;
- sequential handoff of a partially consumed stream between threads;
- independent TES operations initialized before either is decoded;
- Adler-32 corruption rejection;
- repeated `inflateEnd` without a double release;
- relative-CALL encoding;
- preflight mismatch with zero writes;
- write failure followed by complete rollback.

Run the zlib tests and the engine-fixes suite on `i686-pc-windows-gnu`.
The independent Rust encoder `miniz_oxide` is test-only. Changes to decoder
linkage also require the release and startup checks in
[`nvse_startup_phase_safety.md`](nvse_startup_phase_safety.md).

An in-game playtest remains mandatory because unit tests cannot prove asset
integration inside FalloutNV.exe. Acceptance is a representative save and cell
traversal with `performance.zlib = true`, including NPCs which previously
showed face corruption, with no zlib errors or visual anomalies. A real BSA
corpus benchmark should record complete-path coverage, fallback throughput, and
peak concurrent archive staging memory before changing the cap or streaming
backend.

## Evidence classification

Proven by repository source and static executable evidence: all eleven
callsites, stock targets, stream ABI, constructor/read/destructor ownership,
stock inline-state ownership flag, bounded output loop, the previous TLS state,
FastDecompress's per-stream fallback, and the corrected replacement lifetime.

Proven by automated target tests: complete and bounded decompression, checksum
failure, interleaving, sequential worker handoff, allocation failure, end
idempotence protection, and transactional patch behavior.

Reasoned inference: the reported NPC faces and other visual anomalies came from
an affected archive payload. The ownership defect can violate the decompression
contract, but no supplied runtime trace identifies the exact asset.

The owner approved the Sirocco migration after playtesting on 2026-12-28.
The core log (`psycho-engine-fixes-latest.log`) showed the Sirocco hooks
active before `[LIFECYCLE] Game engine ready`. No speedup has been measured
on a representative FNV archive corpus.
