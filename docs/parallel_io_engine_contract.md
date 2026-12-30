# Native parallel IO and SpeedTree engine contract

Status: bounded scheduling, contention corrections, and AutoWater transaction
serialization implemented on 2026-07-27. Static validation is recorded below;
the tester's exact mod list and traversal still require the runtime acceptance
matrix.

This document is the durable contract for Psycho's native IOManager
parallelism. It owns the bounded two-worker scheduler extension and every
shared-state guard required to keep that extension safe. LOD is one consumer
of native IO, but parallel IO is not an LOD feature and does not belong to the
LOD module or configuration section.

## Executable identity

All virtual addresses in this document apply to the current executable at
`fnv_reverse/FalloutNV.exe`:

| Property | Value |
|---|---|
| SHA-256 | `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c` |
| Format | PE32, x86, little-endian |
| File size | `16,084,808` bytes (`0x00F56F48`) |
| Image base | `0x00400000` |
| PE timestamp | `0x4E0D50ED` (2011-07-01 07:45:33) |
| PE checksum | `0x00F64BD0` |
| Debug GUID | `9196089162EE4D29BF48E8D767B32DB91` |

The metadata, the direct `0x0066AFCE -> 0x00B044A0` call reference, and the
checked record access at `0x00B142BE` were reconfirmed with the radare2 MCP on
2026-07-20. Existing generated analysis listed below remains supporting
evidence and was not changed.

## User-visible behavior and ownership

The public switch is:

```toml
[io]
parallel_enabled = true
```

It creates exactly two native `IOManager` workers. Worker zero receives
every accepted submission's native wake. Worker one runs below normal
priority and can receive an additional wake while the primary executes a
task. It yields after a completed task and follows native queue traversal
after an unsuccessful claim. There is intentionally no compatibility alias under `[lod]`:
configuration ownership moved rather than being duplicated. The
implementation is likewise owned by
`psycho-engine-fixes/src/mods/engine_fixes/io/`:

| File | Responsibility |
|---|---|
| `io/mod.rs` | Installs shared-state safety before enabling parallel scheduling and publishes subsystem status. |
| `io/scheduler.rs` | Owns worker construction, bounded admission and quantum, priority, per-thread map capacity, BSFile recovery, region-list publication, temporary cell loading, reference destination stability, and the AutoWater build transaction. |
| `io/speedtree_lifetime.rs` | Serializes the two slow BSTree materializers, SpeedTree clone lifetime, and process-global Compute state while leaving published-tree lookup concurrent. |
| `io/vertex_buffers.rs` | Owns static vertex-buffer allocation, retirement, and publication safety. |
| `../model_postprocess.rs` | Independently serializes process-global EditorMarker traversal for vanilla and parallel I/O. |

`engine_fixes::install` installs IO safety before LOD. It passes the resulting
`SafetyStatus` to LOD because LOD prefetch uses the same engine paths. The LOD
scheduler now owns only native LOD task priority; it does not own the worker
topology or the shared-state guards.

## Stutter root cause and corrected scheduling contract

### Runtime observation

A tester reported new traversal stutter with Parallel IO enabled and reported
that allocator modes `0` and `1` made the FPS loss substantially worse.
Disabling Parallel IO removed the stutter. There is no supplied frame profile,
so no individual content pack or task body can be selected from runtime
evidence. The repository and executable nevertheless expose several
deterministic amplification mechanisms that existed for every workload:

- changing the constructor count to two did not define a second-worker
  admission policy, drain quantum, or OS priority;
- the IOManager selector slot still targeted `0x008D0560`, a vanilla
  `return 0` stub, so the count-only build did not prove that worker one ever
  received a task; its reported stutter remains a runtime correlation rather
  than evidence of two workers executing concurrently;
- once Psycho installed an explicit selector, unrestricted equal-priority
  draining would have allowed CPU-heavy construction to compete with the game
  and render threads, so admission, quantum, and priority all had to be
  bounded before real supplemental execution was enabled;
- every early-prefetched LOD task was raised to priority zero, allowing
  speculative terrain, object, and tree bursts to compete with visible work;
- safety locks were necessarily process-global, and the former exterior-cell
  boundary covered file reads and an entire cell rather than the exact
  temporary child group for one file;
- successful operations, lock contention, and wait duration were counted on
  heavily exercised paths.

These mechanisms define the hazards Psycho must cover, but they do not by
themselves prove the original tester's content-specific stutter source.
Allocator modes `0` and `1` retain more native engine-heap and scrap-heap
contention than mode `2`; that can amplify streamed-object cost, but allocator
correlation does not establish a scheduler or allocator defect. The bounded
selector is the first implementation that deliberately admits worker one, so
its safety contract must stand independently of the earlier report.

### Proven native scheduler path

New radare2 analysis of the executable identified the complete safe
intervention boundary:

| Address | Proven contract |
|---|---|
| `0x00C3DA50` | IOManager constructor. |
| `0x00C3DA7A` | Verified `push 1` worker-count immediate. |
| `0x00C3E4F0` | Base manager constructs workers and resumes each only after `0x00C3EE70` returns. |
| `0x00C3EE70` | Worker constructor; object `+0x04` is its Win32 handle, `+0x08` its thread ID, and `+0x30` its manager. Thread numbers two and three identify primary and supplemental workers. |
| `0x010C165C` | IOManager vtable worker-selector slot used by submission. |
| `0x008D0560` | Vanilla selector target returning zero. This is a shared generic stub and must not be hooked globally. |
| `0x00C3FB50` | Submission calls vtable `+0x58`; successful insertion then increments the queue count and signals `manager + 0x50[index]`. |
| `0x00C3FC5F` | Accepted-submission wake call. The original wake uses the selected worker in ECX. |
| `0x00C3FC80`, `0x00C3FCA0` | Manager task phases used to observe worker activity without replacing task execution. |
| `0x00C41302` | Post-task branch in the worker loop. Vanilla jumps to `0x00C41148` and continues draining; `0x00C41307` is cleanup/wait. |

Psycho verifies the native selector. The accepted-submission wake calls
the native primary provider first and can use one advisory supplemental
wake per primary task. Native resume wakes are independent. The worker's
native claim byte controls the supplemental yield at the post-iteration
branch. Unsuccessful acquisitions preserve native traversal and exhaustion.

The supplemental thread is set to Win32 below-normal priority while it is
still suspended. Around a process-global Psycho safety lock only, it is
temporarily restored to normal priority and restored by an RAII guard on exit.
This prevents a normal-priority engine thread from waiting behind a
deliberately backgrounded lock owner while keeping ordinary supplemental CPU
and allocation work in the background.

Each supplemental wake permits at most one completed task. The native
primary path remains responsible for queue progress while the supplemental
worker yields.

The [native resume loop](../analysis/radare2/output/io_worker_resume_20261226.txt)
at `0x00C3E838` calls `0x00446FF0` on every worker, independently of
Psycho's advisory wake policy. The constructor therefore publishes the
supplemental object's identity for the yield decision even if setting
priority fails or the thread ID is zero. In that case the dashboard reports
the worker as unready, extra wakes and priority boosts stay disabled, and
native resume still yields after a completed claim. A missed claim keeps
searching. Submissions skip the locked budget update when the primary is
idle or the wake was already issued. Only a successful atomic transition
can authorize an extra wake.

## Atomic installation contract

Vanilla constructs the IOManager with one worker using `push 1` at
`0x00C3DA7A`. Psycho verifies those exact bytes and transactionally changes the
instruction to `push 2`.

The worker-count patch is committed only with all scheduler prerequisites:

| Address | Native owner | Required intervention |
|---|---|---|
| `0x0044C040` | LockFreeMap constructor family A | Expand per-thread capacity for the additional worker. |
| `0x0044C270` | LockFreeMap constructor family B | Expand per-thread capacity for the additional worker. |
| `0x00665CB0` | BSTree private LockFreeMap constructor | Expand capacity from two participating threads to three: main thread plus two workers. |
| `0x00AFF490` | BSFile open/cache initialization | Preserve an open stream and use native direct reads if optional whole-file cache allocation fails. |
| `0x00542A33`, `0x0055B6FE` | Cell and reference extra-data loads | Serialize XCLR through synchronous region publication at both callers. |
| `0x00550500` | TESObjectCELL::LoadTempDataFromFile | Serialize the child loop that publishes and clears the current cell. |
| `0x004686D3`, `0x004686E9`, `0x004686F4`, `0x0046873B` | TESDataHandler::ConstructObject | Use the checked cell throughout reference insertion and persistent placement. |
| `0x0049C860` | BGSAutoWater cell build | Serialize teardown, initialization, geometry construction, and publication of both process-global AutoWater scratch owners. |
| `0x00C3EE70` | Worker construction | Capture native identity and establish supplemental priority before resume. |
| `0x00C3FC5F` | Accepted-submission wake | Preserve the primary wake and optionally wake the supplemental worker. |
| `0x00C3FC80`, `0x00C3FCA0` | Task phases | Open and close the primary task's advisory wake budget. |
| `0x010C165C` | IOManager selector slot | Verify the native worker-zero provider before installing two workers. |
| `0x00C41302` | Worker post-iteration branch | Yield the supplemental worker after one completed task. |
| `0x00C3DA7A` | IOManager worker-count immediate | Change the verified one-worker instruction to exactly two workers. |

The allocator-independent model postprocess guard at `0x0043AFAC` must also
report ready. Its process-global state is reachable with vanilla I/O as well
as two workers, so the guard always installs; readiness is only consumed here
to prevent the optional second worker from widening an unprotected window.
See `docs/model_postprocess_serialization_engine_fix.md`.

Both the IOManager singleton at `0x01202D98` and BSTreeManager singleton at
`0x011D5C48` must still be null before hook preparation and immediately before
commit. This guarantees that no manager was constructed with old per-thread
capacity. If ownership is already published or any prerequisite cannot be
installed, the transaction does not publish a partially safe two-worker
topology.

The feature does not remove tasks, tree loading, LOD categories, renderer
work, or the second worker. Proven non-thread-safe critical regions are made
safe while unrelated IO tasks remain parallel.

## Shared-state guards

### Per-thread LockFreeMap capacity

The native LockFreeMap families allocate fixed per-thread scratch slots during
construction. Adding a worker adds a participating thread; leaving the native
capacity unchanged previously caused registration failure and a later null
scratch-map dereference.

BSTree specifically has two native participants under the one-worker model:
the main thread and one worker. With two workers it needs exactly three. Psycho
increases the constructor-provided capacity by one without changing map value
layout, key semantics, or lookup behavior.

### BSFile cache allocation

The whole-file buffer created during `0x00AFF490` is an optimization, not the
ownership of the file stream. If allocation fails, Psycho clears buffer
capacity, fill, cursor, and pointer while retaining the native open flag and
`FILE*`. Subsequent reads take the existing raw-read path at `0x00AA1570`.

Successful cache allocation, short-read rejection, game-heap ownership, and
native cleanup stay intact. The failure path performs no logging or allocation
in the allocation context. This converts optional-cache OOM into slower IO,
not a missing task or process termination.

### Exterior-cell loading

The 2026-12-28 Mojave crash occurred after 16:34 with two workers active.
The player was in `000DADC7`. The stack contained cell `000E19B5` and
reference `00104FC5`. The worker ran `ExteriorCellLoaderTask::Run`
(`0x00527CB0`), `LoadCellData` (`0x00528620`), `TESWorldSpace::LoadCell`
(`0x00585B30`) and `TESObjectCELL::LoadTempDataFromFile` (`0x00550500`).
The deployed core return at RVA `0x1A10FC` is inside the cell lock.

Both calls at `0x00550438` and `0x00585D26` pass the cell in ECX and a
TESFile on the stack. The loader returns success in AL and pops four bytes.
It publishes the cell to `0x011C3F30` at `0x0055065D`, calls
`TESDataHandler::ConstructObject` at `0x005507BD` inside the temporary
child loop, then clears the slot at `0x00550862`. The reentrant lock
serializes competing loads for this whole group. The worldspace retains
the cell across the synchronous call and uses it again after the loop.

In `ConstructObject` (`0x00467BD0`), the check at `0x004686D3` passed and
`AddReference` returned. The reload at `0x004686F4` supplied a null ECX
to `IsCellPersistent` (`0x005516C0`). Its flags getter faulted reading
`[eax+8]` at `0x0044DDCA` with EAX zero. The slot can change independently
of the checked value. The lock allows same-thread nesting and other native
writers include file initialization and save reconstruction. The trace
does not identify the writer or establish plugin corruption.

The insertion branch now reads the slot once into EAX and tests that value.
Null still branches to `0x00468792`. Otherwise the branch saves the cell in
ESI and passes it in ECX to `AddReference(ref, false)`, `IsCellPersistent`
and, when needed, `GetParentWorldSpace`. The reference's parent can differ
from the persistent cell, so it cannot supply the destination. The native
function saves ESI at `0x00467BF1`, leaves it unused in this case and
restores it at `0x004693EA`. The x86 callees preserve ESI. Each invocation
keeps its own borrowed pointer with no extension of cell lifetime.

The existing pre-CRT parallel IO transaction checks the register save and
restore, argument setup and four instruction windows before enabling the
second worker. Failure rolls back the transaction. The patch affects this
branch for all callers, preserves native calls and adds no runtime lock,
allocation or TLS. It does not repair an invalid owner before the check.
See the [native instructions and caller evidence](../analysis/radare2/output/mojave_reference_cell_20261228.txt).

### Region-list publication during exterior travel

The 2026-12-16 Capital Wasteland crash occurred after 47:41 of play. The
player was in cell `060012FD` while an exterior task loaded `06001334`.
Crash Logger recorded a null previous-node link during a rehash of the
process-wide merged region map. The faulting comparison at hNVSE +0x5953
read through ECX = 0. Two IO workers were enabled. The report identifies
the broken link, but contains no second stack or history of the write.
Concurrent modification is a possible cause. The guard excludes overlap
through the verified engine callers regardless of which extensions are loaded.

`TESWorldSpace::LoadCell` selects a thread-specific file at `0x00585BE5`.
Its calls to `TESDataHandler::LoadForm` at `0x00585CF0` and `0x00585D17`
precede the guarded temporary-data call at `0x00585D26`. The cell and
reference loaders both dispatch XCLR to `ExtraDataList::Load` at
`0x004144A0`. These are its two direct callers. ECX holds the extra list
(cell +0x28 or reference +0x44), followed by TESFile and owner on the stack.
The function returns with `ret 8`. All three objects remain engine-owned
for the synchronous call. Psycho retains no pointers.

Both callsites must target the verified native parser before the worker
count changes. A mismatch rolls back parallel IO. The detour reads the
cached chunk ID at TESFile +0x258. A zero ID lets `0x004726B0` read a new
header, so that case also takes the lock without advancing the cursor.
Other cached tags pay one tag check and continue without locking.

One reentrant lock covers the original parser through `SetRegionList`
at `0x004151FD`, synchronous consumers and cleanup. Different cells share
the same index. The lock is independent of the temporary-form lock, which
can enclose reference parsing. The XCLR branch returns without starting a
temporary-form load. The supplemental worker uses the existing scoped
priority guard. The engine retains record order within each load, allocation
ownership and malformed-record handling. No change is made inside the
parser or to any extension. The guard cannot cover asynchronous consumers
or direct writes outside these calls.

See the [crash and caller evidence](../analysis/radare2/output/wasteland_region_20261216.txt).
Offline tests exercise exclusion and progress for unrelated chunks.
Runtime acceptance remains pending.

### AutoWater cell construction

#### Runtime evidence

The 2026-07-27 exterior traversal stress run crashed after 12 minutes and
3 seconds in the Capital Wasteland with `C0000005` at `0x0049F24C`.
`psycho-engine-fixes/CrashLogger.log` recorded `EDX = 0`, an
`ExteriorCellLoaderTask` object in `EDI`, and this worker call chain:

```text
0x0049F24C
  <- 0x0049DC12
  <- 0x0049C902
  <- 0x00528768
  <- 0x00527CC9
  <- 0x00C3FC94
  <- psycho_engine_fixes
  <- 0x00C41257
  <- 0x00C42DBF
```

The corresponding engine-fixes log proves that the bounded selector,
supplemental quantum, two-worker count, and prior shared-state guards were
active. The crash report used 1.54 GiB of the 4 GiB virtual address space; the
engine log still reported 894 MiB total free and a 637 MiB largest free
region. This is not an OOM signature.

#### Proven native ownership and ABI

Radare2 analysis of the executable identity above proves:

- `0x0049F210` appends a 12-byte point copied from its sole stack argument.
  The faulting `mov eax, [edx]` at `0x0049F24C` dereferenced that null source.
- BGSAutoWater build child `0x0049DB60` obtains the source by loading global
  `0x011C57AC`, calling indexed accessor `0x006A7AF0`, and passing the result
  to `0x0049F210`. The crash return at `0x0049DC12` is immediately after that
  append.
- Outer function `0x0049C860` first destroys the existing
  `0x011C57AC` and `0x011C57B0` owners, then calls initialization
  `0x0049C930`, build `0x0049DB60`, and final publication/cleanup
  `0x0049E410`.
- Those three children are called only by `0x0049C860`. The only code owners
  of both globals are the outer function and those children.
- `0x0049C860` has exactly three direct callers at `0x00451C78`,
  `0x00528763`, and `0x005D3506`. The exterior-cell caller pushes the cell,
  calls it, and adds four to `ESP`; the function ends in plain `ret` at
  `0x0049C92E`. Its recovered ABI is therefore
  `unsafe extern "C" fn(cell: *mut c_void)`.

The dump does not preserve the peer thread at the exact interleaving, so its
identity is not a directly observed fact. The unprotected lifetime is proven,
however: one call can destroy or replace the process-global owner while
another call is between its accessor and point copy. That is the
high-confidence explanation for a valid native path producing a null point
at the exact copy. A malformed cell remains a fallback hypothesis only if the
same signature recurs after serialized transactions.

#### Safe intervention and cost

Psycho hooks the complete outer transaction at `0x0049C860` and holds a
process-wide `Mutex<()>` through the original call. Hooking the
faulting append or one child is insufficient because another caller could
replace the globals before or after that leaf. Hooking the complete
`ExteriorCellLoaderTask` is unnecessarily broad because it would serialize
file IO, form iteration, and unrelated cell work.

The AutoWater hook is enabled in the same all-or-nothing scheduler transaction
as the temporary cell load guard, capacity hooks, selector, quantum, and two-worker
patch. The lock is non-reentrant because a nested build would destroy its
caller's live globals; the audited call graph contains no recursive owner
path. It is static and allocation-free. The supplemental worker is temporarily
raised to normal priority while holding it to avoid priority inversion. No
task is skipped, no water result is fabricated, and all three native callers
retain original behavior.

### Static vertex-buffer lifetime

`NiStaticGeometryGroup` allocation and retirement share an unprotected block
map, free list, chip pool, accounting, and Direct3D buffer ownership. Terrain
worker execution can reach renderer prepacking, which makes this state unsafe
under two workers.

The IO subsystem therefore owns these interventions:

| Address | Contract |
|---|---|
| `0x00E8BFA0` | Attempt the outer geometry-stream allocation/publication transaction; return retryable failure immediately when another transaction owns the lock. |
| `0x00E94C20` | Serialize direct static allocation and make null Direct3D-buffer creation unwind safely. |
| `0x00E94770` | Serialize direct retirement under the same reentrant lock. |
| `0x00E8EEB0` | Restore native all-stream chip validation at six audited call sites. |

A non-null chip whose Direct3D pointer at chip `+0x08` is null is never
published as success. The outer caller already treats false as deferred-pack
retry, so lock contention returns through that native retry boundary instead
of blocking a render-side caller. Direct allocation and retirement retain the
blocking lock because they have no independently proven deferral contract.
Both workers and every geometry category remain enabled.

The [native stream wrapper and static vtable](../analysis/radare2/output/io_nested_stream_20261226.txt)
show the synchronous calls at `0x00E8BFB7` (retire, slot `+0x1C`) and
`0x00E8BFC2` (allocate, slot `+0x18`). The outer guard spans both calls,
chip publication and validation. When another thread already holds the
geometry lock, the retryable stream entry can defer before changing priority.
An unlocked observation still requires a successful nonblocking acquisition.
Direct mutation from another thread always waits.

Geometry and SpeedTree use separate const-initialized `parking_lot` reentrant
mutexes. Only a confirmed same-thread owner can reuse its existing lock and
priority scope. This also covers Compute nested inside tree materialization.
The outer guard releases its mutex before restoring priority. No lock is
shared between subsystems and no work moves outside its protected lifetime.
The ignored `io_transaction_timing` benchmarks measure synchronization and
priority changes alone. Run them serially in the 32-bit release test binary.
In-game verification still needs terrain streaming, busy geometry retries,
tree materialization and successful world-load completion with both workers.

### SpeedTree clone ownership

SpeedTree clone construction at `0x00B036D0` and scalar destruction at
`0x00666910` mutate an owner vector and shared reference count. The native
registry critical section at `0x011F8BC4` is borrowed for the complete
constructor/destructor transaction. Before destructive mutation, Psycho
validates allocation state, owner-vector bounds, membership uniqueness,
pointer freshness, and reference count.

Relevant recovered offsets are:

| Structure | Offset | Meaning |
|---|---:|---|
| SpeedTree core | `+0x30` | Shared reference count. |
| SpeedTree core | `+0x34` | Clone payload. |
| SpeedTree core | `+0x38` | Clone owner pointer. |
| Owner | `+0x0C` | Clone-vector begin. |
| Owner | `+0x10` | Clone-vector end. |
| Owner | `+0x14` | Clone-vector capacity. |

These guards close lifetime races between worker-side clone creation and
main-thread completed-task destruction. They do not, by themselves, protect
SpeedTreeRT's separate process-global Compute scratch state.

### Demand-aware LOD priority

Native LOD task constructors at `0x006F6D10`, `0x006F9360`, and
`0x006FB980` receive their owning object, tree, or terrain block as argument
one. Static analysis proves the demand-node pointer at object block `+0x00`,
tree block `+0x44`, and terrain block `+0x00`.

The demand hooks record only unloaded nodes admitted by Psycho's extended
prefetch radius in a fixed 4,096-slot, allocation-free atomic table. Native
visible demand clears a stale mark. A task constructor consumes a matching
mark once: speculative work retains its native priority, while unmarked
visible work and its dependencies use native priority zero. Leaving the
extended range or resetting the worldspace clears provenance.

The table probes at most 32 slots. Collision or capacity failure deliberately
fails visible-safe: the eventual task receives priority zero rather than being
lost or delayed. This avoids speculative priority-zero bursts without
changing demand, task classes, dependencies, queue ownership, or publication.

## Save-load crash: SpeedTree Compute

### Runtime observation

The autosave load crashed after 72 seconds in `ArefuExterior`, Wasteland, with
exception `C0000417`. CrashLogger recorded:

- instruction pointer `0x00EC7C62`;
- raw stack return `0x00B142E7`;
- call trace `0x00B13ED7 -> 0x00B134BE -> 0x00B124DA -> 0x00B1263E`;
- `EBX` resolving to `BSTaskManagerThread<__int64>` RTTI;
- virtual memory use of only 1.05 GiB out of 4.00 GiB.

The same run's engine-fixes log proved that two IO workers, BSTree capacity,
BSFile recovery, exterior-cell serialization, clone lifetime protection, and
static vertex-buffer safety were installed. This signature is not an OOM
failure and is not the prior BSTree null-slot or vertex-buffer crash.

### Proven native path

The worker path is:

```text
BSTaskManagerThread
  -> queued tree task 0x0043DA00
  -> BSTreeManager find/load 0x00664F50
  -> BSTree reload/replacement 0x0066AC40
  -> SpeedTreeRT Compute 0x00B044A0
  -> 0x00B2AF80
  -> 0x00B11050
  -> 0x00B13100
  -> 0x00B13C10
  -> checked record access 0x00B14280
  -> CRT invalid-parameter wrapper 0x00EC7C56
```

Radare2 finds one direct caller of Compute: the call at `0x0066AFCE` inside
`0x0066AC40`. Compute's recovered ABI is:

```rust
unsafe extern "thiscall" fn(
    this: *mut c_void,
    transform: *const c_void,
    seed: u32,
    final_pass: u8,
) -> u8
```

`0x00B2AF80`, called by Compute at `0x00B0452F`, publishes the active model's
record owner through process-global `0x011F8BF4`. Downstream routines also use
global scratch vectors at `0x011F8C24/0x011F8C28` and
`0x011F8C74/0x011F8C78`.

At `0x00B142BE`, the checked accessor reloads `0x011F8BF4`. It derives the
record count as:

```text
record_count = (owner[+0x20] - owner[+0x1C]) / 0x54
```

It compares the supplied index to that count at `0x00B142DD`. An out-of-range
index calls `0x00EC7C56` at `0x00B142E2`; the successful branch resumes at the
crash log's raw return address `0x00B142E7`. The exception is therefore the
engine's checked-container invalid-parameter path, not an arbitrary top-frame
guess.

### Root-cause conclusion

The following facts are directly proven:

- the failing thread is an IO worker processing a queued tree load;
- the failure is a `0x54`-stride SpeedTree record bounds check;
- Compute publishes and repeatedly consumes process-global model and scratch
  state;
- the two-worker extension permits two independent tree Compute calls;
- the pre-crash clone registry guard does not cover this Compute state.

The crash dump does not contain the second worker's simultaneous stack, so the
exact instruction interleaving is an inference. The high-confidence failure
model is that worker A derives an index from model A, worker B replaces the
global active model/scratch state with model B, and worker A validates its
index against model B's record table. That explains a valid local index
reaching the exact native invalid-parameter check immediately after two-worker
tree loading became possible.

If the identical bounds failure occurs while Compute transactions are proven
serialized, malformed tree input becomes the next hypothesis. It is not
supported by the current runtime evidence and must not be used to weaken or
disable parallel IO.

### Safe intervention

Psycho hooks the complete `0x00B044A0` Compute function and holds a process-wide
`parking_lot::ReentrantMutex<()>` while calling the original trampoline. The
lock begins before any model/scratch publication and ends only after the
original returns, so every global read and write in one Compute transaction is
atomic with respect to the other worker.

The mutex is reentrant because a tree materializer has nested clone and Compute
calls and must not self-deadlock. It is created once, performs no
routine allocation, and is not taken from a render callback. Independent
file, terrain, object, and cell tasks can still run on the other worker.

The clone-model materializer, reload-model materializer, Compute,
clone-construction, and scalar-destruction hooks are enabled in one SpeedTree
modification transaction and reuse the same reentrant lock. IOManager is
changed to two workers only after both SpeedTree and static vertex-buffer
safety report ready. This preserves the feature and fixes its shared-state
contract; rejected approaches include using one worker, disabling tree or LOD
tasks, swallowing the invalid-parameter exception, or clamping an index after
the global model has already changed.

## Infinite save-load report and materialization-boundary hardening

### Runtime evidence

`.reports/psycho-engine-fixes-latest--not-loading.log` is a non-crashing hang
from commit `ff22c1ec9a2130004b9aeb78dc6c689011986f17`. That build predates
commit `b16a430d428cf1ede9e175931561b9c31653915f`, which added the SpeedTreeRT
Compute guard. Its startup evidence is decisive:

- line 186 reports only clone-lifetime serialization;
- line 211 enables exactly two IO workers;
- line 471 first reports the main thread stalled in
  `changed-form-owner-enter` with ModelLoader state `5` and 4,491 accepted
  state-0 tasks;
- line 494 shows all but five tasks retired ten seconds later;
- line 628 still shows the same five tasks after 152 seconds, with
  `drain_complete=0` and no completion callback active;
- line 632 still reports 1.155 GiB free virtual address space and a 960 MiB
  largest free region.

These observations directly prove a native ModelLoader drain stall, not a
crash, display failure, post-load loop, or OOM. Existing binary analysis proves
the main-thread chain:

```text
changed-form owner 0x00847DF0
  -> load finalization 0x008492B0
  -> wrapper 0x00456520 (mode 5)
  -> blocking ModelLoader drain 0x00C3DFA0
```

`0x00C3DFA0` loops until the selected native bucket counts, generic
completion queue count, and external count sum to zero and completion service
returns true. The active count at manager `+0x18` controls whether the loop
sleeps before servicing completions. The unchanged bucket count of five
therefore means accepted native tasks remained outstanding. Clearing that
count or forcing the loop to exit can publish incomplete save state.

The old log has no per-task vtables or worker stacks, so it cannot directly
identify which of the five task bodies stopped. The underlying attribution to
concurrent SpeedTree loading is a high-confidence inference, not a fact from
the log alone: the affected build enabled two workers while guarding clone
lifetime only; a later crash from the same topology proved unguarded
process-global Compute state; and tree find/load is reachable on both workers
and the main completion path.

### July 22 old-build abrupt termination

`.reports/psycho-engine-fixes-latest--unknown_crash.log` does not support the
tester's description of a literal startup crash. It reports commit metadata
`cf806c95b2fa8e13b82a4d88c5d327fce46139f0` and establishes this timeline:

- line 259 completes Psycho initialization;
- line 403 publishes `Game engine ready` after about 46 seconds;
- lines 480-481 show a later top-level save load in
  `changed-form-owner-enter`, with ModelLoader state `5` and 4,723 accepted
  tasks;
- lines 507-508 show state `6`, zero active tasks, and
  `drain_complete=1` ten seconds later;
- line 517 is emitted only after the original changed-form owner returns and
  reports one locally skipped record for unavailable content;
- the final sample at line 522 still has 996 MiB free process VAS and an
  856 MiB largest hole.

There is no Psycho error, allocation failure, exception address, worker stack,
or shutdown marker. The abrupt end therefore does not by itself prove whether
the process crashed, was killed, or exited. It does prove that initialization
succeeded, ordinary frames ran, the ModelLoader drain completed, and execution
reached the remainder of the top-level load. The contained ExtraOwnership, LOD
stale-publication, linked-reference, and unavailable-content reports identify
invalid or stale inputs but none records a terminal failure.

The startup line at 187 says only `SpeedTree Compute and clone lifetime
serialized`. That deployed contract predates the slow-materializer boundary
described below. An interleaving elsewhere in BSTree clone/reload
materialization is consequently the leading repository-local candidate because
the exact topology and omitted boundary are proven, but the supplied log cannot
attribute the terminal instruction to it. The remaining evidence window also
includes the native calls after changed-form return inside `0x00850760` and the
successful-load reconciliation prepass; neither can be selected without an
exception context or newer phase telemetry.

This old-build report is not evidence of a current regression. A valid retest
must use a build whose startup log contains the current `BSTree materialization`
contract below. Preserve the exact save and cosave. On recurrence, retain the
Psycho log plus CrashLogger output or a minidump. Historical `[HANG_LOAD]`
transaction counters were useful during contract discovery but were removed
from release hot paths by the 2026-07-27 scheduling correction.

### Native lookup and materialization boundary

Radare2 reconfirmed that `0x00664F50` has exactly two direct callers:

- queued tree execution at `0x0043DA00`, call site `0x0043DA59`;
- main-thread QueuedReference completion at `0x0050F810`, call site
  `0x0050F856`.

The `__thiscall` owner takes the manager in `ECX`, an optional existing model,
and the requesting reference. Radare2 proves that it first performs a published
model lookup: the successful branch at `0x00665046` retrieves the model and
returns through `0x00665083`. That path does not enter either slow
materializer. Only a miss continues to the sole direct calls of clone-model
materialization at `0x00665152 -> 0x0066A650` or file/reload materialization at
`0x006651C8 -> 0x0066AC40`. The latter is the sole owner of the proven
`0x0066AFCE -> 0x00B044A0` Compute call.

The first whole-transaction implementation locked `0x00664F50`. A deployed
playtest then reproduced a severe location-dependent FPS regression: a
main-thread published-tree lookup could wait behind a worker doing slow tree
file/model construction. That runtime result invalidated the broad scope as an
acceptable performance contract. It did not invalidate the proven need to
serialize materialization, Compute, and clone lifetime.

Psycho now hooks both slow materializers, `0x0066A650` and `0x0066AC40`, and
holds the shared reentrant transaction lock across each complete original
call. The inner Compute, clone, and scalar-destructor hooks take the same lock,
so nested calls are reentrant and direct leaf calls remain protected. The
lookup/cache-hit prefix and per-reference finalization after materialization no
longer take that lock. Failure to prepare or enable any of the five hooks
leaves SpeedTree safety unavailable, so the scheduler retains the native
one-worker topology. Raw address, xref, branch, and ABI evidence is recorded in
`analysis/radare2/output/perf/speedtree_find_load_lock_scope_audit.txt`.

This hardening does not add cancellation or a timeout. No safe generic
recovery exists once an opaque engine task is executing: retiring it early can
cause UAF, double completion, or partial save publication. The 2026-07-27
correction also removes routine IO and LOD demand totals, transaction,
contention, waiter, and timing updates from these hot hooks. Existing helper
ABI fields remain reserved and read as zero. Rare corruption rejects and
installation failures remain counted because they are not normal-path work.

### Safety and cost balance

- UAF protection is preserved: clone/reload materialization, clone-vector
  construction/destruction, and Compute cannot interleave across two workers
  or main-thread completion. Existing corrupt-object rejection remains
  unchanged.
- OOM behavior is unchanged. Locks and admission state are static and
  allocation-free; no allocation, retention, or cleanup edge was added to
  gheap.
- Published-tree lookup and per-reference finalization remain concurrent.
  Clone/reload materialization stays serialized because it reaches the proven
  process-global Compute and shared lifetime state. The supplemental worker is
  temporarily normal priority while it owns this lock, preventing a
  normal-priority waiter from suffering priority inversion. Routine protected
  operations perform no counters, timers, logging, or file IO.

### December 6, 2026 quicksave load stall

The [reported core log](../.reports/2026-12-06-quicksave-load-hang/psycho-engine-fixes-latest.log)
records the main thread inside the changed-form owner with a stale heartbeat
of 61,245 ms. ModelLoader was in mode 5 with an active count of two, a count of
two in bucket zero, `drain_complete=0`, and `completion_active=1`. The active
and bucket counts describe manager state and do not identify executing threads
or task types. The same sample reports 721 MiB of free virtual address space.
The [crash log](../.reports/2026-12-06-quicksave-load-hang/CrashLogger.log)
contains only its startup header.

The installed executable matches the identity above. The
[radare2 capture](../analysis/radare2/output/perf/quicksave_mode5_completion_20261206.txt)
confirms that `0x00456520` requests mode 5 of the blocking drain
`0x00C3DFA0`. The drain stores that mode at manager offset `+0x68` and calls
completion service `0x00C3DBF0` at `0x00C3E110`. The service sets the
completion-active byte at `0x00C3DC34` and clears it at `0x00C3DE42`. The
byte covers the service, including its ModelLoader and generic completion
work. One set-byte sample cannot identify a callback, prove reentrancy, or
distinguish a long callback from a deadlock. The ordinary frame attachment
budget requires mode 6 and the ordinary frame return address, so it cannot
yield this mode 5 drain.

The [OMV log](../.reports/2026-12-06-quicksave-load-hang/omv-latest.log)
records directional surface shadows disabled. The deployed OMV binary
contains the GPU chart and scene-color handoff. The shadow receiver masks
the directional publication before it selects the full-screen path, which
leaves the logged point-only route on native output. The new handoff requires
that full-screen directional path. GPU timing is gated by the workbench or
explicit session profiling. The load notification closes the workbench,
loading Presents reject new samples, and polling uses no flush. There is no
profiler-arming event in this log. The reviewed worktree changes do not modify
the core's changed-form load owner or the native IO scheduler.

The sample localizes the stall to the native load/completion transaction.
The executing task or lock owner remains unknown. A causal fix requires
identifying what blocks completion before changing scheduling, retirement,
or the save-load return condition. The acceptance workload is the same
quicksave and profile reaching usable gameplay with native completion and
task ownership intact.

### December 7 recurrence and fix plan

The rolling core log for the December 7 20:13 UTC session showed the same
signature at 20:15:43.923 UTC: a 64,546 ms stale main heartbeat, the changed-form
owner still entered, manager mode 5, two entries in bucket zero,
`drain_complete=0`, and `completion_active=1`. Both December sessions logged
the bounded two-worker scheduler and the current BSTree materialization guard.
The archived December 6 log preserves the baseline. The December 7 fields
above were read before the next session replaced the rolling log.

The [follow-up disassembly](../analysis/radare2/output/perf/quicksave_mode5_progress_20261207.txt)
reconfirms the call from changed-form finalization at `0x0084935F` into
`0x00456520`. A drain iteration calls completion service at `0x00C3E110`.
The outstanding-work check adds the generic completion count, the result of
the external count provider, and the applicable native bucket counts. The
watchdog fields `completed_queues`, `external_count`, and `completion_gate`
are addresses. They provide no queue depth or callback result. The completion
byte spans the ModelLoader callback at `0x00C3DD2A` and generic IO completion
at `0x00C3DD8C`. The ModelLoader callback at `0x00446E40` calls the
attachment drain and the neighboring map drain in that order. Their indirect
task dispatches are at `0x00448C7A` and `0x00448DA0`. The snapshot cannot
say which of these intervals consumed the time or whether the main thread
repeatedly entered completion while waiting for the same two tasks.

There is a concrete mismatch in the supplemental worker quantum. At
`0x00C41208` and `0x00C41234`, the native worker bypasses both task phases
when a candidate is no longer queued or its claim loses the compare exchange.
Both paths still reach `0x00C41302`. The native branch continues the queue
scan at `0x00C41148`. The previous Psycho supplemental dispatch sent even
these iterations to cleanup and the blocking wait at `0x00C41106`. Returning
to wait can spend a submission wake before finding runnable work elsewhere
in the shared queue. This audit establishes the skipped scan. The reports
contain neither the worker's claim result nor the identity of the outstanding
tasks, so they cannot attribute this mode-5 stall to that path.

1. Use the archived failure as the baseline. Compare the same save and cosave
   with a successful load from a fresh game launch. The first user-run
   isolation changes only `[io].parallel_enabled` and repeats cold loads
   from the same profile. Confirm the startup log reports the requested worker
   topology and that LOD remains enabled as in the failing run. That keeps its
   SpeedTree and vertex-buffer guards requested. The switch also removes the
   scheduler's bundled guards, so this comparison isolates the parallel IO
   transaction as a whole.
2. Identify the first boundary that stops making progress. For a failed load,
   use a user-supplied all-thread capture or a temporary load-scoped trace.
   Match the main thread's entry and return at the three task dispatches above
   with the IO workers' task claim, phase return, and return to wait. Record the
   task identity and callable while the native holder owns the task. In a trace,
   publish bounded state for the existing stale-heartbeat report without
   per-task log IO or locking on the shipping path. A live completion callback
   and its lock owner point to an ownership or lock-scope correction. Sleeping
   workers and accepted runnable work require proving the missed wake. A
   progressing callback or queue points to excessive work or requeueing.
3. Fix the first proven violation at its owner. If the quantum strands work,
   count completed native task phases as the supplemental quantum and let
   unsuccessful acquisitions continue to native exhaustion. Prove that a
   successful early yield preserves or hands off a wake for remaining runnable
   work, including publication racing the last scan and a newly reserved
   wake. Keep the primary's drain, native claim and release, and ordinary
   supplemental priority policy. If evidence instead closes a callback/lock
   cycle, change the lock scope or order at the proven owner. Preserve the
   save barrier, completion return values, and native ownership on all exits.
4. Fail the unchanged path in a focused behavioral test where the real path
   can run offline. For a scheduler fix, exercise the failing interleaving
   through the actual acquisition and wake path. Check that accepted tasks
   execute and retire exactly once and that the load can drain without a
   subsequent submission. If that path requires the game, use the user's
   reproduction and retest. Qualify the correction with the affected core
   suite, the supported 32-bit release build, and the
   [startup safety checks](nvse_startup_phase_safety.md). The user confirms
   repeated cold loads, reload of the same save in-session, and normal
   streaming with two workers. Expect the save to reach usable gameplay with
   native task completion intact and no recurring mode-5 stall.

### First world load candidates

The owner reports that subsequent saves load after the first successful load
in a process. The December 6 failure reached `Game engine ready`, confirmed
the main thread, calibrated the VAS baseline, and recorded 3,080 phase-10
entries before the first load stalled. The core installation and main-menu
startup had completed. This narrows the search to the first world-load burst
and state that can be reused after it. The
[cold-load disassembly](../analysis/radare2/output/perf/quicksave_cold_load_20261207.txt)
records the native paths below.

1. **Native resume wakes could invalidate a producer's supplemental reservation.**
   The changed-form owner pauses IO at `0x00847FEF`. Finalization resumes
   it at `0x00849354` before entering mode 5, and the mode transition at
   `0x00C3E1B0` has another pause/rekey/resume pair. The outermost native
   resume visits every worker at `0x00C3E838 -> 0x00446FF0` and calls the
   same wake function `0x00442600` used after successful task submission
   at `0x00C3FC5F`. This wake function checks a semaphore shadow count and
   can coalesce signals. There is no one-to-one mapping between wake and
   task.

   The previous Psycho selector changed the supplemental state from idle
   to reserved before native insertion while the primary was active. An
   independently resumed supplemental worker could reach a
   no-claim iteration while that producer is still between selection and
   insertion. Its quantum dispatch clears whichever reservation is present
   without checking its owner or generation. A second producer can then
   reserve the same worker before the first submission finishes. This is a
   concrete admission race alongside the skipped scan described above.
   A first world-load burst spans native resume and substantial queue
   publication, which makes this the first candidate to pursue. The same
   wake contract also applies to reloads. The failing snapshots cannot
   establish that either outstanding item was stranded by this race.

   The scheduler correction below moves supplemental admission after
   successful publication, preserves the primary's wake and keeps native
   scanning after a failed claim.

2. **First-use BSTree materialization can block a load completion.** Both
   the worker at `0x0043DA59` and main-thread reference completion at
   `0x0050F856` use `0x00664F50`. A published-model hit returns through
   `0x00665083`. A miss enters the serialized clone or reload materializer,
   with file/reload reaching SpeedTree Compute at `0x0066AFCE`. This is a
   concrete difference between an available and an unpopulated model entry.
   It can account for a callback waiting during first use and bypassing that
   wait when the entry is reused. Neither snapshot traces BSTree transactions,
   so the relevant model entries, materializer and lock owner are unknown.
   A permanent hang would require a blocked owner or lock cycle.

3. **Cold gheap pool creation can keep load threads spinning behind work on
   another thread.** In `gheap/tiers/pool.rs`, initialized pools bypass lazy
   reservation. A waiter in `lazy_init_pool` spins on `POOL_STATE_INITING`
   while the winner can wait on the heap's global initialization mutex, scan
   VAS for overflow eligibility and reserve mappings. The supplemental worker
   can do this at below-normal priority outside the scheduler's scoped lock
   guards. The December 6 samples show committed pool space growing from
   220 MiB just before the load to 283 MiB at the stall. This establishes
   allocator work during the window. The reservation scan is finite, so pool
   first-use contention alone does not establish an indefinite wait.

The native IO work semaphore starts empty. The constructor resumes workers
before publishing the singleton, but that initial resume gives them no work
token. Native code publishes `0x01202D98` only after the IOManager constructor
returns, then publishes the ModelLoader at `0x011C3B3C`. Initial worker resume
alone supplies no evidence of a half-initialized manager being used. The
direct attachment path through `0x0045206C -> 0x00545CF0` can reenter the
finalizer `0x008492B0`, but the call passes zero and bypasses the mode-5
drain. The ordinary frame attachment budget and the successful-load
reconciliation prepass also cannot account for the observed stall boundary.

### Scheduler correction

**Before.** Submission selects one worker before the native insert. A
supplemental reservation gates who receives the submission wake. The
supplemental worker can clear that reservation while handling a native resume
wake and can yield on an unsuccessful scan.

**After.** Every accepted submission follows the native primary wake path.
While the primary is busy, the same publication may also wake the
supplemental worker. The supplemental worker yields after one successful
task, or returns through native cleanup after exhausting its scan.

1. **Preserve publication and the primary wake.** In `io/scheduler.rs`,
   retire the selector replacement at `0x010C165C` and verify that the slot
   retains its native provider `0x008D0560` (worker zero). At the accepted
   submission callsite `0x00C3FC5F`, chain the native wake
   `0x00442600(this: worker)` first with the original ECX receiver. The
   callsite follows both native increments and is unreachable on a failed
   insert. A supplemental wake is advisory. It uses the verified native wake
   and reads slot one from the primary's live manager. The receiver must
   match the worker published by the supplemental constructor.
   Require the primary receiver to match the constructor-published primary
   and the supplemental priority setup to have succeeded. Preserve the
   native result and LastError after the primary wake across the optional
   extra call. Native transition/resume continues to use its own callsite.
2. **Use one budget per primary task.** The existing primary phase hooks
   open and close an advisory budget. When the primary begins a task, one
   successful publication may claim the budget atomically and issue the
   extra wake. Phase two closes it after the native provider returns.
   The three states are inactive, active with a wake available, and active
   with the wake issued. A phase change or an unrelated native resume can
   make the extra wake redundant. Every publication still wakes the primary.
   This policy deliberately caps assistance during a long primary task and
   needs throughput validation on that workload. Remove the submit-entry
   rollback hook, producer identity and reservation generation,
   supplemental reservation state, and phase-per-iteration flag.
3. **Yield on a completed claim.** Keep the exact worker splice at
   `0x00C41302`. Native code resets the current-wake byte
   `[EBP-0x2D]` at `0x00C41144` and sets it at `0x00C41236` after
   the successful task-state compare exchange. The splice is reached after
   both native task phases and worker reference/semaphore cleanup. For the
   supplemental worker, a set byte takes `0x00C41307`. A clear byte
   follows `0x00C41148`, allowing native traversal to continue after a
   lost claim or an empty shard. Native exhaustion reaches
   `0x00C41307` independently at `0x00C41157`. The primary always
   follows native continuation. Validate the frame, branches, claim byte,
   dispatched call ABI, and overwritten instruction bytes before writing.
4. **Keep one install transaction.** Replace the scheduler's existing
   hooks and patches under the same pre-CRT ownership checks. Verify both
   sites and the selector before changing the worker count. Publish the
   two-worker count last and retain the existing one-worker fallback if the
   transaction cannot be installed. Shared-state guards, config and helper
   ABI remain on their existing owners. Review the
   [startup footprint](nvse_startup_phase_safety.md) and run the scoped
   `deslop-please` scan before and after. Keep the module interfaces and
   production hot path free of new logging, wait loops and allocations.

The standalone worker probe executed the compiled Psycho splice and native
scan and wait instructions with an unsuccessful claim. The old splice
reached wait while the native iterator still had work to examine. The
corrected splice continues the scan in that case, yields after a claim and
preserves native exhaustion. A separate 32-bit probe ran the compiled
submission-wake wrapper and relocated native provider against real Win32
semaphores. It observed the primary notification for every call, one
supplemental notification per primary task, and preserved LastError.
These probes qualify the isolated worker and wake boundaries. Native
publication, worker interaction and mode-5 completion require game validation.
The rebuilt core matches the deployed pre-change core's imports, exports and
TLS footprint. The core and helper offline suites and release build passed.

Runtime acceptance is user-owned. Use repeated fresh launches into the
reported save, then a same-process reload and the normal streaming route
with two workers. Require mode 5 to drain and reach usable gameplay with
native task completion intact. Compare load and traversal cost against the
previous scheduler, including a long primary task. The remaining BSTree and
allocator candidates are independent investigations if the hang recurs.

### December 8 cold-load deadlock

The first save load hung with the corrected wake policy active. The watchdog
recorded mode 5 with two active IO tasks, an active completion callback, and
no completed drain. The captured Windows stacks place both IO workers inside
native task execution and the main thread inside the completion callback.
See the local [startup and hang log](../.reports/save-load-live-65727/psycho-engine-fixes-latest.log),
[Windows stacks](../.reports/save-load-live-65727/windows-stacks.txt),
[lock words](../.reports/save-load-live-65727/locks.txt), and
[thread IDs](../.reports/save-load-live-65727/thread-ids.txt).

| Windows thread | Holds | Waits for |
| --- | --- | --- |
| Main, `0x528` | Model cache | Head-part lock `0x011C5CF0` |
| Head-part IO worker, `0x7F0` | Head-part lock | FaceGen lock `0x011D5A9C` |
| FaceGen IO worker, `0x244` | FaceGen lock | Model cache |

The sampled critical sections identify the two worker owners directly. The
third edge follows from the native lock scope and the object in the live
worker frame. In mode-5 completion, `0x004AAE70` takes the recursive lock
at `[ModelLoader + 0] + 0x20` through `0x004AAEF0 -> 0x004AFB80`.
It then calls the head-part lock at `0x004AAE8B` and can release the
model-cache lock only after the head-part cleanup. The FaceGen worker's
`ModelLoader::LoadFile` frame identifies the same singleton
`0xFE90EA00`, model map `0xFF410540`, and lock `0xFF410560`. The
worker was sleeping in that lock's retry loop at return address
`0x0040FC5C`.

The head-part builder `0x004AE790` takes the head-part lock at
`0x004AE7C8` and holds it through `0x00651B50`. Its FaceGen cache
publication path `0x0064FFD0 -> 0x00652140` waits for the FaceGen
lock. The queued FaceGen worker takes that lock through `0x00652140`
at `0x0043ECD8` and holds it across its synchronous model lookup.
Its release at `0x0043ED65` follows the build. See the
[native lock scopes and callsites](../analysis/radare2/output/perf/quicksave_facegen_lock_cycle_20261208.txt)
for the verified executable above.

This lock cycle accounts for the infinite load in the captured run. It
requires the main-thread cleanup and the two worker operations to overlap
in this order. The capture establishes that overlap for a first load, while
the workload difference between first and subsequent loads is still unknown.
The scheduler correction above addresses a separate wake and scan failure.

### Head-part cleanup lock acquisition

The correction applies at `0x004AAE8B`, after cleanup acquires the
model-cache lock and before it touches any head-part slot. The existing
native `__thiscall` takes the critical section in ECX and one stack word.
The replacement first uses the native try-enter wrapper `0x0044B130`,
which reports success in AL. If the head-part lock is busy, it releases
the model cache through `0x004AAF10` before waiting on the head-part lock.
After that wait it releases the head-part lock, retakes the cache through
`0x004AAEF0` and tries again. Each blocking acquisition runs before taking
the other lock. Successful acquisition follows the original order and the
native epilogue releases both locks.

This preserves the worker's head-part lock span, including FaceGen cache
publication, and keeps both locks across cleanup and model eviction.
The native queued worker publishes its returned geometry in
`task + 0x7C + index * 4` after its builder returns. The correction
leaves that ownership boundary and the worker schedule intact.

The uncontended path uses one nonblocking try at this cleanup site.
Contention uses the native waits with no new timer, lock, allocation, or
worker. The callsite and its acquire and release sequences are verified
inside the pre-CRT parallel IO transaction. The two-worker count is applied
last. A mismatch aborts the transaction and retains one native worker.
The try-enter call uses the game's existing provider.

The offline contention probe ran the native cleanup, model-cache locks and
FaceGen lock providers with real Win32 critical sections. The original
callsite stalled with the model cache held. With the compiled replacement,
the waiting cleanup released the cache, the three threads completed, and
native cleanup cleared its slots while holding both locks. The uncontended
case completed without a blocking head-part wait.

Runtime acceptance requires repeated fresh-process loads of the reported
save with two active IO workers, followed by same-process reloads and
normal head-part rendering through a cell transition.

### Worker start notifications during level transitions

A player reported a level transition that stopped after extended play with
parallel IO enabled. There is no trace from the stalled session. The race
below reproduces independently at the native notification boundary. The
same native provider also exists with one worker. Attribution to that
particular transition remains open.

The retail decompilation in `.research/fnv_decomp/src` identifies
`BSTaskThread::SignalSemaphore` and `BSSemaphore::Signal` in
`fallout_shared/modelloader.cpp`, accepted publication in
`fallout_shared/modelloader_ob1_variant.cpp`, and the start wait before
queue traversal in `staging/blk_00c40000_od_ob1_variant.cpp`. The
[retail instructions](../analysis/radare2/output/io_worker_start_20261230.txt)
resolve the ambiguous pointer type in the decompiled zero check.

* The constructor at `0x00C42DD0` creates an empty start semaphore with a
  signed count at worker +0x0C, handle at +0x10 and maximum LONG_MAX at
  +0x14. The binary iteration gate starts at +0x18.
* Accepted submission at `0x00C3FC5F`, manager broadcast at `0x0044ADE2`
  and [pause and resume](../analysis/radare2/output/gheap_pause_order_20261226.txt#L357)
  at `0x00446F7A` and `0x00446FFA` all enter `0x00442600` with a live
  worker in ECX. Its getter at `0x00559450` loads the count. Any nonzero
  value skips the signal. The call at `0x0044261C` passes the embedded
  semaphore in ECX, with no stack arguments.
* Stock `0x00442550` releases the kernel token at `0x00442562` before
  incrementing the count through `0x0040B460`. The worker can wake at
  `0x00C41106`, decrement at `0x00C41110` and scan before the sender
  increments. A second send during that interval sees -1 and skips the
  release. The first sender then restores zero with no token outstanding.
  If the worker has finished scanning, it can sleep until another wake.
  Conversely, two senders can both observe zero and release duplicate
  tokens before either increments the count.

```text
Before   check zero -> kernel release -> increment
After    check zero -> reserve 0 to 1 atomically -> kernel release
Worker   kernel wait -> decrement -> native scan
```

The two-worker transaction redirects only the call at `0x0044261C`.
The scheduler matches the two constructor-published identities and forwards
other receivers, including the clone thread, to the captured native method.
The worker owns consumption. A successful sender never updates the count
after release. A failed release cancels the reservation, increments
`start_failures` and leaves the next wake eligible. This cannot repair
an invalid OS handle. A signature mismatch leaves the one-worker topology.

The common pending-token path retains the native read. A new token costs
one compare-exchange in place of the later interlocked increment. Racing
senders can coalesce without another kernel release or empty scan. No
additional worker, allocation, queue lock or timer is required. Native
task references, the supplemental quantum, OOM pause ownership, iteration
gates and readable freed memory retain their existing contracts.

The [offline regression](../psycho-engine-fixes/src/mods/engine_fixes/io/scheduler/wake_tests.rs)
holds a sender after a real kernel release in a private retail image.
It exercises the native start wait (`0x004424C0`), simultaneous senders,
pause/resume and an unrelated receiver. A consumed start needs a new token.
An unconsumed start needs exactly one pending token across both calls.
The separate iteration gate must be returned. The owner approved the fix
after playtesting. For future regressions, repeat door transitions, fast
travel and save reloads during an extended session. Check that loads finish,
assets appear and play resumes.

### Interior to exterior exit with a stale frame

The December 30 [engine log](../.reports/psycho-engine-fixes-latest--parallel_io.log)
confirms both IO workers and atomic start notifications. The last heartbeat
was 17,370 ms old. The watchdog saw `post-threads-returned`, no top-level
load, the loading flag clear, balanced AI and IO pause calls, an available
primary assist budget and zero recorded start failures. The logged pool
refusals used fallback allocation. Neither block nor virtual allocation
reported a failure. The [CrashLogger file](../.reports/CrashLogger--parallel_io.log)
contains its header alone. The reported process exit has no exception
address or stack. No particular task, lock or allocator can be assigned
as the cause from this sample.

The [frame and dispatch instructions](../analysis/radare2/output/io_stale_frame_20261230.txt)
show why a stale frame can involve IO even with both load flags clear.
The marker follows the Main thiscall at `0x0086EE6A` and precedes
Psycho's pressure check. The next ordinary frame can reach IOManager
completion at `0x0086E897`, then the memory check at `0x0086EAC9`, before
the next queue-drain heartbeat at `0x0086EADF`. The marker cannot
distinguish these operations. See `Main::OnIdle` and
`Main::OnIdle_PostThreadsProcess` in the supplied decompilation's
`src/fallout/misc/main.cpp`.

The [worker](../analysis/radare2/output/gheap_pause_order_20261226.txt#L607)
holds its task through both manager calls and drops its reference at
`0x00C412A4`. Manager slots +0x4C and +0x50 take ECX and one stack
argument. The providers dispatch through the task vtable at +4 and +8.
Phase two also removes the task. For example, the retail exterior-cell
task constructor sets vtable `0x0102D028`, with `0x00527CB0` and
`0x00527CE0` in those slots. The latter queues postprocessing, distinct
from the subsequent attachment callback. This identifies the fixture
task only. The supplied report predates task observations.

The offline regression uses a retail worker and native pause with both
loading flags clear. It checks that a stale frame reports the manager and
dequeue owner on a regular watchdog poll and that a second immediate poll
does not duplicate the report. A separate test samples a retail-constructed
exterior task from another thread during each observation scope. The
owner approved the diagnostic changes after playtesting. The cause of
the reported exit remains unresolved.

## Diagnostics

Startup must include lines equivalent to:

```text
[IO] BSTree materialization, SpeedTree Compute, and clone lifetime serialized; cache-hit lookup remains concurrent; native registry lock 0x011F8BC4
[IO] Two-worker IOManager active: atomic start notifications, one supplemental wake per active primary task, one completed task per supplemental wake at below-normal priority
[LOD] Demand-aware task priority installed: visible=0, Psycho-only speculative=native
[IO] Active parallel=true speedtree=true vertex_buffers=true model_postprocess=true
```

The Gheap watchdog checks the heartbeat on its existing five-second poll.
The stale threshold and minimum report interval are both ten seconds.
Expensive allocator detail sampling stays on its one-minute cadence.
`[HANG]` includes the primary task's assist budget. `assist_tid` is zero
when the supplemental worker is ineligible for advisory wakes.
`primary_task` and `assist_task` show the phase followed by task address,
vtable and virtual target. `none` means no observed phase in progress.
It cannot establish that a worker is asleep. `changed` and `unreadable`
indicate samples that cannot identify the dispatch target.

The existing phase hooks publish and restore a numeric task address in
per-worker atomic slots. They take no new lock, reference or timestamp.
Only a stale report reads the task and vtable through guarded copies.
Address reuse can escape the change check. `[HANG_LOAD]` now accompanies
any stale heartbeat with a readable, stable manager pointer and readable
bucket storage. It includes the dequeue owner, paused-worker count and
pause depth alongside the first 24 bucket counts. These samples never
control scheduling, task release, OOM admission or freed-memory retention.

The helper dashboard's Runtime dashboard exposes the observed native worker
count, bounded scheduling policy, rare fallback counts, and current LOD
ownership state. It intentionally does not sample routine LOD demand, successful
cell, materialization, Compute, lock, or wait operations. The corresponding
fields remain in dashboard ABI version 6 for binary compatibility and return
zero. See `docs/psycho_dashboard.md` for the UI/ABI contract.

## Static validation

The implementation was validated on the supported target with:

```bash
cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes -p libpsycho -p psycho-engine-fixes-helper --lib
cargo build --release --target i686-pc-windows-gnu -p psycho-engine-fixes -p psycho-engine-fixes-helper
cargo fmt -p libpsycho -p psycho-engine-fixes -p psycho-engine-fixes-helper -- --check
git diff --check
```

The concurrency regressions prove that two Compute operations and two
AutoWater build transactions cannot overlap, an independent Compute blocks
behind a tree materializer, and nested SpeedTree hooks preserve the
materialization scope without self-deadlocking. Scheduler tests also prove
completed-task supplemental yield and exact control-flow patch targets.
LOD tests prove one-shot speculative provenance, category separation,
visible-demand cancellation, and worldspace reset. Configuration tests prove
`[io].parallel_enabled` ownership and the enabled default without retaining
the removed LOD key.

Compilation and unit synchronization prove ABI type-checking, hook wiring, and
mutual exclusion. They do not prove that the complete game workload is fixed.

## Runtime acceptance

1. Start a fresh process and require all startup lines above, exactly two
   observed workers, primary and supplemental readiness, and no
   hook-installation or priority failure.
2. Load the exact autosave that produced the 2026-07-20 crash, then repeat save
   loads and exterior traversal beyond the prior 72-second failure window.
3. Require IO queues to continue draining after loading, with no permanent
   ModelLoader wait and no repeated priority-guard warning.
4. Require no `C0000417` at `0x00EC7C62`, no `0x00B142E7` checked-record
   signature, and no recurrence of the earlier BSTree, exterior-owner, clone,
   or static vertex-buffer signatures.
5. Require terrain, objects, and trees to remain visible and publish normally.
   Missing content, a worker-count reduction, or disabled work is a failure.
6. Repeat under allocator modes `0`, `1`, and `2`; Compute serialization and
   native IO ownership must not depend on allocator mode.
7. At the reported tree-heavy regression location, compare a warm stationary
   view and a repeatable traversal against the prior unrestricted two-worker
   build. Require recovery of sustained FPS and frame pacing without reducing
   the two-worker count or hiding trees.
8. During rapid movement, require immediately visible LOD to publish ahead of
   Psycho-only speculative prefetch. A missing LOD category, a supplemental
   worker draining continuously without returning to wait, or a visible load
   delayed behind speculative work is a failure.
9. Repeat the Capital Wasteland exterior stress route beyond 12 minutes and
   3 seconds. Require no `0x0049F24C <- 0x0049DC12` AutoWater point-copy
   crash, while exterior water continues to construct and render normally.
10. Keep region merging and parallel IO enabled. Repeat the December 16
    exterior route around `060012FD` and `06001334` across cold starts,
    loading fresh cells beyond the original 47:41 session. Require both
    workers active, normal region transitions and continued streaming
    without a hang or recurrence of the region-map fault.
11. The owner approved the Mojave reference insertion fix after playtesting.
    For regression checks, enable parallel IO and verify
    `reference cell snapshot` on the two-worker startup line. Repeat
    cold starts and the route near (-62602, 3905, 8561) in WastelandNV.
    Cross the grid boundary repeatedly, leave and return, and reload the
    save. Check road and persistent reference placement, continued streaming
    and absence of the `0x004686FF -> 0x005516CF -> 0x0044DDCA` signature.

## Evidence and reuse index

Primary implementation:

- `psycho-engine-fixes/src/mods/engine_fixes/io/mod.rs`
- `psycho-engine-fixes/src/mods/engine_fixes/io/scheduler.rs`
- `psycho-engine-fixes/src/mods/engine_fixes/io/speedtree_lifetime.rs`
- `psycho-engine-fixes/src/mods/engine_fixes/io/vertex_buffers.rs`
- `psycho-engine-fixes/src/mods/engine_fixes/statics.rs`
- `psycho-engine-fixes/src/config.rs`
- `psycho-engine-fixes/config/psycho_engine_fixes.toml`

Runtime evidence:

- `psycho-engine-fixes/CrashLogger.log` (2026-07-27 AutoWater stress crash)
- `psycho-engine-fixes/psycho-engine-fixes-latest.log` (matching runtime state)
- `.reports/CrashLogger-2026-07-20-191755.log`
- `.reports/psycho-engine-fixes-2026-07-20-191754.log`
- `.reports/psycho-engine-fixes-latest--not-loading.log`

Existing generated engine evidence, retained unchanged:

- `analysis/ghidra/output/crash/lod_save_load_c0000417_origin_and_coverage_audit.txt`
- `analysis/ghidra/output/crash/lod_bstree_tls_slot_exhaustion_root_cause_audit.txt`
- `analysis/ghidra/output/crash/bstree_speedtree_owner_registration_followup_audit.txt`
- `analysis/ghidra/output/crash/lod_exterior_cell_multiworker_null_owner_crash_audit.txt`
- `analysis/ghidra/output/crash/lod_landlod_vertex_buffer_lifetime_crash_audit.txt`
- `analysis/ghidra/output/crash/lod_vertex_buffer_geometry_group_allocation_followup_audit.txt`
- `analysis/ghidra/output/crash/lod_static_vertex_buffer_allocation_failure_final_audit.txt`
- `analysis/ghidra/output/crash/lod_static_vertex_buffer_creation_leaf_retry_audit.txt`
- `analysis/ghidra/output/crash/save_missing_content_root_cause_audit.txt`
- `analysis/ghidra/output/crash/model_loader_pending_ownership_audit.txt`
- `analysis/ghidra/output/crash/save_to_same_save_hang_contract_audit.txt`
- `analysis/ghidra/output/crash/lod_bstree_tls_slot_exhaustion_root_cause_audit.txt`
- `analysis/ghidra/output/perf/startup_loading_pipeline_deep_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_close_terrain_portable_light_classification_audit.txt`

Current radare2 lock-scope evidence:

- `analysis/radare2/output/perf/speedtree_find_load_lock_scope_audit.txt`

Related feature history and earlier contracts:

- `docs/lod_streaming_handoff_engine_fix_plan.md`

Future work involving `IOManager`, `BSTaskManagerThread`, BSFile,
`BSTreeManager`, SpeedTreeRT Compute, exterior cell parsing, terrain prepacking,
or static vertex-buffer ownership should start here. Reconfirm the executable
identity before reusing an address; if it differs, use radare2 MCP xrefs and
call-graph evidence to port the contract rather than copying addresses.
