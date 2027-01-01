# Fallout: New Vegas parallel texture loading research and fix plan

Status: Stage 1 implemented and enabled by default at the user's request
(`performance.parallel_texture_creation = true`). Its audits are closed (section 6.1)
and it is offline-qualified. Stages 2 and 3 are superseded (section 4.7). The
D3DX result cache (Appendix A, `performance.texture_cache = true`) is
enabled by default. The user approved the compact cache and the follow-up
memory pressure changes after playtesting on 2026-12-30. Stage 1 acceptance
remains separate and pending.
In-game timing gains have not been measured.

Goal (user, 2026-12-11): parallelize texture creation itself. One engine
function, `NiDX9SourceTextureData_Create`, dominates the work. The upper-level
logic calls it synchronously, one texture at a time, under one global lock.
The fix reworks that logic so many calls can be in flight at once and their
results are joined before anything can observe them.

Design rules:

- **Universal.** No decision, filter, gate, or acceptance criterion may depend
  on a specific texture, path, mod, or asset class. A call is eligible for
  parallel execution only by the creation function's own branch conditions,
  which are a property of the engine, not of the asset.
- **Same observable result as vanilla.** Every effect a caller can observe is
  either produced at the same point as vanilla, or completed before any code
  can read it (sections 3.7 and 4.6).
- **Fail to vanilla.** Every path that cannot prove its preconditions runs the
  original synchronous call.

Scope: source-texture renderer-data creation during startup and loads.
Plugin compilation, preloads, and menu/movie policy remain in
[`fnv_launch_to_menu_performance_plan.md`](fnv_launch_to_menu_performance_plan.md).

Related documents:

- [`fnv_launch_to_menu_performance_plan.md`](fnv_launch_to_menu_performance_plan.md)
  - broader launch plan and the retained startup profile. Its texture section
  is superseded by this document.
- [`source_texture_cache_publication_guard.md`](source_texture_cache_publication_guard.md)
  - `BSTexturePalette` insertion at `0x00A61C50`.
- [`nvse_startup_phase_safety.md`](nvse_startup_phase_safety.md)
  - pre-DeferredInit footprint contract.

Evidence sources:

- `.research/fnv_decomp`: byte-matched FalloutNV 1.4.0.525 decompilation;
  `build/units.json` maps each function to its original address.
- radare2 against `fnv_reverse/FalloutNV.exe`, SHA-256
  `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
  Every absolute address below applies only to that executable.
- Microsoft Learn: `D3DXCreateTextureFromFileInMemory` and
  `D3DXCreateTextureFromFileInMemoryEx` reference pages.

---

## 1. Summary

### 1.1 Why the first revision could not work

The first revision kept every creation call synchronous. It tried to find
textures early and create them on workers before the engine asked. That
fails because source-texture preloading is on from image load. Every
`NiSourceTexture` factory and every NIF texture link creates renderer data
before returning (section 3.2). There is never an uncreated texture to pick
up. The phase scan, the post-create enqueue hooks, and the idle worker pool
are withdrawn.

### 1.2 What actually serializes the work

The work is serialized in two ways:

1. **Synchronous contract.** Each request runs the full creation, including
   the file read and D3DX, before control returns to the requesting logic.
   A NIF with N textures creates them one after another inside
   `NiStream::LoadStream`'s post-link loop.
2. **One global lock.** All three creation entry points hold
   `NiRenderer+0x180` for the full call. Creations requested by different
   threads (main, IO, NIF loaders, `LoadingMenu`) also queue behind each
   other.

### 1.3 The plan

A parallel texture-creation executor, introduced in stages:

| Stage | Change | Parallelism gained | Proof burden |
|---|---|---|---|
| 1 | Run eligible creations outside `+0x180`, one creator per texture | between existing engine threads | lock and shared-state audit |
| 2 | Inside `NiStream::LoadStream`, submit each texture as a job instead of creating it; join all jobs after the post-link loop | all textures of one NIF at once, on a worker pool | Stage 1 plus readers inside the stream |
| 3 | Lazy join: submit from every factory and join on first use | creation overlaps with all following engine work, including menus and loading screens | complete audit of renderer-data readers |

Each stage is useful alone. Each later stage reuses the earlier mechanism.
Results go to each texture's own object, so there is no cross-job ordering
to preserve. The join establishes the order that matters: every result is
published before any code that could read it runs.

No stage depends on what the texture contains.

---

## 2. Verification of the first revision

| # | First-revision claim | Verdict | Evidence |
|---:|---|---|---|
| 1 | Device created with `D3DCREATE_MULTITHREADED` (`0x01189478 = 0x29`; `test al,0x20` then `or [ebp],4`) | confirmed | r2: `0x01189478` holds `0x29`; `0x004DA84D` is the only write (`or edx,4`); `0x00E72FA8`/`0x00E72FAC` |
| 2 | `CreateSourceTexture` and `PrepareTextureForRendering` lock `NiRenderer+0x180` around creation | confirmed | decomp `0x00E6DC40`, `0x00E90B10` |
| 3 | `PrecacheTexture` uses a different-named section | corrected | `g_pFnvRenderGlobal` resolves to `0x011F4748`, the renderer singleton; `m_kCriticalSection` sits at `+0x180`. All three entry points use one section. |
| 4 | Only three callers of `NiDX9SourceTextureData_Create` | confirmed for 2D creation | section 6.1, P4: five direct calls; the other two are cube paths |
| 5 | Fast branch calls `NotifyResourceCreated` after publication | refuted | r2 `0x00E68FC0`-`0x00E68FCF`: the fast path stores `+0x24` and returns. The `DAT_011F4448` virtual call (`0x00E693C2`) runs only on the slow path. |
| 6 | `NotifyResourceCreated` routes to the cache publisher `0x00A61C50` | refuted | That virtual is NiSourceTexture vtable `0x0109B9EC+0xA8` = `0x00A60910` `DestroyAppPixelData`. `0x00A61C50` is `BSTexturePalette` insertion, called by creators such as `QueuedTexture` (`0x0043C596`) and `CreateTextureImage` (`0x004569D8`) after the factory returns. |
| 7 | `SetD3DTexture` does only object-local work | confirmed | vtable slot `0xB0` = `0x00E68530`. It reads `GetLevelCount`/`GetLevelDesc` and fills object fields. `GetPixelTemplateForFormat` (`0x00E7C1E0`) makes no calls and no absolute writes. |
| 8 | Renderer data is created on first use, so precreation can run ahead | refuted | section 3.2 |
| 9 | Phase-boundary list scan finds textures with null renderer data | refuted | section 3.2. Live source textures already own renderer data. |
| 10 | `Create`/`CreateTexture` hooks run "original, then enqueue" | refuted | The original has already created renderer data under the lock. |
| 11 | Two factories exist | incomplete | There is a third factory, `0x00A5FF10`. Cube shells (`0x00A60F60`) and NIF links (`0x00A5FA50`) also preload. |
| 12 | `+0x41` "fast" is 1 by constructor default | corrected | `+0x41` is `m_bLoadDirectToRendererHint`; `NiSourceTexture::Create` overwrites it from its argument (`0x00A5FDAE`) |
| 13 | `+0x34` is `kind`; `+0x44` is `flags` | corrected | `+0x34` is `m_kPlatformFilename` (the `pcFilename` passed to `LoadFromFilename`). `+0x44` is `m_pFile`, a pre-opened `NiFile*` that `LoadFromFilename` consumes and deletes. |
| 14 | The worker can stay on the fast branch | refuted as stated | If `LoadFromFilename` fails, `0x00E68FD0` falls into the image-converter path (`0x00A76640` `Acquire`/`Convert`) inside the same call |
| 15 | `0x0040FBE0` is the progress/LogInit hook | corrected | It is `push ebp; mov ebp,esp; pop ebp; ret`, an empty stub. It is no longer needed. |
| 16 | Texture list `0x011F4500/04/80`, node `+0x28/+0x2C` | confirmed | `NiTexture_AddTextureToList` `0x00A5F7B0`. It is no longer needed. |
| 17 | `DAT_011F4509` is set to 1 after renderer init | confirmed | the only write is at `0x0086B02D` (`mov byte [0x11f4509],1`); the static value is 0 |
| 18 | Direct DDS uploader is an equivalent contingency | weakened | To match vanilla it must reproduce D3DX's full-chain generation and filtering, which is the expensive part. It is not a drop-in replacement. See Appendix A. |

---

## 3. Proven texture-creation model

### 3.1 Synchronous creation chain

```text
NiSourceTexture::Create            0x00A5FD70  (also 0x00A5FE30, 0x00A5FF10)
  if (DAT_011A9594 && !this->vfn[0xAC]())  -> delete, return null
NiSourceTexture::CreateRendererData 0x00A5F8B0  (NiSourceTexture vtable 0x0109B9EC + 0xAC)
  if (m_pkRendererData) return true
  renderer->vfn[0x13C](this)
NiDX9Renderer::CreateSourceTexture  0x00E6DC40  (renderer vtable 0x010EE4BC + 0x13C)
  EnterCriticalSection(renderer + 0x180)
  if (!texture->+0x24) NiDX9SourceTextureData_Create(texture, renderer)
  LeaveCriticalSection(renderer + 0x180)
NiDX9SourceTextureData_Create       0x00E68EF0
  cube RTTI 0x011F4454 -> NiDX9SourceCubeMapData_Create
  alloc + construct output (base ctor 0x00E8A260: object-local)
  fast path if +0x38 == 0, +0x3C == 0, DAT_011F4509, +0x41, device:
     LoadFromFilename                 0x00E68A80
        NiFile::GetFile/Read, D3DXGetImageInfoFromFileInMemory,
        optional mip strip, D3DXCreate{,Cube,Volume}TextureFromFileInMemory,
        SetD3DTexture (0x00E68530)
     success: texture->+0x24 = output; return        (0x00E68FC4..0x00E68FCF)
     failure: falls into image converter at 0x00E68FD0
  slow path: converter Acquire/Convert, surface copy, +0x24 = output,
             DestroyAppPixelData if DAT_011F4448
```

Proof points:

- `DAT_011A9594` (preload) is `1` in the static image (`cmp byte [0x11a9594],0`
  at `0x00A5FA50` reads `1`). `Renderer_Init` also calls
  `NiSourceTexture_SetUsePreloading(1)` at `0x004DACDA`/`0x004DACDC`. That
  setter has exactly one caller, and no other write to the flag exists.
- Readers of `DAT_011A9594`:
  - the three factories (`0x00A5FDFC`, `0x00A5FEDC`, `0x00A5FFB0`);
  - `NiSourceTexture::PostLinkObject` (`0x00A5FA52`);
  - the cube shell creator (`0x00A60FFA`).
- The renderer constructor `0x00E754A0` installs vtable `0x010EE4BC`. Its slot
  `+0x13C` (`0x010EE5F8`) holds `0x00E6DC40`.

### 3.2 Why precreation has no target

With preloading on, a source texture leaves its factory either with renderer
data or deleted. No texture object sits in the global texture list waiting for
renderer data, except in two cases:

- objects whose renderer data was purged later;
- objects created before the renderer existed. These fail
  `CreateRendererData` and are deleted.

Searching for uncreated textures therefore finds nothing. Parallelism
requires changing the synchronous creation contract itself (section 4).

### 3.3 Creating threads

| Thread | Path | Locks held during D3DX |
|---|---|---|
| main | menus, interface, `TES::CreateTextureImage` (`0x004568C0`) -> `0x00A5FD70` | `+0x180` |
| `BSTaskManager` IO | `QueuedTexture::Run` (`0x0043C150`) -> `NiSourceTexture_CreateTexture` (`0x00A5FE30`) | `+0x180` |
| any NIF loader | `NiSourceTexture::PostLinkObject` (`0x00A5FA50`) enters `0x011F4800`, then `CreateRendererData` | `0x011F4800` and `+0x180` |
| `LoadingMenu` BSThread | `LoadingMenuThread::ThreadProc` (`0x0078D490`) -> `LoadingMenu::Update` (`0x00789820`) -> `ApplyLoadingScreenTexture` (`0x0078A3E0`) -> `CreateTextureImage` -> `0x00A5FD70` | `+0x180` |

Static analysis proves that each path exists. It does not prove which thread
created each retained slow texture, or how often creators overlap at
startup.

### 3.4 Object layout used by creation

Offsets are from `include/NiSourceTexture.h`, the `NiSourceTexture::Create`
stores, and the `SourceFields` view in `NiDX9SourceTextureData_Create`.

| Offset | Field | Role in creation |
|---:|---|---|
| `+0x24` | `m_pkRendererData` | publication point; null means not created |
| `+0x28`/`+0x2C` | texture-list prev/next | not used by this plan |
| `+0x30` | `m_kFilename` | engine path |
| `+0x34` | `m_kPlatformFilename` | `pcFilename` passed to `LoadFromFilename` |
| `+0x38` | `m_spPersistentSrcRendererData` | non-null forces the slow path |
| `+0x3C` | `m_spSrcPixelData` | non-null forces the slow path |
| `+0x41` | `m_bLoadDirectToRendererHint` | must be non-zero for the fast path |
| `+0x44` | `m_pFile` | pre-opened `NiFile*`; consumed and deleted by the fast path |

`+0x44` is single-use. The one-creator invariant therefore also protects
against a double delete.

### 3.5 Entry points and their device argument

| Address | Symbol | Device argument passed to `0x00E68EF0` |
|---:|---|---|
| `0x00E6DC40` | `NiDX9Renderer::CreateSourceTexture` (thiscall, 1 arg, 59 bytes) | `this` (renderer) |
| `0x00E90B10` | `NiXenonTextureManager::PrepareTextureForRendering` (thiscall, 4 args, 345 bytes) | `this+0x0C` |
| `0x00E90C70` | `NiXenonTextureManager::PrecacheTexture` (thiscall, 3 args, 165 bytes) | `this+0x0C` |

A replacement creator must pass exactly the argument that the intercepted
entry point would pass.

`PrepareTextureForRendering` also does work after `+0x180` is released:

- it calls `Update()` when the D3D texture is null;
- it calls `Update()` for non-static textures.

That behavior stays unchanged.

### 3.6 Why D3DX dominates, and what is documented

`LoadFromFilename` calls `D3DXCreateTextureFromFileInMemory`, the non-Ex form.
Microsoft documents that it is equivalent to the Ex form with:

- `Width`/`Height`/`MipLevels` = `D3DX_DEFAULT`;
- `Format` = `D3DFMT_UNKNOWN`;
- `Pool` = `D3DPOOL_MANAGED` (`D3DPOOL_DEFAULT` when called with an
  `IDirect3DDevice9Ex`);
- `Filter`/`MipFilter` = `D3DX_DEFAULT`.

The documented defaults are:

- `MipLevels = D3DX_DEFAULT`: "a complete mipmap chain is created";
- `Filter = D3DX_DEFAULT`: `D3DX_FILTER_TRIANGLE | D3DX_FILTER_DITHER`;
- `MipFilter = D3DX_DEFAULT`: `D3DX_FILTER_BOX`.

The retained top five slow assets were logged with byte sizes that equal their
top-level DXT size:

| Asset | Expected top level | Logged |
|---|---:|---:|
| 1920x1080 DXT1 | 1,036,800 B | 1012 KB |
| 4096x4096 DXT1 | 8 MiB | 8192 KB |
| 4096x4096 DXT5 | 16 MiB | 16384 KB |

That is consistent with single-level files, where D3DX must generate every
lower level. Generating DXT levels requires decoding, filtering, and
re-encoding, which matches the ~1 s cost per texture. Two points are not
established:

- whether the logged size is the file size or the decoded size;
- whether D3DX also resizes non-power-of-two images. The Microsoft pages say
  only that dimensions are "taken from the file".

The plan does not depend on either point, or on any asset. The retained
table is historical context only. It shows that creation calls are long, which
is why running many of them at once matters.

### 3.7 What a caller observes from one creation

This is the contract the parallel design must preserve for eligible
(fast-path) creations:

| Effect | Where | Evidence |
|---|---|---|
| Entry point returns `output != 0` | `CreateSourceTexture` ends with `test esi,esi; setne al` | r2 `0x00E6DC71`-`0x00E6DC74` |
| `output` is non-null on every vanilla path except allocation failure | fast success, converter success, and failure (fallback format) all reach `return output` | decomp `0x00E68EF0` |
| With the pixel-failure fix installed, outer-allocation and conversion failure return NULL | bridges at `0x00E68F3D`, `0x00E6934E`; callers' NULL handling at `0x00E90B6D`, `0x00E90CB8` | `pixel_texture_failure.rs` |
| Renderer data published at `+0x24` | fast path `0x00E68FC4` | r2 |
| Pre-opened `+0x44` file consumed and deleted by `LoadFromFilename` | `0x00E68A80` | decomp |
| After success, `CreateRendererData` calls `DestroyAppPixelData` only if `DAT_011F4448 && +0x24 && +0x40` | `0x00A5F906`-`0x00A5F925` | r2 |
| `DestroyAppPixelData` releases `+0x3C` only | `0x00A60910` | r2; a no-op for eligible textures, whose `+0x3C` is null |
| `CreateRendererData` then clears `+0x44` and returns true | `0x00A5F927`-`0x00A5F92E` | r2 |
| `PostLinkObject` discards the result | `0x00A5FA50` | r2 |
| Factories delete only when the result is false | `0x00A5FD70`, `0x00A5FE30`, `0x00A5FF10` | decomp |

For an eligible creation, the result value is therefore known in advance: it
is true. Only two effects take time:

- the `+0x24` publication;
- the file consumption.

Those are the effects a deferred job produces later. The rest of the
contract can be honored at the original point.

### 3.8 The NIF join point

`NiStream::LoadStream` (`0x00A65C60`) runs in this order:

1. load objects;
2. `LinkObject` loop;
3. `PostLinkObject` loop;
4. status checks;
5. global post-process functions (`0x011F4788`) over top-level objects;
6. cleanup under `0x011F4800`.

The first instruction after the post-link loop is the post-process list load
at `0x00A65E96`. The abort path `0x00A65EF9` releases the stream's objects.

The stream runs on whichever thread loads the NIF:

- main-thread synchronous loads;
- `BSTaskManager` model tasks;
- Gamebryo's background stream thread.

A join placed after the post-link loop and before post-processing or abort
ensures two things:

- every texture created by this stream is complete before any post-process
  function or the stream's caller sees it;
- jobs still hold references when cleanup releases the stream's objects.

---

## 4. Architecture: parallel texture-creation executor

### 4.1 Eligibility (universal)

A creation request is eligible for out-of-lock or deferred execution exactly
when the creation function would take its fast path. The conditions are:

- the texture's RTTI chain contains source-texture RTTI `0x011F444C`, and not
  cube RTTI `0x011F4454` (cube maps use a different function);
- `DAT_011F4509 != 0`;
- `+0x38 == 0`;
- `+0x3C == 0`;
- `+0x41 != 0`;
- the device is non-null;
- `+0x24 == 0`.

These are the predicates of `0x00E68EF0` itself. Any texture from any mod
that the engine would load through this path qualifies. Nothing else does.
Ineligible requests run the original synchronous call unchanged.

### 4.2 Executor components

Module: `psycho-engine-fixes/src/mods/perf/textures/creation/`.

**Claim table** (`claims.rs`, implemented). 16 fixed slots, no heap, no TLS.
A slot holds the texture, the owner thread ID, a state, a generation, and
four saved fields. States:

- `OUT_OF_LOCK`: the owner runs Create's fast path without `+0x180`;
- `ABORTED`: that fast path reached a converter entry; the object was
  discarded and the fields it changed are saved;
- `RERUNNING`: a thread holding `+0x180` reruns the converter.

Allocation, rerun admission, and rerun completion happen only while holding
`+0x180`, so they need no CAS. Out of lock, only the claimant moves its own
`OUT_OF_LOCK` slot: the abort bridge marks it `ABORTED`, or the claimant frees
it. The claimant decides success with a ticket (slot and generation): only a
claim that is still its own `OUT_OF_LOCK` claim at that generation completed.
A claim that another lock holder already moved to `RERUNNING` or freed is
therefore never mistaken for success or freed twice. Waiters compare
generation and state, so a reused slot never satisfies a stale wait.

A wait spins briefly, then blocks on one process-wide std `Condvar`. Leaving
`OUT_OF_LOCK` and freeing a slot wake it only while a waiter is registered.
std's Windows `Mutex`/`Condvar` use `WaitOnAddress`, which the core already
imports, so the wait adds no kernel object, TLS, or import.

A same-texture creation nested inside the claimant's own Create or rerun
(reachable only through Create's unclosed indirect calls) finds its own claim.
It hides the claim's owner for the nested call, so the bridges run the nested
Create natively under the lock, as vanilla's recursive lock would. Without
that, the nested call would abort as if it were the outer fast path and leave
the outer converter running out of lock.

Invariant: **at most one thread runs Create for a given texture at a time,
and Create's converter path always runs under `+0x180`.**

**Abort instead of relock** (implemented). An out-of-lock fast path never
reacquires `+0x180`. Two bridges inside Create act for a thread that owns an
`OUT_OF_LOCK` claim on the texture:

- the claim gate at `0x00E68F81`, which aborts if `+0x38` or `+0x3C` is
  non-zero (each is read once);
- the converter entry at `0x00E68FD0`, reached from every fast-path predicate
  failure and from a `LoadFromFilename` failure.

Each abort deletes the unpublished object with the native deleting destructor
`0x00E68EA0`. Create then returns NULL through its own epilogue. Neither abort
point holds a reference or a publication: SetD3DTexture stores `+0x64` only on
success, and the constructor zeroes `+0x64` and `+0x74`.

The next thread to hold `+0x180` reruns Create for that texture. On the rerun,
the claim gate restores the saved fields and enters the converter at
`0x00E68FD0`, which is exactly where vanilla's fast-path failure branch leads.
The saved fields are the only object fields a failed fast path can change:
`+0x0C`, `+0x10`, `+0x68`, and the byte at `+0x6D`. Every SetD3DTexture
failure exit precedes its pixel-format copy, and `+0x70` is rewritten with
zero. The converter therefore starts from the same object state as vanilla.
The pre-opened `+0x44` file consumed by the first attempt is not touched
again, also as in vanilla.

This replaces the earlier relock design. A relocking claimant could deadlock
against a thread that holds `+0x180` recursively and waits on the claim.
The converter's indirect calls (runtime-registered image converter
`0x011F4A7C`) also cannot be statically closed (section 6.1, P1).

**Worker pool and join (Stages 2 and 3, planned):**

- default `clamp(processors - 1, 1, 4)`, created lazily through
  `libpsycho::os::windows::winapi::create_thread`; no `std::thread`, no new
  import, no TLS;
- a joining thread runs queued jobs of its own scope inline and waits only for
  running ones, so pool size cannot deadlock a join;
- a job is a Stage 1 out-of-lock attempt: an aborted job leaves an `ABORTED`
  claim, and the joining thread reruns it under `+0x180`;
- new threads participate in the engine's per-thread LockFreeMap families,
  whose capacity is fixed at construction (see
  `docs/parallel_io_engine_contract.md`). That is a Stage 2 audit item (P14).

### 4.3 Stage 1: out-of-lock creation for existing threads (implemented)

The three `CALL 0x00E68EF0` instructions inside the source-data lock regions
are redirected (call-site patches, not entry hooks):

| Call site | Caller | Lock the caller holds |
|---:|---|---|
| `0x00E6DC5F` | `CreateSourceTexture` | second argument (the renderer) `+ 0x180` |
| `0x00E90B68` | Prepare | `[0x011F4748] + 0x180` |
| `0x00E90CB3` | Precache | `[0x011F4748] + 0x180` |

Call-site patches leave Create callable once per request. An entry hook would
run its own creation and then let the original body call Create a second time
whenever the first returned NULL, which the pixel-failure fix makes possible.
The pixel-failure bridges at `0x00E90B6D` and `0x00E90CB8` start at the return
addresses and are untouched.

The replacement creator, with the caller's lock held:

1. Return `+0x24` if it is already published. An out-of-lock claimant can
   publish between the caller's own check and this call; vanilla callers
   then skip creation.
2. Find the texture's claim:
   - none: if the caller holds the lock exactly once (`RecursionCount == 1`,
     read from the public `RTL_CRITICAL_SECTION` fields) and the fast-path
     predicates hold (section 4.1), claim, leave the lock, call Create,
     release the claim, and re-enter. The claim is released before
     re-entering. Otherwise call Create under the lock;
   - `OUT_OF_LOCK` by another thread: wait, then repeat from step 1. A
     single holder leaves the lock while waiting. A recursive holder waits
     with it held; this is deadlock-free because the claimant never needs
     the lock;
   - `ABORTED`: rerun under the lock as described in 4.2;
   - the caller's own claim: call Create under the lock.
3. A claimant whose attempt aborted re-enters and repeats from step 1. If
   another holder already completed the rerun and published nothing, it
   returns NULL instead of trying again.

Effect: fast-path creations requested by different engine threads overlap.
One thread's D3DX no longer blocks another thread's texture work. No threads
are added.

### 4.4 Stage 2: fork-join inside NIF loading (superseded, see 4.7)

The scope is the post-link loop of `NiStream::LoadStream`. Each loading
thread registers an open scope in a small fixed table keyed by thread ID.
Inside a scope, the `CreateSourceTexture` hook handles an eligible request as
follows:

1. retain the texture;
2. capture `+0x44`;
3. insert a `QUEUED` claim tagged with the scope;
4. push the job to the pool;
5. return `true` **without** running the original body.

`CreateRendererData` then proceeds exactly as after a vanilla success:

- `DestroyAppPixelData` is skipped because `+0x24` is still null. Vanilla's
  call would be a no-op for an eligible texture anyway (section 3.7).
- `+0x44` is cleared; the job owns the captured file.

`PostLinkObject` ignores the result.

Join point: `0x00A65E96`, the first instruction after the post-link loop.
The thread joins every job of its scope, closes the scope, and continues
into post-processing or abort. Every result is published before anything
outside the loop can read it.

A NIF with N eligible textures now runs N creations concurrently on the pool
and the loading thread. The pool also runs jobs from many NIFs that load at
once on IO threads.

Required proof (P11): no code that runs inside the post-link loop reads
`+0x24` of a texture from the same stream before the join. This covers other
objects' `PostLinkObject`, for example shader properties. If any such reader
exists, it must go through a joined entry point, or the join moves to before
that reader.

### 4.5 Stage 3: lazy join for every factory (superseded, see 4.7)

Remove the scope requirement. Every eligible factory creation (`0x00A5FD70`,
`0x00A5FE30`, `0x00A5FF10`, NIF links, and the `LoadingMenu` path) is
submitted, and the factory returns at once. Joins happen at first use:

- the three redirected creation calls (already joined by Stage 1);
- every other reader of renderer data. Out-of-line readers such as
  `NiSourceTexture_GetHeight` (`0x00A5F970`) get join hooks. Inline `+0x24`
  reads must be enumerated by audit; any that cannot be hooked keep their
  call site on a scoped join.

This gives the most overlap: menu XML, loading screens, and interface
textures create in parallel with all the main-thread work that follows them.
It also carries the largest proof burden (P12), so it comes last.

### 4.7 Join inventory: asynchronous creation cannot overlap (2026-12-11)

Stages 2 and 3 return a texture before its renderer data exists and join
later. The inventory below shows that every high-volume creator observes
`+0x24` immediately, so the join lands right after the submit and nothing
overlaps. Executable: FalloutNV 1.4.0.525. Disassembly-proven unless noted.

**Every factory result is published at once, and publication reads `+0x24`.**
`BSTexturePalette` publish `0x00A61C50` calls `0x00A61750`, which calls
`GetHeight`/`GetWidth` (vtable `+0x98`/`+0x94`, `0x00A5F970`/`0x00A5F940`).
Both read `[+0x24]` and fall back to pixel data, else 0. A pending texture
would be filed in size bucket 0 instead of its real bucket.

| Creator | Path after the factory returns |
|---|---|
| `QueuedTexture::Run` `0x0043C150` | The IO worker's phase two `0x00C3FCA0` sets state 4, calls Finish `0x0043C550`, sets state 5. Finish publishes at `0x0043C596`/`0x0043C5BA`. Run and Finish are back to back on one worker. The main thread's load wait `IOManager::LoadQueuedPriority` `0x00C3DFA0` returns once tasks reach state 5. |
| `BSShaderManager::GetTexture` `0x00B55840` | Assigns into the caller's long-lived slot at `0x00B55928`, publishes at `0x00B5594A`, then, with `abCheckForMipMaps`, reads `[+0x24]` at `0x00B55972` and rejects textures with at most one level. The check is on for `BSShaderTextureSet::GetTexture` (`0x00BA884B`), the world shader-texture path, and 19 other sites. |
| `TES::CreateTextureImage` `0x004568C0` | Assigns into the caller's slot at `0x004569B0` and publishes at `0x004569D8`. `BSFaceGenManager::PrepareHeadForShaders` then dereferences `[+0x24]+0x14` through `0x00656D80` (faults on NULL). |
| `BSShaderData::CheckTextureAlphas` `0x00BAF580` | Reads `[+0x24]` at `0x00BAF5D9` right after the texture-set lookup; NULL faults at `0x00BAF5E7`. |
| `BSStream::LoadShaderTextures` `0x00C3B5E0` | No callers and no references in the image; not a load path. |

Failure is part of the contract too. `0x00A5FD70`/`0x00A5FE30` delete the
texture and return NULL when renderer-data creation fails, and every caller
branches on that result. Answering before creation finishes would change
missing-texture behavior.

Consequences:

- Stage 2's join point (after the `NiStream` post-link loop) covers only
  NIF-embedded `NiSourceTexture` blocks, which `PostLinkObject` already
  serializes under the `NiStream` section `0x011F4800`. The world shader
  textures are loaded by `BSShaderTextureSet::GetTexture` and need their
  result before it returns.
- Stage 3's read-join hooks would trigger at the publish inside the same
  call. A behavior-preserving join therefore always sits within the
  creating call, so per-texture asynchrony cannot overlap creations.
- Overlap requires several threads that each run a whole creating task.
  Stage 1 already lets such threads create in parallel; vanilla runs one IO
  worker (`push 1` at `0x00C3DA7A`), and Psycho's parallel IO adds a
  throttled second worker.

The global texture list walker `0x00E8A9B0` (from renderer vtable `+0x10C`
`0x00E69650`) clears `+0x24` without the source-data lock in vanilla as well;
it is not introduced by Stage 1. Its trigger is unresolved.

Research raw notes: two read-only subagent reports of 2026-12-11 (QueuedTexture
lifecycle; inline creators and `+0x24` readers); the decisive claims above
were re-read in the disassembly.

### 4.6 Ordering

- Each job writes only its own texture's `+0x24`, and consumes only its own
  captured file.
- Jobs share only thread-safe services (P2) and the device.
- The one serialized slow path, the converter, keeps `+0x180`.

Results are therefore independent of execution order. The order that matters
is publication before use, and the joins guarantee it. Execution order does
not change any texture's content. Resource and heap address layout may
differ from vanilla, which has no semantic effect.

---

## 5. Exact hook surface

| Address | Kind | Purpose | Stage |
|---:|---|---|---|
| `0x00E6DC5F` | rel32 call-site redirect (`call 0x00E68EF0`) | claim-aware creation, `CreateSourceTexture` | 1 |
| `0x00E90B68` | rel32 call-site redirect | claim-aware creation, Prepare | 1 |
| `0x00E90CB3` | rel32 call-site redirect | claim-aware creation, Precache | 1 |
| `0x00E68F81` | 6-byte JMP bridge (`mov eax,[esi+0x38]; lea edi,[esi+0x18]`) | out-of-lock abort on `+0x38`/`+0x3C`; rerun field restore and converter entry | 1 |
| `0x00E68FD0` | 5-byte JMP bridge (`call 0x00A76640`) | out-of-lock abort at the converter entry | 1 |
| `0x00A65C60` | entry/exit hook | open/close the NIF scope (thread-keyed table) | 2 |
| `0x00A65E96` | mid-function join site | join the scope before post-processing | 2 |
| renderer-data readers from P13 | entry hooks | join on read | 3 |

Called but not hooked: `0x00E68EF0` `NiDX9SourceTextureData_Create`. The
pixel-failure contract at `0x00E68FE9`..`0x00E69007` is left unpatched.

Globals:

| Address | Meaning |
|---:|---|
| `0x011F4748` | `NiRenderer*` singleton (`+0x180` source-data section) |
| `0x011F4509` | direct load enabled (written once at `0x0086B02D`) |
| `0x011A9594` | source-texture preloading (static 1) |
| `0x011F444C` | `NiSourceTexture` RTTI |
| `0x011F4454` | `NiSourceCubeMap` RTTI |
| `0x011F4800` | NIF texture-link and stream-cleanup section |
| `0x011F4788` | NiStream post-process function list |
| `0x01189478` | renderer options (`0x29`; bit `0x20` = multithreaded device) |

The shared loader verifies `LoadFromFilename` through the 2D call arguments
before either optimization installs. Stage 1 verifies the remaining tail,
its patch windows, the three lock regions, Create's predicate, fast path
and converter entry, SetD3DTexture and its vtable slot `0x010ED42C`, and both
destructors (`textures/creation/signatures.rs`). A Stage 1 mismatch or write
failure leaves native locking in place.

---

## 6. Proof obligations before code

These are static audits. Record each result in this document before the stage
that depends on it.

| ID | Stage | Obligation |
|---|---|---|
| P1 | 1 | Enumerate every acquisition of `NiRenderer+0x180` (entry points, any source-data lock accessor, purge/destroy paths). Prove that no thread requests renderer data or joins while holding it from an outer frame. If that is not provable, a thread that owns `+0x180` never waits on a claim and never creates out of lock. |
| P2 | 1 | The fast path of `0x00E68EF0`/`0x00E68A80` touches only object-local state and thread-safe services: allocator, `NiFile`/archive layer, D3DX, device methods, `SetD3DTexture` (confirmed object-local). Audit any archive-side cache that texture reads touch. |
| P3 | 1 | `DAT_0126EFC4`/`DAT_0126EFC8` (mip skip and minimum) are read-only during creation. |
| P4 | 1 | Rerun `axt 0x00E68EF0` and the vtable/RTTI references: no fourth creator outside the three entry points. |
| P5 | 1 | Concurrent `D3DXCreate*FromFileInMemory` on one multithreaded device. This cannot be proven from the executable. It is the single external assumption, gated by user runtime acceptance; `parallel_texture_creation = false` disables it. |
| P10 | 2 | Readers of `+0x44` (`m_pFile`) while a job is pending: none may run between submit and job completion, or they must observe the vanilla post-call value (null). |
| P11 | 2 | No reader of a same-stream texture's `+0x24` inside the post-link loop before `0x00A65E96`. Verify `0x00A65E96` is reached only from the loop exit and dominates both post-processing and the abort path. |
| P12 | 2-3 | Locks held across `LoadStream` (stage 2), or across any factory call (stage 3), by the joining thread must not be needed by a job. That covers the archive, stream, model-loader, and texture-palette locks. Help-then-wait removes pool starvation, not lock cycles. |
| P13 | 3 | Complete inventory of renderer-data readers: out-of-line accessors to hook, and inline `+0x24` reads with their call sites. |
| P14 | 2 | Worker threads and per-thread engine state: LockFreeMap capacity and any other per-thread registration touched by the fast path. |

### 6.1 Stage 1 results

**P1 (closed by design, not by proof).** Every computation of a `+0x180`
address in the executable was classified: `lea`, `add r32,imm32`, and
`add eax,imm32`, 66 hits. Only four acquire the renderer section:

- `0x00E6DC45`, `CreateSourceTexture`;
- `0x00E6DCC4`, `CreateSourceCubeMap`, around the cube factory;
- `0x00E90B3F`, Prepare;
- `0x00E90C8A`, Precache.

The renderer constructor initializes it (`0x00A62B20`) and `DestroyRenderer`
deletes it (`0x00A62B6B`); every other hit is unrelated object layout.

Create's direct-call closure (51 functions) reaches none of the four. The
default error callback (`0x00A62690`, only writer is its own lazy init at
`0x00A62A29`) builds checkerboard pixel data only. The closure's indirect
calls, among them the runtime-registered image converter, are not statically
closed. Recursive holding of `+0x180` at a creation site is therefore not
disproven. The design makes it harmless instead:

- a recursive holder never claims;
- a claimant never needs `+0x180`;
- a recursive waiter is counted and logged (`nested_waits`).

**P2 (closed for the fast path).** `LoadFromFilename` touches:

- stack buffers;
- CRT string helpers;
- `NiFile` virtuals on its own file object;
- `_NiMalloc`/`_NiFree` and the game heap;
- `D3DXGetImageInfoFromFileInMemory` and the three create functions;
- the per-object SetD3DTexture;
- the read-only `DAT_0126EFC4`/`C8`.

The NiObject counter `0x011F4400` uses interlocked operations. Archive reads
already run concurrently in vanilla: texture reads under `+0x180` overlap NIF
reads on other threads.

**P3 (closed).** `DAT_0126EFC4`/`DAT_0126EFC8` are written only in
`Renderer_Init` (`0x004DAF95`, `0x004DAFA6`).

**P4 (closed).** An exact PE scan finds five direct factory calls:
`0x00E6DC5F`, `0x00E90B68`, `0x00E90CB3`, the internal cube dispatch
`0x00E68F71`, and the cube renderer `0x00E6DCE4`. No absolute pointer
references Create. Eligible (2D) creations reach Create only through the three
redirected sites.

**Prepare's `pbChanged`.** A waiter can return the renderer data another
thread published, where vanilla would have skipped creation. Prepare then sets
`*pbChanged = 1`. The only caller of manager slot `0xC`, `ApplyPassState`
`0x00E7EA00`, never reads it (`var_12h`). The manager pointer at renderer
`+0x8C4` has three readers, none of which reads it either.

**P5 (open, external).** Concurrent `D3DXCreate*FromFileInMemory` on one
multithreaded device. Gated by user runtime acceptance; the key disables it.

---

## 7. Configuration

Implemented under `[performance]`. Default on (user decision, 2026-12-11);
a missing key in an older TOML file also means on:

```toml
[performance]
parallel_texture_creation = true
```

Unknown-key preservation in the dashboard keeps the key on save; it is not yet
an editable dashboard field. Stages 2 and 3 add
`parallel_texture_stage` and `parallel_texture_workers` only when they are
implemented.

---

## 8. Implementation phases

### Phase A: Stage 1 audits (done)

- P1-P4 recorded in section 6.1.

### Phase B: executor core and Stage 1 (implemented, runtime acceptance pending)

- `textures/creation/{mod,claims,native,outcomes,signatures}.rs`: claim table,
  three call-site redirects, two Create bridges, outcome accounting,
  preflight, one transaction.
- `libpsycho` `BorrowedCriticalSection::owned_recursion` and
  `suspend_ownership`.
- The stale-LOD session reached 8192 ownership fallbacks. At each existing
  milestone, `not_owner` now sums the individual `source`, `prepare` and
  `precache` outcomes ending in `_owner_mismatch` or `_invalid_depth`.
  Each request increments one outcome. An owner mismatch or nonpositive
  recursion still takes the native locked path. The original aggregate
  cannot establish which lock field failed on that system.
- Outcome accounting (`outcomes.rs`). Every redirected request ends in one
  outcome: `parallel`, `rerun`, `published`, `rerun_elsewhere`, or a native
  reason (`no_lock`, `not_owner`, `recursive`, `after_wait`, `nested`,
  `table_full`, `fast_path_off`, `persistent_data`, `pixel_data`,
  `no_direct_hint`, `cube_map`). Steps inside a request are counted as
  `gate_aborts`, `converter_aborts`, `waits`, and `nested_waits`. The status
  line is logged at request 1, 64, and every power of two from 1024, so a run
  where nothing goes parallel still says why. The first playtest
  (2026-12-11) logged only the activation line: the previous success-only
  counter could not show which check sent every request to the native
  path.
- Offline: claim-table tests with real threads (wake on release and on abort,
  stale tickets after reuse, rerun handoff, table full, concurrent claimants)
  and a real Wine critical-section test of depth and suspension.
- Release build; no new imports or TLS.

### Phase C: Stage 2

- Close P10-P12 for `LoadStream`.
- Scope table, scoped submit, join at `0x00A65E96`, worker pool.
- User runtime acceptance, including the startup-contract Proton check,
  because workers start before DeferredInit.

### Phase D: Stage 3

- Close P12-P13 for every factory caller.
- Lazy submit and read-join hooks.
- User runtime acceptance.

Each phase stops if its audits cannot be closed. The earlier stages remain
valid on their own.

---

## 9. Failure handling

| Failure | Behavior |
|---|---|
| Feature disabled | Hooks not installed; vanilla |
| Byte or call-target mismatch | Stage skipped; one log line |
| Ineligible request | Original synchronous call (after joining any existing claim) |
| Claim table or job queue full | Original synchronous call |
| Thread owns `+0x180` recursively | Never claims; may wait on another thread's claim, which never needs `+0x180` (P1) |
| Fast-path failure out of lock | Object discarded; converter rerun under `+0x180` from the same field state |
| Worker thread creation fails | Fewer workers; with none, joining threads run all jobs |
| Stream abort | Join runs before abort cleanup; jobs hold references |
| Device reset during a job | The device is multithreaded and managed textures restore as vanilla; P2 audits any reset interaction |

Any new path that cannot fall back to the exact vanilla call is a design
error.

---

## 10. Startup footprint

- **Stage 1** adds one module, a static claim table, three call-site
  redirects, and two bridges. It adds no threads, TLS, imports, or file I/O.
  Installation runs at the pre-CRT barrier only when enabled.
- **Stages 2-3** add worker threads that start lazily on the first deferred
  submit. That is before DeferredInit, because startup loads NIFs and menus.
  They therefore follow `docs/nvse_startup_phase_safety.md`:
  - footprint diff;
  - the user's Proton load-to-gameplay check;
  - the `workers = 0` fallback if threads are rejected.

---

## 11. Validation

### 11.1 Offline (agent)

```bash
cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes
cargo fmt -p psycho-engine-fixes -- --check
cargo build --release --target i686-pc-windows-gnu \
  -p syringe -p psycho-engine-fixes -p psycho-engine-fixes-helper -p omv -p atom
git diff --check
```

Also re-verify every address in section 5 against the supported executable
and close each stage's audits.

### 11.2 Runtime (user only)

For each stage, on the user's own modlist and settings:

1. Cold launch to main menu with the feature off, then on. Note
   launch-to-menu time and the counters.
2. A save load and a long-distance fast travel. Note load time.
3. Loading screens, main menu, map, Pip-Boy, world textures, water, decals,
   body parts, effects: no visual difference.
4. Alt-Tab / device reset; normal shutdown.
5. No new `CrashLogger.log` entries; no texture warnings in
   `psycho-engine-fixes-latest.log`.
6. Stage 1 log: `[TEXTURE_CREATION] Out-of-lock 2D texture creation active`
   at startup, then `[TEXTURE_CREATION] requests=... parallel=... rerun=...
   published=... rerun_elsewhere=...` lines, followed by every non-zero
   native reason and step count. `parallel` near zero with a large native
   reason names the check to fix. Any `nested_waits` warning is reported
   back: it proves recursive `+0x180` holding exists (P1).

Seconds saved depend on the modlist; they are reported, not gated. A stage is
accepted when it is never slower, shows no difference, and adds no crash.

---

## 12. Risks

| Risk | Mitigation |
|---|---|
| Concurrent D3DX unsafe on the user's stack (P5) | user acceptance; `parallel_texture_creation = false` restores locked creation |
| Lock cycle between a joining thread and a job (P1, P12) | claimants never need `+0x180`; claims are released before re-entering; recursive holders never claim and are logged when they wait |
| Renderer data read before the join (P11, P13) | scoped joins first; lazy join only after a complete reader inventory |
| `+0x44` ownership while a job is pending (P10) | job captures the file; audit for readers |
| Workers perturb the startup footprint | lazy creation; `workers = 0`; startup contract gates |
| Little overlap on some setups | the gain is reported, not gated; acceptance requires no slowdown |

---

## 13. Open questions

1. P5 (runtime), and P10-P14 for Stages 2 and 3.
2. Whether Stage 3's inline-reader inventory is tractable. If it is not,
   Stage 2's scoped joins remain the final form, and further scopes are added
   only where a join point is proven.

---

## Appendix A: D3DX result cache (implemented 2026-12-11)

The cache is independent of Stage 1. A hit avoids repeating expensive
generation. A cold miss still runs the original creation call and can
also require a verification pass or a second generation on the writer.

Module: `psycho-engine-fixes/src/mods/perf/textures/cache/`
(`mod` hook, lookup, save and replay paths, `key` fingerprint and
eligibility, `fpu` floating-point state, `entry` file format and replay DDS,
`d3d` texture description and readback, `store` directory and writer,
`tests`). Configuration: `performance.texture_cache` (default `true`),
`texture_cache_path` (default `syringe/psycho_texture_cache`, relative to the
game folder) and `texture_cache_limit_mib` (default 256, clamped to
64..65536). The new limit takes precedence. The old
`texture_cache_max_mib` still supplies a custom limit except for the
old shipped 4096, which migrates to 256. To deliberately keep 4 GiB,
set `texture_cache_limit_mib = 4096`. Configuration remains read-only
in the core.

**Engine contract (radare2, 1.4.0.525).** `LoadFromFilename` (`0x00E68A80`)
reads the file, calls `D3DXGetImageInfoFromFileInMemory` (`0x00E68BCD`), and
for a 2D DXT1-5 DDS can remove leading mip levels and replace the buffer to
apply texture quality (globals `0x0126EFC4`/`0x0126EFC8`). It then dispatches
on the image's resource type: 2D at `0x00E68DCD`
(`D3DXCreateTextureFromFileInMemory(device [esp+0x1C], data ebx, size edi,
&texture [esp+0x24])`), cube at `0x00E68DF3`, volume at `0x00E68E18`. The
result is consumed at `0x00E68DD2` (`mov esi,[esp+0x24]; mov edi,eax`):
failure or NULL returns false, otherwise renderer-data slot `+0xB0` adopts the
texture and releases it on failure. `0x00E68DCD` is the only caller of the
import thunk `0x00EE6E1C` (`jmp [0x00FDF3FC]`).

**DDS length after mip removal.** The [retail instructions](../analysis/radare2/output/perf/fnv_dds_mip_length_20270101.txt)
save the file length at `0x00E68B91`. The loop subtracts each skipped level
from EDI and allocates that reduced size at `0x00E68D64`. The original
buffer is freed. The reload at `0x00E68DBD` then pairs its old length with
the new pointer. This violates D3DX's input contract and can make the
cache hash or copy bytes past the new allocation on eligible sources.

At the pre-CRT barrier [the loader](../psycho-engine-fixes/src/mods/perf/textures/loader.rs)
repairs both instructions in one transaction, even with both performance
switches off. At `0x00E68D99` ECX supplies the payload copy count (EDI
minus the 128-byte header). The following LEA overwrites ECX. The x86
copy and free calls preserve EDI. Removing the stale reload therefore
passes the allocation size on both the rewritten and unchanged paths.
The existing header, mip selection, object lifetime and provider stay
intact. The correction uses only caller-local registers. A failed prefix
check or patch prevents both dependent installations and rolls back owned
writes. No cache migration is needed because the input length and hash
already participate in entry validation.

The isolated retail regression measures the buffer and arguments, checks
the copied mip payload, compares D3DX and cache output, and exercises a
verified replay. Runtime acceptance is pending. Check the startup marker
`DDS mip length correction active`, then compare the same save and route
with mip skip zero and one, restarting between settings and repeating
with the cache off. Confirm normal loading and the expected quality at
each setting. This defect requires actual mip removal. It cannot explain
a termination with skip zero. File buffering still precedes the rewrite.

**Intervention.** The 2D call is redirected to a function with the D3DX
signature. The bytes it receives already include the quality rewrite, so the
setting is part of the key. The engine's texture is always created through
the import thunk, so whatever the import slot holds keeps choosing pool and
usage. For a 2D DDS that is not power-of-two sized or lacks part of the
complete chain D3DX creates by default, the function hashes the bytes and
the calling thread's floating-point state and looks for an entry:

- Hit: the thunk receives a power-of-two DDS holding the entry's leading
  levels, which D3DX loads instead of generating. The result must have the
  entry's format, size, and level count. On a mismatch the original bytes
  are used and a verified result can replace the old entry atomically.
- Miss: the thunk runs with the original bytes. When the slot holds D3DX's
  own export (resolved from the loaded `d3dx9_38.dll`, compared at each
  call), the result is D3DX's output; it is read back on the loading thread.
  Otherwise the result may be unreadable, so a writer-thread job regenerates
  the same bytes once with D3DX's export, under the engine thread's
  floating-point state, and keeps the result only if its layout equals the
  engine's texture. The job holds a device reference and runs only on a
  device created with `D3DCREATE_MULTITHREADED`.
- An output is saved only after D3DX was seen to recreate it bit for bit
  from a replay DDS. The complete chain is tried first, then only the levels
  at least one block wide and high; the entry records the shape that worked.

Other sources and every failure take the unchanged thunk call. The cube and
volume calls are untouched. The shared prefix ends just before the five
bytes redirected by the cache.

**Key.** D3DX receives only the device and the bytes, but its filtered
texels also depend on the calling thread's x87 control word and MXCSR: a
D3D9 device created without `D3DCREATE_FPU_PRESERVE` lowers the creating
thread's x87 precision (`0x027F` to `0x007F` under Wine), so loading threads
can differ. That state is part of each entry's key. Entries live under a
fingerprint directory that hashes the D3DX module file holding the export,
the module file holding the device's vtable (the D3D9 runtime or a wrapper
such as DXVK), the creation adapter's driver and description strings,
driver version and PCI IDs, the device type and `D3DCAPS9`, and the adapter
display format. A change to any of them starts an empty directory. The
writer removes stale cache files in old fingerprint directories. A change
to a library used internally by D3DX can escape detection if the D3DX
and D3D9 files stay the same.

**Replay shape.** D3DX implementations differ when loading small
block-compressed levels (measured on 300x200, 700x500, and 1920x1080 noise
sources). Microsoft's `d3dx9_38.dll` re-encodes the alpha half of DXT4/DXT5
levels narrower than one block (4x2, 2x1, 2x2), changing visible alpha, but
rebuilds omitted levels exactly from the last supplied one. Wine's builtin
copies every level exactly, but rebuilds omitted levels differently. Hence the
per-entry verified shape: Microsoft's D3DX stores DXT4/DXT5 with the
whole-block levels and everything else with the complete chain; Wine's stores
the complete chain.

**Pools.** Verification loads in D3DX's managed pool. A slot replacement
that creates the texture in the default pool cannot be read back, so its
replayed texels are not checked; they come from the same D3DX loader and the
same DDS. With Microsoft's D3DX, generation and both replay shapes produced
identical texels in the managed, system-memory, and scratch pools. Wine's
builtin D3DX generates differently per pool even without the cache, so with a
default-pool replacement the stored managed-pool output can differ from what
that replacement would generate under Wine's D3DX.

**Compact storage.** Version 4 retains each version 3 fingerprint and
filename. One source and floating-point state still have one file.

```text
v3    cached full mip chain --------------------> replay DDS
v4    matching levels from the original DDS --+
      cached suffix (literal or DEFLATE) -----+--> verified replay DDS
```

The cache compares packed mip levels with bytes following the source DDS
header. Only complete, byte-identical leading levels are omitted. A resize,
format conversion or changed pitch can leave the full chain to store.
The writer uses Sirocco raw DEFLATE at the fastest level when it saves
at least 25% of the remaining bytes. Otherwise it writes literal bytes
to avoid decompression on every subsequent load.
The 80-byte header binds the fingerprint, source hash and length, layout,
decoded length, shared byte count and verified replay level count to an
XXH3-64 checksum of the header fields and complete reconstructed chain.

A reader checks lengths against the layout and the 256 MiB expanded
payload ceiling, copies the shared bytes and decodes straight into the
DDS. It requires exact stream consumption, output size and checksum.
Only the complete chain or the whole-block count is accepted for replay.
Version 3 checksummed the texels alone, so damage that changes one valid
shape into another cannot be detected by that checksum. A shared prefix
must end at a packed level boundary within the source DDS. A damaged result
falls back to native creation. A version 3 hit can be rewritten in
place after successful replay. A compressed full chain can shrink again
when the original DDS becomes available.

**Disk budget and queue.** A single writer inventories the active
fingerprint directory. If already over budget, it tries lossless
conversion of the old entries before eviction, without needing the
sources or a D3D device. Reads can continue during conversion. The
writer evicts least recently used entries to make room and skips an
entry larger than the budget. The limit applies to completed file bytes.
Filesystem allocation overhead, a temporary file during atomic replacement,
a folder still being migrated and files that cannot be removed can put
physical usage above the limit. Access updates are best effort. The
writer records each processed hit in memory and persists at most one
timestamp update per existing entry per run.

Loading threads reserve pending keys before copying deferred inputs.
A matching job already queued or running needs no second copy or writer
generation. A caller that arrives before publication still has to create
its own native texture. The queue admits up to 64 jobs and 256 MiB of
pending inputs. Saturation can defer a save to a later load. Compression,
migration and eviction run on the existing writer.

**Memory pressure.** A standalone 32-bit process with fragmented address
space aborted in three optional cache operations before these changes.
The failed allocations were a packed readback, a deferred source copy and
the compression output. Texture-sized buffers and encoder tables now use
fallible reservations. Failure skips the affected work. The queue returns
the pending key and bytes when it cannot copy the input. The compressor
writes directly into the entry buffer, switching to literal bytes if it
cannot finish within the 75% allowance.

Verification releases its DDS after the synchronous creation call, then
compares the locked rows directly with the captured bytes. The lock is
released on mismatch too. Readers never delete a cache file because a
decode could not allocate memory. A successful native reload can replace
it. Small allocations, the D3D runtime and the game still require memory.

**Startup footprint.** The call site, first-device fingerprint and
writer launch remain at the original boundaries. Module hashing streams the
same length-prefixed bytes in 64 KiB chunks. The raw TOML reader
accepts an additional optional limit, the published limit remains a
u32, and the writer owns the inventory and pending keys. See the
[startup contract](nvse_startup_phase_safety.md).

**Original offline evidence.** The original tests used a D3D9 HAL device
created with `D3DCREATE_MULTITHREADED`. Configurations included Wine's
D3DX and D3D9, and Microsoft's `d3dx9_38.dll` on DXVK 3.1.1 or Wine's D3D9.

- `reused_texture_is_identical_to_d3dx_output`: a single-level 1920x1080
  DXT1 source; every level equals D3DX's output on the generating call, on
  reuse, and after reopening the cache as a later launch would.
- `default_pool_import_replacement_is_cached_and_reused`: the import slot
  holds a replacement that creates default-pool textures through
  `D3DXCreateTextureFromFileInMemoryEx`. It failed on the previous design (no
  entry was ever written) and now stores D3DX's exact output and replays it
  through the replacement.
- `each_thread_float_state_gets_its_own_exact_entry`: D3DX's output differs
  between the device-creating thread and another thread; each gets an entry
  holding exactly its own output.
- `every_format_is_exact_and_common_ones_are_reused`: 18 formats at two
  sizes; the engine always receives D3DX's exact output, and DXT1, DXT5, and
  A8R8G8B8 are stored and replayed.
- `stored_replays_do_not_depend_on_the_pool`: stored replays load identical
  texels in the managed, system-memory, and scratch pools.
- `damaged_entry_is_regenerated_and_replaced`,
  `complete_power_of_two_sources_go_straight_to_d3dx`.
- Microsoft's `d3dx9_38.dll` on DXVK, release, single 1920x1080 source:
  generation 1.53 s (DXT1), 2.00 s (DXT5), 0.24 s (A8R8G8B8); loading the
  replay DDS 3 ms, 6 ms, 24 ms. This is not a load-time claim.

**Compact cache qualification.** The December 30 folder held 627 valid
version 3 files. Only two repeated a full payload with the same layout.
A private copy shrank from 575.36 to 194.44 MiB under the 256 MiB budget
with all 627 entries retained. Every decoded chain and verified replay
level count matched the original. The D3DX tests also exercise omitted
source levels, reopening, damaged entries, both pool routes, concurrent
requests sharing an entry and eviction after a hit. The format comparisons
passed with Microsoft's D3DX on Wine D3D9. In a full run with Wine's builtin
D3DX, two bytes of the smallest DXT1 mip differed on initial generation.
The original cache and repeated direct D3DX calls without cache access
reproduced the same discrepancy. The precise cause remains unknown.

The four-texture release benchmark uses single-level DXT1 (1920x1080),
DXT5 (1024x1024 and 2048x1024) and A8R8G8B8 (1024x1024). Five default-pool
rounds with Wine's builtin D3DX measured calling-thread time for each batch.
The original format took a median 18.3 ms on replay (16.8 to 36.0 ms).
Compressing for any saving took 26.3 ms (25.3 to 27.0 ms). The 25% cutoff
avoided decompression for this batch and took 19.9 ms (14.5 to 112.9 ms).
It cost 10.33 MiB on the captured folder. Empty-cache times (1.27 to
1.71 s) overlapped native generation (1.27 to 1.62 s). The spread prevents
a speedup claim over the old cache. In-game timings remain unverified.

**Menu crash report and acceptance.** The December 30 report identifies
base revision `cdb2d2aa`. Its precise local changes are unknown. It reached
engine ready, recorded 127 hits in 128 lookups, declined an inexact
2048x1024 DXT5 save and continued logging. The separate texture creation
hook recorded 995 parallel requests out of 1024. There is no exception
record or proof that the process ran out of address space. The cause of
the reported crash remains unknown.

The user approved the cache hardening after playtesting on 2026-12-30.
For repeat checks, keep the normal mod list and
parallel creation setting fixed. Test the original cache first, a separate
empty cache path next, and then the same path after a restart. Compare with
only `texture_cache` switched off if the crash recurs. Preserve both logs.
Cold-start with the normal mod list, reach gameplay and quickload.
With the same device and runtime, verify `[TEXTURE_CACHE] Using`,
check that the folder settles within budget and repeat the route after
restart. Compare the time to menu and to gameplay separately. Check
`reused` on eligible loads and compare loading screens, menus, the world
map and distant mip levels. A genuine fingerprint change starts a new
cache. The restart switch `texture_cache = false` restores the original
creation path.

**First playtest (2026-12-11): empty cache, root cause.** The cache opened
and found 256 eligible textures (`generate_ms` 13.5 s) but saved none. The
user's load order enables NVTF with `bUseDefaultPoolForTextures = 1`; its
`D3DHooks.cpp` writes `0x00FDF3FC` with a function that calls
`D3DXCreateTextureFromFileInMemoryEx(..., D3DPOOL_DEFAULT, ...)`. The first
design read back the result of the thunk, and default-pool textures cannot
be locked, so every result was refused. The same design also fingerprinted
the module that the import slot pointed into, which was the plugin rather
than D3DX. Offline, Microsoft's D3DX and DXVK reproduced neither failure; the
default-pool replacement test reproduced it. The fix is capability-based and
does not detect any plugin: the D3DX export is resolved from the loaded
module, any slot holding something else gets deferred regeneration, and hits
replay through the slot so the replacement keeps its pool.

---

## Appendix B: key disassembly

```text
; NiDX9SourceTextureData_Create fast path returns without the slow-path tail
0x00E68FB7  call 0x00E68A80            ; LoadFromFilename
0x00E68FBC  test al, al
0x00E68FBE  je   0x00E68FD0
0x00E68FC4  mov  [edx+0x24], ebp       ; publish renderer data
0x00E68FCF  ret
0x00E68FD0  call 0x00A76640            ; image converter (abort bridge site)

; NiSourceTexture::PostLinkObject
0x00A5FA50  cmp  byte [0x11a9594], 0   ; static value 1
0x00A5FA5C  push 0x11f4800
0x00A5FA61  call [EnterCriticalSection]
0x00A5FA69  mov  edx, [eax+0xac]       ; CreateRendererData
0x00A5FA71  call edx

; Renderer_Init
0x004DACDA  push 1
0x004DACDC  call 0x004DC050            ; NiSourceTexture_SetUsePreloading
```
