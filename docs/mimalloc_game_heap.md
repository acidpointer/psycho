# Mimalloc game heap (allocator mode 3)

Status: implemented and offline-qualified, including the freed-memory
protection. Runtime acceptance is pending the owner's playtest.

## Purpose

`memory.allocator = 3` is experimental and opt-in; mode 2 stays the default
until mode 3 passes the owner's stress test. It makes mimalloc the only provider
for every GameHeap and statically linked CRT allocation. It is an alternative to gheap (mode 2) that
patches the engine to fit a general-purpose allocator rather than replacing it
with a purpose-built one. The scrap heap replacement is the same as in mode 2.

## Ownership

| Concern | Owner |
|---|---|
| Native GameHeap/CRT entry surface, routing policy, `HEAP_SINGLETON` | `heap_replacer/game_heap` (shared by modes 2 and 3) |
| Mode-3 storage, page policy, release hook, stable-page guard, AI-join hook | `heap_replacer/mimalloc_heap/mod.rs` |
| Freed-block quarantine and double-free set | `heap_replacer/mimalloc_heap/quarantine.rs` |
| Block-start, free-link, and arena queries; keyed free lists | `libmimalloc/c_src/psycho_static.c`, `libmimalloc/build.rs` |
| Mode-3 lifetime-guard classification | `heap_replacer/allocation_state.rs` |
| Hook preparation and activation transaction | `heap_replacer/install.rs` |
| OOM recovery lifecycle | `gheap/memory_lifecycle.rs` (shared) |

## Engine contract

The supported executable is the one documented in
`gheap_large_modlist_compatibility.md`. Raw radare2 output:
`analysis/radare2/output/mimalloc_game_heap_20261211_*`.

Proven vanilla behavior that mode 3 relies on:

- `MemoryPool::Free` reaches `0x00AA6E00`. It writes zero into the freed
  cell's first word and the old list head (`pool+8`) into its second, then
  pushes the cell. `MemoryPool::Allocate` pops that head at `0x00AA6BD1`. Reuse
  is immediate and LIFO.
- `AbstractHeap::BaseFree` writes free-list links at the start of the freed
  payload and coalesces neighbors (`bscore/abstractheap.cpp`).
- Free pool pages are decommitted only by
  `MemoryPool::FreeUnusedPagesForAllPools` (`0x00AA7030`, cdecl, no
  arguments). It has four call sites, all on the main thread:
  - `ProcessMemoryProblem` stage 6, at `0x00866BF7`;
  - `MemoryLevelManager::EndMemoryFree`, at `0x00878208`;
  - `TransitionActor::PlayerCharacter_ClearCellsIfTargetNotLoaded`, at
    `0x0093D3AB` and `0x0093D655`.

The vanilla allocators therefore give freed memory no zombie protection.
Engine code nevertheless uses objects after they are freed, and mode 2 hides
it: gheap never writes a freed cell, reuses cells FIFO, and rejects double
frees through out-of-band links. Mode 3 therefore restores those guarantees
instead of relying on the vanilla contract.

### Proven stale reader: AI Linear Task threads

The owner's mode-3 stress test crashed on "AI Linear Task Thread 1"
(CrashLogger 2026-12-11 19:22:42, playtime 2:37, follower Charon in an
exterior cell). The fault was at `0x0091C6CE`,
`mov eax,[edx+0x27C]` with `edx = 0`.

- The function is `MiddleHighProcess::Update` (`0x0091BC60`), and
  `[ebp-0x34]` is its `this` (`0x0091BC67`).
- The same vtable is read successfully at entry (`0x0091BCB9` to
  `0x0091BCCE`), and again at `0x0091C6C9` after the package loop.
- Between those reads the process object was freed. mimalloc wrote its
  free-list link, NULL at the end of a list, over the vtable.

Under gheap the vtable would still be intact. The same log also shows
`[EXTRAOWNERSHIP]` clearing owners with value `0x00000007` and a null vtable.

`AILinearTaskThreadManager::WaitForThreads` (`0x008C7990`, fastcall) waits on
both AI Linear Task threads and clears the AI-active flag `0x011DFA19`. Its
only caller is the main loop (`0x0086EE4E`), and `0x008C78C0` dispatches the
threads at `0x0086EC87`. When the wait returns, no AI Linear Task is running.
Raw output: `analysis/radare2/output/mimalloc_quarantine_*`.

mimalloc's asynchronous page purge is likewise outside the vanilla contract.

## Behavior

- **Allocation.** Allocation goes through `mi_malloc(max(size, 8))`. A zero
  request returns a distinct 8-byte block, as vanilla does. On failure, aged
  quarantined blocks are released and the request retried. If that fails,
  every quarantined block is released and the request retried. Only then does
  the shared recovery lifecycle run native OOM stages 0-6 under destruction
  barriers. It drains the quarantine before each retry, because those stages
  free into it; stage 6 reaches `0x00AA7030`. Requests above `PTRDIFF_MAX`
  fail at once: mimalloc rejects them without touching memory, so a release
  cannot help them.
- **Pages.** Automatic purging is disabled:
  - `purge_delay` is 1e9 ms with `arena_purge_mult = 1`;
  - `arena_purge_immediate_size` is set to its maximum. Its 32-bit default
    is 4 MiB, which would decommit large frees on the freeing thread.
  - `retry_on_oom = 0`.

  Mode 3 replaces `0x00AA7030` with a hook that runs `mi_collect(true)`, so
  pages are decommitted (`purge_decommits = 1`) only at vanilla release
  points. A negative purge delay is not used because it also disables forced
  purges.
- **Arenas.** Arenas are reserved on demand in 64 MiB demand-committed
  steps instead of the 128 MiB 32-bit default. Mimalloc doubles the step
  every eight arenas, and falls back to 32 MiB and then to direct OS pages
  when address space is fragmented.
- **Ownership domain.** The domain is every mimalloc arena plus any
  page-mapped direct OS region. An exact committed block start is
  recognized by `mi_psycho_block_query`, which uses the page map plus
  `MI_FREE_IS_CHECKED` block geometry. Such a block enters the quarantine.
  Any other in-domain address is logged and ignored, and reports size zero.
  Resizing such an address returns null and keeps it. Pushing an interior
  address onto a mimalloc free list would corrupt the heap, and arena ranges
  stay reserved for the process lifetime.
- **Quarantine.** A freed block of up to 16 MiB keeps every byte and stays
  out of mimalloc for at least two AI joins (the wait above, run on the main
  thread), and after that until the retention budget pushes it out. 16 MiB is
  gheap's zombie-readable limit; larger blocks are released at once, as
  gheap's direct-VA tier releases them.
  - The window is sized like gheap's free reservoir, which a large mode-2
    session measured at about 167 MiB of readable free cells
    ([gheap compatibility](gheap_large_modlist_compatibility.md)). A first
    mode-3 quarantine released blocks right after two AI joins, about two
    frames; that build survived the AI-thread crash but later crashed in a
    stress test, inside the Havok broadphase (`0x00D1A08F`). Havok has
    crashed in the broadphase under mode 2 too, so allocator involvement is
    unproven; the longer window removes the measurable gap to mode 2.
  - Under 64 MiB of quarantined bytes nothing is released. Above it, aged
    blocks are released oldest first by later frees into the same shard and
    by the join hook, which releases at most 1,024 per tick.
  - Capacity is 64 address-hashed shards of 8,192 blocks (524,288). A full
    ring releases its oldest block, which bounds retention of small blocks.
  - Above 96 MiB, or when a ring is full of young blocks, the oldest block
    is released even if young and counted as an early release. This needs a
    free burst larger than the headroom while no AI cycle runs, such as a
    load screen.
- **Double frees.** A second free of a quarantined block is found in the
  shard's set. A block already back in mimalloc is recognized by its first
  word: free-list links are keyed per page (`MI_ENCODE_FREELIST=1`), so only
  a free block holds a link that decodes to its page's NULL marker or to a
  committed block start. Both cases are logged, power-of-two rate limited,
  and ignored. New allocations clear the first word so a block whose owner
  never writes it is not mistaken for a free one. Vanilla pool cells are also
  handed out with a zero first word.
- **Stale writes.** With keyed links, a stale write over a released block
  makes mimalloc truncate that page's free list (`EFAULT`, leaking the rest
  of the list) instead of handing out the written address. The error callback
  only counts; the AI-join hook logs new reports. `MI_SECURE` is not used,
  because level 2 and above adds guard pages that fragment 32-bit address
  space. The build flag also applies to mode 2's CRT mimalloc.
- **Foreign pointers.** Pointers allocated before activation route to the
  native GameHeap trampoline, the CRT trampoline, or the owning Windows heap,
  exactly as in mode 2.
- **Lifetime guards.** A quarantined block, or one holding a free-list
  link, classifies as `InvalidOwned { reason: Free }`, as a free gheap cell
  does. Any other block start classifies as
  `AllocationState::Plausible { tier: Mimalloc }`, and guards validate its
  fields as they do for vanilla SBM cells. Classification and reads hold `with_stable_pages`. The release hook
  takes the write side with `try_write` and defers to the next release point
  instead of waiting, so a guard never races a decommit.

## Hooks and order

Preflight verifies the scrap heap patches, the shared GameHeap provider
patches, and the exact vanilla prologue of `0x00AA7030`. The replacement
rewrites its five entry bytes and never chains.

Activation is one transaction, in this order:

1. GameHeap entries (free, size and resize before allocate).
2. The shared lifecycle hooks: radio resolve, per-frame PDD drain, OOM stage
   executor, and NiSourceTexture destructor.
3. The CRT entries.
4. The scrap heap.
5. The page-release replacement.
6. The AI-join hook at `0x008C7990` (mode 2 hooks the same audited site).
7. The provider patches.

Mode 3 does not install gheap's pressure, AI-active, IO, or model-task hooks,
or the watchdog. The model-task guard reads gheap's free-cell state.

## Invariants

- The page policy is applied before the first mimalloc allocation. No
  mimalloc allocation happens before `initialize_memory`.
- Allocation takes no lock. Free takes one shard lock with no allocator call
  under it; `mi_free` of released blocks runs after the lock is dropped.
  Neither logs on the normal path. The arena scan runs only for rejected
  pointers.
- The quarantine metadata, about 10 MiB, is allocated once in
  `initialize`, so the free path never allocates.
- No change to the core DLL's loader-visible imports or TLS: no thread-local
  storage or TLS callback is added.

## Performance

The offline benchmark (`heap_replacer/backend_benchmark.rs`) runs through the
production entries, using a size mix taken from a mode-2 session log. It
frees random old blocks and never runs an AI cycle. Every quarantine ring
therefore stays full, which is the protection's worst case, as in a load
screen. Release build under Wine, all rows measured in one session:

Typical of three runs per row (single runs vary by up to 40% under Wine):

| Retained blocks | 1 thread | 4 threads |
|---|---|---|
| gheap | 130-178 ns per free/allocate pair | 96 ns |
| mimalloc, no quarantine (earlier session) | 112 ns | 46 ns |
| 65,536 (two-AI-cycle quarantine) | 200 ns | 95 ns |
| 262,144 | 245 ns | 112 ns |
| 524,288 (shipped) | 285 ns | 117 ns |

The cost of protection is delayed reuse: allocations come from memory that is
no longer in cache, and the cost grows with the number of retained blocks.
The benchmark's blocks are small, so the ring capacity, not the 64 MiB
budget, sets its retention; gameplay retains the same steady state once the
budget or the rings fill.

- Free-list encoding, the block query, and clearing the first word cost
  nothing measurable.
- Prefetching the next released block and selecting shards by page did not
  reduce the cost.

Footprint after churn with the shipped quarantine: one thread +112 MiB
commit and +146 MiB address space, four threads +255 MiB and +284 MiB
(gheap: +67/+66 and +190/+191 MiB). The table below predates the quarantine.

Footprint after churn:

| Threads | Commit, gheap / mimalloc | Address space, gheap / mimalloc | Largest hole (mimalloc) |
|---|---|---|---|
| 4 | +190 / +193 MiB | +191 / +206 MiB | 2048 MiB |
| 1 | +67 / +52 MiB | +66 / +68 MiB | 2048 MiB |

These are backend costs, not FPS claims.

## Failure modes and residual risk

- A stale reader is protected for at least two AI cycles, and then until
  64 MiB or 524,288 blocks of later frees push the block out. Past that
  window the block's first word becomes a keyed free link and the block is
  reused LIFO.
  - gheap has no minimum window: a class with few free cells is reused at
    once. Mode 3's window spans all sizes, so a busy class does not shorten
    it.
  - Early releases are counted in the console report.
- A double free is not detected when the block was released and reallocated
  between the two frees. In that case it frees the new owner's block, as it
  would in gheap.
- An allocated block whose first word happens to decode as a free link of
  its page is treated as already free, and its free leaks it. That needs a
  keyed 32-bit link to match by chance.
- A stale write that truncates a free list leaks that list's remaining
  blocks.
- The quarantine keeps up to 64 MiB of freed blocks committed in steady
  state and up to 96 MiB in a burst, plus 10 MiB of metadata. Quarantined
  blocks also keep their pages from being decommitted at release points.
  Memory recovery releases the quarantine before native OOM stages run.
- Free pages stay committed between release points, as vanilla pool pages do.
  A long session without load screens or cell changes holds its peak commit
  until the next release point or OOM stage 6.
- Arena reservation costs roughly 7% more address space than gheap in the
  benchmark.
- If another component already patched `0x00AA7030` or a GameHeap entry,
  preflight rejects mode 3 and the vanilla allocator is retained.

## Acceptance

Offline: the `mimalloc_heap`, `game_heap`, and `allocation_state` tests
execute the production entries. Before the quarantine existed, three of them
failed against unchanged mode 3:

- a freed block's bytes changed at once;
- a double free handed one block out twice;
- a stale write redirected an allocation to the written address.

Removing the quarantine, the double-free set, the free-link check, or the
second AI cycle each fails its own test. Restoring release after two AI
cycles fails both retention tests. The tests cover:

- the zero-size minimum;
- ignored interior frees that do not corrupt the free list;
- resize semantics;
- Windows-heap routing;
- pages that stay committed until the release hook, and are decommitted
  after it;
- release deferral under the guard;
- the thiscall stack cleanup of the context realloc;
- classifier states, including freed blocks;
- freed blocks keeping every byte and not being reused while quarantined;
- release only after two AI-join hook calls;
- aged blocks kept readable and unreused under the retention budget;
- over budget, the oldest aged block released while young blocks stay;
- double frees before and after release;
- stale-write detection through keyed links.

Reverting either the immediate-purge option or the interior-free guard fails
its test.

Runtime acceptance requires the owner to:

- complete the Proton load-to-gameplay startup with the BaseObjectSwapper
  stressor;
- play a long large-modlist session with cell transitions and quickloads;
- repeat the stress test that crashed on "AI Linear Task Thread 1" and then
  in the Havok broadphase (`0x00D1A08F`). It should not crash in either.
- compare the `[MIMALLOC_HEAP]` log lines and the console memory report:
  page releases, invalid frees, largest VAS hole, and the "Freed memory"
  section (quarantine size, AI cycle, double frees, early releases, stale
  writes). Also compare the dashboard against mode 2. Mode 3 runs no
  watchdog, so it writes no periodic `[VAS]` lines.
- judge whether mode 3 still feels faster than mode 2 in heavy scenes.
