# Agent operating guide

Use this file for repository-wide rules. Before editing a subtree, also read its nearest `AGENTS.md`. Keep work evidence-driven, scoped, and economical.

## Agent skill

Task routing, playbooks, environment discovery, and the documentation index live
in `.agents/skills/psycho/`. Load `psycho` (`$psycho` in Codex, `/psycho` in
Claude Code, `@psycho` in OpenCode), or read its `SKILL.md` directly.
`CLAUDE.md` imports this file, and `.claude/skills/psycho` links the skill.
`AGENTS.md` remains authoritative. The user-only runtime policy below applies
throughout the repository and takes precedence over subtree rules, skill
instructions, contracts, and plans.

## Priorities

In order:

1. Correctness and user safety.
2. Preserve requested behavior and existing user changes.
3. Prove the result with the smallest sufficient validation.
4. Minimize implementation time, runtime cost, and agent context.

Do not trade correctness for speed. Do not add process, diagnostics, or abstraction without a concrete need.

## Runtime testing and acceptance are user-only

- Agents must never perform runtime testing or launch, restart, or drive a game
  instance, Mod Organizer, a game launcher, or any equivalent tool. This applies
  to direct execution and indirect routes such as scripts, Steam, Proton, Wine,
  remote tools, and automation. Never attach to or control a session for testing.
- Only on a direct user request to record a profile, an agent may run one
  passive, process-scoped Linux perf capture of the user's already running
  FalloutNV.exe via the Psycho skill (10 seconds). No game control, memory
  or register dumps, system-wide sampling, privilege changes or automatic
  retries. This exception does not grant runtime testing or acceptance.
- Delegate all runtime testing to the user, including reproduction, startup,
  gameplay, in-game graphics and performance, and live mod compatibility. Give
  the user the setup, steps, and expected result. Agents may analyze logs,
  captures, and other evidence supplied by the user.
- Runtime acceptance requires the user's explicit confirmation that the bugfix
  works or the feature behaves as expected in the real runtime. Until then,
  report runtime acceptance as pending, even after offline qualification. Do
  not release, package, commit, or call the change ready before the gate passes.
- A change qualifies for the runtime acceptance exception only when evidence
  shows that it preserves existing behavior and introduces no new behavior.
  Examples include behavior-preserving refactors, code-style fixes, and
  desloping. Applicable offline checks still apply.
- Agents may run repository-local offline tests and benchmarks, including
  standalone Rust and shader test harnesses, and may build locally and perform
  static analysis. Offline checks must run independently of the game, its
  launcher, the mod manager, and the deployed mod stack.

## Default workflow

1. State the outcome, files, invariants, and constraints.
2. Inspect only relevant code, tests, docs, and `git status`; use `rg`, batch reads.
3. Resolve every material unknown from direct evidence. Never assume; if
   inspection cannot prove it, stop and ask for the evidence or decision.
4. Define the behavioral acceptance test. For troubleshooting, preserve the
   unchanged failure from an offline test or from the user's runtime evidence
   before research or edits, subject to the baseline exceptions below.
5. Research the proven failing path; make the smallest coherent change. Avoid
   opportunistic refactors and unrelated formatting.
6. Rerun the applicable offline test, then validate with the focused check,
   affected suite, and one release build when required. Hand off runtime checks
   to the user.
7. Inspect the final diff and report outcome, evidence, and runtime acceptance
   status.

Stop when the outcome is proven. Do not continue speculative cleanup or research.

## Agent efficiency

- Keep this root file to repository-wide policy. Nested `AGENTS.md` files contain
  only subtree deltas. Keep the root plus nested chain below 28 KiB.
- Add durable instructions only for repository facts, hard constraints, or a
  repeated demonstrated failure. Put long workflows in the owning document or
  the `psycho` skill. Remove superseded guidance.
- Start from the current diff and smallest code path. Use `rg`/`rg --files`, then
  read exact ranges. Never dump long files. For source search, skip `target/`,
  `node_modules/`, `.reports/`, `.research/`, and `fnv_reverse/`.
- Resolve unknowns in order: relevant code and logs, `docs/`, existing analysis,
  then authoritative external research. Stop when the material unknown is closed.
- Batch independent searches and reads; use direct calls when a result changes
  the next decision or an artifact must be preserved. Reduce large result sets.
- Read plans, errata, generated output, or third-party source only when a task
  condition routes to them.
- Use a written plan only for multi-stage, high-risk, or unclear work. Keep it
  outcome-based and update at milestones.
- Do not repeat unchanged context. Do not rerun an unchanged expensive test or
  build. Prefer existing helpers, fixtures, and test infrastructure.
- Preserve a dirty worktree. Stop when the outcome and acceptance gate are
  satisfied; do not continue speculative cleanup, research, or validation.

## Definition of done

A change is done only when the requested behavior is implemented without
narrowing scope; the release gate, focused tests, and affected suite pass; the
supported 32-bit release build succeeds when code or build inputs changed;
`git diff --check` passes; the diff has no unintended edits; and unverified
runtime behavior is reported honestly.

User confirmation closes the runtime acceptance gate for behavior changes.
Agents may hand off an offline-qualified candidate while that gate is pending.
Documentation-only changes need document checks and diff review. Compilation
never proves runtime or image correctness.

## No guessing and behavioral-test gate

Guessing is forbidden in every task. Never derive a cause, path, contract,
value, oracle, expected result, or implementation from assumption, resemblance,
analogy, likelihood, a stand-in, a synthetic proxy, or unverified inference.
Every material decision needs an explicit requirement or direct evidence from
actual behavior, executed code/data, an authoritative source, or a verified
binary. Unknown means stop: inspect it or request the evidence.

A behavioral test executes the actual shipped path and observes the requested
result at its real boundary. Models, mocks, source assertions, reimplemented
references, synthetic lookalikes, compilation, logs, builds, bytecode, and
static contracts do not substitute. Visual tests use the affected assets,
materials, passes, state, order, and composition. Performance tests use the
same workload and settings against an explicit metric. Startup, gameplay,
native-hook, and engine behavior that requires the real runtime is tested only
by the user.

Define expectations and the test before implementation. For troubleshooting,
run the applicable offline test against the unchanged defect or obtain the
user's runtime reproduction evidence. Fix only the proven path. Recheck the
same case after the fix through the same offline test or through user runtime
testing. If the baseline cannot be reproduced or evidenced, stop before
production edits unless a baseline exception below applies. Test-only
instrumentation may expose the boundary but must preserve behavior.

Add or rewrite tests only when behavioral, or as essential support beside an
established behavioral test. Never add coverage-only, mirrored, mocked,
source/order, symbol/manifest, or process tests.

### OMV offline qualification

For `omv`, offline evidence can support implementation and candidate handoff
when the exact behavior requires the game. The user-only runtime acceptance
gate still applies to behavior changes.

Before editing, establish an offline behavioral test wherever the shipped
behavior can execute outside the game. Exercise the actual production Rust or
compiled HLSL path with evidence-backed inputs and fail it on the unchanged
defect before production edits. Do not substitute a mock, mirrored formula,
reconstructed shader, source assertion, compilation, or static contract for
behavior that can execute offline. When game-only composition or integration
cannot execute, use the owner's report as the behavioral requirement and prove
every decision from direct source, binary, and engine evidence. No guessing.

Qualify with applicable offline regressions, all production shader variants and
budgets, the affected crate suite, supported 32-bit release build, formatting,
`git diff --check`, and final diff review. Compare deterministic work budgets
and executable benchmarks where available; never convert them into an FPS
claim. Report offline qualification and hand off applicable game-only image,
integration, and performance checks to the user.

### Explicit reporter-only Psycho engine-fix exception

For `psycho-engine-fixes` only, an explicit user authorization may permit an
unreleased defensive candidate for a supplied real-runtime report when the user
cannot reproduce the reporter's workload. Read
`docs/psycho_engine_fix_exception.md` completely before using it. The exception
applies to the baseline reproduction and permits candidate handoff. The user's
runtime acceptance is still required.

## Commit creation

Read `docs/commit-rules.md` completely immediately before any commit. Never
create or rewrite a commit unless the current user explicitly requests and
strictly approves that exact commit. Implementation, fix, finish, prepare,
package, release, stage, push, PR, and plan requests do not authorize commits.
This covers commit/amend, merge, fixup/squash, cherry-pick, rebase, and any
commit-creating API. One approval authorizes neither another commit nor an
amend. Otherwise stop after validation and report uncommitted changes.

## Build and test

The only supported target is 32-bit `i686-pc-windows-gnu`; always pass it
explicitly. It requires `i686-w64-mingw32-gcc`, the Rust target, and initialized
submodules.

```bash
cargo build --release --target i686-pc-windows-gnu -p syringe -p psycho-engine-fixes -p psycho-engine-fixes-helper -p omv -p atom
cargo test --target i686-pc-windows-gnu -p <crate>
```

Cargo runs standalone Windows test binaries through Wine. Use the narrowest
test filter while iterating, then the affected suite and release build once. See
`.agents/skills/psycho/references/validation.md` for filters, ignored
benchmarks, GPU/Wine, formatting, and packaging.

Submodules: `libmimalloc/c_src/mimalloc` (upstream mimalloc C source) and
`libnvse/xnvse` (xNVSE headers used by bindgen). `libnvse/build.rs` removes
`[[nodiscard]]` during builds. Do not commit submodule changes unless intended.

## Architecture boundaries

Crate ownership and startup order are in
`.agents/skills/psycho/references/repo-map.md`. The key boundaries:

- `syringe` is generic, `no_std`, and independent of `libpsycho`.
- `psycho-engine-fixes` owns engine behavior and shared state.
- `psycho-engine-fixes-helper` never loads or initializes the core, and no
  core behavior depends on it. Core lifecycle events come only from the core's
  native hooks (`docs/core_engine_lifecycle.md`).
- `omv` and `atom` own their graphics and gameplay systems.

Core startup belongs in Syringe's pre-CRT barrier, not `DllMain` or TLS; the
core refuses activation without that barrier. The helper may register xNVSE
services and lazily forward exact exports only when the core is already loaded.

Do not call WinAPI directly outside allocator hot paths. Use
`libpsycho::os::windows::winapi`; add a safe wrapper when missing. Direct calls
are allowed only where wrapper overhead is material per allocation.

## Subsystem gates

- **Startup**: before changing loader-visible imports, TLS, statics, config
  layout, workers, callbacks, or shared-library codegen, read
  `docs/nvse_startup_phase_safety.md` completely. It is repository-wide. Delegate
  Proton load-to-gameplay checks for startup behavior changes to the user. Never
  detect, patch, hook, reorder, or add a compatibility path for another mod.
- **OMV graphics**: read `omv/AGENTS.md`. PBR also reads
  `docs/graphics_fnv_pbr_errata.md`; startup/config/hooks also read
  `docs/graphics_fnv_atmosphere_startup_crash_errata.md`.
- **gheap**: read `psycho-engine-fixes/src/mods/heap_replacer/gheap/AGENTS.md`.
- **Native IO/SpeedTree**: read `docs/parallel_io_engine_contract.md` and
  reconfirm executable identity before reusing an address.

## Engine research

Use research only to close a material knowledge gap.

- If `.research/` exists, treat it as read-only comparison material; never patch
  or build another mod. Keep compatibility capability-based and version-agnostic.
- Search `docs/` and existing analysis first. Reuse proven contracts for the same
  executable; reverify address-sensitive facts.
- Preserve raw output in `analysis/radare2/output/`. Existing
  `analysis/ghidra/output/` is historical evidence only; do not regenerate it.
- radare2 is the primary interface. Use r2mcp when the host exposes it; otherwise
  use the r2 CLI (`pdg` for decompilation, `pdf` for exact disassembly, `aar`
  before `axt`). Target the configured or discovered supported executable;
  `fnv_reverse/FalloutNV.exe` is only a convenience default.
- Ghidra script authoring and execution are deprecated and not effective for
  this repository. Do not add, edit, run, or request Ghidra scripts. Reverify
  any historical Ghidra fact with radare2 before implementation.
- Before a crash or engine-contract patch, prove the failing function, caller
  ownership, layout, lifetime, concurrency, ABI, and safe intervention point.
  Inference is not patch authority; unresolved facts stay unknown.
- Prefer static research, logs, crash reports, minidumps, and targeted telemetry.
  Do not depend on native Windows debuggers.

Do not invoke static engine research for a local change whose contract is proven.

## Feature documentation

Document reusable architecture, engine contracts, configuration ownership, or
operational knowledge. Extend the owning `docs/` file; do not create process
documentation for its own sake. Record purpose, behavior, ownership,
lifecycle/order, invariants, failure and performance costs, compatibility,
acceptance, and unresolved approval. Reverse-engineered documents also record
executable identity, addresses/call chain, layouts, lifetime/threading, ABI,
intervention point, evidence paths, and separate proof from observation and
unknowns. Link raw analysis instead of duplicating dumps.

Do not put DLL hashes, binary sizes, section/import/TLS inventories, routine test
counts, command transcripts, transient candidate chronology, or build trivia in
developer documentation. Do not hash or inspect DLLs by default. Binary identity
or layout work is allowed only when a specific problem depends on artifact
identity, startup footprint, ABI, imports, TLS, or section layout, or the user
asks. Report only the minimum result needed.

## Code and review standards

- Production-deployable code: correct, safe, maintainable, performant, complete.
  Preserve local style; Rust edition 2024; comments and docs ASCII.
- Prefer safe Rust. Keep `unsafe` in the smallest boundary and prove pointer
  validity, ABI, alignment, lifetime, aliasing, initialization, and threading.
- Handle failure explicitly; no panic or unwind across FFI. Validate external
  data, arithmetic, and conversions. Use RAII and rollback for partial work.
  Production `unwrap`/`expect` needs a proven invariant and a comment.
- One responsibility per module; explicit dependency direction; policy separate
  from mechanism; hot paths separate from setup and diagnostics.
- Run [`deslop-please`](https://github.com/deterministic-machines/deslop-please)
  for architecture-affecting code changes. Fix verified in-scope findings at
  their ownership or interface boundary. Show before and proposed after
  diagrams for structural fixes. The Psycho skill covers scope, target, and
  existing debt.
- Document each module (purpose, ownership, invariants, lifecycle, failure,
  performance) and each public API. Comment non-obvious ownership,
  synchronization, ABI, numerical, and performance decisions.
- Tests follow the behavioral gate. Never test source text, call order, symbol
  presence, manifests, mocks, or a model that cannot reproduce the defect.
- Rust DLLs use `Logger` and `log`; no `println!`/`eprintln!` or subsystem file
  writes. Initialize logging only at the safe lifecycle boundary. Use stable
  subsystem tags and state the consequence.
- MCM Extender text is one to three words; review shipped menus directly.
  Settings apply from `MCMExtUpdate` after its INI save; native listeners define
  the event parameter contract and tolerate an already-defined event. Do not poll
  pause or parse config every frame.
- Never hide uncertainty. Do not present disabling a feature, reducing coverage,
  or weakening a test as a fix. Avoid routine hot-path allocation, blocking
  locks, file I/O, shader compilation, and diagnostics.
- See: `.agents/skills/psycho/references/contracts.md`.

## Repository aids

- Runtime config: `psycho-engine-fixes/config/psycho_engine_fixes.toml`,
  deployed to `syringe/psycho_engine_fixes.toml` under the game root.
  `memory.allocator`: `0` off, `1` scrap heap, `2` gheap plus scrap heap
  (default), `3` mimalloc plus scrap heap (experimental).
- Logs: `psycho-engine-fixes-latest.log`, `CrashLogger.log`, `omv-latest.log`,
  `atom-latest.log`. Paths vary. Use `psycho_env.py` or `PSYCHO_*`; never assume
  a developer path.
- Supplied logs: `PSYCHO_REPORTS_DIR` or `.reports/` when present.
- `.research/` and `fnv_reverse/` are optional, gitignored inputs.
- **User-only deployment:** `build_fnv.sh`, `build.sh`, `release.sh`,
  packaging, and installation are run only by the user. Agents must never run
  them or deploy artifacts. Agents may build locally and run offline checks.
- `ln_logs.sh` creates optional log symlinks; agents must not run it.
