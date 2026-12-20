//! Enable the engine's multithreaded scene culling (`bMTRendering`).
//!
//! Purpose: `bMTRendering:Display` defaults to 0 (`0x00F40FC0`). With it set,
//! `MTRenderingSystem` starts "Rendering Task Thread 2" (`0x00BA3720`), and
//! water, shadow, main-scene, first-person and interface culling run as staged
//! tasks on that worker (`0x00BA3390`, `0x00BA3190`) while the main thread
//! continues. DrawScene `0x00873200` then also applies the ShadowSceneNode
//! occlusion frustum to the static scene; terrain is routed to the list that
//! keeps the single-threaded predicate (`terrain_route.rs`). Few setups
//! enable the INI key, so `[performance].mt_rendering` defaults on and the
//! core enables it for every installation unless the setting is explicitly
//! disabled.
//!
//! The flag, renderer count, stage ledger and terrain routing form one
//! transaction. A second transaction independently batches the two post-wait
//! scene-list clears.
//! Two optional patches specialize renderer pass lookups and recycle spare
//! nodes under their original lock. They never alter the submitted draws.
//! - `Renderer_Init` `0x004DA670` is the only writer of the runtime flag
//!   `0x011F94B4` (`0x004DBE59`); the patch stores 1 there instead of the INI
//!   value. The setting object and every reader stay native.
//! - DrawScene's stage-`0x15` task (`0x00873FFA`) makes the worker register
//!   into batch renderer 1 of the world accumulator `Main+0x88`, read without
//!   bounds by the registration path (`0x00B642F3`). The only constructor of
//!   that accumulator (`0x0086C2BA`) passes one batch renderer on PC, so slot
//!   1 (`+0x178`) stays null, and the first world frame that takes the
//!   multithreaded partition faults on the worker at `0x00B642FA`. The patch passes two, taking the constructor's native
//!   two-renderer branch (`0x00B6634A`); rendering merges renderers by
//!   count (`BSShaderAccumulator::RenderBatches` `0x00B63770`).
//! - The stage ledger hooks the four `MTRenderingSystem` bracket and stage
//!   functions so that every frame bracket gives the worker exactly one token
//!   per stage. The PC build skips, duplicates and misplaces stage signals on
//!   paths that are harmless only while the flag is clear.
//!
//! Lifecycle: applied at the pre-CRT barrier, before the `Main` constructor
//! (`0x0086C010`, reached from `0x0086B097`) builds the world accumulator and
//! before `Renderer_Init` and `BSShaderManager::Initialize` (`0x00B57420`)
//! read the flag. Neither is reverted; both are fixed for the session, as
//! natively. `Main+0x88` is otherwise written only by teardown (`0x0086CC73`).
//!
//! Invariants: the worker receives exactly one token per stage per frame
//! bracket (`stage_ledger.rs`). A component that replaces native code
//! containing a stage signal should still issue that signal, so that the
//! worker is released when the stage is ready rather than at the next wait.
//! Ordering obligations of hooks that run between a stage signal and its wait
//! are recorded with the contract.
//!
//! Failure in the first transaction rolls back all its sites and
//! leaves the INI value in force; the flag is never forced without the second
//! batch renderer, the ledger and terrain routing. Disabling
//! `[performance].mt_rendering` skips installation entirely and likewise
//! leaves the INI value in force.
//!
//! Performance: the worker culls part of each frame in parallel with the main
//! thread. The ledger adds a few atomic operations to each of about 50 stage
//! calls per frame. The world accumulator holds one more `BSBatchRenderer`
//! (`0x98` bytes plus its pass tables).
//!
//! Contract: `docs/fnv_mt_rendering.md`.

mod pass_map;
mod pass_pool;
mod scene_appends;
mod scene_lists;
mod stage_ledger;
mod terrain_route;

use anyhow::{Context, Result, ensure};
use libpsycho::os::windows::{
    hook::transaction::ModificationTransaction,
    patch::{CodeSignature, OwnedCodePatch},
};

/// `mov ecx, bMTRendering; call Setting::GetValue` before the flag copy.
const SETTING_READ: CodeSignature = CodeSignature::new(
    "bMTRendering setting read",
    0x004D_BE4D,
    &[0xB9, 0x0C, 0x71, 0x1C, 0x01, 0xE8, 0x09, 0xCF, 0xF2, 0xFF],
);

/// `mov dl, [eax]; mov [0x011F94B4], dl` becomes `mov byte [0x011F94B4], 1`.
static FORCE_FLAG: OwnedCodePatch = OwnedCodePatch::new(
    "bMTRendering runtime flag",
    0x004D_BE57,
    &[0x8A, 0x10, 0x88, 0x15, 0xB4, 0x94, 0x1F, 0x01],
    &[0xC6, 0x05, 0xB4, 0x94, 0x1F, 0x01, 0x01, 0x90],
);

/// `push 0x2F7; push 1; push 0x63` before `BSShaderAccumulator(0x63, 1, 0x2F7)`
/// for the world accumulator `Main+0x88` becomes a batch-renderer count of 2.
static WORLD_ACCUMULATOR_BATCHES: OwnedCodePatch = OwnedCodePatch::new(
    "world accumulator batch renderers",
    0x0086_C2AE,
    &[0x68, 0xF7, 0x02, 0x00, 0x00, 0x6A, 0x01, 0x6A, 0x63],
    &[0x68, 0xF7, 0x02, 0x00, 0x00, 0x6A, 0x02, 0x6A, 0x63],
);

/// Apply both patches and the stage ledger at the quiescent pre-CRT barrier.
pub(crate) fn install() -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary() && !crate::entry::is_initialized(),
        "MT rendering requires the pre-CRT barrier"
    );
    SETTING_READ.verify()?;
    FORCE_FLAG.verify().context(FORCE_FLAG.name())?;
    WORLD_ACCUMULATOR_BATCHES
        .verify()
        .context(WORLD_ACCUMULATOR_BATCHES.name())?;
    let mut transaction = ModificationTransaction::new();
    // The worker's stage-0x15 registration needs the second batch renderer,
    // and its bracket protocol needs the ledger, so both are published before
    // the flag that enables the worker.
    stage_ledger::install(&mut transaction).context("render-task stage ledger")?;
    // Terrain keeps the single-threaded culling predicate, so MT never culls
    // land with the occlusion frustum.
    terrain_route::install(&mut transaction).context("MT terrain routing")?;
    transaction
        .apply_patch(&WORLD_ACCUMULATOR_BATCHES)
        .context(WORLD_ACCUMULATOR_BATCHES.name())?;
    transaction
        .apply_patch(&FORCE_FLAG)
        .context(FORCE_FLAG.name())?;
    transaction.commit();
    if let Err(error) = scene_lists::install() {
        log::warn!("[MT_RENDERING] Keeping native scene-list cleanup ({error:#})");
    }
    // After the terrain windows: two of the hooked calls are inside them.
    match scene_appends::install() {
        Ok(count) => log::info!("[MT_RENDERING] Batched node pool for {count} scene-list appends"),
        Err(error) => log::warn!("[MT_RENDERING] Keeping native scene-list appends ({error:#})"),
    }
    match pass_map::install() {
        Ok(count) => log::info!("[MT_RENDERING] Specialized {count} pass lookups"),
        Err(error) => log::warn!("[MT_RENDERING] Keeping native pass lookups ({error:#})"),
    }
    if let Err(error) = pass_pool::install() {
        log::warn!("[MT_RENDERING] Keeping native spare-list reset ({error:#})");
    } else {
        log::info!("[MT_RENDERING] Batched spare-list recycling enabled");
    }
    log::info!("[MT_RENDERING] Multithreaded scene culling enabled");
    Ok(())
}

/// Whether the worker flag, second batch renderer and terrain routing patches
/// are in game code.
pub(super) fn is_live() -> bool {
    FORCE_FLAG.is_applied() && WORLD_ACCUMULATOR_BATCHES.is_applied() && terrain_route::is_live()
}
