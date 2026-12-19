//! Settled-source watch for the published player-cell set.
//!
//! Purpose: a settled cell is not captured again while the player stays in
//! it. A scripted Disable (`TESObjectREFR::Disable` calls Set3D with null),
//! a move, a 3D reload, a hide or an added/removed static reference would
//! otherwise leave its rectangles published, and a rectangle without its
//! source culls the geometry visible through the empty space.
//!
//! Ownership: generation records each admitted reference's root state when
//! its capture starts. The runtime owns one watch for its current target and
//! re-reads the same fields under CellRefLock on a fixed cadence.
//!
//! Invariants: membership uses the generator's own eligibility walk. A saved
//! reference address is dereferenced only after the fresh list under the
//! current lock has produced the same identity. Node addresses are comparison
//! tokens and are never dereferenced from the record.
//!
//! Failure: any difference reports a change. The runtime then withdraws the
//! published planes and regenerates the cell from fresh sources, so a change
//! costs occlusion for one generation and never a false cull.
//!
//! Performance: one list walk, one sort of the admitted identities and
//! seventeen word loads per captured reference. No allocation after the first
//! check, no mesh access and no hashing.
use super::*;

/// Fixed root facts of one captured reference that generation consumed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct RootState {
    reference: ReferenceIdentity,
    render_state: usize,
    node: usize,
    world: Option<[u32; 13]>,
    visible: bool,
}

impl RootState {
    /// # Safety
    ///
    /// `reference` is the live address of `identity`, resolved from the cell's
    /// fresh list under CellRefLock on the main frame.
    pub(super) unsafe fn read(reference: *mut c_void, identity: ReferenceIdentity) -> Self {
        let render_state = unsafe { read_ptr_at(reference, REFR_RENDER_STATE) };
        let node = if render_state.is_null() {
            core::ptr::null_mut()
        } else {
            unsafe { read_ptr_at(render_state, RENDER_STATE_NODE) }
        };
        let (world, visible) = if node.is_null() {
            (None, false)
        } else {
            // The render state owns its root node while the reference is in
            // the locked list; capture reads the same fields.
            unsafe {
                (
                    read_world_transform(node).map(|world| world.identity()),
                    fixed_visible(node),
                )
            }
        };
        Self {
            reference: identity,
            render_state: render_state as usize,
            node: node as usize,
            world,
            visible,
        }
    }
}

/// Membership and root state of the sources behind one published set.
pub(in super::super) struct SourceWatch {
    membership: Vec<ReferenceIdentity>,
    truncated: bool,
    roots: Vec<RootState>,
    live: Vec<ReferenceIdentity>,
}

impl SourceWatch {
    pub(super) fn new(
        membership: &[ReferenceIdentity],
        truncated: bool,
        roots: &[RootState],
    ) -> Self {
        Self {
            membership: membership.to_vec(),
            truncated,
            roots: roots.to_vec(),
            live: Vec::with_capacity(membership.len()),
        }
    }

    /// True when every admitted reference and every captured root still
    /// matches the state generation consumed.
    ///
    /// # Safety
    ///
    /// `cell` is this frame's loaded cell for the watch's own target and the
    /// caller holds CellRefLock for the whole call.
    pub(in super::super) unsafe fn unchanged(&mut self, cell: *mut c_void) -> bool {
        let counts = unsafe { admitted_references(cell, &mut self.live) };
        self.live.sort_unstable();
        if counts.truncated != self.truncated || self.live != self.membership {
            return false;
        }
        // Every recorded identity is in the fresh membership just compared,
        // so its address names a reference in the locked list.
        self.roots.iter().all(|root| {
            let live =
                unsafe { RootState::read(root.reference.address as *mut c_void, root.reference) };
            live == *root
        })
    }
}
