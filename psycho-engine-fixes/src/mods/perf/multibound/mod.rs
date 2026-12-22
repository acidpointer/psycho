//! Compound and object-bounds visibility setup optimizations.
//!
//! Three independent startup-only patch sets for the native multibound
//! visibility code: AABB/frustum predicate setup (`frustum`), compound and
//! portal vertex setup (`vertex_setup`), and compound-loop bookkeeping
//! (`loop_bookkeeping`). Each owns its signatures, transaction and failure
//! policy; they share only this grouping. Contracts are recorded in
//! `docs/fnv_location_performance_static_audit.md`.

mod frustum;
mod loop_bookkeeping;
mod vertex_setup;

pub(crate) use frustum::install as install_multibound_frustum_tests;
pub(crate) use loop_bookkeeping::install as install_multibound_loop_bookkeeping;
pub(crate) use vertex_setup::install as install_multibound_vertex_setup;

pub(super) use frustum::is_live as frustum_is_live;
pub(super) use loop_bookkeeping::is_live as loop_bookkeeping_is_live;
pub(super) use vertex_setup::is_live as vertex_setup_is_live;

/// Verify the pure native sphere classifier and both of its arithmetic helpers.
pub(super) fn verify_plane_math(address: usize) -> anyhow::Result<()> {
    let math = loop_bookkeeping::PLANE_MATH;
    libpsycho::os::windows::patch::CodeSignature::new(math.name(), address, math.expected())
        .verify()?;
    Ok(())
}
