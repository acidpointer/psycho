//! Dashboard evidence for every engine fix, IO and LOD switch.
//!
//! Each entry pairs a config key with what the owning module observes now. A
//! fix installed in one transaction reports one of its hooks; a fix with
//! independent sites reports all of them. Activity counts are the module's own
//! cumulative intervention counters. See `crate::mods::feature_evidence` for
//! the threading and cost contract.

use crate::mods::feature_probe::{Evidence, Probe};

use super::{
    actor_container_guard, cell_render_retirement, controller_sequence, display, encounter_zone,
    entrydata, extraownership, fade_linked_owner_guard, havok, inventory_reset_guard,
    inventory_save_guard, io, linkedrefs, list_cleanup_guard, lod, lowprocess, memset,
    model_cache_keys, model_postprocess, navmesh, occlusion_link_guard, patrol_ref_in_use,
    queued_tasks, ragdoll, resolution_fixes, save_integrity, scene_reference_owner_guard,
    sound_list_retirement, source_texture_cache_guard, tile_value_integrity, window_input,
};

macro_rules! fix {
    ($field:ident, $evidence:expr) => {
        Probe {
            key: concat!("engine_fixes.", stringify!($field)),
            configured: |config| config.engine_fixes.$field,
            evidence: $evidence,
        }
    };
}

pub(crate) static PROBES: &[Probe] = &[
    fix!(display_alt_tab, display_evidence),
    fix!(display_borderless_windowed, borderless_evidence),
    fix!(resolution_fixes, resolution_evidence),
    fix!(window_cursor_lock, cursor_lock_evidence),
    fix!(input_system_key_passthrough, system_keys_evidence),
    fix!(save_integrity_fix, save_evidence),
    fix!(navmesh_low_pointer_guard, navmesh::evidence),
    fix!(entrydata_invalid_form_guard, entrydata::evidence),
    fix!(inventory_list_save_guard, inventory_save_guard::evidence),
    fix!(
        actor_container_retirement_guard,
        actor_container_guard::evidence
    ),
    fix!(inventory_reset_guard, inventory_reset_guard::evidence),
    fix!(
        animation_sequence_idtag_retirement_guard,
        controller_sequence::evidence
    ),
    fix!(extraownership_invalid_owner_guard, extraownership::evidence),
    fix!(encounter_zone_invalid_form_guard, encounter_zone_evidence),
    fix!(patrol_owner_form_id_guard, patrol_ref_in_use::evidence),
    fix!(cell_render_reference_retirement_fix, cell_render_evidence),
    fix!(sound_list_retirement_guard, sound_list_evidence),
    fix!(
        linked_ref_children_stale_list_guard,
        linkedrefs::children_evidence
    ),
    fix!(
        linked_ref_target_base_form_guard,
        linkedrefs::target_evidence
    ),
    fix!(fade_linked_owner_guard, fade_linked_owner_guard::evidence),
    fix!(
        scene_reference_owner_guard,
        scene_reference_owner_guard::evidence
    ),
    fix!(occlusion_link_guard, occlusion_link_guard::evidence),
    fix!(list_cleanup_guard, list_cleanup_guard::evidence),
    fix!(ragdoll_null_bone_guard, ragdoll::bone_evidence),
    fix!(ragdoll_detached_phantom_guard, ragdoll::phantom_evidence),
    fix!(havok_add_entity_batch_null_guard, havok::add_batch_evidence),
    fix!(havok_pending_add_null_guard, havok::pending_add_evidence),
    fix!(
        havok_narrowphase_invalid_pair_guard,
        havok::narrowphase_evidence
    ),
    fix!(havok_post_add_null_entity_guard, havok::post_add_evidence),
    fix!(havok_split_island_guard, havok::split_evidence),
    fix!(
        havok_remove_agent_null_reread_guard,
        havok::remove_agent_evidence
    ),
    fix!(memset_null_dst_guard, memset_evidence),
    fix!(lowprocess_generic_locations_fix, lowprocess_evidence),
    fix!(
        model_postprocess_serialization_fix,
        model_postprocess_evidence
    ),
    fix!(model_cache_keys, model_cache_keys::evidence),
    fix!(queued_task_lifetime_guard, queued_task_evidence),
    fix!(
        source_texture_cache_publication_guard,
        source_texture_evidence
    ),
    fix!(tile_value_null_slot_guard, tile_value_evidence),
    Probe {
        key: "io.parallel_enabled",
        configured: |config| config.io.parallel_enabled,
        evidence: io::parallel_evidence,
    },
    Probe {
        key: "lod.enabled",
        configured: |config| config.lod.enabled,
        evidence: lod::streaming_evidence,
    },
    Probe {
        key: "lod.prefetch_enabled",
        configured: |config| config.lod.enabled && config.lod.prefetch_enabled,
        evidence: lod::prefetch_evidence,
    },
    Probe {
        key: "lod.handoff_fix_enabled",
        configured: |config| config.lod.enabled && config.lod.handoff_fix_enabled,
        evidence: lod::handoff_evidence,
    },
    Probe {
        key: "lod.priority_boost_enabled",
        configured: |config| config.lod.enabled && config.lod.priority_boost_enabled,
        evidence: lod::priority_evidence,
    },
    Probe {
        key: "lod.attachment_budget_enabled",
        configured: |config| config.lod.enabled && config.lod.attachment_budget_enabled,
        evidence: lod::budget_evidence,
    },
];

fn display_evidence() -> Evidence {
    let display = display::diagnostic_snapshot();
    let repairs = [
        display.bootstrap_create_corrections,
        display.windowed_parent_corrections,
        display.device_reset_corrections,
        display.loss_suppressions,
        display.regain_normalizations,
        display.lifecycle_normalizations,
        display.catch_up_successes,
    ]
    .into_iter()
    .map(u64::from)
    .sum();
    Evidence::counted(
        display.create_window_installed || display.installed,
        repairs,
    )
}

fn borderless_evidence() -> Evidence {
    let display = display::diagnostic_snapshot();
    Evidence::live(
        display.borderless_windowed_enabled
            && (display.create_window_installed || display.installed),
    )
}

fn resolution_evidence() -> Evidence {
    Evidence::live(resolution_fixes::diagnostic_status().0 == "active")
}

fn cursor_lock_evidence() -> Evidence {
    let input = window_input::diagnostic_snapshot();
    Evidence::counted(
        input.cursor_lock_configured && input.cursor_timer_installed,
        u64::from(input.cursor_repairs),
    )
}

fn system_keys_evidence() -> Evidence {
    Evidence::live(window_input::diagnostic_snapshot().system_key_passthrough_installed)
}

fn save_evidence() -> Evidence {
    // Every save hook commits in one transaction, so either names all of them.
    let save = save_integrity::diagnostic_snapshot();
    Evidence::counted(
        save.factory_hook && save.fclose_hook,
        u64::from(save.save_commits),
    )
}

fn encounter_zone_evidence() -> Evidence {
    let zone = encounter_zone::dashboard_snapshot();
    Evidence::counted(
        zone.installed,
        zone.load_rejections
            .saturating_add(zone.access_rejections)
            .saturating_add(zone.repairs),
    )
}

fn cell_render_evidence() -> Evidence {
    let cell = cell_render_retirement::dashboard_snapshot();
    Evidence::counted(cell.installed, cell.forced_cleanups)
}

fn sound_list_evidence() -> Evidence {
    let guard = sound_list_retirement::diagnostic_snapshot();
    Evidence::counted(
        guard.live,
        guard.deferred_items.saturating_add(guard.deferred_sounds),
    )
}

fn memset_evidence() -> Evidence {
    let guard = memset::diagnostic_snapshot();
    Evidence::counted(
        guard.installed,
        guard
            .null_returns
            .saturating_add(guard.conversion_rejections),
    )
}

fn lowprocess_evidence() -> Evidence {
    let low = lowprocess::diagnostic_snapshot();
    let repairs = [
        low.wraps,
        low.rewraps,
        low.reference_scan_wraps,
        low.reference_scan_rewraps,
        low.sanitized_entries,
        low.main_boundary_restores,
    ]
    .into_iter()
    .map(u64::from)
    .sum();
    Evidence::counted(lowprocess::is_live(), repairs)
}

fn model_postprocess_evidence() -> Evidence {
    Evidence::live(model_postprocess::snapshot().installed)
}

fn queued_task_evidence() -> Evidence {
    let task = queued_tasks::diagnostic_snapshot();
    Evidence::counted(
        task.release_enabled || task.dispatch_enabled,
        task.release_guards
            .saturating_add(task.tombstones)
            .saturating_add(task.pin_failures)
            .saturating_add(task.invalid_dispatches)
            .saturating_add(task.base_vtable_rejections),
    )
}

fn source_texture_evidence() -> Evidence {
    let guard = source_texture_cache_guard::diagnostic_snapshot();
    Evidence::counted(guard.installed, guard.rejections)
}

fn tile_value_evidence() -> Evidence {
    let guard = tile_value_integrity::diagnostic_snapshot();
    Evidence::counted(guard.installed, u64::from(guard.repairs))
}
