//! Labels, help text and groups for every switchable Psycho feature.
//!
//! One entry per config key (`section.key`, exactly as in the TOML). The
//! Configuration page draws its checkboxes from these entries, and the Patches
//! board matches them to the core's live feature table by the same key, so a
//! feature's name and explanation cannot drift between the two pages.
//!
//! Catalog order is display order. Keys the core reports but the catalog does
//! not know are still shown on the Patches board under their raw key.

/// Patches-board grouping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Group {
    Memory,
    Display,
    Saves,
    World,
    Physics,
    Tasks,
    Streaming,
    Rendering,
    Speed,
    Audio,
}

impl Group {
    pub(crate) const ALL: [Self; 10] = [
        Self::Memory,
        Self::Display,
        Self::Saves,
        Self::World,
        Self::Physics,
        Self::Tasks,
        Self::Streaming,
        Self::Rendering,
        Self::Speed,
        Self::Audio,
    ];

    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Memory => "MEMORY",
            Self::Display => "DISPLAY AND INPUT",
            Self::Saves => "SAVES",
            Self::World => "ACTORS AND WORLD",
            Self::Physics => "PHYSICS",
            Self::Tasks => "ENGINE TASKS AND ASSETS",
            Self::Streaming => "LOADING AND DISTANT WORLD",
            Self::Rendering => "RENDERING",
            Self::Speed => "ENGINE SPEEDUPS",
            Self::Audio => "AUDIO",
        }
    }
}

/// One switchable feature.
pub(crate) struct Feature {
    pub key: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    pub group: Group,
}

const fn feature(
    key: &'static str,
    label: &'static str,
    group: Group,
    help: &'static str,
) -> Feature {
    Feature {
        key,
        label,
        help,
        group,
    }
}

/// Look up a feature by config key.
pub(crate) fn find(key: &str) -> Option<&'static Feature> {
    FEATURES.iter().find(|feature| feature.key == key)
}

/// Look up a feature that the dashboard itself names.
///
/// Every caller passes a literal key listed in [`FEATURES`]; the catalog test
/// proves each of those exists, so the fallback text is unreachable in a
/// shipped build.
pub(crate) fn get(key: &str) -> &'static Feature {
    static UNKNOWN: Feature = feature("", "Unknown setting", Group::Tasks, "");
    find(key).unwrap_or(&UNKNOWN)
}

use Group::*;

pub(crate) static FEATURES: &[Feature] = &[
    feature(
        "memory.gheap_periodic_pdd_purge",
        "Periodic full cleanup purge (experimental)",
        Memory,
        "Forces the game's cleanup queue to fully drain every 10 seconds in mode 2. May cause hitches; leave off for normal play.",
    ),
    feature(
        "engine_fixes.display_alt_tab",
        "Fullscreen / Alt-Tab fix",
        Display,
        "Fixes broken fullscreen size, placement, and Alt-Tab behavior. Normal window handling stays unchanged.",
    ),
    feature(
        "engine_fixes.display_borderless_windowed",
        "Borderless windowed",
        Display,
        "With bFull Screen=0, covers the monitor and renders at its resolution. bFull Screen=1 stays native fullscreen.",
    ),
    feature(
        "engine_fixes.resolution_fixes",
        "Resolution fixes",
        Display,
        "Improves Pip-Boy, terminal, and character creation screen resolution and fade coverage at all resolutions.",
    ),
    feature(
        "engine_fixes.window_cursor_lock",
        "Lock cursor to game window",
        Display,
        "Keeps the mouse inside the game window while active. Framed title bars and resize borders stay usable; the cursor is released when the game loses focus.",
    ),
    feature(
        "engine_fixes.input_system_key_passthrough",
        "Allow system and media keys",
        Display,
        "Lets Windows receive the Windows key, PrintScreen, and media keys while playing. Normal game input still works.",
    ),
    feature(
        "engine_fixes.save_integrity_fix",
        "Save file integrity",
        Saves,
        "Writes saves durably and rejects corrupt load records. A failed save never replaces your previous save.",
    ),
    feature(
        "engine_fixes.entrydata_invalid_form_guard",
        "Inventory entry guard",
        Saves,
        "Drops broken inventory entries during save or load. Inventory save guard rejects the whole save instead when active.",
    ),
    feature(
        "engine_fixes.inventory_list_save_guard",
        "Inventory save guard",
        Saves,
        "Rejects broken inventory saves instead of crashing. Valid inventories are unchanged; a failed save keeps your previous save. Requires Save file integrity.",
    ),
    feature(
        "engine_fixes.navmesh_low_pointer_guard",
        "Pathfinding pointer guard",
        World,
        "Treats a tiny invalid pathfinding pointer as no path instead of crashing. Valid paths are unchanged.",
    ),
    feature(
        "engine_fixes.actor_container_retirement_guard",
        "Actor container guard",
        World,
        "Detaches a corrupt generated-actor inventory list before destruction. Valid lists are untouched; a corrupt list may leak.",
    ),
    feature(
        "engine_fixes.inventory_reset_guard",
        "Inventory reset guard",
        World,
        "Skips inventory resets with broken base-item lists instead of crashing. Valid inventories are unchanged; rejected resets leave items untouched.",
    ),
    feature(
        "engine_fixes.animation_sequence_idtag_retirement_guard",
        "Animation cleanup guard",
        World,
        "Prevents a crash when a broken animation is cleaned up. Valid animations are unchanged.",
    ),
    feature(
        "engine_fixes.extraownership_invalid_owner_guard",
        "Ownership data guard",
        World,
        "Treats an invalid item owner as no owner instead of following a bad pointer. Valid ownership is unchanged.",
    ),
    feature(
        "engine_fixes.encounter_zone_invalid_form_guard",
        "Encounter-zone guard",
        World,
        "Removes an invalid encounter-zone link and falls back to a valid cell or worldspace zone.",
    ),
    feature(
        "engine_fixes.patrol_owner_form_id_guard",
        "Patrol owner guard",
        World,
        "Ignores a stale patrol owner ID that now belongs to a different kind of form. Valid patrols are unchanged.",
    ),
    feature(
        "engine_fixes.cell_render_reference_retirement_fix",
        "Cell cleanup fix",
        World,
        "Removes a dead reference from its cell render list before it is used. Live references are untouched.",
    ),
    feature(
        "engine_fixes.sound_list_retirement_guard",
        "Sound list guard",
        Audio,
        "Keeps a finished sound's memory until the next frame, so a script still reading the playing-sound list cannot crash.",
    ),
    feature(
        "engine_fixes.linked_ref_children_stale_list_guard",
        "Linked-reference cleanup",
        World,
        "Ignores a stale linked-reference child list during a save transition. Valid links are unchanged.",
    ),
    feature(
        "engine_fixes.linked_ref_target_base_form_guard",
        "Linked-reference target guard",
        World,
        "Skips a linked reference whose target has a broken base form. Valid links still work.",
    ),
    feature(
        "engine_fixes.fade_linked_owner_guard",
        "Object fading guard",
        World,
        "Skips unreadable actor links during object fading instead of crashing. Normal fading is unchanged.",
    ),
    feature(
        "engine_fixes.scene_reference_owner_guard",
        "Scene owner guard",
        World,
        "Skips unreadable object links during physics lookups instead of crashing. Valid links are unchanged.",
    ),
    feature(
        "engine_fixes.occlusion_link_guard",
        "Occlusion link guard",
        World,
        "Skips occlusion-plane data without native read and cache-write access during visibility checks. Valid occlusion is unchanged.",
    ),
    feature(
        "engine_fixes.list_cleanup_guard",
        "List cleanup guard",
        World,
        "Stops cleanup at broken list links instead of crashing. Valid lists are unchanged; a damaged tail may leak.",
    ),
    feature(
        "engine_fixes.ragdoll_null_bone_guard",
        "Ragdoll bone guard",
        Physics,
        "Skips a ragdoll update until its bone table is ready, then retries. Normal ragdolls are unchanged.",
    ),
    feature(
        "engine_fixes.ragdoll_detached_phantom_guard",
        "Ragdoll raycast guard",
        Physics,
        "Treats a ragdoll raycast against a detached physics body as no hit for that frame.",
    ),
    feature(
        "engine_fixes.havok_add_entity_batch_null_guard",
        "Physics add-batch guard",
        Physics,
        "Skips empty slots when adding physics entities. Valid entities still load.",
    ),
    feature(
        "engine_fixes.havok_pending_add_null_guard",
        "Physics pending-add guard",
        Physics,
        "Skips empty slots in the pending physics add list. Valid pending objects still load.",
    ),
    feature(
        "engine_fixes.havok_narrowphase_invalid_pair_guard",
        "Physics collision-pair guard",
        Physics,
        "Drops an invalid collision pair before physics dispatch. Valid collisions are unchanged.",
    ),
    feature(
        "engine_fixes.havok_post_add_null_entity_guard",
        "Physics callback guard",
        Physics,
        "Skips the AddedToWorld callback when physics supplies no entity. Valid callbacks still run.",
    ),
    feature(
        "engine_fixes.havok_remove_agent_null_reread_guard",
        "Physics unlock guard",
        Physics,
        "Removes an unsafe second read during physics-agent removal. The required unlock is preserved.",
    ),
    feature(
        "engine_fixes.havok_split_island_guard",
        "Physics split guard",
        Physics,
        "Keeps collision records linked if a body loses its physics group during a split.",
    ),
    feature(
        "engine_fixes.memset_null_dst_guard",
        "Out-of-memory write guard",
        Tasks,
        "Stops two out-of-memory paths from writing through a null pointer. It also aborts an incomplete texture conversion instead of crashing.",
    ),
    feature(
        "engine_fixes.lowprocess_generic_locations_fix",
        "Actor location-list guard",
        Tasks,
        "Keeps actor location lists from freeing references they do not own, and contains corrupt entries while saving.",
    ),
    feature(
        "engine_fixes.model_postprocess_serialization_fix",
        "Model load serialization",
        Tasks,
        "Prevents model loading from racing over shared model-processing state. Model output is unchanged.",
    ),
    feature(
        "engine_fixes.model_cache_keys",
        "Model cache guard",
        Tasks,
        "Ignores a model-cache entry with a missing name instead of crashing. Valid model lookups are unchanged.",
    ),
    feature(
        "engine_fixes.queued_task_lifetime_guard",
        "Queued-task guard",
        Tasks,
        "Rejects dead or malformed background tasks before dispatch or release. Valid tasks are unchanged.",
    ),
    feature(
        "engine_fixes.source_texture_cache_publication_guard",
        "Texture cache guard",
        Tasks,
        "Rejects an invalid texture-cache object before its callbacks are used. Valid textures are unchanged.",
    ),
    feature(
        "engine_fixes.tile_value_null_slot_guard",
        "Tile cleanup guard",
        Tasks,
        "Removes empty slots from a UI tile value list before lookup. Valid tile values are untouched.",
    ),
    feature(
        "io.parallel_enabled",
        "Parallel loading",
        Streaming,
        "Uses two game loading workers while guarding shared state. Faster loading with the same content.",
    ),
    feature(
        "lod.enabled",
        "Distant-world streaming",
        Streaming,
        "Enables Psycho's distant-world streaming fixes.",
    ),
    feature(
        "lod.prefetch_enabled",
        "Distant prefetch",
        Streaming,
        "Requests distant scenery slightly earlier to reduce pop-in.",
    ),
    feature(
        "lod.handoff_fix_enabled",
        "Distant handoff repair",
        Streaming,
        "Stops stale lifetime counters from unloading distant scenery that is still needed.",
    ),
    feature(
        "lod.priority_boost_enabled",
        "Visible-load priority",
        Streaming,
        "Gives visible distant loading priority over background prefetch work.",
    ),
    feature(
        "lod.attachment_budget_enabled",
        "Attachment budget",
        Streaming,
        "Limits ordinary model attachment work at the game's loading deadline. Restart required.",
    ),
    feature(
        "performance.mt_rendering",
        "Multithreaded rendering (experimental)",
        Rendering,
        "Splits visibility checks across two CPU threads. Off by default. When off, the game's bMTRendering INI setting applies. Restart required.",
    ),
    feature(
        "performance.occlusion_planes",
        "Generated occlusion planes",
        Rendering,
        "Generates occlusion planes. With single-thread rendering, skips fully hidden exterior statics. Hits count static roots skipped this session. Restart required.",
    ),
    feature(
        "performance.light_property_score_reuse",
        "Light sorting speedup",
        Rendering,
        "Removes repeated light math inside one object's light sort. The final lighting is unchanged.",
    ),
    feature(
        "performance.scene_light_sequential_scan",
        "Light list search speedup",
        Rendering,
        "Searches each light list once instead of restarting. The selected lights are unchanged.",
    ),
    feature(
        "performance.multibound_frustum_tests",
        "Bounds visibility speedup",
        Rendering,
        "Removes redundant setup in object-bounds visibility checks. Visibility results are unchanged.",
    ),
    feature(
        "performance.multibound_vertex_setup",
        "Compound visibility speedup",
        Rendering,
        "Removes redundant setup in compound and portal visibility bounds. Rendered geometry is unchanged.",
    ),
    feature(
        "performance.multibound_loop_bookkeeping",
        "Compound loop speedup",
        Rendering,
        "Speeds up per-object occluder tests and visibility mask saves and restores. With Psycho's scrap heap, it also reuses temporary buffers to reduce per-object allocations.",
    ),
    feature(
        "performance.scene_root_admission",
        "Room lookup speedup",
        Rendering,
        "Combines the room lookup and insert, avoiding a duplicate search for the same room.",
    ),
    feature(
        "performance.scene_updates",
        "Scene updates",
        Rendering,
        "Prefetches child objects and speeds up transforms and float comparisons. Keeps update order, animation and bounds calculations.",
    ),
    feature(
        "performance.node_visibility",
        "Node visibility",
        Rendering,
        "Speeds up scene node traversal and sphere visibility tests. Can replace other mods' handling of these checks. Restart required.",
    ),
    feature(
        "performance.vertex_stream_validation",
        "Vertex stream checks",
        Rendering,
        "Checks every vertex buffer before packing geometry. Can replace other mods' stream checks. Restart required.",
    ),
    feature(
        "performance.render_passes",
        "Render pass speedup",
        Rendering,
        "Reduces CPU work when preparing objects and advancing the draw queue. Keeps draw order and all passes. Works with single-threaded rendering.",
    ),
    feature(
        "performance.shader_setup",
        "Shader setup",
        Rendering,
        "Speeds up light calculations and shader parameter scans. Keeps the original precision, upload order and draw calls.",
    ),
    feature(
        "performance.inverse_world_index_setup",
        "Transform index speedup",
        Rendering,
        "Removes redundant index work in the game's transform expansion. Object placement is unchanged.",
    ),
    feature(
        "performance.lighting_matrix_copies",
        "Lighting matrix copies",
        Rendering,
        "Copies object transforms faster during lighting setup. Keeps all lights and rendering passes.",
    ),
    feature(
        "performance.light_membership_index",
        "Light membership index",
        Rendering,
        "Speeds up repeated geometry searches while a light updates. Preserves lighting order. Disable if lighting changes unexpectedly.",
    ),
    feature(
        "performance.parallel_texture_creation",
        "Parallel texture creation",
        Rendering,
        "Builds textures on several loading threads at once instead of one at a time. Loaded textures are unchanged.",
    ),
    feature(
        "performance.texture_cache",
        "Texture cache",
        Rendering,
        "Saves textures the game has to resize or add mipmaps to and reuses them on later loads. Saved textures are identical to rebuilt ones.",
    ),
    feature(
        "performance.rng",
        "Faster random numbers",
        Speed,
        "Faster random numbers. Ranges and game cases match vanilla; the exact sequence does not.",
    ),
    feature(
        "performance.zlib",
        "Faster decompression",
        Speed,
        "Faster decompression for saves and archives. Content is unchanged.",
    ),
    feature(
        "performance.post_load_reconciliation_prepass",
        "Post-load cleanup",
        Speed,
        "Finishes post-load cleanup before the first playable frame, reducing the initial stall.",
    ),
    feature(
        "performance.on_hit_with_index",
        "OnHitWith script index",
        Speed,
        "Speeds up scripts that check long weapon lists, including gas traps. The counter shows repeated action searches avoided. Disable if scripted hits behave differently.",
    ),
    feature(
        "performance.low_process_actor_scan",
        "Low-process actor scan",
        Speed,
        "Speeds up the scan of low-process actors while keeping the game's update timer. Can replace another mod's scan. Restart required.",
    ),
    feature(
        "performance.pathing_search",
        "Path request search",
        Speed,
        "Speeds up searches through pending AI path requests. Keeps request order and the number of raycasts allowed per update.",
    ),
    feature(
        "engine_fixes.radio_fix",
        "Radio fixes",
        Audio,
        "Repairs repeating or missing radio music and reduces station-scan work. The game still chooses stations and checks their signal.",
    ),
    feature(
        "performance.audio_wav_loading",
        "Faster WAV loading",
        Audio,
        "Copies sound data in blocks to reduce loading work. The original samples are preserved.",
    ),
    feature(
        "performance.audio_voice_updates",
        "Faster sound updates",
        Audio,
        "Reduces CPU work for each active sound while keeping the same update rate.",
    ),
];

#[cfg(test)]
mod tests {
    use super::{FEATURES, find};
    use std::collections::HashSet;

    #[test]
    fn every_feature_has_a_unique_key_and_label_and_concise_help() {
        let mut keys = HashSet::new();
        let mut labels = HashSet::new();
        for feature in FEATURES {
            assert!(keys.insert(feature.key), "duplicate key {}", feature.key);
            assert!(
                labels.insert(feature.label),
                "duplicate label {}",
                feature.label
            );
            assert!(
                feature.key.contains('.'),
                "{} is not section.key",
                feature.key
            );
            // Engine fixes keep the short hover style; performance switches may
            // need one more sentence to say when to turn them off.
            let limit = if feature.key.starts_with("engine_fixes.") {
                160
            } else {
                330
            };
            assert!(
                (40..=limit).contains(&feature.help.len()),
                "{}",
                feature.key
            );
            assert!(
                feature.help.is_ascii() && feature.label.is_ascii(),
                "{}",
                feature.key
            );
            assert_eq!(
                find(feature.key).map(|found| found.label),
                Some(feature.label)
            );
        }
    }
}
