//! Core runtime configuration ownership.
//!
//! The early-loaded core parses the deployed TOML once and publishes immutable
//! settings to feature installers. Missing keys use documented defaults; the
//! optional helper edits the same schema only for the next launch and never
//! mutates this process-local configuration.

use std::{path::Path, sync::OnceLock};

use serde::{Deserialize, Deserializer, Serialize};

use libpsycho::config::Config;

const CONFIG_PATH: &str = "syringe/psycho_engine_fixes.toml";
/// Default generated occlusion-plane cache path, relative to the game directory.
const DEFAULT_OCCLUSION_PLANES_CACHE_PATH: &str = "syringe/psycho_occlusion_planes.cache";
const DEFAULT_TEXTURE_CACHE_PATH: &str = "syringe/psycho_texture_cache";
const LEGACY_CONFIG_PATHS: &[&str] = &[
    "mods/psycho_engine_fixes.toml",
    "mods/psycho.toml",
    "Data/NVSE/Plugins/psycho.toml",
    "Data/NVSE/Plugins/psycho-nvse.toml",
];

static CONFIG: OnceLock<PsychoConfig> = OnceLock::new();

#[derive(Debug, Default, Serialize)]
pub struct PsychoConfig {
    pub memory: MemoryConfig,
    pub engine_fixes: EngineFixesConfig,
    pub io: IoConfig,
    pub lod: LodConfig,
    pub performance: PerformanceConfig,
    pub diagnostics: DiagnosticsConfig,
}

impl<'de> Deserialize<'de> for PsychoConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawPsychoConfig::deserialize(deserializer)?;
        let legacy_display_tweaks = raw.performance.as_ref().and_then(|p| p.display_tweaks);
        let legacy_task_safety = raw
            .memory
            .gheap_task_safety
            .or(raw.memory.legacy_gheap_task_release_guard);
        Ok(Self {
            memory: MemoryConfig::from_raw(raw.memory),
            engine_fixes: EngineFixesConfig::from_raw(
                raw.engine_fixes,
                legacy_display_tweaks,
                raw.display,
                legacy_task_safety,
            ),
            io: IoConfig::from_raw(raw.io),
            lod: LodConfig::from_raw(raw.lod),
            performance: PerformanceConfig::from_raw(raw.performance, raw.perf, raw.zlib),
            diagnostics: DiagnosticsConfig::from_raw(raw.diagnostics, raw.general, raw.logger),
        })
    }
}

#[derive(Debug, Serialize)]
pub struct MemoryConfig {
    /// 0 = vanilla heap, 1 = scrap_heap, 2 = gheap + scrap_heap,
    /// 3 = mimalloc game heap + scrap_heap.
    pub allocator: u8,
    /// Optional legacy full PDD purge. Keep off unless testing.
    pub gheap_periodic_pdd_purge: bool,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            allocator: 2,
            gheap_periodic_pdd_purge: false,
        }
    }
}

impl MemoryConfig {
    fn from_raw(raw: RawMemoryConfig) -> Self {
        let default = Self::default();
        let allocator = raw.allocator.unwrap_or_else(|| {
            if let Some(enabled) = raw.legacy_heap_replacer {
                if !enabled {
                    0
                } else if raw.legacy_scrap_heap_only.unwrap_or(false) {
                    1
                } else {
                    2
                }
            } else if raw.legacy_scrap_heap_only.unwrap_or(false) {
                1
            } else {
                default.allocator
            }
        });

        Self {
            allocator,
            gheap_periodic_pdd_purge: raw
                .gheap_periodic_pdd_purge
                .or(raw.legacy_gheap_periodic_full_pdd)
                .unwrap_or(default.gheap_periodic_pdd_purge),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct IoConfig {
    /// Use exactly two native IOManager workers with audited shared-state guards.
    pub parallel_enabled: bool,
}

impl Default for IoConfig {
    fn default() -> Self {
        Self {
            parallel_enabled: true,
        }
    }
}

impl IoConfig {
    fn from_raw(raw: Option<RawIoConfig>) -> Self {
        let raw = raw.unwrap_or_default();
        let default = Self::default();
        Self {
            parallel_enabled: raw.parallel_enabled.unwrap_or(default.parallel_enabled),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct LodConfig {
    /// Enable the complete LOD engine improvement.
    pub enabled: bool,
    /// Request native LOD blocks before vanilla demand.
    pub prefetch_enabled: bool,
    /// Replace lifetime-total distant handoff readiness.
    pub handoff_fix_enabled: bool,
    /// Raise native LOD task priority without changing task classes.
    pub priority_boost_enabled: bool,
    /// Yield ordinary real-model attachment bursts at the native deadline.
    pub attachment_budget_enabled: bool,
    pub object_prefetch_multiplier: f32,
    pub object_retention_multiplier: f32,
    pub tree_prefetch_multiplier: f32,
    pub tree_retention_multiplier: f32,
    pub terrain_prefetch_multiplier: f32,
    pub terrain_retention_multiplier: f32,
    #[serde(skip)]
    pub validation_adjusted: bool,
}

impl Default for LodConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            prefetch_enabled: true,
            handoff_fix_enabled: true,
            priority_boost_enabled: true,
            attachment_budget_enabled: true,
            object_prefetch_multiplier: 1.35,
            object_retention_multiplier: 1.50,
            tree_prefetch_multiplier: 1.35,
            tree_retention_multiplier: 1.50,
            terrain_prefetch_multiplier: 1.10,
            terrain_retention_multiplier: 1.20,
            validation_adjusted: false,
        }
    }
}

impl LodConfig {
    fn from_raw(raw: Option<RawLodConfig>) -> Self {
        let raw = raw.unwrap_or_default();
        let default = Self::default();
        let mut adjusted = false;

        let object_prefetch_multiplier = validate_lod_multiplier(
            raw.object_prefetch_multiplier,
            default.object_prefetch_multiplier,
            &mut adjusted,
        );
        let object_retention_multiplier = validate_lod_retention(
            raw.object_retention_multiplier,
            default.object_retention_multiplier,
            object_prefetch_multiplier,
            &mut adjusted,
        );
        let tree_prefetch_multiplier = validate_lod_multiplier(
            raw.tree_prefetch_multiplier,
            default.tree_prefetch_multiplier,
            &mut adjusted,
        );
        let tree_retention_multiplier = validate_lod_retention(
            raw.tree_retention_multiplier,
            default.tree_retention_multiplier,
            tree_prefetch_multiplier,
            &mut adjusted,
        );
        let terrain_prefetch_multiplier = validate_lod_multiplier(
            raw.terrain_prefetch_multiplier,
            default.terrain_prefetch_multiplier,
            &mut adjusted,
        );
        let terrain_retention_multiplier = validate_lod_retention(
            raw.terrain_retention_multiplier,
            default.terrain_retention_multiplier,
            terrain_prefetch_multiplier,
            &mut adjusted,
        );

        Self {
            enabled: raw.enabled.unwrap_or(default.enabled),
            prefetch_enabled: raw.prefetch_enabled.unwrap_or(default.prefetch_enabled),
            handoff_fix_enabled: raw
                .handoff_fix_enabled
                .unwrap_or(default.handoff_fix_enabled),
            priority_boost_enabled: raw
                .priority_boost_enabled
                .unwrap_or(default.priority_boost_enabled),
            attachment_budget_enabled: raw
                .attachment_budget_enabled
                .unwrap_or(default.attachment_budget_enabled),
            object_prefetch_multiplier,
            object_retention_multiplier,
            tree_prefetch_multiplier,
            tree_retention_multiplier,
            terrain_prefetch_multiplier,
            terrain_retention_multiplier,
            validation_adjusted: adjusted,
        }
    }
}

fn validate_lod_multiplier(value: Option<f32>, default: f32, adjusted: &mut bool) -> f32 {
    let Some(value) = value else {
        return default;
    };
    if !value.is_finite() {
        *adjusted = true;
        return default;
    }
    let clamped = value.clamp(1.0, 2.0);
    *adjusted |= clamped != value;
    clamped
}

fn validate_lod_retention(
    value: Option<f32>,
    default: f32,
    prefetch: f32,
    adjusted: &mut bool,
) -> f32 {
    let retention = validate_lod_multiplier(value, default, adjusted);
    if retention < prefetch {
        *adjusted = true;
        prefetch
    } else {
        retention
    }
}

#[derive(Debug, Serialize)]
pub struct PerformanceConfig {
    /// Replace the game's Mersenne Twister RNG.
    pub rng: bool,
    /// Replace zlib decompression.
    pub zlib: bool,
    /// Drain post-load process reconciliation before returning from a successful load.
    pub post_load_reconciliation_prepass: bool,
    /// Unreleased invocation-local native light-score reuse candidate.
    pub light_property_score_reuse: bool,
    /// Unreleased sequential scene-light enumeration candidate.
    pub scene_light_sequential_scan: bool,
    /// Run scene culling on the engine's render worker thread. When false,
    /// the game's own bMTRendering INI setting remains in force.
    pub mt_rendering: bool,
    /// Remove redundant integer setup in the native AABB/frustum predicates.
    pub multibound_frustum_tests: bool,
    /// Existing configs may still contain removed radio optimization settings.
    #[serde(skip)]
    pub obsolete_radio_configured: bool,
    /// Remove redundant vertex setup in native compound/portal construction.
    pub multibound_vertex_setup: bool,
    /// Optimize compound visibility loops and reuse mask buffers with Psycho's scrap heap.
    pub multibound_loop_bookkeeping: bool,
    /// Combine room/shared-root lookup and absent-key insertion.
    pub scene_root_admission: bool,
    /// Fold constant row indices in native unskinned inverse-world expansion.
    pub inverse_world_index_setup: bool,
    /// Run the 2D texture fast path outside the renderer source-data lock so
    /// loading threads create textures in parallel.
    pub parallel_texture_creation: bool,
    /// Store D3DX-generated texture levels on disk and reuse them for the
    /// same source bytes, device, and D3DX.
    pub texture_cache: bool,
    /// Texture cache directory, relative to the game directory or absolute.
    pub texture_cache_path: String,
    /// Disk budget of the texture cache in MiB (64 to 65536).
    pub texture_cache_limit_mib: u32,
    /// Inject occlusion planes for cells without authored data.
    pub occlusion_planes: bool,
    /// Maximum injected occlusion planes. Candidates from the loaded neighbor
    /// cells compete for this same budget, so the native bounds-times-occluders
    /// cost stays bounded.
    pub occlusion_planes_max_per_cell: u16,
    /// Loaded exterior-cell grid radius for cached occluder coverage. `0`
    /// (default) limits collection to the player's cell. `1` also reuses the
    /// settled records of surrounding 3x3 loaded cells after bounded live input
    /// validation. Neighbors do not run coverage or merge generation.
    pub occlusion_planes_grid_radius: u8,
    /// Content-keyed local analysis cache, relative to the game directory or absolute.
    pub occlusion_planes_cache_path: String,
    /// Write the verbose per-cell occlusion-plane diagnostics at debug level.
    /// Off by default; warnings and errors always log.
    pub occlusion_planes_debug_log: bool,
    /// Copy inverse-world matrices for the native light and eye arguments.
    pub lighting_matrix_copies: bool,
    /// Copy contiguous WAV samples in blocks during sound loading.
    pub audio_wav_loading: bool,
    /// Prepare each voice snapshot directly in the manager's local result.
    pub audio_voice_updates: bool,
    /// Index repeated geometry lookups within a light refresh.
    pub light_membership_index: bool,
    /// Index clear action checks within one OnHitWith form-list evaluation.
    pub on_hit_with_index: bool,
    /// Reduce native render pass setup and queue traversal work.
    pub render_passes: bool,
    /// Streamline native shader constant scans and per-light preparation.
    pub shader_setup: bool,
    /// Accelerate bucket searches while iterating pending path requests.
    pub pathing_search: bool,
    /// Prefetch child objects and accelerate transform and float magnitude math.
    pub scene_updates: bool,
    /// Scan low-process actors in the native manager loop.
    pub low_process_actor_scan: bool,
    /// Accelerate scene node traversal and sphere tests.
    pub node_visibility: bool,
    /// Validate every vertex stream before geometry packing.
    pub vertex_stream_validation: bool,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            rng: true,
            zlib: true,
            post_load_reconciliation_prepass: true,
            light_property_score_reuse: true,
            scene_light_sequential_scan: true,
            mt_rendering: false,
            multibound_frustum_tests: true,
            obsolete_radio_configured: false,
            multibound_vertex_setup: true,
            multibound_loop_bookkeeping: true,
            scene_root_admission: true,
            inverse_world_index_setup: true,
            parallel_texture_creation: true,
            texture_cache: true,
            texture_cache_path: DEFAULT_TEXTURE_CACHE_PATH.to_string(),
            texture_cache_limit_mib: 256,
            occlusion_planes: true,
            occlusion_planes_max_per_cell: 128,
            occlusion_planes_grid_radius: 0,
            occlusion_planes_cache_path: DEFAULT_OCCLUSION_PLANES_CACHE_PATH.to_string(),
            occlusion_planes_debug_log: false,
            lighting_matrix_copies: true,
            audio_wav_loading: true,
            audio_voice_updates: true,
            light_membership_index: true,
            on_hit_with_index: true,
            render_passes: true,
            shader_setup: true,
            pathing_search: true,
            scene_updates: true,
            low_process_actor_scan: true,
            node_visibility: true,
            vertex_stream_validation: true,
        }
    }
}

impl PerformanceConfig {
    fn from_raw(
        raw: Option<RawPerformanceConfig>,
        legacy_perf: Option<RawPerfConfig>,
        legacy_zlib: Option<RawZlibConfig>,
    ) -> Self {
        let raw = raw.unwrap_or_default();
        let legacy_perf = legacy_perf.unwrap_or_default();
        let legacy_zlib = legacy_zlib.unwrap_or_default();
        let default = Self::default();

        Self {
            rng: raw.rng.or(legacy_perf.rng).unwrap_or(default.rng),
            zlib: raw.zlib.or(legacy_zlib.enabled).unwrap_or(default.zlib),
            post_load_reconciliation_prepass: raw
                .post_load_reconciliation_prepass
                .unwrap_or(default.post_load_reconciliation_prepass),
            light_property_score_reuse: raw
                .light_property_score_reuse
                .unwrap_or(default.light_property_score_reuse),
            scene_light_sequential_scan: raw
                .scene_light_sequential_scan
                .unwrap_or(default.scene_light_sequential_scan),
            mt_rendering: raw.mt_rendering.unwrap_or(default.mt_rendering),
            multibound_frustum_tests: raw
                .multibound_frustum_tests
                .unwrap_or(default.multibound_frustum_tests),
            obsolete_radio_configured: raw.radio_pathfinder_yield_fix.is_some()
                || raw.radio_signal_scan_cache.is_some()
                || raw.radio_signal_scan_cache_ttl_ms.is_some(),
            multibound_vertex_setup: raw
                .multibound_vertex_setup
                .unwrap_or(default.multibound_vertex_setup),
            multibound_loop_bookkeeping: raw
                .multibound_loop_bookkeeping
                .unwrap_or(default.multibound_loop_bookkeeping),
            scene_root_admission: raw
                .scene_root_admission
                .unwrap_or(default.scene_root_admission),
            inverse_world_index_setup: raw
                .inverse_world_index_setup
                .unwrap_or(default.inverse_world_index_setup),
            parallel_texture_creation: raw
                .parallel_texture_creation
                .unwrap_or(default.parallel_texture_creation),
            texture_cache: raw.texture_cache.unwrap_or(default.texture_cache),
            texture_cache_path: raw.texture_cache_path.unwrap_or(default.texture_cache_path),
            // Upgrade the old shipped 4 GiB budget. The new key also
            // permits a deliberate 4 GiB choice without ambiguity.
            texture_cache_limit_mib: raw
                .texture_cache_limit_mib
                .or(raw.texture_cache_max_mib.filter(|&mib| mib != 4096))
                .unwrap_or(default.texture_cache_limit_mib)
                .clamp(64, 65_536),
            occlusion_planes: raw.occlusion_planes.unwrap_or(default.occlusion_planes),
            occlusion_planes_max_per_cell: raw
                .occlusion_planes_max_per_cell
                .unwrap_or(default.occlusion_planes_max_per_cell)
                .clamp(1, 256),
            occlusion_planes_grid_radius: raw
                .occlusion_planes_grid_radius
                .unwrap_or(default.occlusion_planes_grid_radius)
                .min(2),
            occlusion_planes_cache_path: raw
                .occlusion_planes_cache_path
                .unwrap_or(default.occlusion_planes_cache_path),
            occlusion_planes_debug_log: raw
                .occlusion_planes_debug_log
                .unwrap_or(default.occlusion_planes_debug_log),
            lighting_matrix_copies: raw
                .lighting_matrix_copies
                .unwrap_or(default.lighting_matrix_copies),
            audio_wav_loading: raw.audio_wav_loading.unwrap_or(default.audio_wav_loading),
            audio_voice_updates: raw
                .audio_voice_updates
                .unwrap_or(default.audio_voice_updates),
            light_membership_index: raw
                .light_membership_index
                .unwrap_or(default.light_membership_index),
            on_hit_with_index: raw.on_hit_with_index.unwrap_or(default.on_hit_with_index),
            render_passes: raw.render_passes.unwrap_or(default.render_passes),
            shader_setup: raw.shader_setup.unwrap_or(default.shader_setup),
            pathing_search: raw.pathing_search.unwrap_or(default.pathing_search),
            scene_updates: raw.scene_updates.unwrap_or(default.scene_updates),
            low_process_actor_scan: raw
                .low_process_actor_scan
                .or(raw.legacy_actor_visibility_streams)
                .unwrap_or(default.low_process_actor_scan),
            node_visibility: raw
                .node_visibility
                .or(raw.legacy_actor_visibility_streams)
                .unwrap_or(default.node_visibility),
            vertex_stream_validation: raw
                .vertex_stream_validation
                .or(raw.legacy_actor_visibility_streams)
                .unwrap_or(default.vertex_stream_validation),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct EngineFixesConfig {
    /// Repair Bethesda's 32-bit FalloutNV and configured Fallout 3 install paths.
    pub install_path_registry_repair: bool,
    /// Absolute or FalloutNV-directory-relative path written for Fallout 3.
    ///
    /// An empty value skips Fallout 3 without affecting automatic FalloutNV repair.
    pub fallout3_install_path: String,
    /// Repair audited fullscreen startup, reset, and Alt-Tab placement.
    pub display_alt_tab: bool,
    /// Remove the frame when `bFull Screen=0`.
    ///
    /// The engine's `bFull Screen=1` setting always takes precedence and
    /// continues to use the native-fullscreen repair policy.
    pub display_borderless_windowed: bool,
    /// Confine the system cursor to the active game window boundary.
    ///
    /// Framed windows retain access to their caption and resize border; native
    /// fullscreen and borderless modes use their rendered clients. The policy
    /// follows geometry and monitor changes and releases on deactivation.
    pub window_cursor_lock: bool,
    /// Let Windows receive system and media keys while the game is active.
    ///
    /// This removes DirectInput's exclusive and `DISCL_NOWINKEY` cooperative
    /// levels without suppressing the game's own keyboard input.
    pub input_system_key_passthrough: bool,
    /// Commit saves durably and reject unsafe or unresolved changed records.
    pub save_integrity_fix: bool,
    /// Treat invalid NavMeshInfo low pointers as "no path identity".
    pub navmesh_low_pointer_guard: bool,
    /// Drop invalid ExtraContainerChanges::EntryData forms during load/save.
    pub entrydata_invalid_form_guard: bool,
    /// Detach corrupt dynamic-actor containers before retirement destruction.
    pub actor_container_retirement_guard: bool,
    /// Discard unresolved controller-sequence ID tags before fixed-string release.
    pub animation_sequence_idtag_retirement_guard: bool,
    /// Scrub invalid ExtraOwnership.owner pointers to NULL.
    pub extraownership_invalid_owner_guard: bool,
    /// Reject invalid ExtraEncounterZone forms and preserve native fallbacks.
    pub encounter_zone_invalid_form_guard: bool,
    /// Run canonical render-list removal when mutable retirement state skips it.
    pub cell_render_reference_retirement_fix: bool,
    /// Keep removed sound-list items and sound memory until the next main-thread frame.
    pub sound_list_retirement_guard: bool,
    /// Ignore stale linked-reference child lists during save-to-save cleanup.
    pub linked_ref_children_stale_list_guard: bool,
    /// Treat linked-reference targets with invalid base forms as not matching the type gate.
    pub linked_ref_target_base_form_guard: bool,
    /// Skip ragdoll update frames while the Havok bone pointer table is not ready.
    pub ragdoll_null_bone_guard: bool,
    /// Treat penetration raycasts against detached Havok phantoms as no hit.
    pub ragdoll_detached_phantom_guard: bool,
    /// Request shared Havok NULL consumption protection and batch array admission.
    /// Either this or the pending flag enables the complete sparse flow; slots
    /// and native counts are preserved. Both false omits the shared protection.
    pub havok_add_entity_batch_null_guard: bool,
    /// Request shared Havok NULL consumption protection and pending array admission.
    /// The shared flow stays active when the batch flag is enabled. This flag
    /// additionally selects the pending entry's array-envelope admission.
    pub havok_pending_add_null_guard: bool,
    /// Skip invalid Havok narrowphase collision pairs.
    pub havok_narrowphase_invalid_pair_guard: bool,
    /// Skip AddedToWorld callback dispatch for NULL hkpEntity pointers.
    pub havok_post_add_null_entity_guard: bool,
    /// Replace unsafe Havok remove-agent unlock dead-argument rereads.
    pub havok_remove_agent_null_reread_guard: bool,
    /// Preserve collision records during a split with a detached entity.
    pub havok_split_island_guard: bool,
    /// Contain proven zero-allocation and NiPixelData backing-allocation failures.
    pub memset_null_dst_guard: bool,
    /// Enforce LowProcess generic-location ownership in live scans and saves.
    pub lowprocess_generic_locations_fix: bool,
    /// Serialize the model EditorMarker post-process transaction.
    pub model_postprocess_serialization_fix: bool,
    /// Guard queued-task acquisition, dispatch, and release lifetime contracts.
    pub queued_task_lifetime_guard: bool,
    /// Reject patrol-owner lookups that resolve to a non-actor form.
    pub patrol_owner_form_id_guard: bool,
    /// Reject invalid dispatch at the shared source-texture cache publisher.
    pub source_texture_cache_publication_guard: bool,
    /// Compact NULL slots before Tile value lookup and creation.
    pub tile_value_null_slot_guard: bool,
    /// Skip NULL stored string keys during native model-cache search.
    pub model_cache_keys: bool,
    /// Use neutral alpha when an object's linked actor prefix is unreadable.
    pub fade_linked_owner_guard: bool,
    /// Omit native clipping contributions without plane read/cache-write access.
    pub occlusion_link_guard: bool,
    /// Return no scene reference when its owner base-form reads are inaccessible.
    pub scene_reference_owner_guard: bool,
    /// Cut invalid successor links and cycle back edges before native list cleanup.
    pub list_cleanup_guard: bool,
    /// Reject broken base-item lists before native inventory reset and refresh.
    pub inventory_reset_guard: bool,
    /// Reject broken inventory-save lists without replacing the previous save.
    pub inventory_list_save_guard: bool,
    /// Use configured menu render width and full-view fade geometry at startup.
    pub resolution_fixes: bool,
    /// Enable native radio playback repairs and synchronous scan optimizations.
    pub radio_fix: bool,
}

impl Default for EngineFixesConfig {
    fn default() -> Self {
        Self {
            install_path_registry_repair: true,
            fallout3_install_path: String::new(),
            display_alt_tab: true,
            display_borderless_windowed: true,
            window_cursor_lock: true,
            input_system_key_passthrough: true,
            save_integrity_fix: true,
            navmesh_low_pointer_guard: true,
            entrydata_invalid_form_guard: true,
            actor_container_retirement_guard: true,
            animation_sequence_idtag_retirement_guard: true,
            extraownership_invalid_owner_guard: true,
            encounter_zone_invalid_form_guard: true,
            cell_render_reference_retirement_fix: true,
            sound_list_retirement_guard: true,
            linked_ref_children_stale_list_guard: true,
            linked_ref_target_base_form_guard: true,
            ragdoll_null_bone_guard: true,
            ragdoll_detached_phantom_guard: true,
            havok_add_entity_batch_null_guard: true,
            havok_pending_add_null_guard: true,
            havok_narrowphase_invalid_pair_guard: true,
            havok_post_add_null_entity_guard: true,
            havok_remove_agent_null_reread_guard: true,
            havok_split_island_guard: true,
            memset_null_dst_guard: true,
            lowprocess_generic_locations_fix: true,
            model_postprocess_serialization_fix: true,
            queued_task_lifetime_guard: true,
            patrol_owner_form_id_guard: true,
            source_texture_cache_publication_guard: true,
            tile_value_null_slot_guard: true,
            model_cache_keys: true,
            fade_linked_owner_guard: true,
            occlusion_link_guard: true,
            scene_reference_owner_guard: true,
            list_cleanup_guard: true,
            inventory_reset_guard: true,
            inventory_list_save_guard: true,
            resolution_fixes: true,
            radio_fix: true,
        }
    }
}

impl EngineFixesConfig {
    fn from_raw(
        raw: Option<RawEngineFixesConfig>,
        legacy_display_tweaks: Option<bool>,
        legacy_display: Option<RawDisplayConfig>,
        legacy_task_safety: Option<bool>,
    ) -> Self {
        let raw = raw.unwrap_or_default();
        let legacy_display = legacy_display.unwrap_or_default();
        let default = Self::default();

        Self {
            install_path_registry_repair: raw
                .install_path_registry_repair
                .unwrap_or(default.install_path_registry_repair),
            fallout3_install_path: raw
                .fallout3_install_path
                .unwrap_or(default.fallout3_install_path),
            display_alt_tab: raw
                .display_alt_tab
                .or(legacy_display_tweaks)
                .or(legacy_display.tweaks)
                .unwrap_or(default.display_alt_tab),
            display_borderless_windowed: raw
                .display_borderless_windowed
                .unwrap_or(default.display_borderless_windowed),
            window_cursor_lock: raw.window_cursor_lock.unwrap_or(default.window_cursor_lock),
            input_system_key_passthrough: raw
                .input_system_key_passthrough
                .unwrap_or(default.input_system_key_passthrough),
            save_integrity_fix: raw.save_integrity_fix.unwrap_or(default.save_integrity_fix),
            navmesh_low_pointer_guard: raw
                .navmesh_low_pointer_guard
                .unwrap_or(default.navmesh_low_pointer_guard),
            entrydata_invalid_form_guard: raw
                .entrydata_invalid_form_guard
                .unwrap_or(default.entrydata_invalid_form_guard),
            actor_container_retirement_guard: raw
                .actor_container_retirement_guard
                .unwrap_or(default.actor_container_retirement_guard),
            animation_sequence_idtag_retirement_guard: raw
                .animation_sequence_idtag_retirement_guard
                .unwrap_or(default.animation_sequence_idtag_retirement_guard),
            extraownership_invalid_owner_guard: raw
                .extraownership_invalid_owner_guard
                .unwrap_or(default.extraownership_invalid_owner_guard),
            encounter_zone_invalid_form_guard: raw
                .encounter_zone_invalid_form_guard
                .unwrap_or(default.encounter_zone_invalid_form_guard),
            cell_render_reference_retirement_fix: raw
                .cell_render_reference_retirement_fix
                .unwrap_or(default.cell_render_reference_retirement_fix),
            sound_list_retirement_guard: raw
                .sound_list_retirement_guard
                .unwrap_or(default.sound_list_retirement_guard),
            linked_ref_children_stale_list_guard: raw
                .linked_ref_children_stale_list_guard
                .unwrap_or(default.linked_ref_children_stale_list_guard),
            linked_ref_target_base_form_guard: raw
                .linked_ref_target_base_form_guard
                .unwrap_or(default.linked_ref_target_base_form_guard),
            ragdoll_null_bone_guard: raw
                .ragdoll_null_bone_guard
                .unwrap_or(default.ragdoll_null_bone_guard),
            ragdoll_detached_phantom_guard: raw
                .ragdoll_detached_phantom_guard
                .unwrap_or(default.ragdoll_detached_phantom_guard),
            havok_add_entity_batch_null_guard: raw
                .havok_add_entity_batch_null_guard
                .unwrap_or(default.havok_add_entity_batch_null_guard),
            havok_pending_add_null_guard: raw
                .havok_pending_add_null_guard
                .unwrap_or(default.havok_pending_add_null_guard),
            havok_narrowphase_invalid_pair_guard: raw
                .havok_narrowphase_invalid_pair_guard
                .unwrap_or(default.havok_narrowphase_invalid_pair_guard),
            havok_post_add_null_entity_guard: raw
                .havok_post_add_null_entity_guard
                .unwrap_or(default.havok_post_add_null_entity_guard),
            havok_remove_agent_null_reread_guard: raw
                .havok_remove_agent_null_reread_guard
                .unwrap_or(default.havok_remove_agent_null_reread_guard),
            havok_split_island_guard: raw
                .havok_split_island_guard
                .unwrap_or(default.havok_split_island_guard),
            memset_null_dst_guard: raw
                .memset_null_dst_guard
                .unwrap_or(default.memset_null_dst_guard),
            lowprocess_generic_locations_fix: raw
                .lowprocess_generic_locations_fix
                .unwrap_or(default.lowprocess_generic_locations_fix),
            model_postprocess_serialization_fix: raw
                .model_postprocess_serialization_fix
                .unwrap_or(default.model_postprocess_serialization_fix),
            queued_task_lifetime_guard: raw
                .queued_task_lifetime_guard
                .or(legacy_task_safety)
                .unwrap_or(default.queued_task_lifetime_guard),
            patrol_owner_form_id_guard: raw
                .patrol_owner_form_id_guard
                .unwrap_or(default.patrol_owner_form_id_guard),
            source_texture_cache_publication_guard: raw
                .source_texture_cache_publication_guard
                .unwrap_or(default.source_texture_cache_publication_guard),
            tile_value_null_slot_guard: raw
                .tile_value_null_slot_guard
                .unwrap_or(default.tile_value_null_slot_guard),
            model_cache_keys: raw.model_cache_keys.unwrap_or(default.model_cache_keys),
            fade_linked_owner_guard: raw
                .fade_linked_owner_guard
                .unwrap_or(default.fade_linked_owner_guard),
            occlusion_link_guard: raw
                .occlusion_link_guard
                .unwrap_or(default.occlusion_link_guard),
            scene_reference_owner_guard: raw
                .scene_reference_owner_guard
                .unwrap_or(default.scene_reference_owner_guard),
            list_cleanup_guard: raw.list_cleanup_guard.unwrap_or(default.list_cleanup_guard),
            inventory_reset_guard: raw
                .inventory_reset_guard
                .unwrap_or(default.inventory_reset_guard),
            inventory_list_save_guard: raw
                .inventory_list_save_guard
                .unwrap_or(default.inventory_list_save_guard),
            resolution_fixes: raw.resolution_fixes.unwrap_or(default.resolution_fixes),
            radio_fix: raw.radio_fix.unwrap_or(default.radio_fix),
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct DiagnosticsConfig {
    /// Open a Windows console window for real-time log output.
    pub console: bool,
    /// Use verbose log output.
    pub debug_log: bool,
    /// Inert compatibility storage; retained to preserve startup config layout.
    #[serde(skip_serializing)]
    #[allow(dead_code)]
    pub hitch_profiling: bool,
    /// Record fixed-ring queued-task lifetime provenance.
    pub task_lifetime_trace: bool,
    /// Record fixed-ring LOD handoff transitions.
    pub lod_streaming_trace: bool,
}

impl DiagnosticsConfig {
    fn from_raw(
        raw: Option<RawDiagnosticsConfig>,
        legacy_general: Option<RawGeneralConfig>,
        legacy_logger: Option<RawLoggerConfig>,
    ) -> Self {
        let raw = raw.unwrap_or_default();
        let legacy_general = legacy_general.unwrap_or_default();
        let legacy_logger = legacy_logger.unwrap_or_default();

        Self {
            console: raw.console.or(legacy_general.console).unwrap_or_default(),
            debug_log: raw.debug_log.or(legacy_logger.debug).unwrap_or_default(),
            hitch_profiling: false,
            task_lifetime_trace: raw.task_lifetime_trace.unwrap_or_default(),
            lod_streaming_trace: raw.lod_streaming_trace.unwrap_or_default(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawPsychoConfig {
    memory: RawMemoryConfig,
    engine_fixes: Option<RawEngineFixesConfig>,
    io: Option<RawIoConfig>,
    lod: Option<RawLodConfig>,
    performance: Option<RawPerformanceConfig>,
    diagnostics: Option<RawDiagnosticsConfig>,

    general: Option<RawGeneralConfig>,
    logger: Option<RawLoggerConfig>,
    perf: Option<RawPerfConfig>,
    zlib: Option<RawZlibConfig>,
    display: Option<RawDisplayConfig>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawMemoryConfig {
    allocator: Option<u8>,
    gheap_task_safety: Option<bool>,
    gheap_periodic_pdd_purge: Option<bool>,

    #[serde(rename = "heap_replacer")]
    legacy_heap_replacer: Option<bool>,
    #[serde(rename = "light_mode")]
    legacy_scrap_heap_only: Option<bool>,
    #[serde(rename = "gheap_task_release_guard")]
    legacy_gheap_task_release_guard: Option<bool>,
    #[serde(rename = "gheap_periodic_full_pdd")]
    legacy_gheap_periodic_full_pdd: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawPerformanceConfig {
    rng: Option<bool>,
    zlib: Option<bool>,
    radio_pathfinder_yield_fix: Option<bool>,
    post_load_reconciliation_prepass: Option<bool>,
    light_property_score_reuse: Option<bool>,
    scene_light_sequential_scan: Option<bool>,
    mt_rendering: Option<bool>,
    multibound_frustum_tests: Option<bool>,
    /// Removed keys retained only so startup can explain that they are ignored.
    radio_signal_scan_cache: Option<bool>,
    radio_signal_scan_cache_ttl_ms: Option<u32>,
    /// Legacy key. New configs use engine_fixes.display_alt_tab.
    display_tweaks: Option<bool>,
    multibound_vertex_setup: Option<bool>,
    multibound_loop_bookkeeping: Option<bool>,
    scene_root_admission: Option<bool>,
    inverse_world_index_setup: Option<bool>,
    parallel_texture_creation: Option<bool>,
    texture_cache: Option<bool>,
    texture_cache_path: Option<String>,
    texture_cache_max_mib: Option<u32>,
    texture_cache_limit_mib: Option<u32>,
    occlusion_planes: Option<bool>,
    occlusion_planes_max_per_cell: Option<u16>,
    occlusion_planes_grid_radius: Option<u8>,
    occlusion_planes_cache_path: Option<String>,
    occlusion_planes_debug_log: Option<bool>,
    lighting_matrix_copies: Option<bool>,
    audio_wav_loading: Option<bool>,
    audio_voice_updates: Option<bool>,
    light_membership_index: Option<bool>,
    on_hit_with_index: Option<bool>,
    render_passes: Option<bool>,
    shader_setup: Option<bool>,
    pathing_search: Option<bool>,
    scene_updates: Option<bool>,
    low_process_actor_scan: Option<bool>,
    node_visibility: Option<bool>,
    vertex_stream_validation: Option<bool>,
    // Preserve an explicit opt-out until each operation has its own value.
    #[serde(rename = "engine_hot_paths")]
    legacy_actor_visibility_streams: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawEngineFixesConfig {
    install_path_registry_repair: Option<bool>,
    fallout3_install_path: Option<String>,
    display_alt_tab: Option<bool>,
    display_borderless_windowed: Option<bool>,
    window_cursor_lock: Option<bool>,
    input_system_key_passthrough: Option<bool>,
    save_integrity_fix: Option<bool>,
    navmesh_low_pointer_guard: Option<bool>,
    entrydata_invalid_form_guard: Option<bool>,
    actor_container_retirement_guard: Option<bool>,
    animation_sequence_idtag_retirement_guard: Option<bool>,
    extraownership_invalid_owner_guard: Option<bool>,
    encounter_zone_invalid_form_guard: Option<bool>,
    cell_render_reference_retirement_fix: Option<bool>,
    sound_list_retirement_guard: Option<bool>,
    linked_ref_children_stale_list_guard: Option<bool>,
    linked_ref_target_base_form_guard: Option<bool>,
    ragdoll_null_bone_guard: Option<bool>,
    ragdoll_detached_phantom_guard: Option<bool>,
    havok_add_entity_batch_null_guard: Option<bool>,
    havok_pending_add_null_guard: Option<bool>,
    havok_narrowphase_invalid_pair_guard: Option<bool>,
    havok_post_add_null_entity_guard: Option<bool>,
    havok_remove_agent_null_reread_guard: Option<bool>,
    havok_split_island_guard: Option<bool>,
    memset_null_dst_guard: Option<bool>,
    lowprocess_generic_locations_fix: Option<bool>,
    model_postprocess_serialization_fix: Option<bool>,
    queued_task_lifetime_guard: Option<bool>,
    patrol_owner_form_id_guard: Option<bool>,
    source_texture_cache_publication_guard: Option<bool>,
    tile_value_null_slot_guard: Option<bool>,
    model_cache_keys: Option<bool>,
    fade_linked_owner_guard: Option<bool>,
    occlusion_link_guard: Option<bool>,
    scene_reference_owner_guard: Option<bool>,
    list_cleanup_guard: Option<bool>,
    inventory_reset_guard: Option<bool>,
    inventory_list_save_guard: Option<bool>,
    resolution_fixes: Option<bool>,
    radio_fix: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawIoConfig {
    parallel_enabled: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawLodConfig {
    enabled: Option<bool>,
    prefetch_enabled: Option<bool>,
    handoff_fix_enabled: Option<bool>,
    priority_boost_enabled: Option<bool>,
    attachment_budget_enabled: Option<bool>,
    object_prefetch_multiplier: Option<f32>,
    object_retention_multiplier: Option<f32>,
    tree_prefetch_multiplier: Option<f32>,
    tree_retention_multiplier: Option<f32>,
    terrain_prefetch_multiplier: Option<f32>,
    terrain_retention_multiplier: Option<f32>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDiagnosticsConfig {
    console: Option<bool>,
    debug_log: Option<bool>,
    #[allow(dead_code)] // Accept the retired key without changing parser layout.
    hitch_profiling: Option<bool>,
    task_lifetime_trace: Option<bool>,
    lod_streaming_trace: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawGeneralConfig {
    console: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawLoggerConfig {
    debug: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawPerfConfig {
    rng: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawZlibConfig {
    enabled: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawDisplayConfig {
    tweaks: Option<bool>,
}

/// Load the global configuration (read-only, no file write-back).
///
/// Only does a single file read + TOML parse. Missing fields use defaults,
/// and old config keys are accepted for compatibility.
pub fn load_config() -> &'static PsychoConfig {
    CONFIG.get_or_init(|| {
        let path = config_path();

        let cfg = Config::load_readonly::<PsychoConfig>(path);
        log::info!("[CONFIG] Loaded '{}' (read-only)", path);
        cfg
    })
}

fn config_path() -> &'static str {
    if Path::new(CONFIG_PATH).exists() {
        return CONFIG_PATH;
    }

    LEGACY_CONFIG_PATHS
        .iter()
        .copied()
        .find(|path| Path::new(path).exists())
        .unwrap_or(CONFIG_PATH)
}

/// Get the global config reference.
pub fn get_config() -> anyhow::Result<&'static PsychoConfig> {
    CONFIG
        .get()
        .ok_or_else(|| anyhow::anyhow!("Config not loaded - call load_config() first"))
}

#[cfg(test)]
mod tests {
    use super::PsychoConfig;

    #[test]
    fn audio_settings_default_on_and_preserve_independent_choices() {
        for (source, wav, voices) in [
            ("", true, true),
            (
                include_str!("../config/psycho_engine_fixes.toml"),
                true,
                true,
            ),
            ("[performance]\naudio_wav_loading = false", false, true),
            ("[performance]\naudio_voice_updates = false", true, false),
        ] {
            let config: PsychoConfig = toml::from_str(source).unwrap();
            let saved: toml::Table = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
            assert_eq!(
                saved["performance"]["audio_wav_loading"].as_bool(),
                Some(wav)
            );
            assert_eq!(
                saved["performance"]["audio_voice_updates"].as_bool(),
                Some(voices)
            );
        }
    }

    #[test]
    fn texture_cache_budget_migrates_the_previous_default() {
        for (source, expected) in [
            ("", 256),
            (include_str!("../config/psycho_engine_fixes.toml"), 256),
            ("[performance]\ntexture_cache_max_mib=4096", 256),
            ("[performance]\ntexture_cache_max_mib=512", 512),
            (
                "[performance]\ntexture_cache_max_mib=512\ntexture_cache_limit_mib=4096",
                4096,
            ),
            ("[performance]\ntexture_cache_limit_mib=1", 64),
        ] {
            let cfg: PsychoConfig = toml::from_str(source).unwrap();
            let saved = toml::to_string(&cfg).unwrap();
            let restored: PsychoConfig = toml::from_str(&saved).unwrap();
            assert_eq!(
                restored.performance.texture_cache_limit_mib, expected,
                "{source}"
            );
        }
    }

    #[test]
    fn actor_visibility_and_stream_settings_round_trip_independently() {
        for (source, expected) in [
            ("", [true; 3]),
            (
                include_str!("../config/psycho_engine_fixes.toml"),
                [true; 3],
            ),
            (
                "[performance]\nlow_process_actor_scan = false",
                [false, true, true],
            ),
            (
                "[performance]\nnode_visibility = false",
                [true, false, true],
            ),
            (
                "[performance]\nvertex_stream_validation = false",
                [true, true, false],
            ),
            (
                "[performance]\nengine_hot_paths = false\nnode_visibility = true",
                [false, true, false],
            ),
        ] {
            let config: PsychoConfig = toml::from_str(source).unwrap();
            let saved: toml::Table = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
            let perf = &saved["performance"];
            let keys = [
                "low_process_actor_scan",
                "node_visibility",
                "vertex_stream_validation",
            ];
            assert_eq!(
                keys.map(|k| perf.get(k).and_then(toml::Value::as_bool)),
                expected.map(Some),
                "{source}"
            );
            assert!(perf.get("engine_hot_paths").is_none());
        }
    }

    #[test]
    fn scene_updates_round_trip_and_default_on() {
        for (source, expected) in [
            ("", true),
            (include_str!("../config/psycho_engine_fixes.toml"), true),
            ("[performance]\nscene_updates = false", false),
        ] {
            let config: PsychoConfig = toml::from_str(source).unwrap();
            let saved: PsychoConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
            assert_eq!(saved.performance.scene_updates, expected);
        }
    }

    #[test]
    fn render_passes_round_trips_explicit_choices() {
        for enabled in [false, true] {
            let config: PsychoConfig = toml::from_str(&format!(
                "[performance]\nrender_passes = {enabled}\nshader_setup = {}",
                !enabled
            ))
            .unwrap();
            let saved: PsychoConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
            assert_eq!(saved.performance.render_passes, enabled);
            assert_eq!(saved.performance.shader_setup, !enabled);
        }
    }

    #[test]
    fn on_hit_with_index_round_trips_explicit_choices() {
        for enabled in [false, true] {
            let config: PsychoConfig =
                toml::from_str(&format!("[performance]\non_hit_with_index = {enabled}")).unwrap();
            let saved: PsychoConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
            assert_eq!(saved.performance.on_hit_with_index, enabled);
        }
    }

    #[test]
    fn lighting_matrix_copies_default_on_and_retain_opt_out() {
        let default: PsychoConfig = toml::from_str("").unwrap();
        let shipped: PsychoConfig =
            toml::from_str(include_str!("../config/psycho_engine_fixes.toml")).unwrap();
        assert!(default.performance.lighting_matrix_copies);
        assert!(shipped.performance.lighting_matrix_copies);
        let disabled: PsychoConfig =
            toml::from_str("[performance]\nlighting_matrix_copies = false").unwrap();
        let saved: PsychoConfig = toml::from_str(&toml::to_string(&disabled).unwrap()).unwrap();
        assert!(!saved.performance.lighting_matrix_copies);
    }

    #[test]
    fn occlusion_defaults_on_and_preserves_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("empty configuration");
        assert!(default.performance.occlusion_planes);
        let shipped: PsychoConfig =
            toml::from_str(include_str!("../config/psycho_engine_fixes.toml"))
                .expect("shipped configuration");
        assert!(shipped.performance.occlusion_planes);
        let disabled: PsychoConfig = toml::from_str("[performance]\nocclusion_planes = false\n")
            .expect("explicitly disabled configuration");
        assert!(!disabled.performance.occlusion_planes);
    }

    #[test]
    fn resolution_fixes_default_on_and_preserve_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str("[engine_fixes]\nresolution_fixes = false\n")
            .expect("parse resolution setting");
        let saved = toml::to_string(&disabled).expect("serialize configuration");
        let reparsed: PsychoConfig = toml::from_str(&saved).expect("parse saved configuration");

        assert!(default.engine_fixes.resolution_fixes);
        assert!(!disabled.engine_fixes.resolution_fixes);
        assert!(!reparsed.engine_fixes.resolution_fixes);
    }

    #[test]
    fn io_parallelism_is_owned_by_io_section() {
        let config: PsychoConfig = toml::from_str(
            r#"
[io]
parallel_enabled = false

[lod]
enabled = true
attachment_budget_enabled = false
"#,
        )
        .expect("parse IO configuration");

        assert!(!config.io.parallel_enabled);
        assert!(config.lod.enabled);
        assert!(!config.lod.attachment_budget_enabled);
        assert!(config.lod.prefetch_enabled);
        assert!(config.lod.priority_boost_enabled);
    }

    #[test]
    fn io_parallelism_defaults_on_without_an_io_section() {
        let config: PsychoConfig = toml::from_str("").expect("parse default configuration");

        assert!(config.io.parallel_enabled);
        assert!(config.lod.attachment_budget_enabled);
    }

    #[test]
    fn actor_container_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
actor_container_retirement_guard = false
"#,
        )
        .expect("parse actor-container setting");

        assert!(default.engine_fixes.actor_container_retirement_guard);
        assert!(!disabled.engine_fixes.actor_container_retirement_guard);
    }

    #[test]
    fn scene_reference_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig =
            toml::from_str("[engine_fixes]\nscene_reference_owner_guard = false\n")
                .expect("parse scene-reference setting");
        assert!(default.engine_fixes.scene_reference_owner_guard);
        assert!(!disabled.engine_fixes.scene_reference_owner_guard);
    }

    #[test]
    fn inventory_save_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("default config");
        let disabled: PsychoConfig =
            toml::from_str("[engine_fixes]\ninventory_list_save_guard = false\n")
                .expect("explicit inventory save setting");
        assert!(default.engine_fixes.inventory_list_save_guard);
        assert!(!disabled.engine_fixes.inventory_list_save_guard);
    }

    #[test]
    fn inventory_reset_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig =
            toml::from_str("[engine_fixes]\ninventory_reset_guard = false\n")
                .expect("parse inventory-reset setting");
        assert!(default.engine_fixes.inventory_reset_guard);
        assert!(!disabled.engine_fixes.inventory_reset_guard);
    }

    #[test]
    fn list_cleanup_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str("[engine_fixes]\nlist_cleanup_guard = false\n")
            .expect("parse list-cleanup setting");
        assert!(default.engine_fixes.list_cleanup_guard);
        assert!(!disabled.engine_fixes.list_cleanup_guard);
    }

    #[test]
    fn encounter_zone_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
encounter_zone_invalid_form_guard = false
"#,
        )
        .expect("parse encounter-zone setting");

        assert!(default.engine_fixes.encounter_zone_invalid_form_guard);
        assert!(!disabled.engine_fixes.encounter_zone_invalid_form_guard);
    }

    #[test]
    fn cell_render_retirement_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
cell_render_reference_retirement_fix = false
"#,
        )
        .expect("parse cell render retirement setting");

        assert!(default.engine_fixes.cell_render_reference_retirement_fix);
        assert!(!disabled.engine_fixes.cell_render_reference_retirement_fix);
    }

    #[test]
    fn sound_list_retirement_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
sound_list_retirement_guard = false
"#,
        )
        .expect("parse sound-list retirement setting");

        assert!(default.engine_fixes.sound_list_retirement_guard);
        assert!(!disabled.engine_fixes.sound_list_retirement_guard);
    }

    #[test]
    fn source_texture_cache_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
source_texture_cache_publication_guard = false
"#,
        )
        .expect("parse source-texture cache guard setting");

        assert!(default.engine_fixes.source_texture_cache_publication_guard);
        assert!(!disabled.engine_fixes.source_texture_cache_publication_guard);
    }

    #[test]
    fn tile_value_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
tile_value_null_slot_guard = false
"#,
        )
        .expect("parse Tile-value guard setting");

        assert!(default.engine_fixes.tile_value_null_slot_guard);
        assert!(!disabled.engine_fixes.tile_value_null_slot_guard);
    }

    #[test]
    fn allocation_failure_guard_defaults_on_and_honors_explicit_disable() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
memset_null_dst_guard = false
"#,
        )
        .expect("parse allocation-failure setting");

        assert!(default.engine_fixes.memset_null_dst_guard);
        assert!(!disabled.engine_fixes.memset_null_dst_guard);
    }

    #[test]
    fn borderless_windowed_defaults_on_and_can_be_disabled() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let framed: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
display_borderless_windowed = false
"#,
        )
        .expect("parse framed-windowed setting");

        assert!(default.engine_fixes.display_borderless_windowed);
        assert!(default.engine_fixes.display_alt_tab);
        assert!(!framed.engine_fixes.display_borderless_windowed);
    }

    #[test]
    fn window_input_policies_default_on_and_remain_independent() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
window_cursor_lock = false
input_system_key_passthrough = false
"#,
        )
        .expect("parse window-input preferences");

        assert!(default.engine_fixes.window_cursor_lock);
        assert!(default.engine_fixes.input_system_key_passthrough);
        assert!(!disabled.engine_fixes.window_cursor_lock);
        assert!(!disabled.engine_fixes.input_system_key_passthrough);
    }

    #[test]
    fn install_path_repair_defaults_on_and_preserves_fallout3_text() {
        let default: PsychoConfig = toml::from_str("").expect("parse default configuration");
        let configured: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
install_path_registry_repair = false
fallout3_install_path = '..\Fallout 3'
"#,
        )
        .expect("parse install-path settings");

        assert!(default.engine_fixes.install_path_registry_repair);
        assert!(default.engine_fixes.fallout3_install_path.is_empty());
        assert!(!configured.engine_fixes.install_path_registry_repair);
        assert_eq!(
            configured.engine_fixes.fallout3_install_path,
            r"..\Fallout 3"
        );
    }

    #[test]
    fn model_postprocess_guard_is_independent_of_parallel_io() {
        let default: PsychoConfig = toml::from_str(
            r#"
[io]
parallel_enabled = false
"#,
        )
        .expect("parse vanilla-IO configuration");
        let disabled: PsychoConfig = toml::from_str(
            r#"
[engine_fixes]
model_postprocess_serialization_fix = false

[io]
parallel_enabled = true
"#,
        )
        .expect("parse explicitly disabled model-postprocess guard");

        assert!(default.engine_fixes.model_postprocess_serialization_fix);
        assert!(!default.io.parallel_enabled);
        assert!(!disabled.engine_fixes.model_postprocess_serialization_fix);
        assert!(disabled.io.parallel_enabled);
    }
}
