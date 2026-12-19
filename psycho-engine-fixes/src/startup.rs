//! Core startup sequence for `psycho_engine_fixes.dll`.
//!
//! The loader calls into `entry.rs`; this module performs the actual engine
//! setup after the DLL is safely outside loader-lock callbacks.

use shadow_rs::shadow;

use crate::{
    config::{
        DiagnosticsConfig, EngineFixesConfig, IoConfig, MemoryConfig, PerformanceConfig,
        load_config,
    },
    mods::{
        audio,
        engine_fixes::{
            install as install_engine_fixes, install_display, log_allocator_hang,
            repair_install_paths,
        },
        heap_replacer::{
            AllocatorMode, AllocatorPatchPlan, decide_mode, initialize_gheap_runtime,
            initialize_mimalloc, initialize_mimalloc_heap_runtime, initialize_sheap_runtime,
            install_gheap_and_sheap_hooks, install_mimalloc_and_sheap_hooks, install_sheap_hooks,
            preflight, prepare_gheap_hooks, prepare_mimalloc_hooks, prepare_sheap_hooks,
            set_active_mode,
        },
        perf::{
            TextureCacheSettings, install_light_property_score_reuse, install_mt_rendering,
            install_multibound_frustum_tests, install_multibound_loop_bookkeeping,
            install_multibound_vertex_setup, install_object_lighting, install_occlusion_planes,
            install_parallel_texture_creation, install_post_load_reconciliation_prepass,
            install_radio_scan_fix, install_rng_hook, install_scene_light_sequential_scan,
            install_scene_root_admission, install_texture_cache,
        },
        zlib::install_zlib_hooks,
    },
};
use libpsycho::{
    common::packed_version::PackedVersion, logger::Logger, os::windows::winapi::alloc_console,
};

shadow!(build_info);

const FNV_RUNTIME_VERSION_1_4_0_525: u32 = 0x0400_20D0;

/// Run every core startup step exactly once.
pub(crate) fn initialize() -> anyhow::Result<()> {
    let cfg = load_config();

    initialize_logging(&cfg.diagnostics)?;

    log::info!("[INIT] Psycho engine fixes starting");

    repair_install_paths(&cfg.engine_fixes);
    install_display(&cfg.engine_fixes)?;
    initialize_diagnostics(&cfg.diagnostics)?;
    initialize_memory(&cfg.memory)?;
    install_engine_fix_hooks(&cfg.engine_fixes, &cfg.io, &cfg.lod, &cfg.diagnostics)?;
    install_runtime_hooks(&cfg.performance, &cfg.engine_fixes)?;
    install_lifecycle();

    crate::hardware_report::log_startup_hardware();
    log_runtime();
    log_build_info();
    log::info!("[INIT] Psycho engine fixes ready");

    Ok(())
}

fn initialize_logging(diagnostics: &DiagnosticsConfig) -> anyhow::Result<()> {
    let log_level = if diagnostics.debug_log {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    };

    Logger::new()
        .with_file_rotating("./psycho-engine-fixes-latest.log")
        .with_level(log_level)
        .init()
        .map_err(|err| anyhow::anyhow!("logger init failed: {:?}", err))?;

    Logger::start_deferred();
    Ok(())
}

fn initialize_diagnostics(diagnostics: &DiagnosticsConfig) -> anyhow::Result<()> {
    if diagnostics.console {
        alloc_console()?;
    }

    Ok(())
}

fn initialize_memory(memory: &MemoryConfig) -> anyhow::Result<()> {
    let requested = decide_mode(memory);
    if requested != AllocatorMode::Disabled && !crate::entry::has_pre_crt_startup_boundary() {
        log::error!(
            "[MEMORY] Allocator mode '{}' rejected: deterministic pre-CRT startup boundary was not reached",
            requested.name(),
        );
        log::error!("[MEMORY] Vanilla allocator retained; other engine fixes will continue");
        set_active_mode(AllocatorMode::Disabled);
        return Ok(());
    }
    let patch_plan = match preflight(requested) {
        Ok(plan) => plan,
        Err(error) => {
            log::error!(
                "[MEMORY] Allocator mode '{}' rejected before activation: {:#}",
                requested.name(),
                error,
            );
            log::error!("[MEMORY] Vanilla allocator retained; other engine fixes will continue");
            set_active_mode(AllocatorMode::Disabled);
            return Ok(());
        }
    };

    let result = match requested {
        AllocatorMode::GheapAndScrapHeap => initialize_gheap_and_scrap_heap(patch_plan),
        AllocatorMode::Mimalloc => initialize_mimalloc_and_scrap_heap(patch_plan),
        AllocatorMode::ScrapHeap => initialize_scrap_heap(),
        AllocatorMode::Disabled => {
            log::info!("[MEMORY] Heap allocator replacement disabled");
            Ok(())
        }
    };
    match result {
        Ok(()) => {
            set_active_mode(requested);
            Ok(())
        }
        Err(error) => {
            log::error!(
                "[MEMORY] Allocator mode '{}' failed during preparation or activation: {:#}",
                requested.name(),
                error,
            );
            log::error!("[MEMORY] Vanilla allocator retained; other engine fixes will continue");
            set_active_mode(AllocatorMode::Disabled);
            Ok(())
        }
    }
}

fn initialize_gheap_and_scrap_heap(patch_plan: AllocatorPatchPlan) -> anyhow::Result<()> {
    // Prove every instruction boundary before reserving allocator VAS or
    // starting the scrap-heap collector thread.
    let realloc_1_ready = prepare_gheap_hooks(patch_plan.hook_game_heap_realloc_1)?;
    prepare_sheap_hooks()?;

    // Establish both fallible allocator reservations before mimalloc takes its
    // optional CRT arena. ScrapHeap owns the mandatory fixed reserve.
    initialize_gheap_runtime()?;
    initialize_sheap_runtime()?;
    initialize_mimalloc();
    install_gheap_and_sheap_hooks(realloc_1_ready, log_allocator_hang)?;

    Ok(())
}

fn initialize_mimalloc_and_scrap_heap(patch_plan: AllocatorPatchPlan) -> anyhow::Result<()> {
    // Prove every instruction boundary before reserving any allocator VAS.
    let realloc_1_ready = prepare_mimalloc_hooks(patch_plan.hook_game_heap_realloc_1)?;
    prepare_sheap_hooks()?;

    // The page policy must precede the first mimalloc allocation. ScrapHeap
    // then takes its mandatory fixed reserve; mimalloc arenas are reserved on
    // demand by the first game allocation after activation.
    initialize_mimalloc_heap_runtime();
    initialize_sheap_runtime()?;
    install_mimalloc_and_sheap_hooks(realloc_1_ready)?;

    Ok(())
}

fn initialize_scrap_heap() -> anyhow::Result<()> {
    prepare_sheap_hooks()?;

    // ScrapHeap no longer uses mimalloc, so mode 1 does not reserve a dormant
    // CRT arena.
    initialize_sheap_runtime()?;
    install_sheap_hooks()?;

    Ok(())
}

/// Enable the native lifecycle source after every subscriber is prepared.
/// Failure keeps every lifecycle-gated feature on its native path.
fn install_lifecycle() {
    if let Err(error) = crate::mods::lifecycle::install() {
        log::error!(
            "[LIFECYCLE] Native lifecycle unavailable; ready-gated optimizations and occlusion planes stay off: {error:#}"
        );
    }
}

fn install_engine_fix_hooks(
    engine_fixes: &EngineFixesConfig,
    io: &IoConfig,
    lod: &crate::config::LodConfig,
    diagnostics: &DiagnosticsConfig,
) -> anyhow::Result<()> {
    install_engine_fixes(engine_fixes, io, lod, diagnostics)
}

fn install_runtime_hooks(
    performance: &PerformanceConfig,
    engine_fixes: &EngineFixesConfig,
) -> anyhow::Result<()> {
    audio::install(performance);

    if performance.obsolete_radio_configured {
        log::warn!("[RADIO] Removed result-cache/yield settings are obsolete and ignored");
    }

    if engine_fixes.radio_fix {
        if let Err(error) = install_radio_scan_fix() {
            log::warn!("[RADIO] Scan optimization installation failed: {error:#}");
        }
    } else {
        log::info!("[RADIO] Radio fixes disabled by config");
    }

    if performance.post_load_reconciliation_prepass {
        if let Err(error) = install_post_load_reconciliation_prepass() {
            log::warn!("[POST_LOAD] Reconciliation prepass disabled: {error:#}");
        }
    } else {
        log::info!("[POST_LOAD] Reconciliation prepass disabled by config");
    }

    if performance.light_property_score_reuse {
        if let Err(error) = install_light_property_score_reuse() {
            log::warn!(
                "[LIGHT_SCORES] Candidate unavailable; captured providers retained: {error:#}"
            );
        }
    }
    if performance.scene_light_sequential_scan {
        if let Err(error) = install_scene_light_sequential_scan() {
            log::warn!(
                "[SCENE_LIGHTS] Candidate unavailable; indexed providers retained: {error:#}"
            );
        }
    }

    // AABB setup has its own startup-only transaction and no event work.
    if performance.multibound_frustum_tests {
        if let Err(error) = install_multibound_frustum_tests() {
            log::warn!("[MULTIBOUND] Bounds setup optimization unavailable: {error:#}");
        }
    } else {
        log::info!("[MULTIBOUND] Bounds setup optimization disabled by config");
    }

    // Compound/portal setup owns a separate three-site startup transaction.
    if performance.multibound_vertex_setup {
        if let Err(error) = install_multibound_vertex_setup() {
            log::warn!("[MULTIBOUND_VERTICES] Setup optimization unavailable: {error:#}");
        }
    } else {
        log::info!("[MULTIBOUND_VERTICES] Setup optimization disabled by config");
    }

    // Loop bookkeeping owns six disjoint sites and needs no event admission.
    if performance.multibound_loop_bookkeeping {
        if let Err(error) = install_multibound_loop_bookkeeping() {
            log::warn!("[MULTIBOUND_LOOPS] Loop optimization installation stopped: {error:#}");
        }
    } else {
        log::info!("[MULTIBOUND_LOOPS] Loop optimization disabled by config");
    }

    install_object_lighting(performance);

    if performance.scene_root_admission {
        if let Err(error) = install_scene_root_admission() {
            log::warn!(
                "[SCENE_ROOT_ADMISSION] Single-search admission unavailable; existing engine code retained: {error:#}"
            );
        }
    } else {
        log::info!("[SCENE_ROOT_ADMISSION] Single-search admission disabled by config");
    }

    // Texture creation owns five native windows; it needs no event admission.
    if performance.parallel_texture_creation {
        if let Err(error) = install_parallel_texture_creation() {
            log::warn!(
                "[TEXTURE_CREATION] Parallel creation unavailable; native locked creation retained: {error:#}"
            );
        }
    } else {
        log::info!("[TEXTURE_CREATION] Parallel creation disabled by config");
    }

    if performance.texture_cache {
        let settings =
            std::path::absolute(&performance.texture_cache_path).map(|root| TextureCacheSettings {
                root,
                budget: u64::from(performance.texture_cache_max_mib) << 20,
            });
        let installed = settings
            .map_err(anyhow::Error::from)
            .and_then(install_texture_cache);
        if let Err(error) = installed {
            log::warn!(
                "[TEXTURE_CACHE] Unavailable; textures are generated on every load: {error:#}"
            );
        }
    } else {
        log::info!("[TEXTURE_CACHE] Disabled by config");
    }

    // Prepare the native plane-publication bridges at the pre-CRT barrier.
    // World/cache activation waits for the lifecycle `Ready` event.
    install_occlusion_planes(performance);
    if performance.mt_rendering {
        if let Err(error) = install_mt_rendering() {
            log::warn!("[MT_RENDERING] Unavailable; the INI bMTRendering value remains: {error:#}");
        }
    } else {
        log::info!("[MT_RENDERING] Disabled by config; the INI bMTRendering value remains");
    }

    if performance.rng {
        install_rng_hook()?;
    }

    if performance.zlib {
        install_zlib_hooks()?;
    }

    Ok(())
}

fn log_runtime() {
    log::info!(
        "Runtime {}",
        PackedVersion::from_u32(FNV_RUNTIME_VERSION_1_4_0_525)
    );
}

fn log_build_info() {
    log::info!("========================================================");
    log::info!("");
    log::info!("   P S Y C H O");
    log::info!("");
    log::info!("========================================================");
    log::info!("        Commit: {}", build_info::COMMIT_HASH);
    log::info!("        Branch: {}", build_info::BRANCH);
    log::info!("    Build date: {}", build_info::BUILD_TIME);
    log::info!("  Rust version: {}", build_info::RUST_VERSION);
    log::info!("  Rust channel: {}", build_info::RUST_CHANNEL);
    log::info!("  Build target: {}", build_info::BUILD_TARGET);
    log::info!("      Build OS: {}", build_info::BUILD_OS);
    log::info!("========================================================");
}
